//! async-imap sizes its next buffer from an incomplete literal declaration.
//! Keep read-ahead behind this guard and release one checked response at a
//! time. For FETCH, retain the octets here and pass only a zero-length literal
//! through the parser. It still checks the attribute list and response tag.

use std::fmt;
use std::io;
use std::pin::Pin;
use std::task::{Context, Poll, ready};

use async_imap::imap_proto::parser::core::is_text_char;
use async_imap::imap_proto::{Response, Status};
use tokio::io::{AsyncBufRead, ReadBuf};

use super::PartialFetch;

const MAX_FRAME: usize = 8192;
const MAX_METADATA: usize = 65_536;

fn invalid() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, "invalid IMAP source framing")
}

#[derive(Default, Clone, Copy)]
enum Phase {
    #[default]
    Session,
    Capabilities,
    Id,
    Fetch(PartialFetch),
    Search,
}

#[derive(Default)]
enum Input {
    #[default]
    Metadata,
    Literal(usize),
    Quoted {
        escaped: bool,
    },
}

#[derive(Default)]
pub struct FetchGuard {
    phase: Phase,
    input: Input,
    // Wire metadata accounting is independent of the normalized parser input.
    command_bytes: usize,
    frame_bytes: usize,
    frame: Vec<u8>,
    line_start: usize,
    // Cursor into a complete frame, never into unvalidated data.
    output: Option<usize>,
    capture: Option<Vec<u8>>,
}

impl fmt::Debug for FetchGuard {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FetchGuard").finish_non_exhaustive()
    }
}

impl FetchGuard {
    pub(in crate::imap) fn capabilities(&mut self) {
        self.phase = Phase::Capabilities;
        self.command_bytes = 0;
    }

    pub(in crate::imap) fn negotiating_id(&mut self, enabled: bool) {
        self.phase = if enabled { Phase::Id } else { Phase::Session };
        self.command_bytes = 0;
    }

    pub(super) fn fetch(&mut self, request: PartialFetch) {
        self.phase = Phase::Fetch(request);
        self.command_bytes = 0;
    }

    pub(super) fn finish(&mut self) -> Option<Vec<u8>> {
        self.phase = Phase::Search;
        self.command_bytes = 0;
        self.capture.take()
    }

    #[cfg(test)]
    pub(super) fn captured(&self) -> Option<&[u8]> {
        self.output.and(self.capture.as_deref())
    }

    pub(in crate::imap) fn poll_read(
        &mut self,
        stream: &mut (impl AsyncBufRead + Unpin),
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        loop {
            if let Some(start) = self.output {
                let end = (start + buf.remaining()).min(self.frame.len());
                buf.put_slice(&self.frame[start..end]);
                if end == self.frame.len() {
                    self.frame.clear();
                    self.frame_bytes = 0;
                    self.line_start = 0;
                    self.output = None;
                } else {
                    self.output = Some(end);
                }
                return Poll::Ready(Ok(()));
            }
            let bytes = ready!(Pin::new(&mut *stream).poll_fill_buf(cx))?;
            if bytes.is_empty() {
                return Poll::Ready(Err(io::ErrorKind::UnexpectedEof.into()));
            }
            let consumed = self.feed(bytes)?;
            Pin::new(&mut *stream).consume(consumed);
        }
    }

    // Stop at the end of this response even if the matching tagged completion
    // (or data belonging to a different command) arrived in the same read.
    pub(super) fn feed(&mut self, bytes: &[u8]) -> io::Result<usize> {
        let mut pos = 0;
        while pos < bytes.len() && self.output.is_none() {
            match self.input {
                Input::Literal(remaining) => {
                    let len = remaining.min(bytes.len() - pos);
                    let target = self.capture.as_mut().unwrap_or(&mut self.frame);
                    target.extend_from_slice(&bytes[pos..pos + len]);
                    pos += len;
                    if remaining == len {
                        self.line_start = self.frame.len();
                        self.input = Input::Metadata;
                    } else {
                        self.input = Input::Literal(remaining - len);
                    }
                }
                Input::Quoted { escaped } => {
                    self.quoted_byte(bytes[pos], escaped)?;
                    pos += 1;
                }
                Input::Metadata => {
                    self.metadata_byte(bytes[pos])?;
                    pos += 1;
                }
            }
        }
        Ok(pos)
    }

    fn charge(&mut self, n: usize) -> io::Result<()> {
        if n > MAX_METADATA - self.frame_bytes {
            return Err(invalid());
        }
        self.frame_bytes += n;
        if matches!(self.phase, Phase::Fetch(_) | Phase::Search) && self.frame_bytes > MAX_FRAME {
            return Err(invalid());
        }
        if !matches!(self.phase, Phase::Session) {
            self.command_bytes += n;
            if self.command_bytes > MAX_METADATA {
                return Err(invalid());
            }
        }
        Ok(())
    }

    fn metadata_byte(&mut self, byte: u8) -> io::Result<()> {
        self.charge(1)?;
        if matches!(self.phase, Phase::Fetch(_))
            && byte == b'"'
            && self.frame.ends_with(b"> ")
            && !status_line(&self.frame)
        {
            self.start_capture(self.frame.len(), 0)?;
            self.input = Input::Quoted { escaped: false };
        } else {
            self.frame.push(byte);
            if byte == b'\n' {
                self.finish_line()?;
            }
        }
        Ok(())
    }

    fn quoted_byte(&mut self, byte: u8, escaped: bool) -> io::Result<()> {
        let Phase::Fetch(request) = self.phase else {
            return Err(invalid());
        };
        if !escaped && byte == b'"' {
            self.charge(1)?;
            self.input = Input::Metadata;
            return Ok(());
        }
        // At most one escape introducer per decoded octet. Reject an extra
        // introducer immediately, even if the next octet never arrives.
        let bytes = self.capture.as_mut().ok_or_else(invalid)?;
        if bytes.len() >= request.count || !is_text_char(byte) {
            return Err(invalid());
        }
        match (escaped, byte) {
            (false, b'\\') => {
                self.input = Input::Quoted { escaped: true };
                return Ok(());
            }
            (true, b'\\' | b'"') => self.input = Input::Quoted { escaped: false },
            (true, _) => return Err(invalid()),
            _ => {}
        }
        bytes.push(byte);
        Ok(())
    }

    fn start_capture(&mut self, start: usize, count: usize) -> io::Result<()> {
        let Phase::Fetch(request) = self.phase else {
            return Err(invalid());
        };
        if self.capture.is_some() || count > request.count {
            return Err(invalid());
        }
        // imap-proto reports HEADER.FIELDS and HEADER as the same section.
        // Check the exact item on the wire before accepting its declaration.
        let prefix = std::str::from_utf8(&self.frame[..start]).map_err(|_| invalid())?;
        let expected = format!("BODY[{}]<{}>", request.section.fields(), request.origin);
        if !prefix
            .split_ascii_whitespace()
            .next_back()
            .is_some_and(|s| s.trim_start_matches('(').eq_ignore_ascii_case(&expected))
        {
            return Err(invalid());
        }
        self.frame.truncate(start);
        // GreenMail can omit the separator before a partial body literal.
        if self.frame.ends_with(b">") {
            self.frame.push(b' ');
        }
        self.frame.extend_from_slice(b"{0}\r\n");
        // Close the list temporarily to check the FETCH context and any
        // preceding UID before allocating. The real UID may follow the data.
        let end = self.frame.len();
        self.frame.extend_from_slice(b")\r\n");
        if !matches!(Response::from_bytes(&self.frame),
            Ok(([], Response::Fetch(sequence, attrs))) if sequence != 0 && request.matches(&attrs, false))
        {
            return Err(invalid());
        }
        self.frame.truncate(end);
        self.line_start = self.frame.len();
        self.capture = Some(Vec::with_capacity(count));
        Ok(())
    }

    fn finish_line(&mut self) -> io::Result<()> {
        let line = self.frame[self.line_start..]
            .strip_suffix(b"\r\n")
            .ok_or_else(invalid)?;
        if line.contains(&b'\r') {
            return Err(invalid());
        }
        let status = self.line_start == 0 && status_line(line);
        if !status && let Some((start, count)) = literal_marker(line)? {
            match self.phase {
                Phase::Id
                    if self
                        .frame
                        .get(..5)
                        .is_some_and(|p| p.eq_ignore_ascii_case(b"* ID ")) =>
                {
                    // Include every marker, key, value and continuation in the
                    // same ID budget. Do not release partial metadata.
                    self.charge(count)?;
                }
                Phase::Fetch(_) if self.line_start == 0 => self.start_capture(start, count)?,
                _ => return Err(invalid()),
            }
            self.input = Input::Literal(count);
            return Ok(());
        }
        // A bare partial BODY marker masquerading as an untagged status
        // must never authorize a literal. Ordinary diagnostic text is opaque.
        if status
            && line.starts_with(b"* ")
            && let Some(text) = line.splitn(3, |b| *b == b' ').nth(2)
            && text
                .get(..5)
                .is_some_and(|s| s.eq_ignore_ascii_case(b"BODY["))
            && text.windows(3).any(|s| s == b"> {")
            && text.ends_with(b"}")
        {
            return Err(invalid());
        }
        // A complete parse also rejects embedded or malformed declarations
        // before async-imap can request a larger buffer.
        let Ok(([], parsed)) = Response::from_bytes(&self.frame) else {
            return Err(invalid());
        };
        // Both high-level extension helpers discard the tagged completion.
        // Reject failed statuses here, before either helper can report success.
        if matches!(self.phase, Phase::Capabilities | Phase::Id)
            && matches!(
                parsed,
                Response::Done { status, .. } | Response::Data { status, .. } if status != Status::Ok
            )
        {
            return Err(invalid());
        }
        self.output = Some(0);
        Ok(())
    }
}

fn literal_marker(line: &[u8]) -> io::Result<Option<(usize, usize)>> {
    let Some(prefix) = line.strip_suffix(b"}") else {
        return Ok(None);
    };
    let Some(start) = prefix.iter().rposition(|b| *b == b'{') else {
        return Ok(None);
    };
    let digits = &prefix[start + 1..];
    if !digits.iter().all(u8::is_ascii_digit) {
        return Err(invalid());
    }
    let count = std::str::from_utf8(digits)
        .ok()
        .and_then(|s| s.parse::<u32>().ok())
        .ok_or_else(invalid)?;
    Ok(Some((start, count as usize)))
}

// Status text is free-form. Quoted text and braces there are not payloads.
fn status_line(line: &[u8]) -> bool {
    line.split(|b| *b == b' ').nth(1).is_some_and(|status| {
        [b"OK".as_slice(), b"NO", b"BAD", b"BYE", b"PREAUTH"]
            .iter()
            .any(|s| status.eq_ignore_ascii_case(s))
    })
}
