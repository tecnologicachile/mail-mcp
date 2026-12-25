//! Bounded MIME parsing shared by operations that read an original message.
//! A single tree borrows the wire bytes. Only the caller selects and decodes parts.

use std::collections::BTreeMap;

use base64::{Engine, engine::general_purpose::STANDARD};
use mailparse::{MailHeader, ParsedContentType, ParsedMail, parse_header, parse_mail};

use crate::errors::{AppError, AppResult};

mod parameters;
#[cfg(test)]
mod tests;

const MAX_RAW: usize = 40 * 1024 * 1024;
pub(crate) const MAX_DEPTH: usize = 20;
pub(crate) const MAX_NODES: usize = 256;
pub(crate) const MAX_FILES: usize = 50;
pub(crate) const MAX_BYTES: usize = 25 * 1024 * 1024;

fn malformed() -> AppError {
    AppError::invalid("malformed or ambiguous original MIME structure")
}

/// Unfold only. An encoded word in a comment or quoted name must not supply
/// delimiters to the MIME grammar. Keep mailparse's UTF-8 / Latin-1 fallback.
fn unfold(header: &MailHeader<'_>) -> String {
    let raw = header.get_value_raw();
    let mut bytes = Vec::with_capacity(raw.len());
    for line in raw.split_inclusive(|b| *b == b'\n') {
        bytes.extend_from_slice(strip_newline(line));
    }
    String::from_utf8(bytes)
        .unwrap_or_else(|err| err.into_bytes().into_iter().map(char::from).collect())
}

/// Do not accept a missing colon as an empty header or a missing
/// separator as an empty body. Only the address resolver consumes root addresses.
fn headers(mut raw: &[u8], root: bool) -> AppResult<(usize, Option<String>)> {
    let length = raw.len();
    let mut media = None;
    loop {
        if let Some(body) = raw
            .strip_prefix(b"\r\n")
            .or_else(|| raw.strip_prefix(b"\n"))
        {
            return Ok((length - body.len(), media));
        }
        let (header, used) = parse_header(raw).map_err(|_| malformed())?;
        let key = header.get_key_raw();
        if key.is_empty()
            || !key.iter().all(u8::is_ascii_graphic)
            || raw.get(key.len()) != Some(&b':')
        {
            let field = key
                .trim_ascii_start()
                .split(u8::is_ascii_whitespace)
                .next()
                .unwrap_or_default();
            if !root
                || ![b"Reply-To".as_slice(), b"From", b"To", b"Cc", b"Bcc"]
                    .iter()
                    .any(|name| name.eq_ignore_ascii_case(field))
            {
                return Err(malformed());
            }
        }
        if key.eq_ignore_ascii_case(b"Content-Type") && media.replace(unfold(&header)).is_some() {
            return Err(malformed());
        }
        raw = &raw[used..];
    }
}

pub(crate) fn parse_source(raw: &[u8]) -> AppResult<ParsedMail<'_>> {
    if raw.len() > MAX_RAW {
        return Err(AppError::invalid("source exceeds 40 MiB"));
    }
    let mut remaining = MAX_NODES;
    parse_part(raw, 1, false, &mut remaining)
}

fn parse_part<'a>(
    raw: &'a [u8],
    depth: usize,
    digest: bool,
    remaining: &mut usize,
) -> AppResult<ParsedMail<'a>> {
    if depth > MAX_DEPTH || *remaining == 0 {
        return Err(AppError::invalid(
            "source exceeds 20 levels or 256 MIME nodes",
        ));
    }
    *remaining -= 1;
    let (start, value) = headers(raw, depth == 1)?;
    let default = if digest {
        "message/rfc822"
    } else {
        "text/plain"
    };
    let value = value.as_deref().unwrap_or(default);
    let (mimetype, params) = parameters::field(value)?;
    if mimetype.contains('*')
        || !mimetype
            .split_once('/')
            .is_some_and(|(kind, subtype)| parameters::token(kind) && parameters::token(subtype))
    {
        return Err(malformed());
    }
    let multipart = mimetype.starts_with("multipart/");
    // mailparse decodes the whole Content-Type and recursively matches
    // delimiter prefixes. Check its interpretation on headers alone before
    // giving it any leaf body. Our own bounded walk owns all containers.
    let head = &raw[..start];
    let input = if multipart {
        head
    } else {
        let library_type = parse_mail(head).map_err(|_| malformed())?.ctype;
        if library_type.mimetype.starts_with("multipart/") {
            return Err(malformed());
        }
        raw
    };
    let mut part = parse_mail(input).map_err(|_| malformed())?;
    part.raw_bytes = raw;
    part.ctype = ParsedContentType {
        mimetype,
        charset: params
            .get("charset")
            .cloned()
            .unwrap_or_else(|| "us-ascii".into()),
        params,
    };
    if multipart {
        let boundary = part.ctype.params.get("boundary").ok_or_else(malformed)?;
        if boundary.is_empty()
            || boundary.len() > 70
            || boundary.ends_with(' ')
            || !boundary
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"'()+_,-./:=? ".contains(&b))
        {
            return Err(malformed());
        }
        let digest = part.ctype.mimetype == "multipart/digest";
        let prefix = format!("--{boundary}");
        let body = &raw[start..];
        let mut begin = None;
        let mut offset = 0;
        for line in body.split_inclusive(|b| *b == b'\n') {
            let end = offset;
            offset += line.len();
            let Some(suffix) = strip_newline(line).strip_prefix(prefix.as_bytes()) else {
                continue;
            };
            let closing = suffix.starts_with(b"--");
            let padding = suffix.strip_prefix(b"--").unwrap_or(suffix);
            if !padding.iter().all(|byte| matches!(byte, b' ' | b'\t')) {
                continue;
            }
            if let Some(start) = begin {
                // Only the newline immediately before the delimiter belongs to it.
                let child = strip_newline(&body[start..end]);
                part.subparts
                    .push(parse_part(child, depth + 1, digest, remaining)?);
            }
            if closing {
                if part.subparts.is_empty() {
                    return Err(malformed());
                }
                return Ok(part);
            }
            begin = Some(offset);
        }
        return Err(AppError::invalid("missing multipart closing delimiter"));
    }
    Ok(part)
}

fn strip_newline(line: &[u8]) -> &[u8] {
    line.strip_suffix(b"\r\n")
        .or_else(|| line.strip_suffix(b"\n"))
        .unwrap_or(line)
}

fn single(part: &ParsedMail<'_>, name: &str) -> AppResult<Option<String>> {
    let mut headers = part
        .headers
        .iter()
        .filter(|header| header.get_key_raw().eq_ignore_ascii_case(name.as_bytes()));
    let Some(header) = headers.next() else {
        return Ok(None);
    };
    let value = unfold(header);
    if headers.next().is_some()
        || value.trim().is_empty()
        || value.chars().any(|c| c.is_control() && c != '\t')
    {
        return Err(malformed());
    }
    Ok(Some(value.trim().to_owned()))
}

fn encoding(part: &ParsedMail<'_>) -> AppResult<String> {
    Ok(single(part, "Content-Transfer-Encoding")?
        .map_or_else(|| "binary".to_owned(), |value| value.to_ascii_lowercase()))
}

/// Content-Type and its resolved parameters are in part.ctype. Keep both
/// sources of names separate: selection and precedence depend on the operation.
#[derive(Debug)]
pub(crate) struct Node<'a, 'b> {
    pub(crate) part: &'a ParsedMail<'b>,
    /// Zero-based child indices from the root (whose path is empty).
    pub(crate) path: Vec<usize>,
    pub(crate) disposition: Option<String>,
    pub(crate) disposition_params: BTreeMap<String, String>,
    pub(crate) encoding: String,
    pub(crate) cid: Option<String>,
    pub(crate) location: Option<String>,
    /// Index of the direct root member, only on multipart/related containers.
    pub(crate) related_root: Option<usize>,
    /// In a non-root member of a related group, including its descendants.
    pub(crate) related_resource: bool,
    pub(crate) attachment: bool,
    /// Inside a named or attached container, never an independent body.
    pub(crate) attachment_ancestor: bool,
}

fn related_root(part: &ParsedMail<'_>) -> AppResult<Option<usize>> {
    if part.ctype.mimetype != "multipart/related" {
        return Ok(None);
    }
    fn normalize(value: &str) -> AppResult<&str> {
        let bare = match value.strip_prefix('<') {
            Some(rest) => rest.strip_suffix('>').ok_or_else(malformed)?,
            None => value,
        };
        if bare.is_empty() || bare.contains(['<', '>']) || bare.contains(char::is_whitespace) {
            return Err(malformed());
        }
        Ok(bare)
    }
    let mut members = BTreeMap::new();
    for (index, child) in part.subparts.iter().enumerate() {
        if let Some(cid) = single(child, "Content-ID")?
            && members.insert(normalize(&cid)?.to_owned(), index).is_some()
        {
            return Err(malformed());
        }
    }
    let Some(target) = part.ctype.params.get("start") else {
        return Ok(Some(0));
    };
    Ok(Some(
        *members.get(normalize(target)?).ok_or_else(malformed)?,
    ))
}

/// Inspect in wire order. An unknown leaf encoding is only an error if the
/// caller consumes that leaf. Encoded containers could conceal a different tree.
pub(crate) fn inspect<'a, 'b>(root: &'a ParsedMail<'b>) -> AppResult<Vec<Node<'a, 'b>>> {
    let mut stack = vec![(root, Vec::new(), false, false)];
    let mut nodes = Vec::new();
    while let Some((part, path, attachment_ancestor, related_resource)) = stack.pop() {
        let (disposition, disposition_params) = match single(part, "Content-Disposition")? {
            Some(field) => {
                let (kind, params) = parameters::field(&field)?;
                if !parameters::token(&kind) {
                    return Err(malformed());
                }
                (Some(kind), params)
            }
            None => (None, BTreeMap::new()),
        };
        let node = Node {
            part,
            path,
            attachment: disposition.as_deref() == Some("attachment"),
            disposition,
            disposition_params,
            encoding: encoding(part)?,
            cid: single(part, "Content-ID")?,
            location: single(part, "Content-Location")?,
            related_root: related_root(part)?,
            related_resource,
            attachment_ancestor,
        };
        if !node.part.subparts.is_empty()
            && !matches!(node.encoding.as_str(), "binary" | "7bit" | "8bit")
        {
            return Err(malformed());
        }
        if node
            .cid
            .iter()
            .chain(&node.location)
            .any(|value| value.contains(char::is_control))
        {
            return Err(malformed());
        }
        let hidden = node.attachment_ancestor
            || node.attachment
            || matches!(node.disposition.as_deref(), Some(kind) if kind != "inline")
            || ["filename", "name"].iter().any(|key| {
                node.disposition_params.contains_key(*key)
                    || node.part.ctype.params.contains_key(*key)
            });
        for (index, child) in node.part.subparts.iter().enumerate().rev() {
            let mut next = node.path.clone();
            next.push(index);
            let resource =
                node.related_resource || node.related_root.is_some_and(|root| root != index);
            stack.push((child, next, hidden, resource));
        }
        nodes.push(node);
    }
    Ok(nodes)
}

/// Pre-charge any files already supplied by the caller. A failed decode never
/// consumes the budget, and an empty attachment still consumes one file slot.
pub(crate) struct Budget {
    files: usize,
    bytes: usize,
}

impl Budget {
    pub(crate) fn new(count: usize, bytes: usize) -> AppResult<Self> {
        Ok(Self {
            files: MAX_FILES.checked_sub(count).ok_or_else(file_limit)?,
            bytes: MAX_BYTES.checked_sub(bytes).ok_or_else(file_limit)?,
        })
    }

    pub(crate) fn decode(&mut self, part: &ParsedMail<'_>) -> AppResult<Vec<u8>> {
        if self.files == 0 {
            return Err(file_limit());
        }
        let bytes = decode(part, self.bytes)?;
        self.files -= 1;
        self.bytes -= bytes.len();
        Ok(bytes)
    }
}

fn file_limit() -> AppError {
    AppError::invalid("combined attachments exceed 50 files or 25 MiB")
}

#[cfg(any(mail_forward, mail_draft_reply, test))]
pub(crate) fn decode_body(part: &ParsedMail<'_>) -> AppResult<Vec<u8>> {
    decode(part, MAX_RAW)
}

fn decode(part: &ParsedMail<'_>, limit: usize) -> AppResult<Vec<u8>> {
    // Use all the wire bytes after the headers, including the delimiters of
    // multipart attachments. mailparse's body accessor only gives a preamble.
    let input = &part.raw_bytes[part.get_headers().get_raw_bytes().len()..];
    let encoding = encoding(part)?;
    let size = transfer(input, &encoding, limit, |_| {})?;
    let mut bytes = Vec::new();
    bytes.try_reserve_exact(size).map_err(|_| file_limit())?;
    transfer(input, &encoding, size, |chunk| {
        bytes.extend_from_slice(chunk)
    })?;
    Ok(bytes)
}

// Count and materialize with the same validator. Check the allowance before
// *each* write, without trusting encoded lengths or allocating a cleaned copy.
fn transfer(
    input: &[u8],
    encoding: &str,
    limit: usize,
    mut write: impl FnMut(&[u8]),
) -> AppResult<usize> {
    let mut size = 0;
    let mut emit = |chunk: &[u8]| {
        if chunk.len() > limit - size {
            return Err(file_limit());
        }
        size += chunk.len();
        write(chunk);
        Ok(())
    };
    match encoding {
        "base64" => {
            let bad = || AppError::invalid("invalid MIME base64 data");
            let mut block = [0; 4096];
            let mut output = [0; 3072];
            let mut used = 0;
            for &byte in input {
                if matches!(byte, b'\r' | b'\n' | b' ' | b'\t') {
                    continue;
                }
                if used == block.len() {
                    if block.ends_with(b"=") {
                        return Err(bad());
                    }
                    let len = STANDARD
                        .decode_slice(block, &mut output)
                        .map_err(|_| bad())?;
                    emit(&output[..len])?;
                    used = 0;
                }
                block[used] = byte;
                used += 1;
            }
            let len = STANDARD
                .decode_slice(&block[..used], &mut output)
                .map_err(|_| bad())?;
            emit(&output[..len])?;
        }
        "quoted-printable" => {
            let bad = || AppError::invalid("invalid MIME quoted-printable data");
            let mut lines = input.split_inclusive(|b| *b == b'\n').peekable();
            while let Some(raw) = lines.next() {
                let line = strip_newline(raw);
                if line.len() > 76
                    || matches!(line.last(), Some(b' ' | b'\t'))
                    || line.iter().any(|b| !matches!(b, b'\t' | b' '..=b'~'))
                {
                    return Err(bad());
                }
                let soft = line.strip_suffix(b"=");
                if soft.is_some() && lines.peek().is_none() {
                    return Err(bad());
                }
                let mut data = soft.unwrap_or(line);
                while let Some(index) = data.iter().position(|b| *b == b'=') {
                    emit(&data[..index])?;
                    let pair = data.get(index + 1..index + 3).ok_or_else(bad)?;
                    let digit = |b: u8| match b {
                        b'0'..=b'9' => Ok(b - b'0'),
                        b'A'..=b'F' => Ok(b - b'A' + 10),
                        _ => Err(bad()),
                    };
                    emit(&[digit(pair[0])? * 16 + digit(pair[1])?])?;
                    data = &data[index + 3..];
                }
                emit(data)?;
                if soft.is_none() {
                    emit(&raw[line.len()..])?;
                }
            }
        }
        "7bit" if !input.is_ascii() => return Err(AppError::invalid("invalid MIME 7bit data")),
        "7bit" | "8bit" | "binary" => emit(input)?,
        _ => return Err(AppError::invalid("unsupported MIME transfer encoding")),
    }
    Ok(size)
}
