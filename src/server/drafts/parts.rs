//! Quote a safe plain rendition and optionally copy ordinary files. The MIME
//! tree, file budget and transfer decoders are shared with source readers.

use std::fs::File;
use std::io::Read;
use std::path::Path;

use base64::engine::general_purpose::STANDARD;
use base64::read::DecoderReader;
use lettre::message::header::ContentType;
use mailparse::{MailHeaderMap, ParsedMail, body::Body};

use super::{DraftContent, ResolvedAttachment, ToolIssue, validate_email_no_wrapper_leak};
use crate::errors::{AppError, AppResult};
use crate::imap::source::ReadResult;
use crate::mime::source::{Budget, MAX_BYTES, Node, decode_body, inspect, parse_source};
use crate::models::AttachmentInput;
use crate::server::guess_content_type;

const MAX_QUOTE: usize = 20_000;

fn file_limit() -> AppError {
    AppError::invalid("Reply attachments exceed 50 files or 25 MiB combined")
}

fn bounded(mut reader: impl Read, remaining: usize) -> AppResult<Vec<u8>> {
    let mut bytes = Vec::new();
    let mut chunk = [0; 8192];
    loop {
        let size = reader
            .read(&mut chunk)
            .map_err(|_| AppError::invalid("Cannot read or decode reply attachment"))?;
        if size == 0 {
            return Ok(bytes);
        }
        if size > remaining - bytes.len() {
            return Err(file_limit());
        }
        if bytes.len() + size > bytes.capacity() && bytes.capacity() > remaining / 2 {
            bytes
                .try_reserve_exact(remaining - bytes.len())
                .map_err(|_| file_limit())?;
        }
        bytes.extend_from_slice(&chunk[..size]);
    }
}

fn check_metadata(filename: &str, content_type: &str) -> AppResult<()> {
    if matches!(filename.trim(), "" | "." | "..")
        || filename.contains(['/', '\\'])
        || filename.contains(char::is_control)
        || content_type.contains(char::is_control)
        || ContentType::parse(content_type).is_err()
    {
        return Err(AppError::invalid(
            "Unsafe attachment filename or content type",
        ));
    }
    Ok(())
}

pub(super) fn uploads(
    inputs: &[AttachmentInput],
    root: Option<&Path>,
) -> AppResult<Vec<ResolvedAttachment>> {
    Budget::new(inputs.len(), 0)?;
    let mut files = Vec::with_capacity(inputs.len());
    let mut remaining = MAX_BYTES;
    for input in inputs {
        let (content, fallback) = match (&input.file_path, &input.content_base64) {
            (Some(path), None) => {
                // Same canonical root policy as read_attachment_file, but cap the
                // read itself even if the file grows after the metadata check.
                let path = std::fs::canonicalize(path)
                    .ok()
                    .filter(|p| root.is_none_or(|dir| p.starts_with(dir)) && p.is_file())
                    .ok_or_else(|| {
                        AppError::invalid("Attachment missing or outside upload directory")
                    })?;
                let file = File::open(&path)
                    .map_err(|_| AppError::invalid("Cannot open reply attachment"))?;
                if file.metadata().is_ok_and(|m| m.len() > remaining as u64) {
                    return Err(file_limit());
                }
                let name = path
                    .file_name()
                    .ok_or_else(|| AppError::invalid("Missing filename"))?;
                (
                    bounded(file, remaining)?,
                    name.to_string_lossy().into_owned(),
                )
            }
            (None, Some(encoded)) => (
                bounded(DecoderReader::new(encoded.as_bytes(), &STANDARD), remaining)?,
                "attachment".to_owned(),
            ),
            _ => {
                return Err(AppError::invalid(
                    "Provide exactly one of file_path or content_base64 per attachment",
                ));
            }
        };
        let filename = input.filename.clone().unwrap_or(fallback);
        let content_type = input
            .content_type
            .clone()
            .unwrap_or_else(|| guess_content_type(&filename));
        check_metadata(&filename, &content_type)?;
        remaining = remaining
            .checked_sub(content.len())
            .ok_or_else(file_limit)?;
        files.push(ResolvedAttachment {
            filename,
            content_type,
            content,
        });
    }
    Ok(files)
}

enum Selection<'a> {
    Quote,
    File(Option<&'a String>),
    Skip,
}

fn identified_resource(node: &Node<'_, '_>) -> bool {
    node.related_resource && (node.cid.is_some() || node.location.is_some())
}

fn classify<'a>(node: &'a Node<'_, '_>, nodes: &[Node<'_, '_>]) -> Selection<'a> {
    if node.attachment_ancestor {
        return Selection::Skip;
    }
    // A rendition inside a related resource stays part of that resource
    // even if the rendition itself has an attachment disposition.
    if node.related_resource
        && nodes.iter().any(|ancestor| {
            ancestor.path.len() < node.path.len()
                && node.path.starts_with(&ancestor.path)
                && identified_resource(ancestor)
        })
    {
        return Selection::Skip;
    }
    let media = &node.part.ctype;
    let filename = [&node.disposition_params, &media.params]
        .into_iter()
        .find_map(|params| params.get("filename").or_else(|| params.get("name")));
    let message = matches!(media.mimetype.as_str(), "message/rfc822" | "message/global");
    // Unknown dispositions are attachments (RFC 2183). An explicit file
    // remains a file even when it carries a related resource identifier.
    if node.attachment
        || node
            .disposition
            .as_deref()
            .is_some_and(|kind| kind != "inline")
    {
        return Selection::File(filename);
    }
    if identified_resource(node) {
        return Selection::Skip;
    }
    if filename.is_some() || message {
        // A named CID root belongs to the displayed rendition. Unmarked,
        // named siblings can still be ordinary files in a related group.
        let cid_root = filename.is_some()
            && node.cid.is_some()
            && node.path.split_last().is_some_and(|(index, parent)| {
                nodes
                    .iter()
                    .any(|p| p.path == parent && p.related_root == Some(*index))
            });
        if node.disposition.is_some() || cid_root {
            return Selection::Skip;
        }
        return Selection::File(filename);
    }
    if !node.related_resource && media.mimetype == "text/plain" {
        Selection::Quote
    } else {
        Selection::Skip
    }
}

fn plain_text(part: &ParsedMail<'_>) -> Option<String> {
    let media = &part.ctype;
    let bytes = decode_body(part).ok()?;
    let text =
        if !media.params.contains_key("charset") || media.charset.eq_ignore_ascii_case("utf-8") {
            String::from_utf8(bytes).ok()?
        } else {
            let Body::SevenBit(text) = Body::new(&bytes, media, &None) else {
                return None;
            };
            text.get_as_string().ok()?
        };
    if text.trim().is_empty()
        || text.contains('\u{fffd}')
        || text
            .chars()
            .any(|ch| ch.is_control() && !matches!(ch, '\n' | '\r' | '\t'))
        || validate_email_no_wrapper_leak("body_text", &text).is_err()
    {
        return None;
    }
    Some(text.replace("\r\n", "\n").replace('\r', "\n"))
}

fn select(
    raw: &[u8],
    quote: bool,
    copy: bool,
    files: &mut Vec<ResolvedAttachment>,
) -> AppResult<Option<String>> {
    let root = parse_source(raw)?;
    let nodes = inspect(&root)?;
    let mut candidates = Vec::new();
    let mut bodies = Vec::new();
    for (index, node) in nodes.iter().enumerate() {
        match classify(node, &nodes) {
            Selection::Quote if quote => bodies.push(node.part),
            Selection::File(name) if copy => candidates.push((index, node.part, name)),
            _ => {}
        }
    }

    // Reject too many files before decoding even the first original.
    let uploaded = files.iter().map(|file| file.content.len()).sum();
    Budget::new(files.len() + candidates.len(), uploaded)?;
    let mut budget = Budget::new(files.len(), uploaded)?;
    for (index, part, name) in candidates {
        let media = &part.ctype.mimetype;
        let filename = name.cloned().unwrap_or_else(|| {
            let message = matches!(media.as_str(), "message/rfc822" | "message/global");
            let ext = if message { "eml" } else { "bin" };
            format!("attachment-{}.{ext}", index + 1)
        });
        let content_type = if part.subparts.is_empty() {
            media.to_owned()
        } else {
            // A multipart attachment includes its own delimiters.
            part.headers
                .get_first_value("Content-Type")
                .ok_or_else(|| AppError::invalid("Missing multipart Content-Type"))?
        };
        check_metadata(&filename, &content_type)?;
        files.push(ResolvedAttachment {
            filename,
            content_type,
            content: budget.decode(part)?,
        });
    }
    Ok(bodies.into_iter().find_map(plain_text))
}

fn warning(code: &str, message: &str) -> ToolIssue {
    ToolIssue {
        stage: "quote_original".into(),
        code: code.into(),
        message: message.into(),
        retryable: false,
        message_id: None,
        uid: None,
    }
}

pub(super) fn enrich(
    raw: ReadResult,
    quote: bool,
    copy: bool,
    content: &mut DraftContent,
    files: &mut Vec<ResolvedAttachment>,
) -> AppResult<Vec<ToolIssue>> {
    if !quote && !copy {
        return Ok(Vec::new());
    }
    let uploaded = files.len();
    let result = match raw {
        ReadResult::Complete(raw) => select(&raw, quote, copy, files),
        ReadResult::TooLarge => Err(AppError::invalid("Original exceeds 40 MiB")),
    };
    let text = match result {
        Err(error) if copy => {
            files.truncate(uploaded);
            return Err(error);
        }
        _ if !quote => return Ok(Vec::new()),
        Ok(Some(text)) => text,
        _ => {
            return Ok(vec![warning(
                "quote_unavailable",
                "No safe plain-text quote was available.",
            )]);
        }
    };
    let mut issues = Vec::new();
    let excerpt = if let Some((end, _)) = text.char_indices().nth(MAX_QUOTE) {
        issues.push(warning(
            "quote_truncated",
            "Original quotation clipped to 20,000 characters.",
        ));
        &text[..end]
    } else {
        &text
    };
    if let Some(plain) = &mut content.body_text {
        plain.push_str("\n\n> ");
        plain.push_str(&excerpt.replace('\n', "\n> "));
    }
    if let Some(html) = &mut content.body_html {
        let escaped = excerpt
            .replace('&', "&amp;")
            .replace('<', "&lt;")
            .replace('>', "&gt;")
            .replace('"', "&quot;")
            .replace('\'', "&#39;")
            .replace('\n', "<br>");
        html.push_str("<blockquote>");
        html.push_str(&escaped);
        html.push_str("</blockquote>");
    }
    Ok(issues)
}
