//! Prepare the SMTP envelope and the exact bytes shared by preview, send and Sent.

use lettre::message::header::{
    self, ContentDisposition, ContentTransferEncoding, ContentType, Headers,
};
use lettre::message::{Mailbox, Mailboxes, SinglePart, SinglePartBuilder};
use uuid::Uuid;

use super::{EmailComposition, SentMessage, build_message, generate_message_id, sanitize_cdata};
use crate::errors::{AppError, AppResult};

const MAX_OUTPUT: usize = 48 * 1_048_576;

/// Renditions and files shared by forward preview and delivery.
pub(crate) struct ForwardBody {
    pub(crate) subject: String,
    pub(crate) text: String,
    pub(crate) html: Option<String>,
    pub(crate) inline: Vec<DecodedFile>,
    pub(crate) ordinary: Vec<DecodedFile>,
}

#[derive(Debug)]
pub(crate) struct DecodedFile {
    pub(crate) id: String,
    pub(crate) filename: String,
    pub(crate) media_type: String,
    pub(crate) cid: Option<String>,
    pub(crate) bytes: Vec<u8>,
}

pub(crate) struct PreparedForward {
    pub(crate) from: String,
    pub(crate) envelope_from: String,
    pub(crate) to: Vec<String>,
    pub(crate) recipients: Vec<String>,
    pub(crate) body: ForwardBody,
    pub(crate) sent: SentMessage,
}

pub(crate) fn prepare(
    sender: &str,
    to: &[String],
    body: ForwardBody,
    complete: bool,
) -> AppResult<PreparedForward> {
    if to.is_empty()
        || to
            .iter()
            .map(String::as_str)
            .chain([sender])
            .any(|s| s.chars().any(char::is_control))
    {
        return Err(AppError::invalid("invalid forward sender or recipients"));
    }
    if !complete {
        return legacy(sender, to, body);
    }
    if body.html.is_none() && !body.inline.is_empty() {
        return Err(AppError::invalid(
            "inline images require a forward HTML body",
        ));
    }

    let mut remaining = MAX_OUTPUT;
    for value in to.iter().map(String::as_str).chain([sender, &body.subject]) {
        remaining = remaining.checked_sub(value.len()).ok_or_else(too_large)?;
    }
    let from = sender
        .parse::<Mailbox>()
        .map_err(|_| AppError::invalid("invalid forward sender"))?;
    let to = to
        .iter()
        .map(|s| {
            s.parse::<Mailbox>()
                .map_err(|_| AppError::invalid("invalid forward recipient"))
        })
        .collect::<AppResult<Mailboxes>>()?;
    let envelope_from = from.email.to_string();
    let recipients = to.iter().map(|m| m.email.to_string()).collect();
    let message_id = generate_message_id(&envelope_from);
    let mut headers = Headers::new();
    headers.set(header::From::from(Mailboxes::from(from.clone())));
    headers.set(header::To::from(to.clone()));
    headers.set(header::MessageId::from(message_id.clone()));
    headers.set(header::Date::now());
    headers.set(header::Subject::from(body.subject.clone()));
    headers.set(header::MIME_VERSION_1_0);
    let mut rfc822 = Vec::new();
    append_checked(&mut rfc822, headers.to_string().as_bytes())?;
    append_body(&mut rfc822, &body)?;
    Ok(PreparedForward {
        from: from.to_string(),
        envelope_from,
        to: to.iter().map(ToString::to_string).collect(),
        recipients,
        body,
        sent: SentMessage { message_id, rfc822 },
    })
}

fn legacy(sender: &str, to: &[String], mut body: ForwardBody) -> AppResult<PreparedForward> {
    if !body.inline.is_empty() || !body.ordinary.is_empty() {
        return Err(AppError::invalid(
            "legacy forwards cannot carry attachments",
        ));
    }
    let composition = EmailComposition {
        from: sender.to_owned(),
        to: to.to_vec(),
        cc: vec![],
        bcc: vec![],
        subject: body.subject.clone(),
        body_text: Some(body.text.clone()),
        body_html: body.html.clone(),
        reply_to: None,
        in_reply_to: None,
        references: None,
        attachments: vec![],
    };
    let message = build_message(&composition, false)
        .map_err(|_| AppError::invalid("invalid legacy forward address or message"))?;
    // Reflect the builder's single cleanup pass in the preview. Never feed
    // the cleaned values back through the builder (cleanup is not idempotent).
    body.text = sanitize_cdata(&body.text);
    body.html = body.html.as_deref().map(sanitize_cdata);
    let missing = || AppError::Internal("incomplete prepared forward envelope".into());
    let headers = message.headers();
    let mailboxes = Mailboxes::from(headers.get::<header::To>().ok_or_else(missing)?);
    let envelope = message.envelope();
    Ok(PreparedForward {
        from: headers.get_raw("From").ok_or_else(missing)?.to_owned(),
        envelope_from: envelope.from().ok_or_else(missing)?.to_string(),
        to: mailboxes.iter().map(ToString::to_string).collect(),
        recipients: envelope.to().iter().map(ToString::to_string).collect(),
        body,
        sent: SentMessage {
            message_id: headers
                .get_raw("Message-ID")
                .ok_or_else(missing)?
                .to_owned(),
            rfc822: message.formatted(),
        },
    })
}

fn too_large() -> AppError {
    AppError::invalid("serialized forward exceeds 48 MiB")
}

fn check_room(out: &[u8], len: usize) -> AppResult<()> {
    if out
        .len()
        .checked_add(len)
        .is_none_or(|total| total > MAX_OUTPUT)
    {
        return Err(too_large());
    }
    Ok(())
}

fn append_checked(out: &mut Vec<u8>, chunk: &[u8]) -> AppResult<()> {
    check_room(out, chunk.len())?;
    out.extend_from_slice(chunk);
    Ok(())
}

fn append_leaf(out: &mut Vec<u8>, builder: SinglePartBuilder, bytes: &[u8]) -> AppResult<()> {
    // Check before cloning or encoding. Lettre wraps base64 at 76 columns,
    // with no final CRLF. Binary input preserves even the text's line endings.
    check_room(out, bytes.len())?;
    let chars = bytes.len().div_ceil(3) * 4;
    check_room(out, chars + 2 * chars.saturating_sub(1).div_euclid(76) + 2)?;
    let part = builder
        .header(ContentTransferEncoding::Base64)
        .body(bytes.to_vec());
    append_checked(out, part.headers().to_string().as_bytes())?;
    append_checked(out, b"\r\n")?;
    append_checked(out, part.raw_body())?;
    append_checked(out, b"\r\n")
}

// RFC 2046 §5.2.1 forbids base64 and quoted-printable on message/rfc822.
// Preserve the attached message verbatim. SMTP DATA cannot carry binary
// lines, so fail instead of normalizing or truncating an opaque attachment.
fn append_message(out: &mut Vec<u8>, file: &DecodedFile, media: ContentType) -> AppResult<()> {
    check_room(out, file.bytes.len())?;
    for line in file.bytes.split_inclusive(|b| *b == b'\n') {
        let content = line.strip_suffix(b"\r\n").unwrap_or(line);
        if content.len() > 998 || content.iter().any(|b| matches!(*b, 0 | b'\r' | b'\n')) {
            return Err(AppError::invalid(format!(
                "attached message at MIME part {} requires binary transport",
                file.id
            )));
        }
    }
    let mut headers = Headers::new();
    headers.set(media);
    headers.set(ContentDisposition::attachment(&file.filename));
    headers.set(if file.bytes.is_ascii() {
        ContentTransferEncoding::SevenBit
    } else {
        ContentTransferEncoding::EightBit
    });
    append_checked(out, headers.to_string().as_bytes())?;
    append_checked(out, b"\r\n")?;
    append_checked(out, &file.bytes)?;
    // The delimiter owns this CRLF, even if the message ends with its own.
    append_checked(out, b"\r\n")
}

fn append_file(out: &mut Vec<u8>, file: &DecodedFile, inline: bool) -> AppResult<()> {
    let invalid = || {
        AppError::invalid(format!(
            "invalid forward file metadata at MIME part {}",
            file.id
        ))
    };
    check_room(out, file.filename.len())?;
    check_room(out, file.media_type.len())?;
    let media = ContentType::parse(&file.media_type).map_err(|_| invalid())?;
    if file.media_type.eq_ignore_ascii_case("message/rfc822") {
        if inline || file.cid.is_some() {
            return Err(invalid());
        }
        return append_message(out, file, media);
    }
    let mut builder = SinglePart::builder().content_type(media);
    match (inline, &file.cid) {
        (true, Some(cid)) => {
            check_room(out, cid.len())?;
            builder = builder
                .header(ContentDisposition::inline_with_name(&file.filename))
                .header(header::ContentId::from(format!("<{cid}>")));
        }
        (false, None) => builder = builder.header(ContentDisposition::attachment(&file.filename)),
        _ => return Err(invalid()),
    }
    append_leaf(out, builder, &file.bytes)
}

fn boundary_collision(bytes: &[u8], boundary: &str) -> bool {
    bytes.split(|b| *b == b'\n').any(|line| {
        line.strip_prefix(b"--")
            .is_some_and(|suffix| suffix.starts_with(boundary.as_bytes()))
    })
}

// Subtype prefixes distinguish nested boundaries. Only attached messages
// can contain a delimiter line: every other leaf is base64.
fn open(out: &mut Vec<u8>, kind: &str, files: &[DecodedFile]) -> AppResult<String> {
    let mut messages = files
        .iter()
        .filter(|file| file.media_type.eq_ignore_ascii_case("message/rfc822"));
    let boundary = loop {
        let candidate = format!("{kind}-{}", Uuid::new_v4().simple());
        if !messages
            .clone()
            .any(|file| boundary_collision(&file.bytes, &candidate))
        {
            break candidate;
        }
    };
    if messages.any(|file| !file.bytes.is_ascii()) {
        append_checked(out, b"Content-Transfer-Encoding: 8bit\r\n")?;
    }
    let root_type = if kind == "related" {
        "; type=\"text/html\""
    } else {
        ""
    };
    append_checked(
        out,
        format!("Content-Type: multipart/{kind}{root_type};\r\n boundary=\"{boundary}\"\r\n\r\n")
            .as_bytes(),
    )?;
    next_part(out, &boundary)?;
    Ok(boundary)
}

fn next_part(out: &mut Vec<u8>, boundary: &str) -> AppResult<()> {
    append_checked(out, format!("--{boundary}\r\n").as_bytes())
}

fn close(out: &mut Vec<u8>, boundary: &str) -> AppResult<()> {
    append_checked(out, format!("--{boundary}--\r\n").as_bytes())
}

fn append_body(out: &mut Vec<u8>, body: &ForwardBody) -> AppResult<()> {
    let mixed = (!body.ordinary.is_empty())
        .then(|| open(out, "mixed", &body.ordinary))
        .transpose()?;
    let alternative = body
        .html
        .as_ref()
        .map(|_| open(out, "alternative", &[]))
        .transpose()?;
    append_leaf(
        out,
        SinglePart::builder().content_type(ContentType::TEXT_PLAIN),
        body.text.as_bytes(),
    )?;
    if let (Some(alt), Some(html)) = (alternative, &body.html) {
        next_part(out, &alt)?;
        let related = (!body.inline.is_empty())
            .then(|| open(out, "related", &[]))
            .transpose()?;
        append_leaf(
            out,
            SinglePart::builder().content_type(ContentType::TEXT_HTML),
            html.as_bytes(),
        )?;
        if let Some(boundary) = related {
            for file in &body.inline {
                next_part(out, &boundary)?;
                append_file(out, file, true)?;
            }
            close(out, &boundary)?;
        }
        close(out, &alt)?;
    }
    if let Some(boundary) = mixed {
        for file in &body.ordinary {
            next_part(out, &boundary)?;
            append_file(out, file, false)?;
        }
        close(out, &boundary)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use mailparse::{MailHeaderMap, parse_mail};

    use super::{DecodedFile, ForwardBody, append_checked, boundary_collision, prepare};

    const SENDER: &str = "Shop <shop@example.invalid>";
    const READER: &str = "Reader <reader@example.invalid>";

    fn body() -> ForwardBody {
        ForwardBody {
            subject: "Fwd: Morning".into(),
            text: "For review.\n\nMorning ☀".into(),
            html: None,
            inline: vec![],
            ordinary: vec![],
        }
    }

    #[test]
    fn forward_wire_plain_and_legacy() {
        let plain = prepare(SENDER, &[READER.into()], body(), true).unwrap();
        let root = parse_mail(&plain.sent.rfc822).unwrap();
        assert_eq!(root.ctype.mimetype, "text/plain");
        assert_eq!(root.get_body().unwrap(), plain.body.text);
        let mut content = body();
        content.text = "ab]]<![CDATA[>c".into();
        content.html = Some("<b><![CDATA[abc]]></b>".into());
        let legacy = prepare(SENDER, &[READER.into()], content, false).unwrap();
        assert_eq!(legacy.body.text, "ab]]>c");
        assert_eq!(legacy.body.html.as_deref(), Some("<b>abc</b>"));
        assert_eq!(legacy.recipients, plain.recipients);
        assert_eq!(legacy.to, plain.to);
        assert_eq!(legacy.from, plain.from);
        let root = parse_mail(&legacy.sent.rfc822).unwrap();
        assert_eq!(root.ctype.mimetype, "multipart/alternative");
        assert_eq!(
            root.subparts[0].get_body().unwrap().trim_end(),
            legacy.body.text
        );
        assert_eq!(
            root.subparts[1].get_body().unwrap().trim_end(),
            legacy.body.html.unwrap()
        );
    }

    #[test]
    fn forward_wire_explicit_destinations_and_failures() {
        for complete in [false, true] {
            let recipients = [
                READER.into(),
                "\"Desk, Sales\" <sales@example.invalid>".into(),
            ];
            let message = prepare(SENDER, &recipients, body(), complete).unwrap();
            assert_eq!(message.to, recipients);
            assert_eq!(
                message.recipients,
                ["reader@example.invalid", "sales@example.invalid"]
            );
            assert!(prepare(SENDER, &[], body(), complete).is_err());
            assert!(prepare(SENDER, &[READER.into(), "invalid".into()], body(), complete).is_err());
            assert!(
                prepare(
                    SENDER,
                    &["a@example.invalid\r\nBcc: b@example.invalid".into()],
                    body(),
                    complete
                )
                .is_err()
            );
        }

        let mut content = body();
        content.html = Some("<p>Morning</p>".into());
        let image = DecodedFile {
            id: "1.2".into(),
            filename: "a.png".into(),
            media_type: "image/png".into(),
            cid: None,
            bytes: vec![0xff],
        };
        content.inline.push(image);
        assert!(prepare(SENDER, &[READER.into()], content, true).is_err());

        let mut content = body();
        content.text = "a".repeat(36 * 1_048_576);
        assert!(
            matches!(prepare(SENDER,&[READER.into()],content,true), Err(crate::errors::AppError::InvalidInput(msg)) if msg.contains("48 MiB"))
        );
    }

    fn attached(bytes: Vec<u8>) -> ForwardBody {
        let mut content = body();
        content.ordinary.push(DecodedFile {
            id: "1.2".into(),
            filename: "original.eml".into(),
            media_type: "message/rfc822".into(),
            cid: None,
            bytes,
        });
        content
    }

    #[test]
    fn forward_wire_attached_message_preserves_raw_lines() {
        for (payload, transfer) in [
            ("nested text", "7bit"),
            ("nested text\r\n", "7bit"),
            ("café\r\n\r\n", "8bit"),
        ] {
            let eml = format!(
                "Subject: Attached\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Transfer-Encoding: {transfer}\r\n\r\n{payload}"
            );
            let prepared = prepare(
                SENDER,
                &[READER.into()],
                attached(eml.as_bytes().to_vec()),
                true,
            )
            .unwrap();
            let root = parse_mail(&prepared.sent.rfc822).unwrap();
            let part = &root.subparts[1];
            assert_eq!(part.ctype.mimetype, "message/rfc822");
            assert_eq!(
                part.headers
                    .get_first_value("Content-Transfer-Encoding")
                    .unwrap(),
                transfer
            );
            assert_eq!(
                part.get_content_disposition().params["filename"],
                "original.eml"
            );
            assert_eq!(part.get_body_raw().unwrap(), eml.as_bytes());
            let (_, start) = mailparse::parse_headers(part.raw_bytes).unwrap();
            let inner = parse_mail(&part.raw_bytes[start..]).unwrap();
            assert_eq!(
                inner.headers.get_first_value("Subject").unwrap(),
                "Attached"
            );
            assert_eq!(inner.get_body().unwrap(), payload);
            if transfer == "8bit" {
                assert_eq!(
                    root.headers
                        .get_first_value("Content-Transfer-Encoding")
                        .unwrap(),
                    "8bit"
                );
            }
        }
    }

    #[test]
    fn forward_wire_attached_message_boundary() {
        assert!(boundary_collision(b"--mixed-X\r\n", "mixed-X"));
        assert!(boundary_collision(
            b"Subject: test\r\n\r\n--mixed-X--\r\n",
            "mixed-X"
        ));
        assert!(boundary_collision(b"body\r\n--mixed-X-suffix", "mixed-X"));
        assert!(!boundary_collision(
            b"body--mixed-X\r\n--mixed-Y",
            "mixed-X"
        ));
    }

    #[test]
    fn forward_wire_attached_message_smtp_limits() {
        for payload in [
            "bad\n".to_owned(),
            "bare\r".to_owned(),
            "nul\0".to_owned(),
            "x".repeat(999),
        ] {
            assert!(
                prepare(
                    SENDER,
                    &[READER.into()],
                    attached(payload.into_bytes()),
                    true
                )
                .is_err()
            );
        }
        assert!(prepare(SENDER, &[READER.into()], attached(vec![b'x'; 998]), true).is_ok());
    }

    #[test]
    fn forward_wire_size() {
        let mut content = body();
        content.ordinary.push(DecodedFile {
            id: "1.2".into(),
            filename: "data.bin".into(),
            media_type: "application/octet-stream".into(),
            cid: None,
            bytes: vec![0xff; 25 * 1_048_576],
        });
        let large = prepare(SENDER, &[READER.into()], content, true).unwrap();
        assert!(large.sent.rfc822.len() < 48 * 1_048_576);
        let root = parse_mail(&large.sent.rfc822).unwrap();
        assert_eq!(
            root.subparts[1].get_body_raw().unwrap(),
            large.body.ordinary[0].bytes
        );
        drop(large);
        let mut out = Vec::with_capacity(50_331_648);
        out.resize(50_331_647, 0);
        let at_50331648 = append_checked(&mut out, b"x");
        let over_50331648 = append_checked(&mut out, b"x");
        assert!(at_50331648.is_ok() && over_50331648.is_err());
        assert_eq!(out.len(), 50_331_648);
    }
}
