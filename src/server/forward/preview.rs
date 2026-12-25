//! Stateless projection of prepared mail. Never include transport randomness or file data.

use sha2::{Digest, Sha256};

use crate::errors::AppResult;
use crate::models::{ForwardFile, ForwardPage};
use crate::server::preview::{
    FILE_PAGE_SIZE, field, length, next_cursor, optional, page_count, page_index, page_text,
};
use crate::smtp::forward::PreparedForward;

pub(super) const VERSION: &str = "forward-v1";

pub(super) struct PreviewMeta<'a> {
    pub account: &'a str,
    pub locator: &'a str,
    pub fingerprint: &'a str,
    pub complete: bool,
    pub send_enabled: bool,
}

pub(super) fn fingerprint(
    account: &str,
    locator: &str,
    complete: bool,
    mail: &PreparedForward,
) -> String {
    let mut hash = Sha256::new();
    for value in [VERSION, account, locator] {
        field(&mut hash, value);
    }
    hash.update([u8::from(complete)]);
    field(&mut hash, &mail.from);
    field(&mut hash, &mail.envelope_from);
    for list in [&mail.to, &mail.recipients] {
        length(&mut hash, list.len());
        for value in list {
            field(&mut hash, value);
        }
    }
    let body = &mail.body;
    field(&mut hash, &body.subject);
    optional(&mut hash, Some(&body.text));
    optional(&mut hash, body.html.as_deref());
    length(&mut hash, body.inline.len() + body.ordinary.len());
    for (part, bytes) in manifest(mail) {
        field(&mut hash, &part.filename);
        field(&mut hash, &part.media_type);
        field(&mut hash, &part.disposition);
        field(&mut hash, &part.origin);
        optional(&mut hash, part.cid.as_deref());
        length(&mut hash, part.size_bytes);
        hash.update(Sha256::digest(bytes));
    }
    format!("{VERSION}.{:x}", hash.finalize())
}

fn manifest(mail: &PreparedForward) -> impl Iterator<Item = (ForwardFile, &[u8])> {
    let body = &mail.body;
    [("inline", &body.inline), ("attachment", &body.ordinary)]
        .into_iter()
        .flat_map(|(disposition, files)| {
            files.iter().map(move |file| {
                (
                    ForwardFile {
                        filename: file.filename.clone(),
                        media_type: file.media_type.clone(),
                        size_bytes: file.bytes.len(),
                        cid: file.cid.clone(),
                        disposition: disposition.into(),
                        origin: "original".into(),
                    },
                    file.bytes.as_slice(),
                )
            })
        })
}

pub(super) fn page(
    mail: &PreparedForward,
    meta: PreviewMeta<'_>,
    cursor: Option<(String, usize)>,
) -> AppResult<ForwardPage> {
    let body = &mail.body;
    let pages = page_count(
        Some(&body.text),
        body.html.as_deref(),
        body.inline.len() + body.ordinary.len(),
    );
    let index = page_index(cursor, meta.fingerprint, pages)?;
    let body_text = page_text(&body.text, index);
    let body_html = body.html.as_deref().map(|html| page_text(html, index));
    let attachments = manifest(mail)
        .skip(index * FILE_PAGE_SIZE)
        .take(FILE_PAGE_SIZE)
        .map(|(part, _)| part)
        .collect();
    let next_cursor = next_cursor(meta.fingerprint, index, pages);
    Ok(ForwardPage {
        status: "ok".into(),
        account_id: meta.account.into(),
        source_message_id: meta.locator.into(),
        include_original_content: meta.complete,
        send_enabled: meta.send_enabled,
        from: mail.from.clone(),
        envelope_from: mail.envelope_from.clone(),
        to: mail.to.clone(),
        cc: vec![],
        bcc: vec![],
        subject: mail.body.subject.clone(),
        body_text,
        body_html,
        attachments,
        fingerprint: meta.fingerprint.into(),
        page: index,
        next_cursor,
    })
}

#[cfg(test)]
mod tests {
    use super::{PreviewMeta, VERSION, fingerprint, page};
    use crate::errors::{AppError, AppResult};
    use crate::models::ForwardPage;
    use crate::server::preview::{parse_cursor, validate_digest, verify};
    use crate::smtp::forward::{DecodedFile, ForwardBody, PreparedForward, prepare};

    const SOURCE: &str = "imap:demo:INBOX:42:7";

    fn fixture() -> PreparedForward {
        prepare(
            "Sender <sender@example.invalid>",
            &["a@example.invalid".into(), "b@example.invalid".into()],
            ForwardBody {
                subject: "Fwd: Results".into(),
                text: "a".repeat(16_383) + "界🎁",
                html: None,
                inline: vec![],
                ordinary: (0..11)
                    .map(|i| DecodedFile {
                        id: i.to_string(),
                        filename: if i == 0 {
                            "report.pdf".into()
                        } else {
                            format!("{i}.pdf")
                        },
                        media_type: "application/pdf".into(),
                        cid: None,
                        bytes: vec![i; 42],
                    })
                    .collect(),
            },
            true,
        )
        .unwrap()
    }

    fn digest(mail: &PreparedForward) -> String {
        fingerprint("demo", SOURCE, true, mail)
    }

    fn read(mail: &PreparedForward, token: Option<&str>) -> AppResult<ForwardPage> {
        page(
            mail,
            PreviewMeta {
                account: "demo",
                locator: SOURCE,
                complete: true,
                send_enabled: false,
                fingerprint: &digest(mail),
            },
            parse_cursor(VERSION, token)?,
        )
    }

    #[test]
    fn forward_page_unicode_and_conflict() {
        let mut mail = fixture();
        let first = read(&mail, None).unwrap();
        let second = read(&mail, first.next_cursor.as_deref()).unwrap();
        let original = digest(&mail);
        // A fixed compatibility vector catches changes to the forward-v1 framing.
        assert_eq!(
            original,
            "forward-v1.154469079202cfaaae4c663c616db66167b0081cb8d64ac704e792bd4bd2de11"
        );
        let regenerated = digest(&fixture());
        let unchanged_out_of_range = read(&mail, Some(&format!("v1:{original}:2")));
        let mut mutations = vec![
            fingerprint("other", SOURCE, true, &mail),
            fingerprint("demo", "imap:demo:INBOX:42:8", true, &mail),
            fingerprint("demo", SOURCE, false, &mail),
        ];
        let changes: &[fn(&mut PreparedForward)] = &[
            |m| m.from.push('x'),
            |m| m.envelope_from.push('y'),
            |m| m.to.reverse(),
            |m| m.recipients.reverse(),
            |m| m.body.subject.push('!'),
            |m| m.body.text.insert_str(0, "note"),
            |m| m.body.html = Some(String::new()),
            |m| m.body.ordinary[0].bytes[1] = 1,
            |m| m.body.ordinary[0].filename.push('x'),
            |m| m.body.ordinary.reverse(),
        ];
        for change in changes {
            let mut changed = fixture();
            change(&mut changed);
            mutations.push(digest(&changed));
        }
        mail.body.text.clear();
        mail.body.ordinary.clear();
        let shortened = read(&mail, first.next_cursor.as_deref());
        assert!(read(&mail, None).unwrap().next_cursor.is_none());
        assert!(matches!(
            verify(Some(&original), &digest(&mail)),
            Err(AppError::Conflict(_))
        ));
        verify(None, &original).unwrap();
        verify(Some(&original), &regenerated).unwrap();
        assert!(matches!(
            verify(Some("bad"), &original),
            Err(AppError::InvalidInput(_))
        ));
        assert!(first.body_text.ends_with('界'));
        assert_eq!(second.body_text, "🎁");
        assert_eq!((first.attachments.len(), second.attachments.len()), (10, 1));
        assert_eq!(
            serde_json::to_value(&first.attachments[0]).unwrap(),
            serde_json::json!({
                "filename": "report.pdf", "media_type": "application/pdf", "size_bytes": 42,
                "cid": null, "disposition": "attachment", "origin": "original"
            })
        );
        let token = first.next_cursor.as_deref().unwrap();
        assert!(first.fingerprint.starts_with("forward-v1."));
        assert_eq!(token, format!("v1:{}:1", first.fingerprint));
        assert!(token.is_ascii() && token.len() <= 128);
        let parsed = parse_cursor(VERSION, Some(token)).unwrap().unwrap();
        assert_eq!(
            (parsed.0.as_str(), parsed.1),
            (first.fingerprint.as_str(), 1)
        );
        for bad in [
            format!("{}:1", first.fingerprint),
            token.replace("v1:", "v2:"),
            format!("{token}é"),
            "x".repeat(129),
            format!("v1:{}:0", first.fingerprint),
            format!("v1:{}:01", first.fingerprint),
            format!("v1:{}:18446744073709551616", first.fingerprint),
        ] {
            assert!(matches!(
                parse_cursor(VERSION, Some(&bad)),
                Err(AppError::InvalidInput(_))
            ));
        }
        assert!(second.body_html.is_none() && second.next_cursor.is_none());
        assert!(matches!(shortened, Err(AppError::Conflict(_))));
        assert!(matches!(
            unchanged_out_of_range,
            Err(AppError::InvalidInput(_))
        ));
        assert_eq!(original, regenerated);
        assert!(mutations.iter().all(|digest| digest != &original));
        assert!(validate_digest(VERSION, "forward-v1.BAD").is_err());
        assert!(parse_cursor(VERSION, Some(&format!("v1:{original}:{}", usize::MAX))).is_err());
        assert!(parse_cursor(VERSION, Some(&format!("v1:{original}:+1"))).is_err());
    }

    #[test]
    fn forward_page_exhausted_streams_and_cid() {
        let mut mail = fixture();
        mail.body.text = "note".into();
        mail.body.html = Some("🎁".repeat(32_769));
        let mut logo = mail.body.ordinary.pop().unwrap();
        logo.cid = Some("logo".into());
        logo.media_type = "image/png".into();
        logo.filename = "image.png".into();
        mail.body.inline.push(logo);
        let first = read(&mail, None).unwrap();
        assert_eq!(first.attachments[0].cid.as_deref(), Some("logo"));
        assert_eq!(first.attachments[0].disposition, "inline");
        assert_eq!(first.attachments[1].filename, "report.pdf");
        let second = read(&mail, first.next_cursor.as_deref()).unwrap();
        let third = read(&mail, second.next_cursor.as_deref()).unwrap();
        assert_eq!(third.body_html.as_deref(), Some("🎁"));
        assert!(third.attachments.is_empty() && third.body_text.is_empty());
        assert!(third.next_cursor.is_none());
        assert_eq!(third.from, mail.from);
        assert_eq!(third.to, mail.to);
        assert!(third.cc.is_empty() && third.bcc.is_empty() && !third.send_enabled);
        mail.body.inline[0].cid = Some("other".into());
        assert_ne!(digest(&mail), first.fingerprint);

        mail.body.html = Some(String::new());
        let first = read(&mail, None).unwrap();
        let second = read(&mail, first.next_cursor.as_deref()).unwrap();
        assert_eq!(second.body_html.as_deref(), Some(""));
        assert!(second.next_cursor.is_none());
    }
}
