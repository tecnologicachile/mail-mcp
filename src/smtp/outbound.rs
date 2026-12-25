use lettre::Message;

use crate::errors::{AppError, AppResult};

use super::{EmailComposition, build_normalized_message, normalize_content};

/// The values available for preview and the corresponding deliverable message.
pub(crate) struct Outbound {
    pub(crate) composition: EmailComposition,
    pub(crate) message: Message,
}

pub(crate) fn prepare_outbound(mut composition: EmailComposition) -> AppResult<Outbound> {
    let content = normalize_content(&composition)?;
    composition.body_text.clone_from(&content.text);
    composition.body_html.clone_from(&content.html);
    for (file, part) in composition.attachments.iter_mut().zip(&content.attachments) {
        // Read the exact media type emitted by lettre, including canonicalization.
        file.content_type = part
            .headers()
            .get_raw("Content-Type")
            .ok_or_else(|| AppError::Internal("missing attachment media type".into()))?
            .to_owned();
    }
    let message = build_normalized_message(&composition, content, false)
        .map_err(|_| AppError::invalid("cannot build outbound reply: check message headers"))?;
    Ok(Outbound {
        composition,
        message,
    })
}

#[cfg(test)]
mod tests {
    use super::prepare_outbound;
    use crate::errors::AppError;
    use crate::smtp::{EmailAttachment, EmailComposition};

    #[test]
    fn reply04_cc_only_wire() {
        use mailparse::MailHeaderMap;

        let comp = EmailComposition {
            from: "sender@example.com".to_owned(),
            to: vec![],
            cc: vec!["guest@example.com".to_owned()],
            bcc: vec![],
            subject: "Re: Original".to_owned(),
            body_text: Some("<![CDATA[hello]]>".to_owned()),
            body_html: Some("<p><![CDATA[distinct]]></p>".to_owned()),
            reply_to: None,
            in_reply_to: Some("<original@example.com>".to_owned()),
            references: Some("<original@example.com>".to_owned()),
            attachments: vec![EmailAttachment {
                filename: "note.bin".to_owned(),
                content_type: "invalid".to_owned(),
                content: vec![0, 1, 2],
            }],
        };
        let out = prepare_outbound(comp).unwrap();
        assert_eq!(out.message.envelope().to().len(), 1);
        assert_eq!(
            out.message.envelope().to()[0].to_string(),
            "guest@example.com"
        );
        assert_eq!(out.composition.body_text.as_deref(), Some("hello"));
        assert_eq!(
            out.composition.body_html.as_deref(),
            Some("<p>distinct</p>")
        );
        assert_eq!(
            out.composition.attachments[0].content_type,
            "application/octet-stream"
        );
        let bytes = out.message.formatted();
        let parsed = mailparse::parse_mail(&bytes).unwrap();
        assert!(parsed.headers.get_first_value("To").is_none());
        assert!(parsed.headers.get_first_value("Bcc").is_none());
        assert!(parsed.headers.get_first_value("Reply-To").is_none());
        assert_eq!(
            parsed.headers.get_first_value("Cc").as_deref(),
            Some("guest@example.com")
        );
        let bodies = &parsed.subparts[0].subparts;
        assert_eq!(bodies[0].get_body().unwrap().trim_end(), "hello");
        assert_eq!(bodies[1].get_body().unwrap().trim_end(), "<p>distinct</p>");
        assert_eq!(
            parsed.subparts[1].ctype.mimetype,
            out.composition.attachments[0].content_type
        );
        assert_eq!(parsed.subparts[1].get_body_raw().unwrap(), [0, 1, 2]);
    }

    #[test]
    fn reply04_private_address_error() {
        let comp = EmailComposition {
            from: "private-invalid-address".into(),
            to: vec!["a@example.com".to_owned()],
            cc: vec![],
            bcc: vec![],
            subject: "Hi".to_owned(),
            body_text: Some("Body".to_owned()),
            body_html: None,
            reply_to: None,
            in_reply_to: None,
            references: None,
            attachments: vec![],
        };
        let err = prepare_outbound(comp).err().unwrap();
        assert!(matches!(err, AppError::InvalidInput(_)));
        assert!(!err.to_string().contains("private-invalid-address"));
    }
}
