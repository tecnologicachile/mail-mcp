//! Shared framing and pagination for stateless previews. Each operation chooses
//! its protocol version and the fields that describe the prepared message.

use sha2::{Digest, Sha256};

use crate::errors::{AppError, AppResult};

const BODY_PAGE_SIZE: usize = 16_384;
pub(super) const FILE_PAGE_SIZE: usize = 10;

pub(super) fn length(hash: &mut Sha256, size: usize) {
    hash.update((size as u64).to_be_bytes());
}

pub(super) fn field(hash: &mut Sha256, value: &str) {
    length(hash, value.len());
    hash.update(value.as_bytes());
}

pub(super) fn optional(hash: &mut Sha256, value: Option<&str>) {
    hash.update([u8::from(value.is_some())]);
    if let Some(value) = value {
        field(hash, value);
    }
}

pub(super) fn validate_digest(version: &str, value: &str) -> AppResult<()> {
    if value
        .strip_prefix(version)
        .and_then(|s| s.strip_prefix('.'))
        .is_some_and(|hex| {
            hex.len() == 64
                && hex
                    .bytes()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        })
    {
        return Ok(());
    }
    Err(AppError::invalid(format!(
        "expected {version}. followed by 64 lowercase hexadecimal digits"
    )))
}

fn require_unchanged(expected: &str, actual: &str) -> AppResult<()> {
    if expected != actual {
        return Err(AppError::Conflict(
            "Message changed. Preview again and obtain fresh approval before sending.".into(),
        ));
    }
    Ok(())
}

/// The caller can also validate the submitted fingerprint before any I/O.
pub(super) fn verify(expected: Option<&str>, actual: &str) -> AppResult<()> {
    if let Some(expected) = expected {
        let (version, _) = actual
            .split_once('.')
            .ok_or_else(|| AppError::Internal("missing preview version".into()))?;
        validate_digest(version, expected)?;
        require_unchanged(expected, actual)?;
    }
    Ok(())
}

fn invalid_cursor() -> AppError {
    AppError::invalid("invalid preview cursor")
}

pub(super) fn parse_cursor(version: &str, raw: Option<&str>) -> AppResult<Option<(String, usize)>> {
    let Some(raw) = raw else { return Ok(None) };
    if raw.len() > 128 || !raw.is_ascii() {
        return Err(invalid_cursor());
    }
    let (digest, number) = raw
        .strip_prefix("v1:")
        .and_then(|value| value.split_once(':'))
        .ok_or_else(invalid_cursor)?;
    validate_digest(version, digest).map_err(|_| invalid_cursor())?;
    if number.starts_with('0') || !number.bytes().all(|b| b.is_ascii_digit()) {
        return Err(invalid_cursor());
    }
    let index = number.parse::<usize>().map_err(|_| invalid_cursor())?;
    // Reject impossible offsets before reading a message. The body stride is larger.
    index
        .checked_mul(BODY_PAGE_SIZE)
        .ok_or_else(invalid_cursor)?;
    Ok(Some((digest.to_owned(), index)))
}

pub(super) fn page_count(text: Option<&str>, html: Option<&str>, files: usize) -> usize {
    let pages = |body: Option<&str>| body.map_or(0, |s| s.chars().count().div_ceil(BODY_PAGE_SIZE));
    1.max(pages(text))
        .max(pages(html))
        .max(files.div_ceil(FILE_PAGE_SIZE))
}

pub(super) fn page_index(
    cursor: Option<(String, usize)>,
    fingerprint: &str,
    pages: usize,
) -> AppResult<usize> {
    let Some((expected, index)) = cursor else {
        return Ok(0);
    };
    // A shorter replacement must signal drift before we check the new range.
    require_unchanged(&expected, fingerprint)?;
    if index == 0 || index >= pages {
        return Err(invalid_cursor());
    }
    Ok(index)
}

pub(super) fn page_text(value: &str, index: usize) -> String {
    value
        .chars()
        .skip(index.saturating_mul(BODY_PAGE_SIZE))
        .take(BODY_PAGE_SIZE)
        .collect()
}

pub(super) fn next_cursor(fingerprint: &str, index: usize, pages: usize) -> Option<String> {
    let next = index.checked_add(1)?;
    (next < pages).then(|| format!("v1:{fingerprint}:{next}"))
}

#[cfg(test)]
mod tests {
    use super::{
        field, next_cursor, optional, page_count, page_index, page_text, parse_cursor,
        validate_digest, verify,
    };
    use crate::errors::AppError;
    use sha2::{Digest, Sha256};

    #[test]
    fn unicode_and_files_advance_independently() {
        assert_eq!(page_text(&"😺".repeat(16385), 1), "😺");
        let html = "猫".repeat(16_384);
        assert_eq!(page_count(None, None, 0), 1);
        assert_eq!(page_count(Some(""), Some(&html), 10), 1);
        assert_eq!(page_count(Some(""), Some(&html), 11), 2);
        assert_eq!(page_count(Some("short"), Some(&html.repeat(3)), 11), 3);
        assert_eq!(page_text("short", 1), "");
        assert_eq!(page_index(None, "unchanged", 1).unwrap(), 0);
        assert!(next_cursor("unchanged", 0, 1).is_none());
    }

    #[test]
    fn stale_cursor_takes_precedence_over_a_shorter_message() {
        assert!(matches!(
            page_index(Some(("old".into(), 99)), "new", 1),
            Err(AppError::Conflict(_))
        ));
        assert!(matches!(
            page_index(Some(("same".into(), 99)), "same", 1),
            Err(AppError::InvalidInput(_))
        ));
    }

    #[test]
    fn cursors_and_fingerprints_are_bound_to_the_operation() {
        for (version, other) in [("reply-v1", "forward-v1"), ("forward-v1", "reply-v1")] {
            let digest = format!("{version}.{}", "af01".repeat(16));
            let cursor = next_cursor(&digest, 0, 2).unwrap();
            assert_eq!(cursor, format!("v1:{digest}:1"));
            let parsed = parse_cursor(version, Some(&cursor)).unwrap();
            assert_eq!(page_index(parsed, &digest, 2).unwrap(), 1);
            assert!(parse_cursor(other, Some(&cursor)).is_err());
            assert!(validate_digest(other, &digest).is_err());
            assert!(validate_digest(version, &digest.to_uppercase()).is_err());
            assert!(verify(Some(&digest), &digest).is_ok());
            assert!(verify(None, &digest).is_ok());
            assert!(matches!(
                verify(Some("bad"), &digest),
                Err(AppError::InvalidInput(_))
            ));
            for n in ["", "0", "01", "+1", "١", "1:2", &usize::MAX.to_string()] {
                let malformed = format!("v1:{digest}:{n}");
                assert!(matches!(
                    parse_cursor(version, Some(&malformed)),
                    Err(AppError::InvalidInput(_))
                ));
            }
        }
    }

    #[test]
    fn digest_preserves_field_boundaries_and_sender_display_name() {
        let digest = |sender, address, note| {
            let mut hash = Sha256::new();
            field(&mut hash, sender);
            field(&mut hash, address);
            optional(&mut hash, note);
            format!("reply-v1.{:x}", hash.finalize())
        };
        assert_ne!(digest("a", "bc", None), digest("ab", "c", None));
        assert_ne!(digest("a", "bc", None), digest("a", "bc", Some("")));
        let first = digest("Shop <Sales@example.com>", "Sales@example.com", None);
        let second = digest("Desk <Sales@example.com>", "Sales@example.com", None);
        assert!(matches!(
            verify(Some(&first), &second),
            Err(AppError::Conflict(_))
        ));
    }
}
