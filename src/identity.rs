//! Policy for choosing a sender and recognizing an account's own addresses.

use std::collections::BTreeSet;

use lettre::message::Mailbox;

use crate::config::is_valid_email;
use crate::errors::{AppError, AppResult};
use crate::mime::addresses::Headers;
use crate::smtp::SmtpAccountConfig;

#[cfg(not(mail_identity))]
compile_error!("sender identities require the mail_identity build configuration");

pub(crate) const PRESENT: () = ();

pub(crate) fn bare(value: &str) -> AppResult<String> {
    let address = value.trim_matches(' ');
    if value.contains(char::is_control)
        || address.contains(',')
        || !is_valid_email(address)
        || address.parse::<lettre::Address>().is_err()
    {
        return Err(AppError::invalid("expected a single bare email address"));
    }
    Ok(address.to_owned())
}

// Composition reparses a rendered mailbox. Lettre can normalize spacing in
// the display name, but the address must survive exactly as supplied.
fn composes_as(header: &str, address: &str) -> bool {
    header
        .parse::<Mailbox>()
        .is_ok_and(|m| str::eq(m.email.as_ref(), address))
}

pub(crate) fn parse_list(raw: &str) -> AppResult<Vec<String>> {
    let mut seen = BTreeSet::new();
    raw.split(',')
        .map(|value| {
            let address = bare(value)?;
            if !composes_as(&address, &address) {
                return Err(AppError::invalid(
                    "FROM_ADDRESSES contains an address unsupported in a From header",
                ));
            }
            if !seen.insert(address.to_ascii_lowercase()) {
                return Err(AppError::invalid(
                    "FROM_ADDRESSES contains a duplicate address",
                ));
            }
            Ok(address)
        })
        .collect()
}

/// Resolve an explicit sender, or return the legacy default when applicable.
/// An omitted strict sender is left to the calling operation to resolve.
pub(crate) fn choose(
    account: &SmtpAccountConfig,
    explicit: Option<&str>,
) -> AppResult<Option<String>> {
    let Some(allowed) = &account.from_addresses else {
        if explicit.is_some() {
            return Err(AppError::invalid(
                "from_email requires FROM_ADDRESSES on the SMTP account",
            ));
        }
        return Ok(Some(account.effective_from().to_owned()));
    };
    let Some(explicit) = explicit else {
        return Ok(None);
    };
    let address = bare(explicit)?;
    allowed
        .iter()
        .find(|allowed_address| allowed_address.eq_ignore_ascii_case(&address))
        .cloned()
        .map(Some)
        .ok_or_else(|| AppError::invalid("from_email must match a configured sender"))
}

pub(crate) fn required_sender(
    account: &SmtpAccountConfig,
    explicit: Option<&str>,
) -> AppResult<String> {
    choose(account, explicit)?
        .ok_or_else(|| AppError::invalid("select a configured sender with from_email"))
}

/// Infer only from visible recipients, before reply-all removes self addresses.
pub(crate) fn reply_sender(
    account: &SmtpAccountConfig,
    explicit: Option<&str>,
    headers: &Headers<'_>,
) -> AppResult<String> {
    if let Some(sender) = choose(account, explicit)? {
        return Ok(sender);
    }
    let to = headers.mailboxes("To")?.unwrap_or_default();
    let cc = headers.mailboxes("Cc")?.unwrap_or_default();
    let visible: BTreeSet<_> = to
        .into_iter()
        .chain(cc)
        .map(|m| str::to_ascii_lowercase(m.email.as_ref()))
        .collect();
    let mut matches = account
        .from_addresses
        .iter()
        .flatten()
        .filter(|address| visible.contains(&address.to_ascii_lowercase()));
    let Some(sender) = matches.next() else {
        return Err(AppError::invalid(
            "no configured sender matches To or Cc; select one with from_email",
        ));
    };
    if matches.next().is_some() {
        return Err(AppError::invalid(
            "multiple configured senders match To or Cc; select one with from_email",
        ));
    }
    Ok(sender.clone())
}

/// Sending keeps the authorized wire spelling. Replacement reselects
/// the configured spelling when composing a fresh message.
pub(crate) fn stored_sender(
    account: &SmtpAccountConfig,
    headers: &Headers<'_>,
) -> AppResult<String> {
    let sender = headers.single_from().map_err(|_| invalid_draft_sender())?;
    let stored = sender.email.to_string();
    choose(account, Some(&stored)).map_err(|_| invalid_draft_sender())?;
    Ok(stored)
}

fn invalid_draft_sender() -> AppError {
    AppError::invalid(
        "draft needs one authorized From address; use draft_update and review the replacement",
    )
}

/// Keep the same wire index for sender authorization and recipient validation.
pub(crate) fn validate_draft_sender<'a>(
    account: &SmtpAccountConfig,
    raw: &'a [u8],
) -> AppResult<(String, Headers<'a>)> {
    let headers = Headers::parse(raw).map_err(|_| invalid_draft_sender())?;
    Ok((stored_sender(account, &headers)?, headers))
}

/// Build the comparison set for reply-all. Membership does not authorize sends.
pub(crate) fn self_addresses(
    smtp: Option<&SmtpAccountConfig>,
    imap_user: Option<&str>,
) -> AppResult<BTreeSet<String>> {
    let Some(smtp) = smtp else {
        let address = imap_user
            .and_then(|user| bare(user).ok())
            .ok_or_else(|| AppError::invalid("the IMAP login must be a valid email address"))?;
        return Ok(BTreeSet::from([address.to_ascii_lowercase()]));
    };
    let Some(allowed) = &smtp.from_addresses else {
        return Ok(BTreeSet::from([smtp.effective_from().to_ascii_lowercase()]));
    };

    let mut addresses: BTreeSet<_> = allowed
        .iter()
        .map(|value| value.to_ascii_lowercase())
        .collect();
    addresses.extend(
        [
            Some(smtp.effective_from()),
            Some(smtp.user.as_str()),
            imap_user,
        ]
        .into_iter()
        .flatten()
        .filter_map(|value| bare(value).ok())
        .map(|value| value.to_ascii_lowercase()),
    );
    Ok(addresses)
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use super::{parse_list, self_addresses};

    #[test]
    fn identity_policy_invalid() {
        for value in [
            "",
            "a@example.org,",
            "A@x,a@x",
            "A <a@x>",
            "a@x\n",
            "g:a@x;",
        ] {
            assert!(parse_list(value).is_err(), "{value:?}");
        }
        assert!(self_addresses(None, Some("user")).is_err());
    }

    #[test]
    fn identity_policy_preserves_spelling() {
        assert_eq!(
            parse_list(" Shopping+Blue@EXAMPLE.org , Notes@example.net ").unwrap(),
            ["Shopping+Blue@EXAMPLE.org", "Notes@example.net"]
        );
        assert_eq!(
            self_addresses(None, Some("Imap@Example.org")).unwrap(),
            BTreeSet::from(["imap@example.org".to_owned()])
        );
    }
}
