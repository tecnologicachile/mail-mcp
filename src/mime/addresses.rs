//! Index top-level wire fields once. A damaged field cannot masquerade as
//! absent, but only fields used by an operation need to be valid.

use std::sync::OnceLock;

use lettre::message::Mailbox;
use mailparse::{addrparse_header, parse_header};

use crate::errors::{AppError, AppResult};

pub(crate) struct Headers<'a> {
    fields: Vec<&'a [u8]>,
    // Sender inference and reply-all share these two lists.
    to: OnceLock<Option<Vec<Mailbox>>>,
    cc: OnceLock<Option<Vec<Mailbox>>>,
}

impl<'a> Headers<'a> {
    pub(crate) fn parse(mut raw: &'a [u8]) -> AppResult<Self> {
        let mut fields = Vec::new();
        while !raw.is_empty() && !raw.starts_with(b"\r\n") && !raw.starts_with(b"\n") {
            let (_, used) = parse_header(raw)
                .map_err(|_| AppError::invalid("Invalid original message headers"))?;
            let (wire, rest) = raw.split_at(used);
            // Keep any stray CR that mailparse would trim from get_value_raw().
            fields.push(
                wire.strip_suffix(b"\r\n")
                    .or_else(|| wire.strip_suffix(b"\n"))
                    .unwrap_or(wire),
            );
            raw = rest;
        }
        Ok(Self {
            fields,
            to: OnceLock::new(),
            cc: OnceLock::new(),
        })
    }

    fn values<'s>(&'s self, field: &'s str) -> impl Iterator<Item = AppResult<&'a [u8]>> + 's {
        self.fields.iter().filter_map(move |&wire| {
            // Missing colons can leave the entire line in the key. Keep a
            // matching initial token, without matching "Reply-To-Other".
            let name = wire
                .trim_ascii_start()
                .split(|b| *b == b':' || !b.is_ascii_graphic())
                .next()?;
            if !name.eq_ignore_ascii_case(field.as_bytes()) {
                return None;
            }
            let value = wire[name.len()..].strip_prefix(b":");
            Some(value.ok_or_else(|| AppError::invalid(format!("Malformed {field} header"))))
        })
    }

    /// Each References token is validated independently by the reply parser.
    /// A malformed field name still counts as present for fallback purposes.
    #[cfg(any(mail_reply, mail_draft_reply, test))]
    pub(super) fn raw_references(&self) -> impl Iterator<Item = AppResult<&'a [u8]>> + '_ {
        self.values("References")
    }

    pub(super) fn unique(&self, field: &str) -> AppResult<Option<&'a [u8]>> {
        let mut matches = self.values(field);
        let first = matches.next().transpose()?;
        if first.is_some_and(|raw| !safe_wire(raw)) {
            return Err(AppError::invalid(format!("Malformed {field} header")));
        }
        if matches.next().is_some() {
            return Err(AppError::invalid(format!("Repeated {field} header")));
        }
        Ok(first)
    }

    pub(crate) fn mailboxes(&self, field: &str) -> AppResult<Option<Vec<Mailbox>>> {
        let Some(raw) = self.unique(field)? else {
            return Ok(None);
        };
        let parse = || parse_list(raw, true);
        let list = if field.eq_ignore_ascii_case("To") {
            self.to.get_or_init(parse).clone()
        } else if field.eq_ignore_ascii_case("Cc") {
            self.cc.get_or_init(parse).clone()
        } else {
            parse()
        };
        list.map(Some)
            .ok_or_else(|| AppError::invalid(format!("Invalid {field} address list")))
    }

    /// A stored draft must supply exactly one sender, without group syntax.
    #[cfg(any(mail_identity, test))]
    pub(crate) fn single_from(&self) -> AppResult<Mailbox> {
        let invalid = || AppError::invalid("Expected one From mailbox");
        let list = self
            .unique("From")?
            .and_then(|raw| parse_list(raw, false))
            .ok_or_else(invalid)?;
        let [sender] = list.try_into().map_err(|_| invalid())?;
        Ok(sender)
    }
}

fn safe_wire(raw: &[u8]) -> bool {
    let mut bytes = raw.iter();
    while let Some(&byte) = bytes.next() {
        if byte == b'\r' {
            if bytes.next() != Some(&b'\n') || !matches!(bytes.next(), Some(b' ' | b'\t')) {
                return false;
            }
        } else if byte.is_ascii_control() && byte != b'\t' {
            return false;
        }
    }
    true
}

// Literal horizontal whitespace is legal. Encoded controls (including
// trailing tabs that addrparse_header would trim) must not survive decoding.
pub(super) fn decoded(raw: &[u8]) -> Option<String> {
    let mut wire = b"X: ".to_vec();
    wire.extend(raw.iter().map(|&b| if b == b'\t' { b' ' } else { b }));
    let (header, used) = parse_header(&wire).ok()?;
    let value = header.get_value();
    (used == wire.len() && !value.contains(char::is_control)).then_some(value)
}

// mailparse accepts some missing separators and trailing empty members. Check
// the wire boundaries before decoding names, and parse one mailbox at a time
// so even an encoded display name cannot absorb an adjacent invalid member.
fn parse_list(mut raw: &[u8], allow_groups: bool) -> Option<Vec<Mailbox>> {
    let mut mailboxes = Vec::new();
    loop {
        let (part, mut separator) = next_part(&mut raw)?;
        if separator == Some(b':') {
            if !allow_groups || part.trim_ascii().is_empty() {
                return None;
            }
            // An empty group is legal, but an empty list member is not.
            let (mut member, mut end) = next_part(&mut raw)?;
            if end != Some(b';') || !member.trim_ascii().is_empty() {
                loop {
                    mailboxes.push(parse_mailbox(&member)?);
                    match end {
                        Some(b';') => break,
                        Some(b',') => (member, end) = next_part(&mut raw)?,
                        _ => return None,
                    }
                }
            }
            let (tail, end) = next_part(&mut raw)?;
            if !tail.trim_ascii().is_empty() {
                return None;
            }
            separator = end;
        } else {
            mailboxes.push(parse_mailbox(&part)?);
        }
        match separator {
            None => return Some(mailboxes),
            Some(b',') => (),
            _ => return None,
        }
    }
}

// Skip comments as whitespace, including nested and escaped parentheses.
// Keep quoted strings and RFC 2047 words intact for addrparse_header.
fn next_part(raw: &mut &[u8]) -> Option<(Vec<u8>, Option<u8>)> {
    let original = *raw;
    let mut separator = None;
    let mut part = Vec::new();
    let mut quoted = false;
    let mut comments = 0usize;
    let mut address = false;
    while let Some((&byte, rest)) = raw.split_first() {
        *raw = rest;
        match byte {
            b'\\' if quoted || comments > 0 => {
                let (&escaped, rest) = raw.split_first()?;
                *raw = rest;
                if quoted {
                    part.extend([byte, escaped]);
                }
                continue;
            }
            b'(' if !quoted => {
                comments += 1;
                part.push(b' ');
                continue;
            }
            b')' if !quoted => {
                comments = comments.checked_sub(1)?;
                continue;
            }
            _ if comments > 0 => continue,
            b'"' => quoted = !quoted,
            _ if quoted => (),
            b'=' if !address && part.last().is_none_or(u8::is_ascii_whitespace) => {
                if let Some(len) = encoded_word_len(rest) {
                    part.push(byte);
                    part.extend_from_slice(&rest[..len]);
                    *raw = &rest[len..];
                    continue;
                }
            }
            b'>' | b'[' | b']' if !address => return None,
            b'<' | b':' if address => return None,
            b'<' | b'@' => address = true,
            b',' | b':' | b';' => {
                separator = Some(byte);
                break;
            }
            b'\\' => return None,
            _ => (),
        }
        part.push(byte);
    }
    if quoted || comments != 0 {
        return None;
    }
    // A colon is not an encoded-word boundary for mailparse. Check each
    // raw member (including group names) without its separator.
    let member = &original[..original.len() - raw.len() - usize::from(separator.is_some())];
    if !member.is_ascii() || member.contains(&b'=') {
        decoded(member)?;
    }
    Some((part, separator))
}

// Match the remainder of =?charset?encoding?text?= only at a word
// boundary. Both '=' and '?' can also occur in a bare local part.
fn encoded_word_len(rest: &[u8]) -> Option<usize> {
    let mut fields = rest.strip_prefix(b"?")?.splitn(4, |&b| b == b'?');
    let charset = fields.next()?;
    let encoding = fields.next()?;
    let text = fields.next()?;
    let tail = fields.next()?.strip_prefix(b"=")?;
    let len = rest.len() - tail.len();
    if charset.is_empty()
        || !matches!(encoding, b"B" | b"b" | b"Q" | b"q")
        || text.is_empty()
        || rest[..len].iter().any(u8::is_ascii_whitespace)
        || tail
            .first()
            .is_some_and(|b| !b.is_ascii_whitespace() && !matches!(b, b'(' | b'<' | b':'))
    {
        return None;
    }
    Some(len)
}

fn parse_mailbox(part: &[u8]) -> Option<Mailbox> {
    let part = part.trim_ascii();
    // mailparse treats a leading quote as a display name. Accept a bare
    // quoted local part only if lettre consumes the entire, unchanged address.
    if part.starts_with(b"\"")
        && let Ok(raw) = std::str::from_utf8(part)
        && let Ok(mailbox) = raw.parse::<Mailbox>()
        && mailbox.name.is_none()
        && mailbox.to_string() == raw
    {
        return Some(mailbox);
    }
    let wire = [b"To: ".as_slice(), part].concat();
    let (header, used) = parse_header(&wire).ok()?;
    if used != wire.len() {
        return None;
    }
    let single = addrparse_header(&header).ok()?.extract_single_info()?;
    if single
        .display_name
        .as_deref()
        .is_some_and(|s| s.contains(char::is_control))
    {
        return None;
    }
    let mailbox = Mailbox::new(single.display_name, single.addr.parse().ok()?);
    let parsed: Mailbox = mailbox.to_string().parse().ok()?;
    (parsed.email == mailbox.email).then_some(mailbox)
}

#[cfg(test)]
mod tests {
    use super::{Headers, parse_list};

    #[test]
    fn identity_stored_mailbox_lists() {
        let raw = b"To: \"West, Shop\" <shop@example.com>,\r\n Team: A <a@example.org>, b@example.org;,\r\n undisclosed:;\r\nCc: bad\r\nCc: bad\r\n\r\n";
        let headers = Headers::parse(raw).unwrap();
        assert!(headers.mailboxes("From").unwrap().is_none());
        assert!(headers.mailboxes("Cc").is_err());
        assert!(parse_list(headers.unique("To").unwrap().unwrap(), false).is_none());
        let list = headers.mailboxes("TO").unwrap().unwrap();
        assert_eq!(list[0].name.as_deref(), Some("West, Shop"));
        assert_eq!(list[1].name.as_deref(), Some("A"));
        let addresses: Vec<_> = list.iter().map(|m| m.email.to_string()).collect();
        assert_eq!(
            addresses,
            ["shop@example.com", "a@example.org", "b@example.org"]
        );
    }

    #[test]
    fn identity_stored_mailbox_wire_names() {
        let raw = b"To: =?UTF-8?Q?shop=40example.com=2C_Desk?= <x@example.net>, (ops) <y@example.org>,\r\n \"A \\\"Shop\\\"\" <shop@example.com> (note, note)\r\n\r\n";
        let headers = Headers::parse(raw).unwrap();
        let list = headers.mailboxes("To").unwrap().unwrap();
        assert_eq!(list.len(), 3);
        assert_eq!(list[0].name.as_deref(), Some("shop@example.com, Desk"));
        assert_eq!(list[0].email.to_string(), "x@example.net");
        assert_eq!(list[2].name.as_deref(), Some("A \"Shop\""));
    }

    #[test]
    fn identity_stored_mailbox_controls() {
        for comment in ["(x\0y)", "(x\ry)", "(x\\\0y)", "(x\\\ry)", "(x\x7fy)"] {
            let raw = format!("From: shop@example.com {comment}\r\n\r\n");
            let headers = Headers::parse(raw.as_bytes()).unwrap();
            assert!(headers.single_from().is_err(), "{comment:?}");
        }
        let raw = b"From: shop@example.com\r\n\t(x\t y)\r\n\r\n";
        let headers = Headers::parse(raw).unwrap();
        let sender = headers.single_from().unwrap();
        assert_eq!(sender.email.to_string(), "shop@example.com");
    }

    #[test]
    fn identity_stored_mailbox_rejects_partial_parse() {
        for value in [
            "",
            "   ",
            "bad, a@example.org",
            "a@example.org,, b@example.org",
            ", a@example.org",
            "a@example.org, ",
            "a@example.org (oops",
            "a@example.org)",
            "a@example.org; b@example.org",
            "<a@example.org> <b@example.org>",
            "a@example.org <b@example.org>",
            "A <a@example.org> extra",
            "\"A <a@example.org>",
            "<a@example.org",
            "team: a@example.org",
            "s(hidden)hop@example.com",
            "bad[team: a@example.org;",
            "<>: a@example.org;",
            "A [bad <a@example.org>",
            "a@example.org; extra",
            "=?UTF-8?Q?=0AX?= <a@example.org>",
            "team: a@example.org,;",
            "=?UTF-8?Q?bad=0A?=: a@example.org;",
            "team:; garbage",
            "team: a@example.org; b@example.org",
            "team: ,a@example.org;",
            ": a@example.org;",
            "a@example.org, group: bad;",
        ] {
            let raw = format!("To: {value}\r\n\r\n");
            let headers = Headers::parse(raw.as_bytes()).unwrap();
            assert!(headers.mailboxes("To").is_err(), "{value:?}");
        }
    }
    #[test]
    fn original_from_must_be_one_ungrouped_mailbox() {
        for value in [
            "G: shop@example.org;",
            "empty:;, shop@example.org",
            "shop@example.org, shop@example.org",
            "shop@example.org\r\nFrom: shop@example.org",
        ] {
            let raw = format!("From: {value}\r\n\r\n");
            assert!(
                Headers::parse(raw.as_bytes())
                    .unwrap()
                    .single_from()
                    .is_err(),
                "{value}"
            );
        }
        let raw = b"From: \"Shop, East\" <Shop@example.org>\r\n\r\nFrom: hidden@example.org\r\n";
        let from = Headers::parse(raw).unwrap().single_from().unwrap();
        assert_eq!(from.name.as_deref(), Some("Shop, East"));
        assert_eq!(from.email.to_string(), "Shop@example.org");
    }

    #[test]
    fn encoded_tab_does_not_disappear() {
        let raw = b"From: ok@example.org\r\nReply-To: =?UTF-8?Q?bad=09?= <p@example.org>\r\n\r\n";
        let headers = Headers::parse(raw).unwrap();
        assert!(headers.mailboxes("Reply-To").is_err());
    }

    #[test]
    fn only_raw_references_defer_control_checks() {
        let headers = Headers::parse(b"References: <a@x> <bad\x7f@x> <b@x>\r\n").unwrap();
        assert!(headers.unique("References").is_err());
        assert_eq!(
            headers.raw_references().next().unwrap().unwrap(),
            b" <a@x> <bad\x7f@x> <b@x>"
        );
        let malformed = Headers::parse(b"References <a@x>\r\n").unwrap();
        assert!(malformed.raw_references().next().unwrap().is_err());
    }

    #[test]
    fn malformed_headers_are_distinct_from_absent_fields() {
        for bad in [
            "Cc",
            "Cc\tguest@example.org",
            "Cc : guest@example.org",
            "Cc\0: guest@example.org",
            "Cc: good@example.org\r",
            "Cc: \t",
        ] {
            let raw = format!("From: ok@example.org\r\n{bad}\r\n\r\n");
            let headers = Headers::parse(raw.as_bytes()).unwrap();
            assert!(headers.mailboxes("Cc").is_err(), "{bad:?}");
            assert!(headers.mailboxes("To").unwrap().is_none());
            assert!(headers.single_from().is_ok());
        }
    }
}
