//! Shared reply targets, subject and thread headers. Sender authorization
//! and operation-specific limits belong to the caller.

use std::collections::HashSet;

use lettre::message::Mailbox;

use crate::errors::{AppError, AppResult};

use super::addresses::{Headers, decoded};

pub(crate) struct Reply {
    pub(crate) primary: Vec<Mailbox>,
    pub(crate) to: Vec<Mailbox>,
    pub(crate) cc: Vec<Mailbox>,
    pub(crate) subject: String,
    pub(crate) parent: Option<String>,
    pub(crate) references: Vec<String>,
}

/// Include visible recipients for reply-all or sender inference, before
/// filtering any of the account's own addresses.
pub(crate) fn parse(headers: &Headers<'_>, secondary: bool) -> AppResult<Reply> {
    let (field, primary) = match headers.mailboxes("Reply-To")? {
        Some(list) => ("Reply-To", list),
        None => ("From", headers.mailboxes("From")?.unwrap_or_default()),
    };
    if primary.is_empty() {
        return Err(AppError::invalid(format!("{field} must contain a mailbox")));
    }
    let (to, cc) = if secondary {
        (
            headers.mailboxes("To")?.unwrap_or_default(),
            headers.mailboxes("Cc")?.unwrap_or_default(),
        )
    } else {
        (Vec::new(), Vec::new())
    };
    let subject = headers
        .unique("Subject")?
        .map(|raw| decoded(raw).ok_or_else(|| AppError::invalid("Unsafe original subject")))
        .transpose()?;
    let (parent, references) = ancestry(headers);
    Ok(Reply {
        primary,
        to,
        cc,
        subject: reply_subject(subject.as_deref()),
        parent,
        references,
    })
}

impl Reply {
    pub(crate) fn recipients(
        &self,
        all: bool,
        own: &[String],
    ) -> AppResult<(Vec<String>, Vec<String>)> {
        let mut seen = HashSet::new();
        if all {
            seen.extend(own.iter().map(|addr| addr.to_ascii_lowercase()));
        }
        let mut first = |mailbox: &Mailbox| {
            let address: &str = mailbox.email.as_ref();
            seen.insert(address.to_ascii_lowercase())
                .then(|| mailbox.to_string())
        };
        let mut to: Vec<_> = self.primary.iter().filter_map(&mut first).collect();
        let mut cc = Vec::new();
        if all {
            to.extend(self.to.iter().filter_map(&mut first));
            cc.extend(self.cc.iter().filter_map(first));
        }
        if to.is_empty() && cc.is_empty() {
            return Err(AppError::InvalidInput("No reply recipients remain".into()));
        }
        Ok((to, cc))
    }
}

fn reply_subject(raw: Option<&str>) -> String {
    let subject = raw.unwrap_or_default().trim();
    if subject.is_empty() {
        "Re:".to_owned()
    } else if subject
        .get(..3)
        .is_some_and(|s| s.eq_ignore_ascii_case("Re:"))
    {
        subject.to_owned()
    } else {
        format!("Re: {subject}")
    }
}

fn ancestry(headers: &Headers<'_>) -> (Option<String>, Vec<String>) {
    let single = |field| {
        let raw = headers.unique(field).ok()??;
        let mut tokens = id_tokens(raw);
        let first = tokens.next()??;
        tokens.next().is_none().then_some(first)
    };
    let parent = single("Message-ID");
    let mut ids = Vec::new();
    let mut seen = HashSet::new();
    let mut inherited = false;
    for value in headers.raw_references() {
        inherited = true;
        let Ok(raw) = value else {
            continue;
        };
        for id in id_tokens(raw).flatten() {
            if Some(id) != parent && seen.insert(id) {
                ids.push(id);
            }
        }
    }
    if !inherited
        && let Some(id) = single("In-Reply-To")
        && Some(id) != parent
    {
        ids.push(id);
    }
    ids.extend(parent);
    (
        parent.map(str::to_owned),
        ids.into_iter().map(str::to_owned).collect(),
    )
}

// References can retain individual valid tokens. A parent, however, must be
// one complete token with only comments and folding whitespace around it.
// Never decode RFC 2047 words into IDs.
fn id_tokens(mut raw: &[u8]) -> impl Iterator<Item = Option<&str>> {
    std::iter::from_fn(move || {
        loop {
            raw = raw.trim_ascii_start();
            match raw.first()? {
                b'(' => match comment_end(raw) {
                    Some(end) => raw = &raw[end..],
                    None => {
                        raw = &[];
                        return Some(None);
                    }
                },
                b'<' => {
                    let end = raw
                        .iter()
                        .position(|b| *b == b'>')
                        .map_or(raw.len(), |i| i + 1);
                    let token = &raw[..end];
                    let id = std::str::from_utf8(token).ok().filter(|id| valid_id(id));
                    // Retry only the last nested opener, so a run of '<' stays
                    // linear. The invalid prefix still rejects a single parent.
                    if id.is_none()
                        && let Some(start) = token.iter().rposition(|b| *b == b'<')
                        && start > 0
                    {
                        raw = &raw[start..];
                    } else {
                        raw = &raw[end..];
                    }
                    return Some(id);
                }
                _ => {
                    let end = raw
                        .iter()
                        .position(u8::is_ascii_whitespace)
                        .unwrap_or(raw.len());
                    raw = &raw[end..];
                    return Some(None);
                }
            }
        }
    })
}

// RFC 5322 msg-id uses dot-atom-text and permits a no-fold-literal on the right.
fn valid_id(id: &str) -> bool {
    let Some((left, right)) = id
        .strip_prefix('<')
        .and_then(|s| s.strip_suffix('>'))
        .and_then(|s| s.split_once('@'))
    else {
        return false;
    };
    let atom = |s: &str| {
        s.split('.').all(|word| {
            !word.is_empty()
                && word
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-/=?^_`{|}~".contains(&b))
        })
    };
    atom(left)
        && (atom(right)
            || right
                .strip_prefix('[')
                .and_then(|s| s.strip_suffix(']'))
                .is_some_and(|s| s.bytes().all(|b| matches!(b, 33..=90 | 94..=126))))
}

// Skip nested comments without recursion.
fn comment_end(bytes: &[u8]) -> Option<usize> {
    let mut i = 1;
    let mut depth = 1;
    while i < bytes.len() {
        let byte = bytes[i];
        i += 1;
        if byte == b')' {
            depth -= 1;
            if depth == 0 {
                return Some(i);
            }
        } else if byte == b'(' {
            depth += 1;
        } else if byte == b'\\' {
            i += 1;
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use crate::errors::{AppError, AppResult};

    use super::{Headers, Reply, ancestry, parse, reply_subject};

    fn targets(raw: &str, all: bool) -> AppResult<(Vec<String>, Vec<String>)> {
        let headers = Headers::parse(raw.as_bytes())?;
        parse(&headers, all)?.recipients(all, &["me@example.com".into()])
    }

    #[test]
    fn broken_name_blocks_fallback() {
        let broken =
            Headers::parse(b"From: ok@example.org\r\nReply-To broken@example.org\r\n\r\n").unwrap();
        assert!(parse(&broken, true).is_err());
    }

    #[test]
    fn duplicates_do_not_parent() {
        let raw = b"From: ok@example.org\r\nMessage-ID: <a@x>\r\nMessage-ID: <a@x>\r\n\r\n";
        let reply = parse(&Headers::parse(raw).unwrap(), false).unwrap();
        assert_eq!(reply.parent, None);
        assert_eq!(reply.subject, "Re:");
        assert!(reply.references.is_empty());
    }

    #[test]
    fn cc_alone_keeps_role() {
        let raw = "From: ME@example.com\r\nTo: Me@example.com\r\nCc: Guest <guest@example.org>, GUEST@example.org\r\n\r\n";
        let (to, cc) = targets(raw, true).unwrap();
        assert!(to.is_empty() && cc.len() == 1);
        assert_eq!(cc, ["Guest <guest@example.org>"]);
    }

    #[test]
    fn reply04_thread() {
        let parent = "<parent@example.com>";
        for (raw, expected) in [
            (
                "References: <root@example.com>\r\nMessage-ID: <parent@example.com>\r\n\r\n",
                vec!["<root@example.com>", parent],
            ),
            ("Message-ID: <parent@example.com>\r\n\r\n", vec![parent]),
            (
                "References: <first@example.com>\r\n <second@example.com>\r\nMessage-ID: <parent@example.com>\r\n\r\n",
                vec!["<first@example.com>", "<second@example.com>", parent],
            ),
        ] {
            let (id, refs) = ancestry(&Headers::parse(raw.as_bytes()).unwrap());
            assert_eq!(id.as_deref(), Some(parent));
            assert_eq!(refs, expected);
        }
        assert_eq!(ancestry(&Headers::parse(b"").unwrap()), (None, Vec::new()));
    }

    #[test]
    fn references_keep_valid_ids_around_unsafe_tokens() {
        let headers = Headers::parse(
            b"From: ok@example.org\r\nReferences: <a@x> <bad\x7f@x> <b@x>\r\nIn-Reply-To: <other@x>\r\nMessage-ID: <bad\x7f@x>\r\n\r\n",
        ).unwrap();
        let reply = parse(&headers, false).unwrap();
        assert_eq!(reply.parent, None);
        assert_eq!(reply.references, ["<a@x>", "<b@x>"]);

        let headers = Headers::parse(
            b"References: <bad\0@x>\r\nReferences: <b@x> <bad@[\x7f]> <p@x> <b@x> <a@x>\r\nMessage-ID: <p@x>\r\n",
        ).unwrap();
        assert_eq!(ancestry(&headers).1, ["<b@x>", "<a@x>", "<p@x>"]);

        for raw in [
            "References <broken@x>\r\nIn-Reply-To: <other@x>\r\n",
            "References: <bad\x7f@x>\r\nIn-Reply-To: <other@x>\r\n",
            "In-Reply-To: \x0c<other@x>\r\n",
            "Message-ID: \x0c<other@x>\r\n",
        ] {
            assert_eq!(
                ancestry(&Headers::parse(raw.as_bytes()).unwrap()),
                (None, Vec::new())
            );
        }
        for field in [
            "Subject: \x0cok",
            "Reply-To: \x0cguest@example.org",
            "Cc: guest@example.org (bad\x7f)",
        ] {
            let raw = format!("From: ok@example.org\r\n{field}\r\n");
            assert!(parse(&Headers::parse(raw.as_bytes()).unwrap(), true).is_err());
        }
    }

    #[test]
    fn references_prevent_fallback_even_if_unusable() {
        for field in ["References:", "References bad", "References: <bad>"] {
            let raw = format!("{field}\r\nIn-Reply-To: <other@x>\r\n");
            assert_eq!(
                ancestry(&Headers::parse(raw.as_bytes()).unwrap()),
                (None, Vec::new())
            );
        }
        let headers = Headers::parse(
            b"Message-ID: <p@x>\r\nReferences: <p@x> <a@x>\r\nReferences: <b@x> <a@x> <p@x>\r\n",
        )
        .unwrap();
        assert_eq!(ancestry(&headers).1, ["<a@x>", "<b@x>", "<p@x>"]);
    }

    #[test]
    fn reply01_precedence_and_self() {
        let src = "From: alerts@example.com\r\nReply-To: me@example.com\r\nTo: ME@example.com\r\nCc: team@example.com\r\nBcc: hidden@example.com\r\n\r\n";
        assert_eq!(targets(src, false).unwrap().0, ["me@example.com"]);
        let (to, cc) = targets(src, true).unwrap();
        assert!(to.is_empty());
        assert_eq!(cc, ["team@example.com"]);
    }

    #[test]
    fn reply01_bad_tail_before_self_filter() {
        for bad in [
            "",
            "me@example.com, broken",
            "\"open <a@example.com>",
            "a@example.com junk",
            "a@example.com\r\nReply-To: b@example.com",
            "me@example.com,",
            "me@example.com,,guest@example.com",
            "a@example.com; b@example.com",
            "a@example.com <b@example.com>",
            "broken > <b@example.com>",
            "a@example.com, Bad>Group: guest@example.com;",
            "a@example.com, <b@example.com> <c@example.com>",
            "a@example.com, Bad [Label] <b@example.com>",
            "a@example.com (missing",
            "a@example.com (inner (comment)",
            "a@example.com (comment) junk",
            "<a@example.com> junk",
            "a@example.com, \"unfinished\"",
            "Group: me@example.com,;",
            "Group: a@example.com; b@example.com",
            "Group: a@example.com",
            "Group:;",
            "a@example.com:;",
            "a@example.com, \rbroken",
            "bad\0name <a@example.com>",
            "=?UTF-8?Q?unsafe=0Aname?= <a@example.com>",
            "a@example.com\n , b@example.com",
            "a@example.com, =?UTF-8?Q?orphan?=, Bob <b@example.com>",
        ] {
            let raw =
                format!("From: ok@example.com\r\nReply-To: {bad}\r\nCc: guest@example.com\r\n\r\n");
            for all in [false, true] {
                let result = targets(&raw, all);
                assert!(
                    matches!(result, Err(AppError::InvalidInput(_))),
                    "{bad:?} {result:?}"
                );
                let message = result.unwrap_err().to_string();
                assert!(message.contains("Reply-To") && !message.contains('@'));
            }
        }
    }

    #[test]
    fn reply01_missing_colon_only_blocks_consumed_fields() {
        for (name, malformed) in [
            ("Reply-To", "rEpLy-To support@example.com"),
            ("From", "From alerts@example.com"),
            ("To", "To guest@example.com"),
            ("Cc", "Cc\tguest@example.com"),
        ] {
            let from = if name == "From" {
                ""
            } else {
                "From: alerts@example.com\r\n"
            };
            let raw = format!("{from}{malformed}\r\n\r\n");
            for all in [false, true] {
                if !all && matches!(name, "To" | "Cc") {
                    assert_eq!(targets(&raw, all).unwrap().0, ["alerts@example.com"]);
                } else {
                    assert!(
                        matches!(targets(&raw, all), Err(AppError::InvalidInput(msg)) if msg.contains(name) && !msg.contains('@')),
                        "{name} {all}"
                    );
                }
            }
        }
        let raw = "From alerts@example.com\r\nReply-To: team@example.com\r\n\r\n";
        assert_eq!(targets(raw, true).unwrap().0, ["team@example.com"]);
        let raw = "From: alerts@example.com\r\nReply-To-Other: a@example.com\r\nTo-Other: b@example.com\r\nCc-Other: c@example.com\r\n\r\n";
        assert_eq!(
            targets(raw, true).unwrap(),
            (vec!["alerts@example.com".into()], vec![])
        );
    }

    #[test]
    fn reply01_quoted_local_parts() {
        let team = r#""team, east"@example.com"#;
        let west = r#""team, west"@example.com"#;
        for list in [format!("{team}, {west}"), format!("Staff: {team}, {west};")] {
            let raw = format!("Reply-To: {list}\r\nCc: {team}, guest@example.com\r\n\r\n");
            let (to, cc) = targets(&raw, true).unwrap();
            assert_eq!(to, [team, west]);
            assert_eq!(cc, ["guest@example.com"]);
        }
        for bad in [
            format!("{team} junk"),
            format!("{team} <other@example.com>"),
            format!("{team}, \"open@example.com"),
            format!("{team}, \"missing domain\""),
            format!("{team}, \"bad\"@@example.com"),
        ] {
            let raw = format!("From: alerts@example.com\r\nReply-To: {bad}\r\n\r\n");
            assert!(
                matches!(targets(&raw, false), Err(AppError::InvalidInput(_))),
                "{bad}"
            );
        }
    }

    #[test]
    fn reply01_encoded_word_boundaries() {
        for local in ["user=?tag", "=?tag"] {
            let address = format!("{local}@example.com");
            for member in [address.clone(), format!("<{address}>")] {
                let raw = format!("Reply-To: {member}\r\n\r\n");
                assert_eq!(targets(&raw, false).unwrap().0, [address.as_str()]);
            }
        }
    }

    #[test]
    fn reply01_subject() {
        for s in [None, Some(""), Some(" \t")] {
            assert_eq!(reply_subject(s), "Re:");
        }
        assert_eq!(reply_subject(Some("rE: Status")), "rE: Status");
        assert_eq!(reply_subject(Some("Status")), "Re: Status");
        assert_eq!(reply_subject(Some("☀️")), "Re: ☀️");
    }

    #[test]
    fn reply01_matrix() {
        let ok = |to: &[&str], cc: &[&str]| {
            let strings = |slice: &[&str]| slice.iter().map(|s| s.to_string()).collect::<Vec<_>>();
            Some((strings(to), strings(cc)))
        };
        let alerts = || ok(&["alerts@example.com"], &[]);
        let support = || ok(&["support@example.com"], &[]);
        for (raw, all, expected) in [
            (
                "From: alerts@example.com\r\nReply-To: support@example.com, sales@example.com\r\n\r\n",
                false,
                ok(&["support@example.com", "sales@example.com"], &[]),
            ),
            ("From: alerts@example.com\r\n\r\n", false, alerts()),
            ("rEpLy-To: support@example.com\r\n\r\n", false, support()),
            (
                "From: alerts@example.com\r\nReply-To : support@example.com\r\n\r\n",
                false,
                None,
            ),
            (
                "Reply-To: =?UTF-8?Q?=44oe,_Sam?= <sam@example.com>\r\n\r\n",
                false,
                ok(&["\"Doe, Sam\" <sam@example.com>"], &[]),
            ),
            (
                "Reply-To: =?UTF-8?B?RG9lLCBBbGV4?= <alex@example.com>\r\n\r\n",
                false,
                ok(&["\"Doe, Alex\" <alex@example.com>"], &[]),
            ),
            (
                "Reply-To: \"A \\\"B\\\", C\" <abc@example.com> (ok)\r\n\r\n",
                false,
                ok(&["\"A \\\"B\\\", C\" <abc@example.com>"], &[]),
            ),
            (
                "From: =?UTF-8?Q?=C3=89lodie?= <user@example.com>\r\n\r\n",
                false,
                ok(&["Élodie <user@example.com>"], &[]),
            ),
            (
                "From: broken\r\nFrom: another@example.com\r\nReply-To: support@example.com\r\n\r\n",
                true,
                support(),
            ),
            (
                "From: alerts@example.com\r\nFrom: another@example.com\r\n\r\n",
                false,
                None,
            ),
            ("From: broken\r\n\r\n", true, None),
            ("To: team@example.com\r\n\r\n", true, None),
            (
                "From: alerts@example.com\r\nReply-To: support@example.com\r\nTo: ME@example.com, some@example.com\r\nCc: SUPPORT@example.com, team@example.com\r\n\r\n",
                true,
                ok(
                    &["support@example.com", "some@example.com"],
                    &["team@example.com"],
                ),
            ),
            (
                "From: alerts@example.com\r\nReply-To: me@example.com\r\nTo: ME@example.com\r\n\r\n",
                true,
                None,
            ),
            (
                "From: alerts@example.com\r\nCc: broken\r\n\r\n",
                false,
                alerts(),
            ),
            ("From: alerts@example.com\r\nCc: broken\r\n\r\n", true, None),
            (
                "From: alerts@example.com\r\nTo: a@example.com\r\nto: b@example.com\r\n\r\n",
                false,
                alerts(),
            ),
            (
                "From: alerts@example.com\r\nTo: a@example.com\r\nto: b@example.com\r\n\r\n",
                true,
                None,
            ),
            (
                "From: alerts@example.com\r\nCc: a@example.com\r\ncc: b@example.com\r\n\r\n",
                true,
                None,
            ),
            ("From: alerts@example.com\r\nCc: \t\r\n\r\n", true, None),
            (
                "From: team@example.com\r\nTo: undisclosed-recipients:;\r\nBcc: hidden@example.com\r\n\r\n",
                true,
                ok(&["team@example.com"], &[]),
            ),
            (
                "From: \"Doe, Alex\" <alex@example.com>\r\nTo: =?UTF-8?Q?Doe=2C_Sam?= <sam@example.com>\r\n\r\n",
                true,
                ok(
                    &[
                        "\"Doe, Alex\" <alex@example.com>",
                        "\"Doe, Sam\" <sam@example.com>",
                    ],
                    &[],
                ),
            ),
            (
                "Reply-To: Team: First <First@example.com>,\r\n\tsecond@example.com;, third@example.com\r\nTo: other <FIRST@example.com>\r\nCc: SECOND@example.com, fourth@example.com\r\n\r\n",
                true,
                ok(
                    &[
                        "First <First@example.com>",
                        "second@example.com",
                        "third@example.com",
                    ],
                    &["fourth@example.com"],
                ),
            ),
            (
                "From: \"me@example.com\" <some@example.com>\r\nTo: me+tag@example.com, m.e@example.com\r\nCc: SOME@example.com\r\n\r\n",
                true,
                ok(
                    &[
                        "\"me@example.com\" <some@example.com>",
                        "me+tag@example.com",
                        "m.e@example.com",
                    ],
                    &[],
                ),
            ),
            (
                "Reply-To: a@example.com (nested (comment, ok))\r\n\r\n",
                false,
                ok(&["a@example.com"], &[]),
            ),
        ] {
            assert_eq!(targets(raw, all).ok(), expected, "{raw:?}");
        }
    }

    #[test]
    fn reply01_multiple_self_addresses() {
        let raw = b"Reply-To: team@example.com\r\nTo: TEAM@example.com, old@example.com\r\nCc: team@example.com, auth@example.com, reader@example.com, guest@example.com\r\n\r\n";
        let headers = Headers::parse(raw).unwrap();
        let parsed = parse(&headers, true).unwrap();
        let own = [
            "team@example.com",
            "sales@example.com",
            "old@example.com",
            "AUTH@example.com",
            "reader@example.com",
        ]
        .map(String::from);
        assert_eq!(
            parsed.recipients(false, &own).unwrap(),
            (vec!["team@example.com".into()], vec![])
        );
        let (to, cc) = parsed.recipients(true, &own).unwrap();
        assert!(to.is_empty());
        assert_eq!(cc, ["guest@example.com"]);
    }

    fn parse_reply_headers(raw: &[u8], all: bool, infer: bool) -> AppResult<Reply> {
        let headers = Headers::parse(raw)?;
        parse(&headers, all || infer)
    }

    #[test]
    fn reply_headers_preserve_selected_field() {
        let raw =
            b"From: me@example.org\r\nTo: Group: a@example.org;, undisclosed:;, b@example.org\r\n";
        let h = parse_reply_headers(raw, true, false).unwrap();
        assert_eq!(
            h.recipients(true, &["me@example.org".into()]).unwrap().0,
            ["a@example.org", "b@example.org"]
        );
        let raw = b"From: bad\r\nFrom: bad\r\nReply-To: =?UTF-8?Q?Doe=2C_A?= <a@example.org>\r\nTo: bad\r\nSubject: rE: ok\r\n\r\n";
        let h = parse_reply_headers(raw, false, false).unwrap();
        assert_eq!(h.primary[0].name.as_deref(), Some("Doe, A"));
        assert_eq!(h.subject, "rE: ok");
        assert!(parse_reply_headers(raw, true, false).is_err());
        assert!(parse_reply_headers(raw, false, true).is_err());

        let raw = b"From: \"Doe, A\" <a@example.org>\r\nTo: A@example.org, b@example.org\r\nCc: B@example.org,\r\n a+tag@example.org\r\nSubject: =?UTF-8?Q?Caf=C3=A9?=\r\n\r\n";
        let h = parse_reply_headers(raw, true, false).unwrap();
        assert_eq!(h.subject, "Re: Café");
        let (to, cc) = h.recipients(true, &[]).unwrap();
        assert_eq!(to, ["\"Doe, A\" <a@example.org>", "b@example.org"]);
        assert_eq!(cc, ["a+tag@example.org"]);
    }

    #[test]
    fn reply_headers_cc_only() {
        let h = parse_reply_headers(b"From: me@example.org\r\nCc: G: p@example.org, P@example.org;\r\nBcc: x@example.org\r\n\r\n", true, false).unwrap();
        assert_eq!(
            h.recipients(true, &["ME@example.org".into()]).unwrap(),
            (vec![], vec!["p@example.org".to_owned()])
        );
        assert_eq!(h.subject, "Re:");
        assert_eq!(
            h.recipients(false, &["me@example.org".into()]).unwrap().0,
            ["me@example.org"]
        );
        let h = parse_reply_headers(
            b"From: me@example.org\r\nTo: undisclosed-recipients:;\r\n\r\n",
            true,
            false,
        )
        .unwrap();
        assert!(h.recipients(true, &["me@example.org".into()]).is_err());
    }

    #[test]
    fn reply_headers_recover_nested_reference_but_not_parent() {
        let h = parse_reply_headers(
            b"From: a@example.org\r\nMessage-ID: <broken <parent@x>\r\nReferences: <a@x> <broken <ok@x> <b@x>\r\n\r\n",
            false,
            false,
        )
        .unwrap();
        assert_eq!(h.references, ["<a@x>", "<ok@x>", "<b@x>"]);
        assert_eq!(h.parent, None);
    }

    #[test]
    fn reply_headers_ancestry() {
        let h = parse_reply_headers(
            b"From: a@example.org\r\nIn-Reply-To: <a@x.org>\r\nMessage-ID: <b@x.org>\r\n\r\n",
            false,
            false,
        )
        .unwrap();
        assert_eq!(h.references, ["<a@x.org>", "<b@x.org>"]);
        assert_eq!(h.parent.as_deref(), Some("<b@x.org>"));
        let h = parse_reply_headers(b"From: a@example.org\r\nMessage-ID: <b@x.org>\r\nmessage-id: <b@x.org>\r\nReferences: <a@x.org> <a@x.org>\r\n\r\n", false, false).unwrap();
        assert_eq!(h.parent, None);
        assert_eq!(h.references, ["<a@x.org>"]);
        let h = parse_reply_headers(b"From: a@example.org\r\nMessage-ID: <b@x.org>\r\nReferences: <b@x.org> <invalid> <a@x.org>\r\n <c@x.org>\r\nIn-Reply-To: <other@x.org>\r\n\r\n", false, false).unwrap();
        assert_eq!(h.references, ["<a@x.org>", "<c@x.org>", "<b@x.org>"]);
        let h = parse_reply_headers(b"From: me@example.org\r\nMessage-ID: (comment) <b@[127.0.0.1]>\r\nReferences: <a@x><c@x> (ignored <d@x>)\r\n", false, false).unwrap();
        assert_eq!(h.references, ["<a@x>", "<c@x>", "<b@[127.0.0.1]>"]);
        for id in [
            "",
            "<>",
            "b@x.org",
            "<b@>",
            "<@x>",
            "<b@@x>",
            "\u{0c}<a@x>",
            "<b..c@x>",
            "<a@x> <b@x>",
            "<a@x> garbage",
            "<a@x y>",
            "=?UTF-8?Q?=3Ca@x=3E?=",
        ] {
            let raw = format!(
                "From: a@example.org\r\nMessage-ID: {id}\r\nIn-Reply-To: <a@x> <b@x>\r\n\r\n"
            );
            let h = parse_reply_headers(raw.as_bytes(), false, false).unwrap();
            assert_eq!(h.parent, None, "{id}");
            assert!(h.references.is_empty(), "{id}");
        }
    }

    #[test]
    fn reply_headers_reject_members_absorbed_into_display_names() {
        for name in ["\"Wrong\"", "=?UTF-8?Q?Wrong?="] {
            let list = format!("{name} wrong@example.org, <ok@example.org>");
            for field in ["Reply-To", "To", "Cc"] {
                let raw = format!("From: me@example.org\r\n{field}: {list}\r\n\r\n");
                assert_eq!(
                    parse_reply_headers(raw.as_bytes(), false, false).is_err(),
                    field == "Reply-To",
                    "ordinary reply with {field} and {name}",
                );
                assert!(
                    parse_reply_headers(raw.as_bytes(), true, false).is_err(),
                    "reply-all with {field} and {name}"
                );
                assert!(
                    parse_reply_headers(raw.as_bytes(), false, true).is_err(),
                    "inference with {field} and {name}"
                );
            }
        }
    }

    #[test]
    fn reply_headers_reject_partial() {
        for field in [
            "Reply-To: p@example.org\r\nreply-to: q@example.org",
            "Reply-To:",
            "Reply-To: \"bad <a@example.org>",
            "Reply-To: p@example.org, broken",
            "Reply-To: p@example.org,",
            "Reply-To: p@example.org,, q@example.org",
            "Reply-To: p@example.org; q@example.org",
            "Reply-To: <p@example.org> junk",
            "Reply-To: p@example.org (unfinished",
            "Reply-To: empty:;",
            "Reply-To: <p@example.org> <q@example.org>",
            "Reply-To: p@example.org <q@example.org>",
            "Reply-To: Group: p@example.org; q@example.org",
            "Reply-To: Group: p@example.org,;",
            "Reply-To: p@example.org, (comment)",
            "Reply-To: \"missing address\", q <q@example.org>",
            "Reply-To: =?UTF-8?Q?bad=09?= <p@example.org>",
            "Subject: \u{0c}bad",
            "Reply-To : p@example.org",
            "Reply-To: bad\u{0} <p@example.org>",
            "Reply-To: G: a@example.org",
            "Reply-To: =?UTF-8?Q?Doe=0D=0A?= <a@example.org>",
            "To: a@example.org\r\ntO: b@example.org",
            "Cc: a@example.org, bad",
            "Cc: a@example.org\r\nCc: b@example.org",
            "From: a@example.org",
            "Subject: =?UTF-8?Q?ok=0Abad?=",
        ] {
            let raw = format!("From: me@example.org\r\n{field}\r\n\r\n");
            assert!(
                parse_reply_headers(raw.as_bytes(), true, false).is_err(),
                "{field}"
            );
        }
    }
}
