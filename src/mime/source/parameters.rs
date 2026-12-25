//! Parse parameters before resolving continuations. mailparse's default split
//! loses quoted semicolons, comments and duplicate keys.

use std::collections::BTreeMap;

use super::malformed;
use crate::errors::AppResult;

pub(super) fn token(value: &str) -> bool {
    !value.is_empty()
        && value
            .bytes()
            .all(|b| b.is_ascii_graphic() && !b"()<>@,;:\\\"/[]?=".contains(&b))
}

type Params = BTreeMap<String, String>;

pub(super) fn field(value: &str) -> AppResult<(String, Params)> {
    if value.chars().any(|c| c.is_control() && c != '\t') {
        return Err(malformed());
    }
    let mut kind = None;
    let mut params = Params::new();
    let mut item = String::new();
    let mut quoted = false;
    let mut comments = 0usize;
    let mut chars = value.chars();
    while let Some(ch) = chars.next() {
        match ch {
            '\\' if quoted || comments != 0 => {
                let escaped = chars.next().ok_or_else(malformed)?;
                if quoted {
                    item.push('\\');
                    item.push(escaped);
                }
            }
            '(' if !quoted => {
                if comments == 0 {
                    item.push(' ');
                }
                comments += 1;
            }
            ')' if comments != 0 => comments -= 1,
            _ if comments != 0 => {}
            ')' if !quoted => return Err(malformed()),
            '"' => {
                quoted = !quoted;
                item.push(ch);
            }
            ';' if !quoted => {
                add(item.trim(), &mut kind, &mut params)?;
                item.clear();
            }
            _ => item.push(ch),
        }
    }
    if quoted || comments != 0 {
        return Err(malformed());
    }
    add(item.trim(), &mut kind, &mut params)?;
    for name in ["name", "filename"] {
        resolve(name, &mut params)?;
        if params.get(name).is_some_and(|s| {
            s.trim().is_empty() || s.contains(char::is_control) || s.contains('\u{fffd}')
        }) {
            return Err(malformed());
        }
    }
    Ok((kind.ok_or_else(malformed)?, params))
}

fn add(item: &str, kind: &mut Option<String>, params: &mut Params) -> AppResult<()> {
    if kind.is_none() {
        *kind = Some(item.to_ascii_lowercase());
        return Ok(());
    }
    if item.is_empty() {
        return Ok(());
    }
    let (key, value) = item.split_once('=').ok_or_else(malformed)?;
    let key = key.trim().to_ascii_lowercase();
    if !token(&key)
        || (key.contains('*') && !key.starts_with("name*") && !key.starts_with("filename*"))
    {
        return Err(malformed());
    }
    let raw = value.trim();
    let value = if let Some(rest) = raw.strip_prefix('"') {
        let mut chars = rest.strip_suffix('"').ok_or_else(malformed)?.chars();
        let mut value = String::new();
        while let Some(ch) = chars.next() {
            value.push(match ch {
                '\\' => chars.next().ok_or_else(malformed)?,
                '"' => return Err(malformed()),
                _ => ch,
            });
        }
        value
    } else {
        if raw.is_empty() || raw.contains('"') {
            return Err(malformed());
        }
        raw.to_owned()
    };
    // Accept common RFC 2047 filenames only after comments, quotes and
    // parameter boundaries are settled. RFC 2231 sections decode separately.
    let value = if matches!(key.as_str(), "name" | "filename") && value.contains("=?") {
        // Preserve quoted whitespace that a bare header value would lose.
        let field = format!("X: \"{value}\"");
        let (header, _) = mailparse::parse_header(field.as_bytes()).map_err(|_| malformed())?;
        header
            .get_value()
            .strip_prefix('"')
            .and_then(|s| s.strip_suffix('"'))
            .ok_or_else(malformed)?
            .to_owned()
    } else {
        value
    };
    if params.insert(key, value).is_some() {
        return Err(malformed());
    }
    Ok(())
}

// Section numbers must start at zero, with no gaps, duplicates, or leading
// zeroes. Concatenate octets before converting a possibly split character.
fn resolve(name: &str, params: &mut Params) -> AppResult<()> {
    let prefix = format!("{name}*");
    let single = params.remove(&prefix);
    let mut sections = BTreeMap::new();
    for (key, value) in params.iter() {
        let Some(section) = key.strip_prefix(&prefix) else {
            continue;
        };
        let number = section.strip_suffix('*').unwrap_or(section);
        let index = number.parse::<usize>().map_err(|_| malformed())?;
        if number != index.to_string()
            || sections
                .insert(index, (section.ends_with('*'), value.as_str()))
                .is_some()
        {
            return Err(malformed());
        }
    }
    if let Some(value) = &single {
        if !sections.is_empty() {
            return Err(malformed());
        }
        sections.insert(0, (true, value));
    }
    if sections.is_empty() {
        return Ok(());
    }
    let mut charset = None;
    let mut bytes = Vec::new();
    for (expected, (index, (encoded, mut value))) in sections.into_iter().enumerate() {
        if index != expected {
            return Err(malformed());
        }
        if encoded {
            if index == 0 {
                let (label, rest) = value.split_once('\'').ok_or_else(malformed)?;
                let (_, data) = rest.split_once('\'').ok_or_else(malformed)?;
                charset = Some(if label.is_empty() { "us-ascii" } else { label });
                value = data;
            }
            // Only section zero can supply charset and language. Literal
            // apostrophes in an encoded section must be escaped as %27.
            if charset.is_none()
                || value.contains('\'')
                || value.match_indices('%').any(|(i, _)| {
                    !value
                        .as_bytes()
                        .get(i + 1..i + 3)
                        .is_some_and(|pair| pair.iter().all(u8::is_ascii_hexdigit))
                })
            {
                return Err(malformed());
            }
            bytes.extend_from_slice(&urlencoding::decode_binary(value.as_bytes()));
        } else {
            bytes.extend_from_slice(value.as_bytes());
        }
    }
    let decoded = convert(bytes, charset.unwrap_or("utf-8"))?;
    if params.get(name).is_some_and(|plain| *plain != decoded) {
        return Err(malformed());
    }
    params.retain(|key, _| !key.starts_with(&prefix));
    params.insert(name.to_owned(), decoded);
    Ok(())
}

fn convert(bytes: Vec<u8>, label: &str) -> AppResult<String> {
    if !token(label) || label.contains('\'') {
        return Err(malformed());
    }
    match label.to_ascii_lowercase().as_str() {
        "ascii" | "us-ascii" if !bytes.is_ascii() => Err(malformed()),
        "ascii" | "us-ascii" | "utf-8" | "utf8" => {
            String::from_utf8(bytes).map_err(|_| malformed())
        }
        _ => {
            // Hand the library one complete, safely escaped RFC 2231 value.
            // Unknown labels leave it unresolved. Lossy conversions are rejected
            // by the same replacement-character check as other filename forms.
            let field = format!("text/plain; name*={label}''{}", urlencoding::Encoded(bytes));
            mailparse::parse_content_type(&field)
                .params
                .remove("name")
                .ok_or_else(malformed)
        }
    }
}
