//! Select the forward body and files, then resolve CID links within the selected HTML scope.

use std::collections::BTreeSet;

use encoding_rs::Encoding;
use html5ever::{parse_document, tendril::TendrilSink};
use mailparse::ParsedMail;
use markup5ever_rcdom::{NodeData, RcDom};

use crate::errors::{AppError, AppResult};
use crate::mime::source::{Budget, Node, decode_body, inspect};
use crate::smtp::forward::DecodedFile;

#[derive(Debug, Default)]
pub(super) struct SourceParts<'a, 'b> {
    plain: Option<String>,
    html: Option<String>,
    files: Vec<FilePart<'a, 'b>>,
    related: bool,
    scope: Option<String>,
}

#[derive(Debug)]
struct FilePart<'a, 'b> {
    id: String,
    parent: String,
    media_type: String,
    filename: Option<String>,
    cid: Option<String>,
    disposition: Option<String>,
    part: &'a ParsedMail<'b>,
}

fn invalid(id: &str, reason: &str) -> AppError {
    AppError::invalid(format!("MIME part {id}: {reason}"))
}

fn text_value(bytes: &[u8], label: &str, id: &str) -> AppResult<String> {
    let charset = Encoding::for_label_no_replacement(label.as_bytes())
        .ok_or_else(|| invalid(id, "unknown text charset"))?;
    if (label.eq_ignore_ascii_case("us-ascii") || label.eq_ignore_ascii_case("ascii"))
        && !bytes.is_ascii()
    {
        return Err(invalid(id, "invalid ASCII text"));
    }
    charset
        .decode_without_bom_handling_and_without_replacement(bytes)
        .map(|text| text.into_owned())
        .ok_or_else(|| invalid(id, "invalid charset data"))
}

// A name on either header marks a file. Reject contradictory declarations
// rather than rendering an attachment as text or guessing its outgoing name.
fn validate_headers(node: &Node<'_, '_>, id: &str) -> AppResult<Option<String>> {
    for header in &node.part.headers {
        if ["Subject", "From", "Date"]
            .iter()
            .any(|key| header.get_key_raw().eq_ignore_ascii_case(key.as_bytes()))
            && header
                .get_value()
                .chars()
                .any(|ch| ch.is_control() && ch != '\t')
        {
            return Err(invalid(id, "unsafe header value"));
        }
    }
    let mut names = ["name", "filename"].into_iter().flat_map(|key| {
        node.part
            .ctype
            .params
            .get(key)
            .into_iter()
            .chain(node.disposition_params.get(key))
    });
    let first = names.next();
    if names.any(|other| Some(other) != first) {
        return Err(invalid(id, "conflicting filename"));
    }
    Ok(first.cloned())
}

// inspect yields the same depth-first order as the MIME children. Borrow
// each selected part until all scopes have been resolved and files counted.
pub(super) fn classify<'a, 'b>(root: &'a ParsedMail<'b>) -> AppResult<SourceParts<'a, 'b>> {
    visit(&mut inspect(root)?.into_iter(), "1", "")
}

fn visit<'a, 'b: 'a>(
    nodes: &mut impl Iterator<Item = Node<'a, 'b>>,
    id: &str,
    parent: &str,
) -> AppResult<SourceParts<'a, 'b>> {
    let node = nodes
        .next()
        .ok_or_else(|| invalid(id, "missing MIME part"))?;
    let filename = validate_headers(&node, id)?;
    let part = node.part;
    let media_type = part.ctype.mimetype.as_str();
    let disposition = node.disposition;
    if !matches!(disposition.as_deref(), None | Some("attachment" | "inline")) {
        return Err(invalid(id, "unsupported disposition"));
    }
    if media_type.starts_with("multipart/") {
        if node.attachment || node.related_resource || filename.is_some() {
            return Err(invalid(id, "unsupported multipart attachment or resource"));
        }
        return container(nodes, part, node.related_root, id);
    }
    if matches!(
        media_type,
        "application/pkcs7-mime" | "application/x-pkcs7-mime" | "application/pgp-encrypted"
    ) {
        return Err(invalid(id, "encrypted or signed content is unsupported"));
    }
    let cid = node.cid;
    let mut result = SourceParts::default();
    if node.related_resource
        || node.attachment
        || filename.is_some()
        || media_type == "message/rfc822"
        || (media_type.starts_with("image/") && cid.is_some())
    {
        result.files.push(FilePart {
            id: id.into(),
            parent: parent.into(),
            media_type: media_type.into(),
            filename,
            cid,
            disposition,
            part,
        });
    } else if matches!(media_type, "text/plain" | "text/html") {
        let bytes = decode_body(part)?;
        let label = part
            .ctype
            .params
            .get("charset")
            .map_or("utf-8", String::as_str);
        let text = text_value(&bytes, label, id)?;
        if !text.trim().is_empty() {
            if media_type == "text/plain" {
                result.plain = Some(text);
            } else {
                result.html = Some(text);
            }
        }
    } else {
        return Err(invalid(id, "unsupported body or unmarked file"));
    }
    Ok(result)
}

fn container<'a, 'b: 'a>(
    nodes: &mut impl Iterator<Item = Node<'a, 'b>>,
    part: &ParsedMail<'_>,
    root: Option<usize>,
    id: &str,
) -> AppResult<SourceParts<'a, 'b>> {
    let kind = part.ctype.mimetype.as_str();
    if !matches!(
        kind,
        "multipart/related" | "multipart/mixed" | "multipart/alternative"
    ) {
        return Err(invalid(id, "unsupported MIME container"));
    }
    let mut result = SourceParts::default();
    for (i, child) in part.subparts.iter().enumerate() {
        let path = format!("{id}.{}", i + 1);
        let mut item = visit(nodes, &path, id)?;
        let has_body = item.plain.is_some() || item.html.is_some();
        if kind == "multipart/alternative" {
            // Only a selected HTML rendition may own related files.
            if (!item.files.is_empty() && (!item.related || item.html.is_none()))
                || (item.html.is_some() && !result.files.is_empty())
            {
                return Err(invalid(&path, "ambiguous files in alternatives"));
            }
            if item.plain.is_some() {
                result.plain = item.plain.take();
            }
        } else if has_body {
            if result.plain.is_some() || result.html.is_some() {
                return Err(invalid(&path, "multiple independent bodies"));
            }
            result.plain = item.plain.take();
        } else if root == Some(i) {
            return Err(invalid(&path, "missing related body"));
        }
        if item.html.is_some() {
            result.html = item.html;
            result.scope = item.scope;
            result.related = item.related;
            if root.is_some() {
                if result.scope.is_some() {
                    return Err(invalid(&path, "ambiguous related scope"));
                }
                result.scope = Some(id.into());
                result.related = true;
            } else if kind == "multipart/mixed"
                && result.scope.is_none()
                && matches!(
                    child.ctype.mimetype.as_str(),
                    "text/html" | "multipart/alternative"
                )
            {
                result.scope = Some(id.into());
            }
        }
        result.files.append(&mut item.files);
    }
    if root.is_some()
        && result.html.is_none()
        && result
            .files
            .iter()
            .any(|file| file.disposition.as_deref() != Some("attachment"))
    {
        return Err(invalid(id, "related resources without HTML"));
    }
    Ok(result)
}

fn decode_files(parts: Vec<FilePart<'_, '_>>) -> AppResult<Vec<DecodedFile>> {
    Budget::new(parts.len(), 0)?;
    let mut budget = Budget::new(0, 0)?;
    let mut decoded = Vec::with_capacity(parts.len());
    for file in parts {
        let bytes = budget.decode(file.part)?;
        decoded.push(DecodedFile {
            filename: file
                .filename
                .unwrap_or_else(|| format!("part-{}.bin", file.id)),
            id: file.id,
            media_type: file.media_type,
            cid: file.cid,
            bytes,
        });
    }
    Ok(decoded)
}

pub(super) struct ResolvedParts {
    pub(super) plain: Option<String>,
    pub(super) html: Option<String>,
    pub(super) inline: Vec<DecodedFile>,
    pub(super) ordinary: Vec<DecodedFile>,
}

pub(super) fn document(html: &str) -> RcDom {
    parse_document(RcDom::default(), Default::default()).one(html)
}

// Match Content-ID case-sensitively. Percent escapes belong to the URI only.
fn content_id(value: &str) -> AppResult<&str> {
    let id = value
        .strip_prefix('<')
        .and_then(|s| s.strip_suffix('>'))
        .unwrap_or(value);
    if id.is_empty()
        || !id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b".@_+-=%".contains(&b))
    {
        return Err(AppError::invalid("unsafe or empty image Content-ID"));
    }
    Ok(id)
}

fn decode_ref(value: &str) -> AppResult<String> {
    let invalid = || AppError::invalid("invalid CID URL encoding");
    // urlencoding otherwise leaves a broken escape intact.
    let bytes = value.as_bytes();
    for (i, _) in value.match_indices('%') {
        if !bytes
            .get(i + 1..i + 3)
            .is_some_and(|pair| pair.iter().all(u8::is_ascii_hexdigit))
        {
            return Err(invalid());
        }
    }
    let decoded = urlencoding::decode(value).map_err(|_| invalid())?;
    Ok(content_id(&decoded)?.to_owned())
}

fn contains_cid(value: &str) -> bool {
    let bytes = value.as_bytes();
    bytes.windows(4).enumerate().any(|(i, s)| {
        s.eq_ignore_ascii_case(b"cid:") && (i == 0 || !bytes[i - 1].is_ascii_alphanumeric())
    })
}

/// Preserve repeated references for comparison after sanitization. Walk iteratively
/// because the MIME nesting limit says nothing about the depth of an HTML tree.
pub(super) fn image_refs(html: &str) -> AppResult<Vec<String>> {
    let dom = document(html);
    let mut pending = vec![dom.document.clone()];
    let mut refs = Vec::new();
    let unsupported = || AppError::invalid("only HTML img src supports CID references");
    while let Some(node) = pending.pop() {
        pending.extend(node.children.borrow().iter().rev().cloned());
        let NodeData::Element {
            name,
            attrs,
            template_contents,
            ..
        } = &node.data
        else {
            continue;
        };
        if let Some(template) = template_contents.borrow().as_ref() {
            pending.push(template.clone());
        }
        if name.local == html5ever::local_name!("style") && node.children.borrow().iter().any(|child| {
            matches!(&child.data, NodeData::Text { contents } if contains_cid(&contents.borrow()))
        }) {
            return Err(unsupported());
        }
        for attr in attrs.borrow().iter() {
            // Descriptions can mention CID syntax without referencing a resource.
            if matches!(attr.name.local.as_ref(), "alt" | "title") {
                continue;
            }
            let value = attr.value.trim_ascii();
            // URL parsers can discard tabs and newlines anywhere in the scheme.
            let separators = ['\t', '\r', '\n'];
            if value.contains(separators) && contains_cid(&value.replace(separators, "")) {
                return Err(AppError::invalid("invalid whitespace in CID reference"));
            }
            if name.local == html5ever::local_name!("img")
                && name.ns == html5ever::ns!(html)
                && attr.name.local == html5ever::local_name!("src")
            {
                if value
                    .get(..4)
                    .is_some_and(|prefix| prefix.eq_ignore_ascii_case("cid:"))
                {
                    refs.push(decode_ref(&value[4..])?);
                }
            } else if contains_cid(value) {
                return Err(unsupported());
            }
        }
    }
    Ok(refs)
}

pub(super) fn resolve(mut source: SourceParts<'_, '_>) -> AppResult<ResolvedParts> {
    let refs: BTreeSet<_> = image_refs(source.html.as_deref().unwrap_or_default())?
        .into_iter()
        .collect();
    let mut matched = BTreeSet::new();

    // Clear every CID except a positively identified resource. An ordinary
    // attachment must never become an alternative target for a rendered image.
    for file in &mut source.files {
        let raw_id = file.cid.take();
        if source.scope.as_deref() != Some(&file.parent) {
            continue;
        }
        let id = raw_id.as_deref().map(content_id).transpose()?;
        let attachment = file.disposition.as_deref() == Some("attachment");
        if let Some(id) = id.filter(|id| refs.contains(*id)) {
            if attachment
                || !matches!(
                    file.media_type.as_str(),
                    "image/png" | "image/jpeg" | "image/gif" | "image/webp"
                )
                || !matched.insert(id.to_owned())
            {
                return Err(AppError::invalid(format!(
                    "MIME part {}: ineligible or duplicate inline image",
                    file.id
                )));
            }
            file.cid = Some(id.to_owned());
        } else if source.related && !attachment {
            return Err(AppError::invalid(format!(
                "MIME part {}: unreferenced related resource",
                file.id
            )));
        }
    }
    if matched.len() != refs.len() {
        return Err(AppError::invalid(
            "missing image in the HTML body's MIME scope",
        ));
    }

    // Decode the entire source once to enforce a combined file and byte budget.
    let (inline, ordinary) = decode_files(source.files)?
        .into_iter()
        .partition(|file| file.cid.is_some());
    Ok(ResolvedParts {
        plain: source.plain,
        html: source.html,
        inline,
        ordinary,
    })
}

#[cfg(test)]
mod tests {
    use super::classify;
    use super::{ResolvedParts, image_refs, resolve};
    use crate::errors::{AppError, AppResult};
    use crate::mime::source::parse_source;

    const HTML: &str = "Content-Type: text/html\r\n\r\n<img src='cid:logo'>";
    const PNG: &str = "Content-Type: image/png\r\nContent-ID: <logo>\r\n\r\nlocal";
    const ATTACHED: &str = "Content-Type: message/rfc822\r\n\r\nContent-Type: image/png\r\nContent-ID: <logo>\r\n\r\nother";

    fn group(kind: &str, boundary: &str, children: &[&str]) -> String {
        let mut raw = format!("Content-Type: multipart/{kind}; boundary={boundary}\r\n\r\n");
        for child in children {
            raw.push_str(&format!("--{boundary}\r\n{child}\r\n"));
        }
        raw.push_str(&format!("--{boundary}--\r\n"));
        raw
    }

    fn mixed(children: &[&str]) -> AppResult<ResolvedParts> {
        let raw = group("mixed", "outer", children);
        resolve(classify(&parse_source(raw.as_bytes())?)?)
    }

    #[test]
    fn forward_cid_local_order() {
        let html = format!("{HTML}<img src='CID:%3Clogo%3E'><img src='cid:first'>");
        let alt = group(
            "alternative",
            "alt",
            &["Content-Type: text/plain\r\n\r\ntext", &html],
        );
        let first = "Content-Type: image/png; name=first.png\r\nContent-ID: first\r\n\r\none";
        let pdf = "Content-Type: application/pdf; name=A.pdf\r\nContent-ID: <pdf>\r\nContent-Disposition: attachment\r\n\r\npdf";
        let second_pdf = pdf.replace("A.pdf", "B.pdf").replace("<pdf>", "<second>");
        let local_png = b"local";
        for body in [&html, &alt] {
            for logo in [
                PNG.to_owned(),
                PNG.replace("Content-ID", "Content-Disposition: inline\r\nContent-ID"),
            ] {
                let resolved = mixed(&[body, pdf, first, &second_pdf, &logo, ATTACHED]).unwrap();
                assert_eq!(resolved.plain.as_deref(), (body == &alt).then_some("text"));
                assert_eq!(
                    resolved.html.as_deref(),
                    html.split_once("\r\n\r\n").map(|(_, text)| text)
                );
                assert_eq!(
                    resolved
                        .inline
                        .iter()
                        .map(|f| f.cid.as_deref())
                        .collect::<Vec<_>>(),
                    [Some("first"), Some("logo")]
                );
                assert_eq!(resolved.ordinary.len(), 3);
                assert_eq!(resolved.ordinary[0].filename, "A.pdf");
                assert_eq!(resolved.ordinary[1].filename, "B.pdf");
                assert_eq!(resolved.ordinary[2].media_type, "message/rfc822");
                assert!(resolved.ordinary.iter().all(|f| f.cid.is_none()));
                assert_eq!(resolved.inline[1].bytes, local_png);
            }
        }
        let related_png = b"related";
        let root = format!("Content-ID: <root>\r\n{HTML}");
        let related = group(
            "related; start=\"<root>\"",
            "rel",
            &[&PNG.replace("local", "related"), &root, pdf],
        );
        let non_first_root = mixed(&[&related]).unwrap();
        assert_eq!(non_first_root.inline[0].bytes, related_png);
        assert_eq!(non_first_root.ordinary[0].filename, "A.pdf");
    }

    #[test]
    fn forward_cid_scope_failures() {
        let missing = mixed(&[HTML]);
        let duplicate = mixed(&[HTML, PNG, &PNG.replace("<logo>", "logo")]);
        let attachment_only = mixed(&[HTML, &format!("Content-Disposition: attachment\r\n{PNG}")]);
        let svg = mixed(&[HTML, &PNG.replace("image/png", "image/svg+xml")]);
        let nested_only = mixed(&[HTML, ATTACHED]);
        let other_branch = mixed(&[HTML, &group("mixed", "other", &[PNG])]);
        let outside_related = mixed(&[&group("related", "rel", &[HTML]), PNG]);
        let orphan = mixed(&[&group(
            "related",
            "rel",
            &[HTML, PNG, &PNG.replace("logo", "extra")],
        )]);
        for result in [
            missing,
            duplicate,
            attachment_only,
            svg,
            nested_only,
            other_branch,
            outside_related,
            orphan,
        ] {
            assert!(matches!(result, Err(AppError::InvalidInput(_))));
        }
    }

    #[test]
    fn forward_cid_reference_syntax() {
        let html = "<IMG SRC='CID:%3CA%2BB%40example.invalid%3E'><img src='cid:two'><img src='cid:tw&#111;'><img src='https://example.invalid/'>";
        assert_eq!(
            image_refs(html).unwrap(),
            ["A+B@example.invalid", "two", "two"]
        );
        for invalid in [
            "", "<x", "x>", "<<x>>", "a b", "%0D%0A", "%FF", "%", "%2", "%GG", "%22", "%00",
        ] {
            assert!(
                matches!(
                    image_refs(&format!("<img src='cid:{invalid}'>")),
                    Err(AppError::InvalidInput(_))
                ),
                "{invalid}"
            );
        }
        let description = "<img src='cid:logo' alt='see cid:label' title='ci&#9;d:example'><p title='cid:text'>Text</p>";
        assert_eq!(image_refs(description).unwrap(), ["logo"]);
        for unsupported in [
            "<img srcset='https://example.invalid/ 1x, cid:x 2x'>",
            "<a href='CID:logo'>file</a>",
            "<div style='background:url(cid:logo)'>",
            "<style>p { background: url(CID:logo) }</style>",
            "<video poster='cid:logo'>",
            "<img src='ci&#9;d:logo'>",
            "<a href='c&#10;id:x'>link</a>",
        ] {
            assert!(
                matches!(image_refs(unsupported), Err(AppError::InvalidInput(_))),
                "{unsupported}"
            );
        }
    }

    #[test]
    fn forward_cid_decodes_uri_once() {
        let html = HTML.replace("logo", "Logo%2520");
        let image = PNG.replace("logo", "Logo%20");
        let resolved = mixed(&[&html, &image]).unwrap();
        assert_eq!(resolved.inline[0].cid.as_deref(), Some("Logo%20"));
        assert!(mixed(&[&html, &image.to_ascii_lowercase()]).is_err());
    }

    #[test]
    fn forward_cid_supported_formats_and_scoped_names() {
        for image in ["png", "jpeg", "gif", "webp"] {
            let named = PNG.replace("image/png", &format!("image/{image}; name=same.bin"));
            let related = group("related", "rel", &[HTML, &named]);
            let other = format!("Content-Disposition: attachment\r\n{named}");
            let resolved = mixed(&[&related, &other]).unwrap();
            assert_eq!(resolved.inline[0].filename, "same.bin");
            assert_eq!(resolved.ordinary[0].filename, "same.bin");
            assert!(resolved.ordinary[0].cid.is_none());
        }
    }
}

#[cfg(test)]
mod source_tests {
    use super::{classify, decode_files};
    use crate::errors::{AppError, AppResult};
    use crate::mime::source::parse_source;
    use crate::smtp::forward::DecodedFile;

    fn parts(raw: &str) -> AppResult<Option<String>> {
        Ok(classify(&parse_source(raw.as_bytes())?)?.plain)
    }

    fn files(raw: &str) -> AppResult<Vec<DecodedFile>> {
        decode_files(classify(&parse_source(raw.as_bytes())?)?.files)
    }

    fn group(kind: &str, boundary: &str, children: &[&str]) -> String {
        let mut raw = format!("Content-Type: multipart/{kind}; boundary={boundary}\r\n\r\n");
        for child in children {
            raw.push_str(&format!("--{boundary}\r\n{child}\r\n"));
        }
        format!("{raw}--{boundary}--")
    }

    const FILE: &str =
        "Content-Type: application/octet-stream\r\nContent-Disposition: attachment\r\n\r\nx";
    const TEXT: &str = "Content-Type: text/plain\r\n\r\nvisible";

    #[test]
    fn forward_source_rejects_invalid_parameter_names() {
        for header in [
            "Content-Type: text/plain; name *=utf-8''private.txt",
            "Content-Disposition: inline; filename *=utf-8''private.txt",
            "Content-Type: text/plain; name\t*0=private.txt",
            "Content-Disposition: inline; file(name)*=utf-8''private.txt",
            "Content-Type: text/plain; =private.txt",
            "Content-Type: text/*; name=invalid",
        ] {
            let raw = format!("{header}\r\n\r\nprivate");
            assert!(
                matches!(parts(&raw), Err(AppError::InvalidInput(_))),
                "{header}"
            );
        }
        let raw = "Content-Type: text/plain; name* \t= utf-8''report.txt\r\n\r\nprivate";
        let root = parse_source(raw.as_bytes()).unwrap();
        let source = classify(&root).unwrap();
        assert!(source.plain.is_none());
        assert_eq!(source.files[0].filename.as_deref(), Some("report.txt"));
    }

    #[test]
    fn forward_source_rejects_incomplete_filenames_before_quoting() {
        for header in [
            "Content-Type: text/plain; name*=''caf%C3%A9.txt",
            "Content-Disposition: attachment; filename*0*=''caf; filename*1*=%E9.txt",
            "Content-Type: text/plain; name*=unknown''private.txt",
            "Content-Type: text/plain; name*1=private.txt",
            "Content-Type: text/plain; name*0=private; name*2=.txt",
            "Content-Type: text/plain; name=one; name*=utf-8''two",
            "Content-Type: text/plain; name*0=one; name*0*=utf-8''two",
            "Content-Type: text/plain; name*=utf-8''bad%G0",
            "Content-Type: text/plain; name*=utf-8''bad%FF",
            "Content-Type: text/plain; name*=utf-8''bad%0Dname",
            "Content-Disposition: inline; filename*=unknown''private.txt",
            "Content-Disposition: inline; filename*0=one; filename*2=.txt",
            "Content-Disposition: inline; filename=one; filename*=utf-8''two",
            "Content-Type: text/plain; name*=utf-8''one\r\nContent-Disposition: attachment; filename=two",
        ] {
            let raw = format!("{header}\r\n\r\nprivate");
            assert!(
                matches!(parts(&raw), Err(AppError::InvalidInput(_))),
                "{header}"
            );
        }
    }

    #[test]
    fn forward_source_preserves_extended_and_quoted_filenames() {
        for (header, expected) in [
            (
                "Content-Disposition: attachment; filename*=''report%20A.txt",
                "report A.txt",
            ),
            (
                "Content-Type: text/plain; name*0*='en'report; name*1*=%20A.txt",
                "report A.txt",
            ),
            (
                "Content-Type: text/plain; name*=utf-8'en'caf%C3%A9.txt",
                "café.txt",
            ),
            (
                "Content-Type: text/plain; name*1*= %A9; name*0*=utf-8''caf%C3; name*2=.txt",
                "café.txt",
            ),
            (
                "Content-Disposition: inline; filename*0=report; filename*1=.txt",
                "report.txt",
            ),
            (
                "Content-Disposition: attachment; filename*0*=iso-8859-1''caf%E9;\r\n filename*1*=.txt",
                "café.txt",
            ),
            (
                "Content-Disposition: attachment; filename=\"note; v2.txt\"",
                "note; v2.txt",
            ),
            (
                "Content-Type: text/plain; name=\"note; v2.txt\"",
                "note; v2.txt",
            ),
        ] {
            let file = format!("{header}\r\n\r\nprivate");
            let raw = group("mixed", "x", &[&file, TEXT]);
            let root = parse_source(raw.as_bytes()).unwrap();
            let source = classify(&root).unwrap();
            assert_eq!(source.plain.as_deref(), Some("visible"));
            let decoded = decode_files(source.files).unwrap();
            assert_eq!(decoded.len(), 1);
            assert_eq!(decoded[0].filename, expected);
            assert_eq!(decoded[0].bytes, b"private");
        }
    }

    #[test]
    fn forward_source_text_file_first() {
        let original_eml = b"Subject: Attached\r\nContent-Type: text/plain\r\n\r\nsecret\r\n";
        let eml = format!(
            "Content-Type: message/rfc822\r\n\r\n{}",
            std::str::from_utf8(original_eml).unwrap()
        );
        let named = "Content-Type: text/plain; name=info.txt\r\n\r\nprivate file";
        let raw = group("mixed", "x", &[named, &eml, TEXT, named]);
        let root = parse_source(raw.as_bytes()).unwrap();
        let parsed = classify(&root).unwrap();
        assert_eq!(parsed.plain.as_deref(), Some("visible"));
        let decoded = decode_files(parsed.files).unwrap();
        assert_eq!(decoded.len(), 3);
        assert_eq!(decoded[0].bytes, b"private file");
        assert_eq!(decoded[1].media_type, "message/rfc822");
        assert_eq!(decoded[1].bytes, original_eml);
        assert_eq!(decoded[0].filename, "info.txt");
        assert_eq!(decoded[2].filename, "info.txt");
        let unnamed = files(&group("mixed", "x", &[TEXT, FILE])).unwrap();
        assert_eq!(unnamed[0].filename, "part-1.2.bin");
        assert!(parts(FILE).unwrap().is_none());
        for kind in ["signed", "encrypted", "digest", "mixed"] {
            assert!(parts(&group(kind, "x", &[TEXT, TEXT])).is_err());
        }
    }

    #[test]
    fn forward_source_strict_decoding() {
        let encoded = |encoding: &str, data: &str| {
            files(&format!(
                "Content-Disposition: attachment\r\nContent-Transfer-Encoding: {encoding}\r\n\r\n{data}"
            ))
        };
        assert_eq!(encoded("base64", "YQ\r\nA=").unwrap()[0].bytes, b"a\0");
        assert_eq!(
            encoded("quoted-printable", "A=00=\r\nB\r\n=3D").unwrap()[0].bytes,
            b"A\0B\r\n="
        );
        let padded = format!("{}YQ==", "AAAA".repeat(1023));
        assert_eq!(encoded("base64", &padded).unwrap()[0].bytes.len(), 3070);
        assert!(encoded("base64", &format!("{padded}AAAA")).is_err());
        assert_eq!(
            encoded("quoted-printable", "a \t=\r\nb").unwrap()[0].bytes,
            b"a \tb"
        );
        for data in ["YQ=", "YR==", "YQ==AAAA", "a?bc", "YQ=Q"] {
            assert!(encoded("base64", data).is_err());
        }
        for data in ["x=", "z=C", "=xx", "x=\r\n", "x= \r\nmore"] {
            assert!(encoded("quoted-printable", data).is_err());
        }
        assert!(encoded("unknown", "x").is_err());
        assert!(parts("Content-Type: text/plain; charset=unknown\r\n\r\nx").is_err());
        assert!(parts("Content-Type: text/plain; charset=us-ascii\r\n\r\né").is_err());
        assert!(parts("Content-Type: text/plain; charset=utf-8\r\nContent-Transfer-Encoding: base64\r\n\r\n/w==").is_err());
        assert_eq!(parts("Content-Type: text/plain; charset=iso-8859-1\r\nContent-Transfer-Encoding: quoted-printable\r\n\r\ncaf=E9").unwrap().as_deref(), Some("café"));
    }

    #[test]
    fn forward_source_boundaries_and_declarations() {
        for header in [
            "Content-Type: invalid type",
            "Content-Type: text/plain\r\nContent-Type: text/html",
            "Content-Type: text/plain; charset=utf-8; CHARSET=utf-8",
            "Content-Disposition: inline\r\nContent-Disposition: attachment",
            "Content-ID: <x>\r\nContent-ID: <y>",
            "Content-Disposition: attachment; filename=\"a\x01b\"",
            "Content-Transfer-Encoding: binary\r\nContent-Transfer-Encoding: base64",
            "Subject: =?UTF-8?Q?a=0Db?=",
            "From: =?UTF-8?Q?a=0Ab?=",
            "Date: =?UTF-8?Q?a=00b?=",
            "Content-Type: text/plain; name=x\r\nContent-Disposition: inline; filename=y",
        ] {
            let error = parts(&format!("{header}\r\n\r\nsensitive")).unwrap_err();
            assert!(matches!(error, AppError::InvalidInput(_)));
            assert!(!error.to_string().contains("sensitive"));
        }
        let raw = group("mixed", "x", &[TEXT]);
        assert!(parts(raw.trim_end_matches("--x--")).is_err());
        assert!(parts(&raw.replace("--x--", "--x--junk")).is_err());
        assert!(parts("Subject: broken\r\nbody without a separator").is_err());
        let repeated = "To: invalid\r\nTo: also invalid\r\nReply-To: bad\r\n\r\nvisible";
        let parsed = parse_source(repeated.as_bytes()).unwrap();
        assert_eq!(parsed.headers.len(), 3);
        assert_eq!(classify(&parsed).unwrap().plain.as_deref(), Some("visible"));
    }

    #[test]
    fn forward_source_alternatives_and_scopes() {
        let image = "Content-Type: image/png\r\nContent-ID: <image>\r\nContent-Disposition: inline\r\n\r\npng";
        let html = "Content-Type: text/html\r\nContent-ID: <page>\r\n\r\n<img src=\"cid:image\">";
        let related = group("related; start=\"<page>\"", "r", &[image, html]);
        let alt = group("alternative", "a", &["\r\nold", TEXT, "\r\n", &related]);
        let raw = group("mixed", "m", &[FILE, &alt]);
        let root = parse_source(raw.as_bytes()).unwrap();
        let source = classify(&root).unwrap();
        assert_eq!(source.plain.as_deref(), Some("visible"));
        assert_eq!(source.html.as_deref(), Some("<img src=\"cid:image\">"));
        assert!(source.related);
        assert_eq!(source.scope.as_deref(), Some("1.2.4"));
        assert_eq!(source.files[1].parent, "1.2.4");
        assert_eq!(source.files[1].cid.as_deref(), Some("<image>"));
        assert_eq!(source.files[1].disposition.as_deref(), Some("inline"));
        let decoded = decode_files(source.files).unwrap();
        assert_eq!(decoded[1].id, "1.2.4.1");
        assert_eq!(decoded[1].cid.as_deref(), Some("<image>"));
        let direct = group("alternative", "a", &[TEXT, html]);
        let raw = group("mixed", "m", &[&direct, image]);
        let root = parse_source(raw.as_bytes()).unwrap();
        let source = classify(&root).unwrap();
        assert_eq!(source.scope.as_deref(), Some("1"));
        assert!(!source.related);
        assert!(parts(&group("alternative", "a", &[&related, html])).is_err());
        assert!(parts(&group("alternative", "a", &[FILE, html])).is_err());
        assert!(parts(&related.replace("start=\"<page>\"", "start=\"<page\"")).is_err());
        assert!(parts(&related.replace("start=\"<page>\"", "start=\"<missing>\"")).is_err());
    }

    #[test]
    fn forward_wire_nested() {
        use crate::smtp::forward::{ForwardBody, prepare};
        use mailparse::{DispositionType, MailHeaderMap, parse_mail};
        const SENDER: &str = "Shop <shop@example.invalid>";
        const READER: &str = "Reader <reader@example.invalid>";
        let source = parse_source(concat!(
            "Bcc: secret@example.invalid\r\nIn-Reply-To: <old@example.invalid>\r\n",
            "References: <thread@example.invalid>\r\nMessage-ID: <original@example.invalid>\r\n",
            "Content-Type: multipart/mixed; boundary=src\r\n\r\n",
            "--src\r\nContent-Type: application/pdf\r\nContent-Disposition: attachment; filename=a.pdf\r\n\r\nPDF\r\n",
            "--src\r\nContent-Type: text/html\r\n\r\n<img src=\"cid:logo\"><img src=\"cid:logo\">\r\n",
            "--src\r\nContent-Type: image/png\r\nContent-ID: <logo>\r\n",
            "Content-Disposition: inline; filename=logo.png\r\n\r\nPNG\r\n",
            "--src\r\nContent-Type: application/pdf\r\nContent-Disposition: attachment; filename=a.pdf\r\n\r\ntwo\r\n--src--\r\n"
        ).as_bytes()).unwrap();
        let parts = classify(&source).unwrap();
        let mut files = decode_files(parts.files).unwrap();
        let mut image = files.remove(1);
        image.cid = Some("logo".into());
        let png = image.bytes.clone();
        let pdf = files[0].bytes.clone();
        let content = ForwardBody {
            subject: "Fwd: Morning".into(),
            text: "For review.\n\nMorning ☀".into(),
            html: parts.html,
            inline: vec![image],
            ordinary: files,
        };
        let prepared = prepare(SENDER, &[READER.into()], content, true).unwrap();
        let root = parse_mail(&prepared.sent.rfc822).unwrap();
        assert_eq!(root.ctype.mimetype, "multipart/mixed");
        assert_eq!(root.subparts.len(), 3);
        let alt = &root.subparts[0];
        assert_eq!(alt.ctype.mimetype, "multipart/alternative");
        assert_eq!(alt.subparts[0].ctype.mimetype, "text/plain");
        assert_eq!(alt.subparts[0].get_body().unwrap(), prepared.body.text);
        let related = &alt.subparts[1];
        assert_eq!(related.ctype.mimetype, "multipart/related");
        assert_eq!(related.subparts.len(), 2);
        let html = related.subparts[0].get_body().unwrap();
        assert_eq!(Some(&html), prepared.body.html.as_ref());
        assert_eq!(html.matches("cid:logo").count(), 2);
        let inline = &related.subparts[1];
        assert_eq!(inline.ctype.mimetype, "image/png");
        assert_eq!(inline.get_body_raw().unwrap(), png);
        assert_eq!(
            inline.headers.get_first_value("Content-ID").unwrap(),
            "<logo>"
        );
        assert_eq!(
            inline.get_content_disposition().disposition,
            DispositionType::Inline
        );
        assert_eq!(
            inline.get_content_disposition().params["filename"],
            "logo.png"
        );
        assert_eq!(root.subparts[1].get_body_raw().unwrap(), pdf);
        assert_eq!(root.subparts[2].get_body_raw().unwrap(), b"two");
        for file in &root.subparts[1..] {
            assert_eq!(file.ctype.mimetype, "application/pdf");
            assert_eq!(
                file.get_content_disposition().disposition,
                DispositionType::Attachment
            );
            assert_eq!(file.get_content_disposition().params["filename"], "a.pdf");
        }
        assert_eq!(prepared.from, SENDER);
        assert_eq!(prepared.to, [READER]);
        assert_eq!(prepared.envelope_from, "shop@example.invalid");
        assert_eq!(prepared.recipients, ["reader@example.invalid"]);
        for (name, value) in [
            ("From", &prepared.from),
            ("To", &prepared.to[0]),
            ("Subject", &prepared.body.subject),
            ("Message-ID", &prepared.sent.message_id),
        ] {
            assert_eq!(root.headers.get_first_value(name).as_ref(), Some(value));
        }
        assert!(prepared.sent.message_id.ends_with("@example.invalid>"));
        assert_ne!(prepared.sent.message_id, "<original@example.invalid>");
        for name in ["Cc", "Bcc", "References", "In-Reply-To"] {
            assert!(root.headers.get_first_value(name).is_none());
        }
    }
}
