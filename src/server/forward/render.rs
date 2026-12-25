//! Build independent cover-note and original renditions for inline forwarding.

use std::cell::RefCell;
use std::collections::{HashMap, HashSet};

use ammonia::{Builder, UrlRelative};
use html5ever::{Attribute, serialize};
use mailparse::{MailHeaderMap, ParsedMail};
use markup5ever_rcdom::{Handle, Node, NodeData, SerializableHandle};

use super::parts::{classify, document, image_refs, resolve};
use crate::errors::{AppError, AppResult};
use crate::mime;
use crate::smtp::forward::{DecodedFile, ForwardBody};

pub(super) fn render(
    root: &ParsedMail<'_>,
    note: Option<&str>,
    note_html: Option<&str>,
    complete: bool,
) -> AppResult<ForwardBody> {
    let header = |name| root.headers.get_first_value(name).unwrap_or_default();
    let original = header("Subject");
    let subject = if original.to_ascii_lowercase().starts_with("fwd:") {
        original.clone()
    } else {
        format!("Fwd: {original}")
    };
    let attribution = format!(
        "---------- Forwarded message ----------\nFrom: {}\nDate: {}\nSubject: {original}",
        header("From"),
        header("Date")
    );
    if !complete {
        let quote = legacy_quote(root)?;
        return Ok(ForwardBody {
            subject,
            text: format!("{}\n\n{attribution}\n\n{quote}", note.unwrap_or_default()),
            html: note_html.map(str::to_owned),
            inline: Vec::new(),
            ordinary: Vec::new(),
        });
    }

    let source = resolve(classify(root)?)?;
    let rich = source.html.is_some() || note_html.is_some();
    let (cover, cover_html) = renditions(note, note_html, &[], rich)?;
    let (quote, quote_html) = renditions(
        source.plain.as_deref(),
        source.html.as_deref(),
        &source.inline,
        rich,
    )?;
    let text = if cover.is_empty() {
        format!("{attribution}\n\n{quote}")
    } else {
        format!("{cover}\n\n{attribution}\n\n{quote}")
    };
    let html = rich.then(|| {
        let heading = escaped_lines(&attribution);
        format!("<div>{cover_html}</div><div>{heading}</div><blockquote>{quote_html}</blockquote>")
    });
    Ok(ForwardBody {
        subject,
        text,
        html,
        inline: source.inline,
        ordinary: source.ordinary,
    })
}

// Retain the first decodable plain body in wire order. Only pass screened
// leaves to the legacy extractor, which otherwise recurses into attached mail.
fn legacy_quote(root: &ParsedMail<'_>) -> AppResult<String> {
    let text = mime::source::inspect(root)?
        .into_iter()
        .filter(|node| {
            node.part.ctype.mimetype == "text/plain"
                && !node.attachment_ancestor
                && !node.related_resource
                && matches!(node.disposition.as_deref(), None | Some("inline"))
                && !["name", "filename"].iter().any(|name| {
                    node.part.ctype.params.contains_key(*name)
                        || node.disposition_params.contains_key(*name)
                })
        })
        .find_map(|node| mime::extract_body_text(node.part));
    Ok(text.unwrap_or_default())
}

fn renditions(
    plain: Option<&str>,
    html: Option<&str>,
    allowed: &[DecodedFile],
    rich: bool,
) -> AppResult<(String, String)> {
    let plain = plain.filter(|s| !s.trim().is_empty());
    if let Some(markup) = html.filter(|s| !s.trim().is_empty()) {
        let fragment = clean_fragment(markup, allowed)?;
        let readable = readable_text(&fragment);
        if readable.is_empty() {
            return Err(AppError::invalid(
                "forward HTML has no readable content after cleaning",
            ));
        }
        Ok((plain.map_or(readable, str::to_owned), fragment))
    } else {
        let text = plain.unwrap_or_default();
        Ok((
            text.to_owned(),
            if rich {
                escaped_lines(text)
            } else {
                String::new()
            },
        ))
    }
}

fn escaped_lines(text: &str) -> String {
    text.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace("\r\n", "\n")
        .replace(['\r', '\n'], "<br>")
}

fn attribute<'a>(attrs: &'a [Attribute], key: &str) -> Option<&'a str> {
    attrs
        .iter()
        .find(|attr| &attr.name.local[..] == key)
        .map(|attr| attr.value.trim_ascii())
}

fn description(attrs: &[Attribute]) -> &str {
    attribute(attrs, "alt")
        .filter(|s| !s.trim().is_empty())
        .unwrap_or("[image]")
}

fn is_cid(value: &str) -> bool {
    value
        .get(..4)
        .is_some_and(|prefix| prefix.eq_ignore_ascii_case("cid:"))
}

fn is_data_url(value: &str) -> bool {
    value
        .trim_start_matches(|c: char| c <= ' ')
        .split_once(':')
        .is_some_and(|(scheme, _)| {
            scheme
                .replace(['\t', '\n', '\r'], "")
                .eq_ignore_ascii_case("data")
        })
}

// A srcset URL runs to ASCII whitespace. Commas *within* that token
// belong to the URL. A trailing comma ends a descriptorless candidate.
fn srcset_has_data(mut input: &str) -> bool {
    while !input.is_empty() {
        input = input.trim_start_matches(|c: char| c == ',' || c.is_ascii_whitespace());
        let (url, descriptors) = input
            .split_once(|c: char| c.is_ascii_whitespace())
            .unwrap_or((input, ""));
        if is_data_url(url) {
            return true;
        }
        if url.ends_with(',') {
            input = descriptors;
            continue;
        }
        // Skip the descriptors, whose parenthesized portions may contain commas.
        let mut in_parens = false;
        let separator = descriptors.find(|ch| match ch {
            '(' => {
                in_parens = true;
                false
            }
            ')' => {
                in_parens = false;
                false
            }
            _ => ch == ',' && !in_parens,
        });
        let Some(index) = separator else { break };
        input = &descriptors[index + 1..];
    }
    false
}

// Inspect all image candidates before replacing a fallback or dropping srcset.
// A data URL carries bytes that a label cannot preserve.
fn image_replacement(image: bool, attrs: &[Attribute]) -> AppResult<Option<Handle>> {
    let src = attribute(attrs, "src");
    let srcset = attribute(attrs, "srcset").unwrap_or_default();
    if (image && src.is_some_and(is_data_url)) || srcset_has_data(srcset) {
        return Err(AppError::invalid(
            "embedded data images require a MIME CID image instead",
        ));
    }
    if !image || src.is_some_and(is_cid) {
        return Ok(None);
    }
    // A text node lets the serializer escape even markup in alt.
    let contents = RefCell::new(description(attrs).into());
    Ok(Some(Node::new(NodeData::Text { contents })))
}

// Work on the body of an independently parsed document. In particular a head,
// open element or unclosed comment in the note cannot swallow the quotation.
fn body_content(html: &str) -> AppResult<String> {
    let doc = document(html);
    let child = |parent: &Handle, tag: &str| {
        parent.children.borrow().iter().find(|node| {
            matches!(&node.data, NodeData::Element { name, .. } if &name.local[..] == tag)
        }).cloned()
    };
    let body = child(&doc.document, "html")
        .and_then(|root| child(&root, "body"))
        .ok_or_else(|| AppError::invalid("missing HTML body in forward"))?;
    let mut pending = vec![body.clone()];
    while let Some(parent) = pending.pop() {
        for node in parent.children.borrow_mut().iter_mut() {
            if let NodeData::Element { name, attrs, .. } = &node.data
                && matches!(&name.local[..], "img" | "source")
            {
                let image = name.local == html5ever::local_name!("img");
                let replacement = image_replacement(image, &attrs.borrow())?;
                if let Some(replacement) = replacement {
                    *node = replacement;
                }
            } else if !node.children.borrow().is_empty() {
                pending.push(node.clone());
            }
        }
    }
    let mut bytes = Vec::new();
    let invalid = || AppError::invalid("cannot serialize forward HTML body");
    serialize(
        &mut bytes,
        &SerializableHandle::from(body),
        Default::default(),
    )
    .map_err(|_| invalid())?;
    String::from_utf8(bytes).map_err(|_| invalid())
}

fn clean_fragment(html: &str, allowed: &[DecodedFile]) -> AppResult<String> {
    let original = image_refs(html)?;
    if original
        .iter()
        .any(|id| !allowed.iter().any(|file| file.cid.as_ref() == Some(id)))
    {
        return Err(AppError::invalid("unapproved CID image in forward HTML"));
    }
    let fragment = Builder::default()
        .rm_tags(["details", "summary"])
        .add_clean_content_tags(["iframe", "object", "template", "svg", "math"])
        .generic_attributes(HashSet::new())
        .tag_attributes(HashMap::from([
            ("a", HashSet::from(["href"])),
            ("img", HashSet::from(["src", "alt"])),
        ]))
        .url_relative(UrlRelative::Deny)
        .url_schemes(HashSet::from(["cid", "http", "https", "mailto"]))
        .attribute_filter(|tag, name, value| match (tag, name) {
            ("img", "src") if !is_cid(value.trim_ascii()) => None,
            ("a", "href") if is_cid(value.trim_ascii()) => None,
            _ => Some(value.into()),
        })
        .clean(&body_content(html)?)
        .to_string();
    // Compare the complete sequence, not just the set of MIME resources.
    if image_refs(&fragment)? != original {
        return Err(AppError::invalid(
            "forward HTML cleaning changed inline image references",
        ));
    }
    Ok(fragment)
}

// Use start/end events instead of recursion for deeply nested HTML, and emit
// link destinations after their labels. No URL is dereferenced here.
fn readable_text(fragment: &str) -> String {
    let doc = document(fragment);
    let mut pending = vec![(doc.document.clone(), false)];
    let mut text = String::new();
    let mut visible = false;
    let mut pre = false;
    while let Some((node, end)) = pending.pop() {
        match &node.data {
            NodeData::Text { contents } => {
                let content = contents.borrow();
                visible |= !content.trim().is_empty();
                if pre {
                    text.push_str(&content);
                } else {
                    for ch in content.chars() {
                        if !ch.is_ascii_whitespace() {
                            text.push(ch);
                        } else if !text.is_empty() && !text.ends_with([' ', '\n']) {
                            text.push(' ');
                        }
                    }
                }
            }
            NodeData::Element { name, attrs, .. } => {
                let tag = name.local.as_ref();
                match tag {
                    "a" if end => {
                        if let Some(url) = attribute(&attrs.borrow(), "href") {
                            text.push_str(" <");
                            text.push_str(url);
                            text.push('>');
                        }
                    }
                    "img" if !end => {
                        text.push_str(description(&attrs.borrow()));
                        visible = true;
                    }
                    "br" if !end => text.push('\n'),
                    "pre" => pre = !end,
                    "td" | "th" if end => text.push(' '),
                    _ => {}
                }
                let paragraph = matches!(tag, "p" | "h1" | "h2" | "h3" | "h4" | "h5" | "h6");
                if paragraph || matches!(tag, "div" | "blockquote" | "hr" | "li" | "tr" | "pre") {
                    if !text.ends_with('\n') {
                        text.push('\n');
                    }
                    if paragraph && !text.ends_with("\n\n") {
                        text.push('\n');
                    }
                }
            }
            _ => {}
        }
        if !end && !node.children.borrow().is_empty() {
            pending.push((node.clone(), true));
            pending.extend(
                node.children
                    .borrow()
                    .iter()
                    .rev()
                    .map(|child| (child.clone(), false)),
            );
        }
    }
    if visible {
        text.trim().to_owned()
    } else {
        String::new()
    }
}

#[cfg(test)]
mod tests {
    use super::render;
    use crate::mime::source::parse_source;

    #[test]
    fn forward_render_isolated_note() {
        let source = parse_source(
            concat!(
                "From: Sender <sender@example.invalid>\r\nDate: today\r\nSubject: fWd: Review\r\n",
                "Content-Type: multipart/mixed; boundary=m\r\n\r\n",
                "--m\r\nContent-Type: text/html\r\n\r\n",
                "<html><head><title>Ignore me</title></head><body><p hidden>A &amp; B<br>",
                "<a href='https://example.invalid/'>link</a></p>",
                "<img src='https://pixel.invalid/' alt='&lt;remote&gt;'>",
                "<img src='cid:logo' alt='local'><img src='CID:%3Clogo%3E'>",
                "<script>fetch('https://pixel.invalid/')</script></body></html>\r\n",
                "--m\r\nContent-Type: image/png\r\nContent-ID: <logo>\r\n\r\nlogo\r\n--m--\r\n"
            )
            .as_bytes(),
        )
        .unwrap();
        let note = "<html><head><style>*{display:none}</style></head><body><div style='display:none' hidden><b>Note";
        let body = render(&source, None, Some(note), true).unwrap();
        let html = body.html.as_deref().unwrap();
        assert_eq!(body.subject, "fWd: Review");
        assert_eq!(html.matches("Note").count(), 1);
        assert_eq!(html.matches("A &amp; B").count(), 1);
        assert!(html.contains("Note</b></div></div><div>---------- Forwarded message"));
        assert!(html.contains("&lt;sender@example.invalid&gt;") && html.contains("&lt;remote&gt;"));
        assert!(
            body.text.contains("A & B\nlink") && body.text.contains("https://example.invalid/")
        );
        assert!(body.text.starts_with("Note\n\n") && body.text.contains("<remote>local[image]"));
        assert!(
            html.contains("cid:logo")
                && !html.contains("display:none")
                && !html.contains("pixel.invalid")
        );
        assert_eq!(html.matches("<img ").count(), 2);
        assert_eq!(body.inline.len(), 1);
        for forbidden in ["hidden", "<script", "Ignore me", "<style", "<head", "<html"] {
            assert!(!html.contains(forbidden));
        }
        let caller_cid = render(&source, None, Some("<img src='cid:logo'>"), true);
        let stripped_note = render(
            &source,
            Some("Plain"),
            Some("<script>nothing</script>"),
            true,
        );
        assert!(caller_cid.is_err() && stripped_note.is_err());
    }

    #[test]
    fn forward_render_legacy() {
        let source = parse_source(b"From: sender@example.invalid\r\nDate: today\r\nSubject: Review\r\nContent-Type: text/plain\r\n\r\nvisible").unwrap();
        let legacy = render(&source, Some("Note"), Some("<p>Already quoted</p>"), false).unwrap();
        assert_eq!(legacy.subject, "Fwd: Review");
        assert_eq!(legacy.html.as_deref(), Some("<p>Already quoted</p>"));
        assert_eq!(
            legacy.text,
            "Note\n\n---------- Forwarded message ----------\nFrom: sender@example.invalid\nDate: today\nSubject: Review\n\nvisible"
        );
        assert!(legacy.inline.is_empty() && legacy.ordinary.is_empty());
        let file = parse_source(b"Content-Type: application/pdf; name=A.pdf\r\n\r\nbytes").unwrap();
        let legacy = render(&file, None, None, false).unwrap();
        assert!(legacy.ordinary.is_empty() && legacy.text.starts_with("\n\n----------"));
    }

    #[test]
    fn forward_legacy_skips_files_and_related_resources_in_wire_order() {
        for file in [
            "Content-Type: text/plain; name=secret.txt\r\n\r\nPrivate",
            "Content-Disposition: attachment\r\n\r\nPrivate",
            "Content-Disposition: inline; filename*=utf-8''secret.txt\r\n\r\nPrivate",
            "Content-Type: multipart/mixed; name=secret; boundary=n\r\n\r\n--n\r\n\r\nPrivate\r\n--n--",
            "Content-Type: multipart/related; boundary=r; start=\"<root>\"\r\n\r\n--r\r\nContent-Location: note.txt\r\n\r\nPrivate\r\n--r\r\nContent-ID: <root>\r\nContent-Type: text/html\r\n\r\n<p>Page</p>\r\n--r--",
        ] {
            let raw = format!(
                "Content-Type: multipart/mixed; boundary=m\r\n\r\n--m\r\n{file}\r\n--m\r\nContent-ID: <main>\r\nContent-Type: text/plain\r\n\r\nFirst\r\n--m\r\n\r\nLater\r\n--m--"
            );
            let source = parse_source(raw.as_bytes()).unwrap();
            let legacy = render(&source, None, None, false).unwrap();
            assert!(legacy.text.ends_with("\n\nFirst"), "{file}");
            assert!(!legacy.text.contains("Private") && !legacy.text.contains("Later"));
            assert!(legacy.ordinary.is_empty() && legacy.inline.is_empty());
        }
        let only_file = parse_source(b"Content-Disposition: attachment\r\n\r\nPrivate").unwrap();
        let legacy = render(&only_file, Some("Cover note"), None, false).unwrap();
        assert!(legacy.text.starts_with("Cover note") && !legacy.text.contains("Private"));
    }

    #[test]
    fn forward_render_alternative_matrix() {
        let plain = "Content-Type: text/plain\r\n\r\nPlain <body>\r\nnext";
        let html = "Content-Type: text/html\r\n\r\n<p>Rich body</p>";
        let alt = format!(
            "Content-Type: multipart/alternative; boundary=a\r\n\r\n--a\r\n{plain}\r\n--a\r\n{html}\r\n--a--\r\n"
        );
        let file = "Content-Type: application/pdf; name=A.pdf\r\n\r\nbytes";
        for raw in [plain, html, &alt, file] {
            let source = parse_source(raw.as_bytes()).unwrap();
            for text_note in [None, Some("Plain & note\nline")] {
                for html_note in [None, Some("<b>Rich note</b>")] {
                    let body = render(&source, text_note, html_note, true).unwrap();
                    assert_eq!(body.ordinary.len(), usize::from(raw == file));
                    assert_eq!(
                        body.text.matches("Plain <body>\r\nnext").count(),
                        usize::from(raw == plain || raw == alt)
                    );
                    assert_eq!(
                        body.text.matches("Rich body").count(),
                        usize::from(raw == html)
                    );
                    assert_eq!(
                        body.text.matches("Plain & note\nline").count(),
                        usize::from(text_note.is_some())
                    );
                    assert_eq!(
                        body.text.matches("Rich note").count(),
                        usize::from(text_note.is_none() && html_note.is_some())
                    );
                    assert_eq!(
                        body.html.is_some(),
                        raw == html || raw == alt || html_note.is_some()
                    );
                    if let Some(markup) = body.html {
                        assert_eq!(
                            markup.matches("Plain &amp; note<br>line").count(),
                            usize::from(text_note.is_some() && html_note.is_none())
                        );
                        assert_eq!(
                            markup.matches("<b>Rich note</b>").count(),
                            usize::from(html_note.is_some())
                        );
                        assert_eq!(
                            markup.matches("Rich body").count(),
                            usize::from(raw == html || raw == alt)
                        );
                        assert_eq!(
                            markup.matches("Plain &lt;body&gt;<br>next").count(),
                            usize::from(raw == plain)
                        );
                    }
                }
            }
        }
    }

    #[test]
    fn forward_render_safe_links_and_visible_text() {
        let source = parse_source(b"Content-Type: text/html\r\n\r\n<p onclick='foo()'>One</p><p>Two<br>Three</p><a href='javascript:bad'>unsafe</a><img src='//tracker.invalid' srcset='file:/private'>").unwrap();
        let body = render(&source, None, None, true).unwrap();
        assert!(body.text.contains("One\n\nTwo\nThree"));
        let html = body.html.unwrap();
        assert!(html.contains("unsafe") && html.contains("[image]"));
        for forbidden in ["onclick", "javascript", "tracker", "srcset", "file:"] {
            assert!(!html.contains(forbidden));
        }
        let empty = parse_source(
            b"Content-Type: text/html\r\n\r\n<style>*{display:none}</style><script>secret</script>",
        )
        .unwrap();
        assert!(render(&empty, None, None, true).is_err());
    }

    #[test]
    fn forward_render_rejects_embedded_data_without_discarding_it() {
        let plain = parse_source(b"Content-Type: text/plain\r\n\r\ntext").unwrap();
        for image in [
            "<p>Photo</p><img src='da&#x9;ta:image/png;base64,bG9nbw=='>",
            "<p>Photo</p><img srcset='data:image/png;base64,bG9nbw== 1x'>",
            "<img srcset='&#1;data:image/png;base64,bG9nbw== 1x'>",
            "<img src='&#1; d&#x9;a&#10;t&#13;a:image/png;base64,bG9nbw=='>",
            "<img srcset='/small, data:image/png;base64,bG9nbw== 2x'>",
            "<picture><source srcset=', /small,,  &#31;DATA:image/png;base64,bG9nbw== 2x'><img alt='Photo'></picture>",
            "<img src='https://example.invalid/' srcset='/small 1x, DA&#84;A:image/png;base64,bG9nbw== 2x'>",
            "<picture><source srcset='/small 1x,data:image/png;base64,bG9nbw== 2x'><img alt='Photo'></picture>",
        ] {
            let raw = format!("Content-Type: text/html\r\n\r\n{image}");
            let source = parse_source(raw.as_bytes()).unwrap();
            assert!(render(&source, None, None, true).is_err(), "{image}");
            assert!(render(&plain, None, Some(image), true).is_err(), "{image}");
        }
    }

    #[test]
    fn forward_render_remote_srcset_uses_fallback_label() {
        let raw = b"Content-Type: text/html\r\n\r\n<picture><source srcset='https://example.invalid/s 1x'><img srcset='https://example.invalid/m 2x' alt='Photo'></picture><img srcset='//example.invalid/l 2x'>";
        let source = parse_source(raw).unwrap();
        let body = render(&source, None, None, true).unwrap();
        let html = body.html.unwrap();
        assert!(html.contains("Photo[image]") && !html.contains("example.invalid"));
        assert!(body.text.ends_with("Photo[image]"));
    }

    #[test]
    fn forward_render_remote_srcset_preserves_internal_commas() {
        let plain = parse_source(b"Content-Type: text/plain\r\n\r\ntext").unwrap();
        for image in [
            "<img alt='Photo' srcset='https://example.invalid/a,data:label 1x'>",
            "<picture><source srcset='/small 1x, https://example.invalid/a,data:label 2x'><img alt='Photo'></picture>",
        ] {
            let raw = format!("Content-Type: text/html\r\n\r\n{image}");
            let source = parse_source(raw.as_bytes()).unwrap();
            for body in [
                render(&source, None, None, true).unwrap(),
                render(&plain, None, Some(image), true).unwrap(),
            ] {
                assert!(body.text.contains("Photo"));
                let html = body.html.unwrap();
                assert!(html.contains("Photo") && !html.contains("example.invalid"));
            }
        }
    }

    #[test]
    fn forward_render_preserves_exact_cids_or_fails() {
        let raw = "Content-Type: multipart/mixed; boundary=x\r\n\r\n--x\r\nContent-Type: text/html\r\n\r\n<p>Body</p><img src='cid:Logo%2520'><img src='cid:Logo%2520'>\r\n--x\r\nContent-Type: image/png\r\nContent-ID: <Logo%20>\r\n\r\nfile\r\n--x--\r\n";
        let source = parse_source(raw.as_bytes()).unwrap();
        let body = render(&source, None, None, true).unwrap();
        assert_eq!(body.html.unwrap().matches("cid:Logo%2520").count(), 2);
        assert_eq!(body.inline[0].cid.as_deref(), Some("Logo%20"));
        let hidden = raw.replacen(
            "<img src='cid:Logo%2520'>",
            "<template><img src='cid:Logo%2520'></template>",
            1,
        );
        assert!(render(&parse_source(hidden.as_bytes()).unwrap(), None, None, true).is_err());
    }
}
