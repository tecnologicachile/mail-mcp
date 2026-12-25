use super::super::parts::{enrich, uploads};
use super::{AttachmentInput, DraftContent, draft_input};
use crate::imap::source::ReadResult;
use crate::mime::source::{Budget, MAX_DEPTH, MAX_NODES};

fn reply_content() -> DraftContent {
    let mut c = DraftContent::from(draft_input("Re: test", "answer"));
    c.body_html = Some("<p>answer</p>".into());
    c.bcc.clear();
    c.attachments.clear();
    c
}

#[test]
fn reply_parts_skip_attached_text() {
    let mixed = concat!(
        "Content-Type: multipart/mixed; boundary=m\r\n\r\n",
        "--m\r\nContent-Type: text/plain\r\n",
        "Content-Disposition: attachment; filename=a.txt\r\n\r\nsecret\r\n",
        "--m\r\nContent-Type: text/plain\r\n\r\n<ok>\r\n",
        "--m\r\nContent-Type: image/png; name=x.png\r\n",
        "Content-Disposition: inline; filename=x.png\r\n\r\nimage\r\n",
        "--m\r\nContent-Type: application/octet-stream; name=a.txt\r\n",
        "Content-Transfer-Encoding: base64\r\n\r\nAP8=\r\n--m--\r\n",
    )
    .as_bytes()
    .to_vec();
    let mut c = reply_content();
    let mut files = Vec::new();
    let issues = enrich(ReadResult::Complete(mixed), true, true, &mut c, &mut files).unwrap();
    assert!(issues.is_empty());
    assert_eq!(c.body_text.as_deref(), Some("answer\n\n> <ok>"));
    assert!(
        c.body_html
            .unwrap()
            .ends_with("<blockquote>&lt;ok&gt;</blockquote>")
    );
    assert_eq!(files.len(), 2);
    assert_eq!(files[0].content, b"secret");
    assert_eq!(files[0].filename, "a.txt");
    assert_eq!(files[1].filename, "a.txt");
    assert_eq!(files[1].content, [0, 255]);
}

#[test]
fn reply_parts_degrade() {
    let mut c = reply_content();
    let mut files = Vec::new();
    assert_eq!(
        enrich(ReadResult::TooLarge, true, false, &mut c, &mut files).unwrap()[0].code,
        "quote_unavailable"
    );
    assert!(enrich(ReadResult::TooLarge, true, true, &mut c, &mut files).is_err());
}

#[test]
fn reply_parts_limits() {
    for (nodes, depth, count, bytes, ok) in [
        (256, 20, 50, 26214400, true),
        (257, 20, 50, 1, false),
        (256, 21, 50, 1, false),
        (3, 2, 51, 1, false),
        (3, 2, 1, 26214401, false),
    ] {
        assert_eq!(
            nodes <= MAX_NODES && depth <= MAX_DEPTH && Budget::new(count, bytes).is_ok(),
            ok
        );
    }
}

#[test]
fn reply_parts_upload_budget() {
    let directory = tempfile::tempdir().unwrap();
    let root = directory.path().join("uploads");
    std::fs::create_dir(&root).unwrap();
    let sibling = directory.path().join("sibling");
    std::fs::create_dir(&sibling).unwrap();
    let path = sibling.join("example.txt");
    std::fs::write(&path, b"ok").unwrap();
    let outside_root = AttachmentInput {
        file_path: Some(path.to_string_lossy().into_owned()),
        ..Default::default()
    };
    let both_sources = AttachmentInput {
        content_base64: Some("YQ==".into()),
        ..outside_root.clone()
    };
    assert!(uploads(&[both_sources], None).is_err());
    assert!(uploads(&[outside_root], Some(&root)).is_err());
    assert!(uploads(&[AttachmentInput::default()], None).is_err());
    let inside = root.join("example.txt");
    std::fs::rename(path, &inside).unwrap();
    let local = AttachmentInput {
        file_path: Some(inside.to_string_lossy().into_owned()),
        ..Default::default()
    };
    let files = uploads(std::slice::from_ref(&local), Some(&root)).unwrap();
    assert_eq!(files[0].content, b"ok");
    assert_eq!(files[0].filename, "example.txt");
    assert_eq!(files[0].content_type, "text/plain");
    std::fs::File::create(&inside)
        .unwrap()
        .set_len(26_214_401)
        .unwrap();
    assert!(uploads(&[local], Some(&root)).is_err());
    for filename in ["../file", "file\nname", ""] {
        assert!(
            uploads(
                &[AttachmentInput {
                    filename: Some(filename.into()),
                    content_base64: Some("YQ==".into()),
                    ..Default::default()
                }],
                None
            )
            .is_err()
        );
    }
}

fn mixed_parts(children: &str, count: usize) -> ReadResult {
    let blocks = format!("--m\r\n{children}\r\n").repeat(count);
    ReadResult::Complete(
        format!("Content-Type: multipart/mixed; boundary=m\r\n\r\n{blocks}--m--\r\n").into_bytes(),
    )
}

#[test]
fn reply_parts_actual_boundaries() {
    let one_byte = AttachmentInput {
        content_base64: Some("YQ==".into()),
        ..Default::default()
    };
    for at_limit in [true, false] {
        let extra = usize::from(!at_limit);
        let mut c = reply_content();
        let mut files = Vec::new();
        let mut nested = "Content-Type: text/plain\r\n\r\nbody".to_owned();
        for n in 1..(20 + extra) {
            nested = format!(
                "Content-Type: multipart/mixed; boundary=b{n}\r\n\r\n--b{n}\r\n{nested}\r\n--b{n}--\r\n"
            );
        }
        let raw = ReadResult::Complete(nested.into_bytes());
        assert_eq!(
            enrich(raw, false, true, &mut c, &mut files).is_ok(),
            at_limit
        );
        let raw = mixed_parts("Content-Type: text/plain\r\n\r\nbody", 255 + extra);
        assert_eq!(
            enrich(raw, false, true, &mut c, &mut files).is_ok(),
            at_limit
        );
        let mut files = uploads(&vec![one_byte.clone(); 49], None).unwrap();
        let raw = mixed_parts("Content-Disposition: attachment\r\n\r\nx", 1 + extra);
        assert_eq!(
            enrich(raw, false, true, &mut c, &mut files).is_ok(),
            at_limit
        );
        assert_eq!(files.len(), if at_limit { 50 } else { 49 });
        let mut files = uploads(std::slice::from_ref(&one_byte), None).unwrap();
        let mut bytes =
            b"Content-Disposition: attachment\r\nContent-Transfer-Encoding: binary\r\n\r\n"
                .to_vec();
        bytes.resize(bytes.len() + 26_214_399 + extra, 0);
        let raw = ReadResult::Complete(bytes);
        assert_eq!(
            enrich(raw, false, true, &mut c, &mut files).is_ok(),
            at_limit
        );
        assert_eq!(files[0].content, b"a");
        if at_limit {
            assert_eq!(files[1].content.len(), 26_214_399);
        }
    }
}

#[test]
fn reply_parts_unicode() {
    let mut c = reply_content();
    let mut files = Vec::new();
    let raw = ReadResult::Complete(
        format!(
            "Content-Type: text/plain; charset=utf-8\r\n\r\n{}",
            "😀".repeat(20_001)
        )
        .into_bytes(),
    );
    let issues = enrich(raw, true, false, &mut c, &mut files).unwrap();
    assert_eq!(issues[0].code, "quote_truncated");
    assert_eq!(issues[0].stage, "quote_original");
    assert!(!issues[0].retryable);
    assert_eq!(c.body_text.unwrap().matches('😀').count(), 20_000);
    let mut c = reply_content();
    let raw = ReadResult::Complete(b"Content-Type: text/html\r\n\r\n<p>only</p>".to_vec());
    let issues = enrich(raw, true, true, &mut c, &mut files).unwrap();
    assert_eq!(issues[0].code, "quote_unavailable");
    assert_eq!(c.body_text.as_deref(), Some("answer"));
    let raw = mixed_parts(
        "Content-Disposition: attachment\r\nContent-Transfer-Encoding: base64\r\n\r\n!!!=",
        1,
    );
    assert!(enrich(raw, false, true, &mut c, &mut files).is_err());
}

#[test]
fn reply_parts_related_and_attached_message() {
    let raw = concat!(
        "Content-Type: multipart/related; boundary=\"rel\"; start=\"<text@example.net>\"\r\n\r\n",
        "preamble\r\n--rel\r\nContent-Type: image/png; name=logo.png\r\n",
        "Content-ID: <logo@example.net>\r\n\r\nignored\r\n",
        "--rel\r\nContent-Type: message/rfc822\r\n",
        "Content-Disposition: attachment\r\n\r\nSubject: attached\r\n\r\nprivate\r\n",
        "--rel\r\nContent-Type: text/plain; charset=utf-8\r\nContent-ID: <text@example.net>\r\n",
        "Content-Transfer-Encoding: quoted-printable\r\n\r\n",
        "A=26B\r\n--relative\r\n--rel--\r\nepilogue",
    )
    .as_bytes()
    .to_vec();
    let mut c = reply_content();
    c.body_html = None;
    let mut files = Vec::new();
    assert!(
        enrich(
            ReadResult::Complete(raw.clone()),
            true,
            false,
            &mut c,
            &mut files
        )
        .unwrap()
        .is_empty()
    );
    assert!(files.is_empty());
    assert_eq!(
        c.body_text.as_deref(),
        Some("answer\n\n> A&B\n> --relative")
    );
    assert!(c.body_html.is_none());
    let mut c = reply_content();
    c.body_text = None;
    assert!(
        enrich(ReadResult::Complete(raw), true, true, &mut c, &mut files)
            .unwrap()
            .is_empty()
    );
    assert!(c.body_text.is_none());
    assert!(c.body_html.unwrap().contains("A&amp;B"));
    assert_eq!(files.len(), 1);
    assert_eq!(files[0].content, b"Subject: attached\r\n\r\nprivate");
    assert!(!files[0].filename.is_empty());
}

#[test]
fn reply_parts_refuse_incomplete_files() {
    for source in [
        "Content-Type: multipart/mixed; boundary=x\r\n\r\n--x\r\n\r\ntext",
        "Content-Type: multipart/mixed\r\n\r\ntext",
        "Content-Type: multipart/mixed; boundary=a; boundary=b\r\n\r\n--b\r\n\r\ntext\r\n--b--",
        "Content-Type: multipart/mixed; boundary=x@\r\n\r\n--x@\r\n\r\ntext\r\n--x@--",
        "Content-Disposition: attachment; filename=../file\r\n\r\nx",
        "Content-Disposition: attachment; filename*0=a; filename*2=.txt\r\n\r\nx",
        "Content-Disposition: attachment; filename*0*=utf-8''a; filename*0=b\r\n\r\nx",
        "Content-Disposition: attachment\r\nContent-Transfer-Encoding: quoted-printable\r\n\r\nx=Q",
        "Content-Disposition: attachment\r\nContent-Transfer-Encoding: unknown\r\n\r\nx",
        "Content-Disposition: attachment\r\nContent-Disposition: inline\r\n\r\nx",
    ] {
        let mut c = reply_content();
        let mut files = Vec::new();
        let raw = || ReadResult::Complete(source.as_bytes().to_vec());
        assert_eq!(
            enrich(raw(), true, false, &mut c, &mut files).unwrap()[0].code,
            "quote_unavailable"
        );
        assert!(enrich(raw(), true, true, &mut c, &mut files).is_err());
        assert_eq!(c.body_text.as_deref(), Some("answer"));
        assert!(files.is_empty());
    }
}

#[test]
fn reply_parts_count_attached_subtree_without_quoting_it() {
    let mut nested = "Content-Type: text/plain\r\n\r\nprivate".to_owned();
    for n in 1..20 {
        nested = format!(
            "Content-Type: multipart/mixed; boundary=b{n}\r\n\r\n--b{n}\r\n{nested}\r\n--b{n}--\r\n"
        );
    }
    let attached = format!("Content-Disposition: attachment\r\n{nested}");
    let mut files = Vec::new();
    let mut c = reply_content();
    let raw = ReadResult::Complete(attached.as_bytes().to_vec());
    let issues = enrich(raw, true, true, &mut c, &mut files).unwrap();
    assert_eq!(issues[0].code, "quote_unavailable");
    assert_eq!(files.len(), 1);
    assert!(enrich(mixed_parts(&attached, 1), false, true, &mut c, &mut files).is_err());
    assert_eq!(files.len(), 1);
}

#[test]
fn reply_parts_filename_never_quoted() {
    for part in [
        "Content-Type: text/plain; filename=file.txt",
        "Content-Type: text/plain; name*=unknown''file.txt",
        "Content-Disposition: attachment (file)",
    ] {
        let mut c = reply_content();
        let raw = mixed_parts(&format!("{part}\r\n\r\nprivate"), 1);
        let issues = enrich(raw, true, false, &mut c, &mut vec![]).unwrap();
        assert_eq!(issues[0].code, "quote_unavailable");
        assert_eq!(c.body_text.as_deref(), Some("answer"));
    }
}

#[test]
fn reply_parts_continued_filenames() {
    for (field, expected) in [
        (r#"filename*0="q;1"; filename*1=".txt""#, "q;1.txt"),
        ("filename*0*=utf-8''%E2; filename*1*=%82%AC.txt", "€.txt"),
        (
            r#"filename*1="%20;1"; filename*0*=utf-8''%E2%82%AC; filename*2*=.txt"#,
            "€%20;1.txt",
        ),
    ] {
        let source = format!("Content-Disposition: attachment; {field}\r\n\r\nfile");
        let mut files = Vec::new();
        enrich(
            ReadResult::Complete(source.into_bytes()),
            false,
            true,
            &mut reply_content(),
            &mut files,
        )
        .unwrap();
        assert_eq!(files.len(), 1);
        assert_eq!(files[0].filename, expected);
        assert_eq!(files[0].content, b"file");
    }
}

#[test]
fn reply_parts_quoted_parameters_and_comments() {
    for (header, expected) in [
        (
            r#"Content-Disposition: attachment; filename="a;b.txt""#,
            "a;b.txt",
        ),
        (
            r#"Content-Type: text/plain; name (file) = "private.txt""#,
            "private.txt",
        ),
        (
            r#"Content-Type: text/plain; name (nested (a\)b);) = "a\";b.txt""#,
            "a\";b.txt",
        ),
        (
            "Content-Disposition: attachment; filename*=utf-8''a%3Bb.txt",
            "a;b.txt",
        ),
    ] {
        let raw = mixed_parts(
            &format!("{header}\r\n\r\nprivate\r\n--m\r\nContent-Type: text/plain\r\n\r\nsafe"),
            1,
        );
        let mut c = reply_content();
        let mut files = Vec::new();
        assert!(
            enrich(raw, true, true, &mut c, &mut files)
                .unwrap()
                .is_empty()
        );
        assert_eq!(c.body_text.as_deref(), Some("answer\n\n> safe"));
        assert_eq!(files.len(), 1);
        assert_eq!(files[0].filename, expected);
        assert_eq!(files[0].content, b"private");
    }
    let raw = ReadResult::Complete(concat!(
        "Content-Type: multipart/mixed; note=\"; boundary=fake\"; boundary (part) = \"m\"\r\n\r\n",
        "--m\r\n\r\nsafe\r\n--m--\r\n"
    ).as_bytes().to_vec());
    let mut c = reply_content();
    assert!(
        enrich(raw, true, true, &mut c, &mut vec![])
            .unwrap()
            .is_empty()
    );
    assert_eq!(c.body_text.as_deref(), Some("answer\n\n> safe"));
}

#[test]
fn reply_parts_related_root_by_start_or_order() {
    let root = concat!(
        "--m\r\nContent-Type: multipart/alternative; boundary=t\r\n",
        "Content-ID: <root@example.org>\r\n\r\n",
        "--t\r\nContent-Type: text/plain\r\n\r\nsafe\r\n",
        "--t\r\nContent-Type: text/html\r\n\r\n<p>other</p>\r\n--t--\r\n",
    );
    let resource = concat!(
        "--m\r\nContent-Type: image/png; name=logo.png\r\n",
        "Content-ID: <logo@example.org>\r\n\r\nignored\r\n",
    );
    for (start, first, second) in [
        ("", root, resource),
        ("; start=\"<root@example.org>\"", resource, root),
    ] {
        let raw = ReadResult::Complete(
            format!(
                "Content-Type: multipart/related; boundary=m{start}\r\n\r\n{first}{second}--m--\r\n"
            )
            .into_bytes(),
        );
        let mut c = reply_content();
        let mut files = Vec::new();
        assert!(
            enrich(raw, true, true, &mut c, &mut files)
                .unwrap()
                .is_empty()
        );
        assert_eq!(c.body_text.as_deref(), Some("answer\n\n> safe"));
        assert!(files.is_empty());
    }
}

#[test]
fn reply_parts_related_location_resource_is_not_the_body() {
    for resource in [
        "Content-Type: image/png; name=logo.png\r\nContent-Location: logo.png\r\n\r\nignored",
        "Content-Type: text/plain\r\nContent-Location: note.txt\r\n\r\nprivate",
        concat!(
            "Content-Type: multipart/alternative; boundary=r\r\nContent-Location: note\r\n\r\n",
            "--r\r\nContent-Type: text/plain\r\n\r\nprivate\r\n--r--",
        ),
        concat!(
            "Content-Type: multipart/alternative; boundary=r\r\nContent-Location: logo\r\n\r\n",
            "--r\r\nContent-Type: image/png; name=logo.png\r\n\r\nignored\r\n--r--",
        ),
        concat!(
            "Content-Type: multipart/alternative; boundary=r\r\nContent-Location: logo\r\n\r\n",
            "--r\r\nContent-Type: image/png; name=logo.png\r\n",
            "Content-Disposition: attachment; filename=logo.png\r\n\r\nignored\r\n--r--",
        ),
    ] {
        let raw = format!(
            "Content-Type: multipart/related; boundary=m; start=\"<root@example.org>\"\r\n\r\n\
             --m\r\n{resource}\r\n\
             --m\r\nContent-Type: text/plain\r\nContent-ID: <root@example.org>\r\n\r\nsafe\r\n\
             --m\r\nContent-Disposition: attachment; filename=report.txt\r\nContent-Location: report.txt\r\n\r\nfile\r\n--m--\r\n"
        );
        let mut c = reply_content();
        let mut files = Vec::new();
        assert!(
            enrich(
                ReadResult::Complete(raw.into_bytes()),
                true,
                true,
                &mut c,
                &mut files
            )
            .unwrap()
            .is_empty()
        );
        assert_eq!(c.body_text.as_deref(), Some("answer\n\n> safe"));
        assert_eq!(files.len(), 1);
        assert_eq!(files[0].filename, "report.txt");
        assert_eq!(files[0].content, b"file");
    }
}

#[test]
fn reply_parts_related_html_root_does_not_quote_plain_resource() {
    let raw = concat!(
        "Content-Type: multipart/related; boundary=m\r\n\r\n",
        "--m\r\nContent-Type: text/html\r\n\r\n<p>root</p>\r\n",
        "--m\r\nContent-Type: text/plain\r\n\r\nprivate\r\n--m--\r\n",
    );
    let mut c = reply_content();
    let issues = enrich(
        ReadResult::Complete(raw.as_bytes().to_vec()),
        true,
        false,
        &mut c,
        &mut vec![],
    )
    .unwrap();
    assert_eq!(issues[0].code, "quote_unavailable");
    assert_eq!(c.body_text.as_deref(), Some("answer"));
}

#[test]
fn reply_parts_preserve_ordinary_files_in_related() {
    let original = concat!(
        "Content-Type: multipart/related; boundary=x\r\n\r\n",
        "--x\r\nContent-Type: text/plain\r\nContent-ID: <body>\r\n\r\nsafe\r\n",
        "--x\r\nContent-Type: image/png; name=logo.png\r\nContent-Location: logo.png\r\n\r\nignored\r\n",
        "--x\r\nContent-Type: multipart/alternative; boundary=y\r\nContent-ID: <logo>\r\n\r\n",
        "--y\r\nContent-Type: image/png\r\n",
        "Content-Disposition: attachment; filename=logo.png\r\n\r\nignored\r\n--y--\r\n",
        "--x\r\nContent-Type: application/pdf; name=report.pdf\r\n\r\nreport\r\n",
        "--x\r\nContent-Type: text/plain; name=other.txt\r\nContent-Disposition: attachment; filename=kept.txt\r\nContent-ID: <kept>\r\n\r\nfile\r\n",
        "--x--\r\n",
    );
    let mut files = Vec::new();
    let mut c = reply_content();
    let raw = ReadResult::Complete(original.as_bytes().to_vec());
    let issues = enrich(raw, true, true, &mut c, &mut files).unwrap();
    assert!(issues.is_empty());
    assert_eq!(c.body_text.as_deref(), Some("answer\n\n> safe"));
    assert_eq!(files.len(), 2);
    assert_eq!(files[0].filename, "report.pdf");
    assert_eq!(files[0].content_type, "application/pdf");
    assert_eq!(files[0].content, b"report");
    assert_eq!(files[1].filename, "kept.txt");
    assert_eq!(files[1].content, b"file");
}

#[test]
fn reply_parts_count_before_decode() {
    let mut files = vec![];
    let raw = mixed_parts(
        "Content-Disposition: attachment\r\nContent-Transfer-Encoding: base64\r\n\r\n!!!!",
        51,
    );
    let error = enrich(raw, false, true, &mut reply_content(), &mut files).unwrap_err();
    assert!(error.to_string().contains("50"), "{error}");
    assert!(files.is_empty());
}

#[test]
fn reply_parts_quote_first_safe_plain_text() {
    let mut c = reply_content();
    let raw = mixed_parts(
        concat!(
            "Content-Type: text/plain\r\nContent-Transfer-Encoding: base64\r\n\r\n!!!=\r\n",
            "--m\r\nContent-Type: text/plain\r\n\r\n<body_text>private</body_text>\r\n",
            "--m\r\nContent-Type: text/plain; charset=iso-8859-1\r\n",
            "Content-Transfer-Encoding: quoted-printable\r\n\r\ncaf=E9\r\n\"'<>&"
        ),
        1,
    );
    assert!(
        enrich(raw, true, true, &mut c, &mut vec![])
            .unwrap()
            .is_empty()
    );
    assert_eq!(c.body_text.as_deref(), Some("answer\n\n> café\n> \"'<>&"));
    assert!(
        c.body_html
            .unwrap()
            .ends_with("<blockquote>café<br>&quot;&#39;&lt;&gt;&amp;</blockquote>")
    );
    let mut c = reply_content();
    let raw = ReadResult::Complete(
        format!("Content-Type: text/plain\r\n\r\n{}", "😀".repeat(20_000)).into_bytes(),
    );
    assert!(
        enrich(raw, true, false, &mut c, &mut vec![])
            .unwrap()
            .is_empty()
    );
    assert_eq!(c.body_text.unwrap().matches('😀').count(), 20_000);
}
