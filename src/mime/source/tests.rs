use super::{Budget, MAX_BYTES, decode_body, inspect, parse_source, transfer};
use crate::errors::{AppError, AppResult};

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

fn tree(depth: usize, count: usize) -> Vec<u8> {
    let mut mail = "\r\nleaf".to_owned();
    for n in (1..depth).rev() {
        if n == 1 {
            mail.push_str(&"\r\n--b1\r\n\r\nsibling".repeat(count - depth));
        }
        mail = format!(
            "Content-Type: multipart/mixed; boundary=b{n}\r\n\r\n--b{n}\r\n{mail}\r\n--b{n}--"
        );
    }
    mail.into_bytes()
}

#[test]
fn bounded_shape() {
    assert!(parse_source(&tree(20, 256)).is_ok());
    assert!(parse_source(&tree(21, 256)).is_err());
    assert!(parse_source(&tree(20, 257)).is_err());

    // Count even a subtree attached as a single opaque file.
    let raw = tree(20, 256);
    let mut attached = b"Content-Disposition: attachment\r\n".to_vec();
    attached.extend_from_slice(&raw);
    let root = parse_source(&attached).unwrap();
    let nodes = inspect(&root).unwrap();
    assert_eq!(nodes.len(), 256);
    assert!(nodes[0].attachment);
    assert!(!nodes[0].attachment_ancestor);
    assert!(nodes[1..].iter().all(|node| node.attachment_ancestor));
    assert_eq!(nodes[19].path, vec![0; 19]);
    assert_eq!(nodes[255].path, vec![236]);
    let wrapped = group("mixed", "outer", &[std::str::from_utf8(&attached).unwrap()]);
    assert!(parse_source(wrapped.as_bytes()).is_err());
}

fn validate(raw: &str) -> AppResult<()> {
    inspect(&parse_source(raw.as_bytes())?).map(drop)
}

#[test]
fn malformed_headers_and_boundaries() {
    for raw in [
        "Content-Type text/plain\n\nmessage",
        "From alerts@example.com\nContent-Disposition attachment\n\nfile",
        "Content-Transfer-Encoding base64\n\neA==",
        "Content-Type: multipart/mixed; boundary=a\n\n--a\nFrom alerts@example.com\n\nfile\n--a--",
        "Content-Type: multipart/mixed\n\nmissing boundary",
        "Content-Type: multipart/mixed; boundary=a\n\n--a\nContent-Disposition attachment\n\nfile\n--a--",
        "Content-Type: multipart/mixed; boundary=a\n\n--a\nContent-Disposition: attachment\nContent-Disposition: inline\n\nfile\n--a--",
        "Content-Type: multipart/mixed; boundary=a\n\n--a\nContent-Type: text/plain\nno separator\n--a--",
        "Content-Type: multipart/mixed; boundary=a\n\n--a--",
        "Content-Type: multipart/mixed; boundary=a\n\n--a\n\nmissing close\n--a--oops",
        "Content-Type: multipart/mixed; boundary=a\n\n--a\nContent-Type: multipart/mixed; boundary=b\n\n--b\n\ninner\n--a--",
    ] {
        assert!(validate(raw).is_err());
    }
    for header in [
        "Content-Type: text/plain; charset=utf-8; CHARSET=utf-8",
        "Content-Disposition: \t",
        "Content-ID: <x>\r\nContent-ID: <y>",
        "Content-Location: x\r\nContent-Location: y",
        "Content-Disposition: attachment; filename=\"a\x01b\"",
        "Content-Transfer-Encoding: binary\r\nContent-Transfer-Encoding: base64",
        "Content-Type: multipart/mixed; boundary=a; boundary=b",
        "Content-Type: multipart/mixed; boundary=b\r\nContent-Transfer-Encoding: base64",
        "Content-Type: multipart/mixed; boundary=b@",
    ] {
        let raw = format!("{header}\r\n\r\n--b\r\n\r\nsensitive\r\n--b--");
        let error = validate(&raw).unwrap_err();
        assert!(matches!(error, AppError::InvalidInput(_)));
        assert!(!error.to_string().contains("sensitive"));
    }
    // The address resolver alone decides which top-level fields are required.
    assert!(validate("From alerts@example.org\r\nTo: bad\r\nTo: bad\r\n\r\nbody").is_ok());
}

#[test]
fn exact_boundary() {
    let raw = b"Content-Type: multipart/related; boundary=rel\r\n\r\n--rel\r\n\r\nA&B\r\n--relative\r\n--rel--";
    assert_eq!(
        parse_source(raw).unwrap().subparts[0]
            .get_body_raw()
            .unwrap(),
        b"A&B\r\n--relative"
    );
    let raw = concat!(
        "Content-Type: multipart/mixed; note=\"; boundary=fake\"; boundary (part) = \"a\"\r\n\r\n",
        "preamble\r\n--a \t\r\nContent-Type: multipart/mixed; boundary=ab\r\n\r\n",
        "--ab\r\n\r\n--another\r\n--a--oops\r\n\r\n--ab--\r\n--a-- \t\r\nepilogue"
    );
    let root = parse_source(raw.as_bytes()).unwrap();
    assert_eq!(root.ctype.params["boundary"], "a");
    let nodes = inspect(&root).unwrap();
    assert_eq!(nodes.len(), 3);
    assert_eq!(
        decode_body(nodes[2].part).unwrap(),
        b"--another\r\n--a--oops\r\n"
    );
    assert!(validate(&raw.replace("--a-- \t", "--a--junk")).is_err());
}

#[test]
fn location_without_cid() {
    let image = "Content-Type: image/png; name=logo.png\r\nContent-Location: logo.png\r\n\r\nimage";
    let root = "Content-Type: text/plain\r\nContent-ID: <root>\r\n\r\nbody";
    let nested = group("alternative", "n", &[TEXT]);
    let raw = group(
        "related; start=\"<root>\"",
        "m",
        &[image, root, &nested, FILE],
    );
    let parsed = parse_source(raw.as_bytes()).unwrap();
    let nodes = inspect(&parsed).unwrap();
    assert_eq!(nodes[0].related_root, Some(1));
    assert_eq!(nodes[1].location.as_deref(), Some("logo.png"));
    assert!(nodes[1].cid.is_none() && nodes[1].related_resource && !nodes[1].attachment);
    assert_eq!(nodes[2].cid.as_deref(), Some("<root>"));
    assert!(!nodes[2].related_resource);
    assert!(nodes[3].related_resource && nodes[4].related_resource);
    assert!(nodes[5].attachment);
    assert!(validate(&raw.replace("start=\"<root>\"", "start=\"<absent>\"")).is_err());
    assert!(validate(&group("related", "m", &[root, root])).is_err());
}

#[test]
fn names_and_attached_messages_in_wire_order() {
    let message = "Subject: Attached\r\nContent-Type: text/plain\r\n\r\nsecret\r\n";
    let eml = format!("Content-Type: message/rfc822\r\n\r\n{message}");
    let named = "Content-Type: text/plain; name (nested (a\\)b);) = \"a\\\";b.txt\"\r\nContent-Disposition: attachment; filename*0*=utf-8''%E2; filename*1*=%82%AC.txt\r\n\r\nprivate";
    let raw = group("mixed", "x", &[named, &eml, TEXT, named]);
    let root = parse_source(raw.as_bytes()).unwrap();
    let nodes = inspect(&root).unwrap();
    assert_eq!(nodes.len(), 5);
    for index in [1, 4] {
        assert_eq!(nodes[index].part.ctype.params["name"], "a\";b.txt");
        assert_eq!(nodes[index].disposition_params["filename"], "€.txt");
    }
    let mut budget = Budget::new(0, 0).unwrap();
    assert_eq!(budget.decode(nodes[2].part).unwrap(), message.as_bytes());
    assert_eq!(nodes[3].path, [2]);
    let digest = group("digest", "d", &[&format!("\r\n{message}")]);
    let root = parse_source(digest.as_bytes()).unwrap();
    assert_eq!(root.subparts[0].ctype.mimetype, "message/rfc822");
    assert_eq!(
        budget.decode(&root.subparts[0]).unwrap(),
        message.as_bytes()
    );
}

#[test]
fn malformed_continuations() {
    for fields in [
        "filename*1=a",
        "filename*0=a; filename*2=b",
        "filename*0=a; filename*0*=utf-8''b",
        "filename*=utf-8''a; filename*0=b",
        "filename*00=a",
        "filename*=utf-8''a%GG",
        "filename*=utf-8''%FF",
        "filename*=unknown''a",
        "file(name)*=utf-8''a",
        "filename*=''caf%C3%A9",
        "filename*0*=utf-8''a; filename*1*=%0Ab",
        "filename=foo; filename*=utf-8''bar",
        "filename=\"a",
    ] {
        let raw = format!("Content-Disposition: attachment; {fields}\r\n\r\nfile");
        assert!(validate(&raw).is_err(), "{fields}");
    }
}

#[test]
fn decoder_before_write() {
    let mut seen = Vec::new();
    let result = transfer(b"=00=\r\nab", "quoted-printable", 2, |chunk| {
        seen.extend_from_slice(chunk)
    });
    assert!(result.is_err());
    assert!(seen.len() <= 2);
    assert_eq!(
        transfer(b"=00=\r\nab", "quoted-printable", 3, |_| {}).unwrap(),
        3
    );
    let raw = b"Content-Transfer-Encoding: quoted-printable\r\n\r\n=00=\r\nab";
    let part = parse_source(raw).unwrap();
    assert!(
        Budget::new(0, MAX_BYTES - 2)
            .unwrap()
            .decode(&part)
            .is_err()
    );
    assert_eq!(
        Budget::new(0, MAX_BYTES - 3)
            .unwrap()
            .decode(&part)
            .unwrap(),
        b"\0ab"
    );

    let encoded = |data: &str| {
        let raw = format!(
            "Content-Disposition: attachment\r\nContent-Transfer-Encoding: base64\r\n\r\n{data}"
        );
        Budget::new(0, 0)?.decode(&parse_source(raw.as_bytes())?)
    };
    let body = format!("{}\r\neA==", "YWJj".repeat(1024));
    assert_eq!(
        encoded(&body).unwrap(),
        format!("{}x", "abc".repeat(1024)).as_bytes()
    );
    assert!(encoded(&format!("{}eA==eA==", "YWJj".repeat(1023))).is_err());
    assert!(encoded("YR==").is_err());
}

#[test]
fn deferred_transfer_validation() {
    let invalid = "Content-Transfer-Encoding: unknown\r\n\r\nbad";
    let raw = group("mixed", "m", &[invalid, FILE]);
    let parsed = parse_source(raw.as_bytes()).unwrap();
    let nodes = inspect(&parsed).unwrap();
    let mut budget = Budget::new(49, MAX_BYTES - 1).unwrap();
    assert!(decode_body(nodes[1].part).is_err());
    assert!(budget.decode(nodes[1].part).is_err());
    assert_eq!(budget.decode(nodes[2].part).unwrap(), b"x");
}

#[test]
fn forward_source_limits() {
    let mut raw = vec![b'x'; 40 * 1024 * 1024 + 1];
    raw[0] = b'\n';
    assert!(parse_source(&raw[..raw.len() - 1]).is_ok());
    assert!(parse_source(&raw).is_err());
    drop(raw);
    fn nested(levels: usize) -> String {
        (1..levels).fold(TEXT.to_owned(), |child, index| {
            group("mixed", &format!("b{index:02}"), &[&child])
        })
    }
    assert!(parse_source(nested(20).as_bytes()).is_ok());
    assert!(parse_source(nested(21).as_bytes()).is_err());
    assert!(parse_source(group("mixed", "x", &[TEXT; 255]).as_bytes()).is_ok());
    assert!(parse_source(group("mixed", "x", &[TEXT; 256]).as_bytes()).is_err());
    fn files(raw: &str) -> AppResult<()> {
        let root = parse_source(raw.as_bytes())?;
        let mut budget = Budget::new(0, 0)?;
        for file in inspect(&root)?.into_iter().filter(|node| node.attachment) {
            budget.decode(file.part)?;
        }
        Ok(())
    }
    assert!(files(&group("mixed", "x", &[FILE; 50])).is_ok());
    assert!(files(&group("mixed", "x", &[FILE; 51])).is_err());
    let mut raw = b"Content-Disposition: attachment\r\n\r\n".to_vec();
    raw.resize(raw.len() + 26_214_400, 0);
    for (extra, ok) in [(0, false), (1, true)] {
        let mut budget = Budget::new(0, 0).unwrap();
        let first = parse_source(&raw[..raw.len() - extra]).unwrap();
        assert_eq!(budget.decode(&first).unwrap().len(), 26_214_400 - extra);
        assert_eq!(
            budget
                .decode(&parse_source(FILE.as_bytes()).unwrap())
                .is_ok(),
            ok
        );
    }
    assert!(Budget::new(50, 25 * 1024 * 1024).is_ok());
    assert!(Budget::new(51, MAX_BYTES).is_err());
    assert!(Budget::new(50, MAX_BYTES + 1).is_err());
    assert!(Budget::new(usize::MAX, usize::MAX).is_err());
}

#[test]
fn extended_names_preserve_literal_and_encoded_sections() {
    for (value, expected) in [
        ("filename*=iso-8859-1'en'caf%E9.txt", "café.txt"),
        (
            "filename*1*=%A9; filename*0*=utf-8''caf%C3; filename*2=.txt",
            "café.txt",
        ),
        (
            "filename*1=\"%20;1\"; filename*0*=utf-8''%E2%82%AC; filename*2*=.txt",
            "€%20;1.txt",
        ),
        ("filename*0=\"q;1\"; filename*1=\".txt\"", "q;1.txt"),
        ("filename*=''report%20A.txt", "report A.txt"),
    ] {
        let raw = format!("Content-Disposition: attachment (file); {value}\r\n\r\ncontent");
        let parsed = parse_source(raw.as_bytes()).unwrap();
        let nodes = inspect(&parsed).unwrap();
        assert!(nodes[0].attachment);
        assert_eq!(nodes[0].disposition_params["filename"], expected);
    }
}

#[test]
fn empty_files_and_multipart_attachments_use_wire_bytes() {
    let mut budget = Budget::new(49, MAX_BYTES).unwrap();
    let empty = parse_source(b"Content-Disposition: attachment\r\n\r\n").unwrap();
    assert_eq!(budget.decode(&empty).unwrap(), b"");
    assert!(budget.decode(&empty).is_err());
    let raw = format!(
        "Content-Disposition: attachment\r\n{}",
        group("mixed", "m", &[TEXT])
    );
    let root = parse_source(raw.as_bytes()).unwrap();
    assert_eq!(
        Budget::new(0, 0).unwrap().decode(&root).unwrap(),
        b"--m\r\nContent-Type: text/plain\r\n\r\nvisible\r\n--m--"
    );
}

#[test]
fn strict_transfer_encodings() {
    let mut out = Vec::new();
    transfer(b"a \t=\r\nb=00\r\n=3D", "quoted-printable", 8, |chunk| {
        out.extend_from_slice(chunk)
    })
    .unwrap();
    assert_eq!(out, b"a \tb\0\r\n=");
    for bad in [
        "=G0",
        "=0",
        "=3d",
        "x=",
        "x=\r\n",
        "x= \r\nmore",
        &"a".repeat(77),
    ] {
        assert!(transfer(bad.as_bytes(), "quoted-printable", MAX_BYTES, |_| {}).is_err());
    }
    assert!(transfer(&[0xff], "7bit", MAX_BYTES, |_| {}).is_err());
    assert_eq!(transfer(&[0xff], "8bit", MAX_BYTES, |_| {}).unwrap(), 1);
    let mut seen = Vec::new();
    let input = format!("{}eA==", "YWJj".repeat(1024));
    assert!(
        transfer(input.as_bytes(), "base64", 3072, |chunk| seen
            .extend_from_slice(chunk))
        .is_err()
    );
    assert_eq!(seen.len(), 3072);
}

#[test]
fn encoded_comments_cannot_hide_type_name() {
    let raw = b"Content-Type: text/plain (=?UTF-8?Q?=28?=); name=private.txt (=?UTF-8?Q?=29?=)\r\n\r\nprivate";
    let root = parse_source(raw).unwrap();
    let nodes = inspect(&root).unwrap();
    assert_eq!(
        nodes[0].part.ctype.params.get("name").map(String::as_str),
        Some("private.txt")
    );
}

#[test]
fn encoded_comments_cannot_hide_inline_filename() {
    let raw = b"Content-Disposition: inline (=?UTF-8?Q?=28?=);\r\n filename=private.txt (=?UTF-8?Q?=29?=)\r\n\r\nprivate";
    let root = parse_source(raw).unwrap();
    let nodes = inspect(&root).unwrap();
    assert_eq!(nodes[0].disposition.as_deref(), Some("inline"));
    assert_eq!(
        nodes[0]
            .disposition_params
            .get("filename")
            .map(String::as_str),
        Some("private.txt")
    );
}

#[test]
fn encoded_names_are_values_only() {
    let raw = concat!(
        "Content-Type: text/plain; name=\"=?UTF-8?Q?caf=C3=A9=3B=22v2=22?=\"\r\n",
        "Content-Disposition: attachment; filename=\"=?UTF-8?B?Y2Fmw6k=?=\r\n",
        " =?UTF-8?Q?=3B=22v2=22?=\"\r\n\r\nprivate"
    );
    let root = parse_source(raw.as_bytes()).unwrap();
    let nodes = inspect(&root).unwrap();
    assert_eq!(root.ctype.params["name"], "café;\"v2\"");
    assert_eq!(nodes[0].disposition_params["filename"], "café;\"v2\"");
    assert!(
        validate(
            "Content-Type: =?UTF-8?Q?multipart/mixed?=; boundary=x\r\n\r\n--x\r\n\r\ntext\r\n--x--"
        )
        .is_err()
    );
}

#[test]
fn encoded_continuation_cannot_redeclare_charset() {
    for section in ["utf-8''b", "iso-8859-1'en'b", "''b", "a'b"] {
        let raw = format!(
            "Content-Disposition: attachment; filename*0*=utf-8''a; filename*1*={section}\r\n\r\nx"
        );
        assert!(validate(&raw).is_err(), "{section}");
    }
    let raw = b"Content-Disposition: attachment; filename*0*=utf-8''a; filename*1*=%27b\r\n\r\nx";
    let root = parse_source(raw).unwrap();
    assert_eq!(
        inspect(&root).unwrap()[0].disposition_params["filename"],
        "a'b"
    );
}

#[test]
fn encoded_name_preserves_quoted_spaces() {
    let raw =
        b"Content-Disposition: attachment; filename=\" =?UTF-8?Q?caf=C3=A9?= \"\r\n\r\ncontent";
    let root = parse_source(raw).unwrap();
    assert_eq!(
        inspect(&root).unwrap()[0].disposition_params["filename"],
        " café "
    );
}
