//! Check upload arguments before I/O and count selected files before decoding.
use std::fs::File;
use std::io::Read;
use std::path::Path;

use base64::Engine;
use base64::engine::general_purpose::STANDARD;

use crate::errors::{AppError, AppResult};
use crate::mime::source::{Budget, MAX_BYTES, inspect, parse_source};
use crate::models::AttachmentInput;
use crate::server::guess_content_type;
use crate::smtp::EmailAttachment;

#[cfg(test)]
thread_local! {
    pub(super) static ATTACHMENT_LOOKUPS: std::sync::Arc<std::sync::atomic::AtomicUsize> = std::sync::Arc::default();
}

fn invalid_file() -> AppError {
    AppError::invalid("cannot read reply attachment within the allowed upload directory")
}

fn too_large() -> AppError {
    AppError::invalid("combined reply attachments exceed 25 MiB")
}

fn invalid_base64() -> AppError {
    AppError::invalid("invalid base64 in reply attachment")
}

// Validate the upload shape and encoded size before IMAP or filesystem I/O.
// Only the final quartet can contain padding and unused trailing bits.
fn base64_size(data: &[u8]) -> AppResult<usize> {
    if data.is_empty() {
        return Ok(0);
    }
    if !data.len().is_multiple_of(4) {
        return Err(invalid_base64());
    }
    let (prefix, tail) = data.split_at(data.len() - 4);
    if !prefix
        .iter()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/'))
    {
        return Err(invalid_base64());
    }
    let last = STANDARD
        .decode_slice(tail, &mut [0; 3])
        .map_err(|_| invalid_base64())?;
    Ok(prefix.len() / 4 * 3 + last)
}

pub(super) fn validate_uploads(new: &[AttachmentInput], copying: bool) -> AppResult<()> {
    if copying {
        Budget::new(new.len(), 0)?;
    }
    let mut remaining = MAX_BYTES;
    for input in new {
        match (&input.file_path, &input.content_base64) {
            (Some(path), None) if !path.is_empty() && !path.contains('\0') => (),
            (None, Some(data)) => {
                let size = base64_size(data.as_bytes())?;
                if copying {
                    remaining = remaining.checked_sub(size).ok_or_else(too_large)?;
                }
            }
            _ => {
                return Err(AppError::invalid(
                    "provide exactly one valid file_path or content_base64 per reply attachment",
                ));
            }
        }
    }
    Ok(())
}

enum Content<'a> {
    Local(File),
    Base64(&'a [u8]),
}

struct Selected<'a> {
    filename: String,
    content_type: String,
    content: Content<'a>,
}

pub(super) fn reply_files(
    new: &[AttachmentInput],
    dir: Option<&Path>,
    original: Option<&[u8]>,
) -> AppResult<Vec<EmailAttachment>> {
    let tree = original.map(parse_source).transpose()?;
    let mut copied = Vec::new();
    if let Some(root) = &tree {
        // Legacy replies copy only leaves marked attachment or named via
        // Content-Type. Inline disposition filenames alone are insufficient.
        for node in inspect(root)? {
            let ct = &node.part.ctype;
            if node.part.subparts.is_empty() && (node.attachment || ct.params.contains_key("name"))
            {
                copied.push(node);
            }
        }
        Budget::new(new.len().saturating_add(copied.len()), 0)?;
    }

    // Never impose the copy limits on a new-only request. Hold each file
    // open from its size check through its sole read.
    let mut remaining = if original.is_some() {
        MAX_BYTES
    } else {
        usize::MAX
    };
    let mut files = Vec::new();
    for input in new {
        let file = upload(input, dir)?;
        let size = file.content.size(remaining)?;
        remaining -= size;
        files.push(EmailAttachment {
            filename: file.filename,
            content_type: file.content_type,
            content: file.content.decode(size)?,
        });
    }
    if original.is_some() {
        let mut budget = Budget::new(new.len(), MAX_BYTES - remaining)?;
        for node in copied {
            let ct = &node.part.ctype;
            let filename = ct
                .params
                .get("name")
                .or_else(|| node.disposition_params.get("filename"))
                .cloned()
                .unwrap_or_else(|| "attachment".to_owned());
            files.push(EmailAttachment {
                filename,
                content_type: ct.mimetype.clone(),
                content: budget.decode(node.part)?,
            });
        }
    }
    Ok(files)
}

fn open_upload(path: &str, dir: Option<&Path>) -> AppResult<(File, String)> {
    #[cfg(test)]
    ATTACHMENT_LOOKUPS.with(|count| count.fetch_add(1, std::sync::atomic::Ordering::SeqCst));
    let path = match dir {
        Some(dir) => std::fs::canonicalize(path)
            .ok()
            .filter(|p| p.starts_with(dir))
            .ok_or_else(invalid_file)?,
        None => path.into(),
    };
    if !path.is_file() {
        return Err(invalid_file());
    }
    let file = if dir.is_some() {
        open_confined(&path)?
    } else {
        let mut options = File::options();
        options.read(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.custom_flags(libc::O_NONBLOCK);
        }
        options.open(&path).map_err(|_| invalid_file())?
    };
    let name = path.file_name().ok_or_else(invalid_file)?;
    Ok((file, name.to_string_lossy().into_owned()))
}

// Resolve symlinks once for the containment decision. Pin each canonical
// directory before opening its child so a replaced ancestor cannot redirect us.
#[cfg(unix)]
fn open_confined(path: &Path) -> AppResult<File> {
    use std::ffi::CString;
    use std::os::fd::{AsRawFd, FromRawFd};
    use std::os::unix::ffi::OsStrExt;
    use std::path::Component;

    let mut components = path.components().peekable();
    if components.next() != Some(Component::RootDir) {
        return Err(invalid_file());
    }
    let mut parent = File::open("/").map_err(|_| invalid_file())?;
    while let Some(component) = components.next() {
        let Component::Normal(name) = component else {
            return Err(invalid_file());
        };
        let name = CString::new(name.as_bytes()).map_err(|_| invalid_file())?;
        let flags = if components.peek().is_some() {
            #[cfg(any(target_os = "linux", target_os = "android"))]
            let access = libc::O_PATH;
            #[cfg(not(any(target_os = "linux", target_os = "android")))]
            let access = libc::O_RDONLY;
            access | libc::O_DIRECTORY
        } else {
            libc::O_RDONLY | libc::O_NONBLOCK
        };
        // SAFETY: parent and the NUL-terminated single component stay live
        // through openat. No create flag is used, so the mode argument is omitted.
        let fd = unsafe {
            libc::openat(
                parent.as_raw_fd(),
                name.as_ptr(),
                flags | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            )
        };
        if fd < 0 {
            return Err(invalid_file());
        }
        // SAFETY: openat returned a new descriptor. Transfer ownership once.
        parent = unsafe { File::from_raw_fd(fd) };
    }
    Ok(parent)
}

#[cfg(not(unix))]
fn open_confined(path: &Path) -> AppResult<File> {
    File::open(path).map_err(|_| invalid_file())
}

fn upload<'a>(input: &'a AttachmentInput, dir: Option<&Path>) -> AppResult<Selected<'a>> {
    let (content, name) = if let Some(path) = &input.file_path {
        let (file, name) = open_upload(path, dir)?;
        (Content::Local(file), Some(name))
    } else {
        let data = input.content_base64.as_deref().ok_or_else(|| {
            AppError::invalid("reply attachment needs file_path or content_base64")
        })?;
        (Content::Base64(data.as_bytes()), None)
    };
    let filename = input
        .filename
        .clone()
        .or(name)
        .unwrap_or_else(|| "attachment".to_owned());
    Ok(Selected {
        content_type: input
            .content_type
            .clone()
            .unwrap_or_else(|| guess_content_type(&filename)),
        filename,
        content,
    })
}

impl Content<'_> {
    fn size(&self, remaining: usize) -> AppResult<usize> {
        let size = match self {
            Self::Local(file) => {
                let metadata = file.metadata().map_err(|_| invalid_file())?;
                if !metadata.is_file() {
                    return Err(invalid_file());
                }
                usize::try_from(metadata.len()).map_err(|_| too_large())?
            }
            Self::Base64(data) => base64_size(data)?,
        };
        if size > remaining {
            return Err(too_large());
        }
        Ok(size)
    }

    fn decode(self, size: usize) -> AppResult<Vec<u8>> {
        let mut bytes = Vec::new();
        bytes.try_reserve_exact(size).map_err(|_| too_large())?;
        bytes.resize(size, 0);
        match self {
            Self::Local(mut file) => {
                // Keep the same open handle. Probe one byte past the reserved
                // size so a growing file cannot overrun the budget or truncate.
                file.read_exact(&mut bytes).map_err(|_| invalid_file())?;
                if file.read(&mut [0]).map_err(|_| invalid_file())? != 0 {
                    return Err(invalid_file());
                }
            }
            Self::Base64(data) => {
                let count = STANDARD
                    .decode_slice(data, &mut bytes)
                    .map_err(|_| invalid_base64())?;
                if count != size {
                    return Err(invalid_base64());
                }
            }
        }
        Ok(bytes)
    }
}

#[cfg(test)]
mod tests {
    use super::reply_files;
    use crate::models::AttachmentInput;

    const FILE: &str =
        "Content-Disposition: attachment\r\nContent-Transfer-Encoding: base64\r\n\r\neA==";

    fn multipart(parts: &[&str]) -> Vec<u8> {
        format!("Content-Type: multipart/mixed; boundary=\"a\"\r\n\r\npreamble\r\n--a\r\n{}\r\n--a-- \t\r\nepilogue", parts.join("\r\n--a\r\n")).into_bytes()
    }

    fn inline() -> AttachmentInput {
        AttachmentInput {
            content_base64: Some("eQ==".into()),
            ..Default::default()
        }
    }

    #[test]
    fn reply03_combined_budget() {
        let one = multipart(&[FILE]);
        let mut f = tempfile::NamedTempFile::new().unwrap();
        let input = AttachmentInput {
            file_path: Some(f.path().display().to_string()),
            ..Default::default()
        };
        let files = [input];
        f.as_file_mut().set_len(26214399).unwrap();
        assert_eq!(reply_files(&files, None, Some(&one)).unwrap().len(), 2);
        f.as_file_mut().set_len(26214400).unwrap();
        assert!(reply_files(&files, None, Some(&one)).is_err());
        let mut two = vec![inline()];
        two.extend(files);
        assert!(reply_files(&two, None, Some(&one)).is_err());
        assert!(reply_files(&two, None, Some(b"\r\n")).is_err());
    }

    #[test]
    fn reply03_counts() {
        for count in 49..=51 {
            let raw = multipart(&vec![FILE; count - 1]);
            let result = reply_files(&[inline()], None, Some(&raw));
            assert_eq!(result.is_ok(), count <= 50);
            if let Ok(files) = result {
                assert_eq!(files.len(), count);
            }
        }
        let raw = multipart(&[FILE, &FILE.replace("eA==", "!!!!")]);
        let bad_base64 = reply_files(&[], None, Some(&raw));
        assert!(bad_base64.is_err());
        assert_eq!(
            reply_files(&vec![inline(); 51], None, None).unwrap().len(),
            51
        );
    }

    #[test]
    fn reply03_order_selection_and_decoding() {
        let raw = multipart(&[
            "Content-Disposition: inline; filename=skip.txt\r\n\r\nbody",
            "Content-Type: multipart/related; boundary=ab; name=skip\r\n\r\n--ab\r\nContent-Type: text/plain; name=one.txt\r\nContent-Disposition: attachment; filename=two.txt\r\nContent-Transfer-Encoding: quoted-printable\r\n\r\nz=00=\r\n=3D\r\n--ab--",
            FILE,
            &FILE.replace("eA==", "eA\r\n=="),
            "Content-Disposition: attachment; filename=raw\r\n\r\n--another\r\n--a--oops\r\n",
        ]);
        let files = reply_files(&[inline()], None, Some(&raw)).unwrap();
        assert_eq!(files.len(), 5);
        assert_eq!(files[0].content, b"y");
        assert_eq!(files[1].filename, "one.txt");
        assert_eq!(files[1].content_type, "text/plain");
        assert_eq!(files[1].content, b"z\0=");
        for file in &files[2..4] {
            assert_eq!(file.content, b"x");
            assert_eq!(file.filename, "attachment");
        }
        assert_eq!(files[4].filename, "raw");
        assert_eq!(files[4].content, b"--another\r\n--a--oops\r\n");
    }

    #[test]
    fn reply03_blank_mime_fields_fail_the_entire_copy() {
        for part in [
            "Content-Disposition: attachment\r\nContent-Transfer-Encoding: \t\r\n\r\neA==",
            "Content-Disposition: \t\r\n\r\nlost",
            "Content-Disposition: attachment\r\nContent-Type: \t\r\n\r\nlost",
            "Content-Disposition:\r\n\r\nlost",
        ] {
            let raw = multipart(&[FILE, part]);
            assert!(reply_files(&[], None, Some(&raw)).is_err(), "{part:?}");
        }

        let raw = multipart(&[FILE, "Content-Disposition: attachment\r\n\r\neA=="]);
        let files = reply_files(&[], None, Some(&raw)).unwrap();
        assert_eq!(files.len(), 2);
        assert_eq!(files[0].content, b"x");
        assert_eq!(files[1].content, b"eA==");
    }

    #[test]
    fn reply03_invalid_encodings() {
        for (encoding, data) in [
            ("base64", "eA==eA=="),
            ("base64", "eA="),
            ("quoted-printable", "=0"),
            ("quoted-printable", "=GG"),
            ("unknown", "abc"),
        ] {
            let raw = FILE.replace("base64", encoding).replace("eA==", data);
            assert!(reply_files(&[], None, Some(raw.as_bytes())).is_err());
        }
    }

    #[test]
    fn reply03_changed_file_size() {
        let f = tempfile::NamedTempFile::new().unwrap();
        for (before, after) in [(0, 1), (1, 0)] {
            f.as_file().set_len(before).unwrap();
            let input = AttachmentInput {
                file_path: Some(f.path().display().to_string()),
                ..Default::default()
            };
            let file = super::upload(&input, None).unwrap();
            let size = file.content.size(10).unwrap();
            f.as_file().set_len(after).unwrap();
            assert!(file.content.decode(size).is_err());
        }
    }

    #[cfg(unix)]
    #[test]
    fn reply03_confined_open_rejects_swapped_ancestor() {
        use std::fs;
        use std::os::unix::fs::symlink;

        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().canonicalize().unwrap();
        let outside = tempfile::tempdir().unwrap();
        let nested = root.join("nested");
        fs::create_dir(&nested).unwrap();
        fs::write(nested.join("file"), b"allowed").unwrap();
        fs::write(outside.path().join("file"), b"outside").unwrap();
        let alias = root.join("alias");
        symlink(&nested, &alias).unwrap();
        let input = AttachmentInput {
            file_path: Some(alias.join("file").display().to_string()),
            ..Default::default()
        };
        for raw in [None, Some(&b"\r\n"[..])] {
            let files = reply_files(std::slice::from_ref(&input), Some(&root), raw).unwrap();
            assert_eq!(files[0].content, b"allowed");
        }

        // Replace the directory between canonicalization and the actual open.
        let checked = alias.join("file").canonicalize().unwrap();
        assert!(checked.starts_with(&root));
        fs::rename(&nested, root.join("saved")).unwrap();
        symlink(outside.path(), &nested).unwrap();
        assert!(super::open_confined(&checked).is_err());
        let leaf = root.join("saved/file");
        fs::remove_file(&leaf).unwrap();
        symlink(outside.path().join("file"), &leaf).unwrap();
        assert!(super::open_confined(&leaf).is_err());
        for raw in [None, Some(&b"\r\n"[..])] {
            assert!(reply_files(std::slice::from_ref(&input), Some(&root), raw).is_err());
        }
    }

    #[test]
    fn reply03_confined_and_redacted() {
        let dir = tempfile::tempdir().unwrap();
        let outside = tempfile::NamedTempFile::new().unwrap();
        let inside = tempfile::NamedTempFile::new_in(dir.path()).unwrap();
        let root = dir.path().canonicalize().unwrap();
        let input = |path: &std::path::Path| AttachmentInput {
            file_path: Some(path.display().to_string()),
            ..Default::default()
        };
        for raw in [None, Some(&b"\r\n"[..])] {
            for path in [outside.path(), dir.path(), &dir.path().join("missing")] {
                let error = reply_files(&[input(path)], Some(&root), raw).err().unwrap();
                assert!(!error.to_string().contains(&path.display().to_string()));
            }
            assert!(reply_files(&[input(inside.path())], Some(&root), raw).is_ok());
        }
    }
}
