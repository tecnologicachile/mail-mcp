//! Derive compile-time capabilities from the modules shipped in this source tree.

use std::env;
use std::fs;
use std::io;
use std::path::Path;

const MODULES: [(&str, &str); 4] = [
    ("src/server/reply.rs", "mail_reply"),
    ("src/server/forward.rs", "mail_forward"),
    ("src/identity.rs", "mail_identity"),
    ("src/server/drafts/reply.rs", "mail_draft_reply"),
];

fn main() -> io::Result<()> {
    let root = env::var_os("CARGO_MANIFEST_DIR")
        .ok_or_else(|| io::Error::other("missing CARGO_MANIFEST_DIR"))?;
    // Watch the tree, including directories where modules can appear or disappear.
    println!("cargo::rerun-if-changed=src");
    println!("cargo::rerun-if-changed=build.rs");
    for (path, cfg) in MODULES {
        println!("cargo::rustc-check-cfg=cfg({cfg})");
        if module_present(Path::new(&root), path)? {
            println!("cargo::rustc-cfg={cfg}");
        }
    }
    Ok(())
}

fn module_present(root: &Path, relative: &str) -> io::Result<bool> {
    // Reject symlinks in any component before descending through it.
    let mut path = root.to_path_buf();
    let mut parts = relative.split('/').peekable();
    while let Some(part) = parts.next() {
        path.push(part);
        let metadata = match fs::symlink_metadata(&path) {
            Ok(value) => value,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(false),
            Err(error) => return Err(error),
        };
        let valid = if parts.peek().is_some() {
            metadata.is_dir()
        } else {
            metadata.is_file()
        };
        if !valid {
            return Err(io::Error::other(format!("invalid module path: {relative}")));
        }
    }
    Ok(true)
}
