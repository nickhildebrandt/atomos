// SPDX-License-Identifier: Apache-2.0

//! The tar reader, held to implementations that are not it (§7): what the
//! `tar` crate writes, read back as it was written; and what Python's
//! `tarfile` and GNU tar write, in every format they write, read as Python's
//! `tarfile` reads it -- the names, kinds, owners, modes, links, sizes,
//! contents and extended attributes of each member.

use std::collections::BTreeMap;
use std::path::Path;
use std::process::Command;

use atomos_oci::tar::{Kind, Reader};
use proptest::prelude::*;

/// A member as both sides list it: every field as text, bytes in hex, so
/// that a name that is not UTF-8 compares as what it is.
type Listed = Vec<String>;

/// Every member of `bytes`, as this reader reads it.
fn ours(bytes: &[u8]) -> Vec<Listed> {
    let mut reader = Reader::new(bytes);
    let mut out = Vec::new();
    while let Some(member) = reader.next_member().expect("the reader reads it") {
        let contents = reader.contents(u64::MAX).expect("its contents");
        let kind = match member.kind {
            Kind::Regular => '0',
            Kind::HardLink => '1',
            Kind::Symlink => '2',
            Kind::CharacterDevice => '3',
            Kind::BlockDevice => '4',
            Kind::Directory => '5',
            Kind::Fifo => '6',
            Kind::GlobalHeader => 'g',
            Kind::Other(flag) => char::from(flag),
        };
        // `tarfile` gives a directory's name without its slash.
        let mut name = member.name.clone();
        if kind == '5' && name.len() > 1 {
            while name.last() == Some(&b'/') {
                name.pop();
            }
        }
        let xattrs: BTreeMap<String, String> = member
            .records
            .iter()
            .filter_map(|(key, value)| {
                key.strip_prefix("SCHILY.xattr.")
                    .map(|name| (name.to_owned(), hex(value)))
            })
            .collect();
        out.push(vec![
            hex(&name),
            kind.to_string(),
            member.size.to_string(),
            format!("{:o}", member.mode & 0o7777),
            member.uid.to_string(),
            member.gid.to_string(),
            hex(&member.link),
            hex(&contents),
            format!("{xattrs:?}"),
        ]);
    }
    out
}

fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    bytes.iter().fold(String::new(), |mut out, byte| {
        let _ = write!(out, "{byte:02x}");
        out
    })
}

/// Python's `tarfile`, reading the archive at `path`, listed as [`ours`]
/// lists one.
const LIST: &str = r#"
import sys, tarfile
def raw(text):
    return text.encode("utf-8", "surrogateescape")
with tarfile.open(sys.argv[1], encoding="utf-8", errors="surrogateescape") as archive:
    for member in archive:
        contents = archive.extractfile(member).read() if member.isreg() else b""
        kind = member.type.decode()
        kind = "0" if kind == "\0" else kind
        xattrs = {
            key[len("SCHILY.xattr."):]: raw(value).hex()
            for key, value in sorted(member.pax_headers.items())
            if key.startswith("SCHILY.xattr.")
        }
        shown = "{" + ", ".join(f'"{key}": "{value}"' for key, value in xattrs.items()) + "}"
        print("\t".join([
            raw(member.name).hex(), kind, str(member.size), format(member.mode & 0o7777, "o"),
            str(member.uid), str(member.gid), raw(member.linkname).hex(), contents.hex(), shown,
        ]))
"#;

fn theirs(archive: &Path) -> Vec<Listed> {
    let out = Command::new("python3")
        .arg("-c")
        .arg(LIST)
        .arg(archive)
        .output()
        .expect("python3 runs");
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8(out.stdout)
        .expect("text")
        .lines()
        .map(|line| line.split('\t').map(str::to_owned).collect())
        .collect()
}

/// A place of this test's own, empty.
fn place(name: &str) -> std::path::PathBuf {
    let at = Path::new(env!("CARGO_TARGET_TMPDIR"))
        .join(format!("atomos-oci-tar-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&at);
    std::fs::create_dir_all(&at).expect("a directory");
    at
}

/// Archives Python writes, one per format, with what each format can hold:
/// long names and links, a large owner, a device, a pipe, a hard link, a name
/// that is not ASCII, extended attributes.
const WRITE: &str = r#"
import io, sys, tarfile
out = sys.argv[1]
def add(archive, name, kind, data=b"", link="", uid=1000, gid=1000, mode=0o644, pax=None):
    member = tarfile.TarInfo(name)
    member.type, member.size, member.linkname = kind, len(data), link
    member.uid, member.gid, member.mode, member.mtime = uid, gid, mode, 0
    if pax:
        member.pax_headers = pax
    archive.addfile(member, io.BytesIO(data) if kind == tarfile.REGTYPE else None)
for label, form in [("ustar", tarfile.USTAR_FORMAT), ("gnu", tarfile.GNU_FORMAT), ("pax", tarfile.PAX_FORMAT)]:
    with tarfile.open(f"{out}/{label}.tar", "w", format=form, encoding="utf-8") as archive:
        add(archive, "etc", tarfile.DIRTYPE, mode=0o755)
        add(archive, "etc/hostname", tarfile.REGTYPE, b"gate\n")
        add(archive, "usr/" + "deep/" * 25 + "name", tarfile.REGTYPE, b"x" * 700, mode=0o4755)
        add(archive, "bin/sh", tarfile.SYMTYPE, link="dash")
        add(archive, "etc/again", tarfile.LNKTYPE, link="etc/hostname")
        add(archive, "dev/null", tarfile.CHRTYPE, mode=0o666)
        add(archive, "run/pipe", tarfile.FIFOTYPE)
        if form != tarfile.USTAR_FORMAT:
            add(archive, "very/" + "deep/" * 60 + "file", tarfile.REGTYPE, b"")
            add(archive, "far", tarfile.SYMTYPE, link="t/" * 80 + "end")
            add(archive, "owned", tarfile.REGTYPE, b"", uid=4294967294, gid=70000)
        if form == tarfile.PAX_FORMAT:
            add(archive, "caf\u00e9", tarfile.REGTYPE, b"")
            add(archive, "capable", tarfile.REGTYPE, b"", pax={
                "SCHILY.xattr.user.atomos": "a value",
                "SCHILY.xattr.security.selinux": "system_u:object_r:bin_t:s0",
            })
"#;

#[test]
#[ignore = "an oracle: needs python3, and the mechanism stage runs it"]
fn tarfile_and_this_reader_agree_on_every_format_python_writes() {
    let at = place("python");
    let out = Command::new("python3")
        .arg("-c")
        .arg(WRITE)
        .arg(&at)
        .output()
        .expect("python3 runs");
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    for format in ["ustar", "gnu", "pax"] {
        let archive = at.join(format!("{format}.tar"));
        let bytes = std::fs::read(&archive).expect("the archive");
        let (mine, python) = (ours(&bytes), theirs(&archive));
        assert!(mine.len() >= 7, "{format}: {mine:?}");
        assert_eq!(mine, python, "{format}");
    }
    let _ = std::fs::remove_dir_all(&at);
}

#[test]
#[ignore = "an oracle: needs tar and python3, and the mechanism stage runs it"]
fn gnu_tar_s_archives_read_as_tarfile_reads_them() {
    // A tree with what a root filesystem has, archived by GNU tar in each of
    // its formats -- the long names and link left out of the two that cannot
    // hold them.
    let at = place("gnu");
    let tree = at.join("tree");
    std::fs::create_dir_all(tree.join("etc/ssh")).expect("directories");
    std::fs::write(tree.join("etc/hostname"), "gate\n").expect("a file");
    std::fs::write(tree.join("etc/ssh/sshd_config"), "x".repeat(5000)).expect("a file");
    std::os::unix::fs::symlink("hostname", tree.join("etc/name")).expect("a link");
    std::fs::hard_link(tree.join("etc/hostname"), tree.join("etc/again")).expect("a link");
    let long = tree.join("deep/".repeat(40));
    std::fs::create_dir_all(&long).expect("deep");
    std::fs::write(long.join("file"), "deep").expect("a file");
    std::os::unix::fs::symlink("t/".repeat(80), tree.join("far")).expect("a link");
    let setxattr = Command::new("python3")
        .args([
            "-c",
            "import os, sys; os.setxattr(sys.argv[1], 'user.atomos', b'a value')",
        ])
        .arg(tree.join("etc/hostname"))
        .status()
        .expect("python3 runs");
    assert!(setxattr.success(), "this filesystem takes a user attribute");

    for (format, leave_out) in [
        ("gnu", &[][..]),
        ("posix", &[][..]),
        ("ustar", &["--exclude=./deep", "--exclude=./far"][..]),
        ("v7", &["--exclude=./deep", "--exclude=./far"][..]),
    ] {
        let archive = at.join(format!("{format}.tar"));
        let status = Command::new("tar")
            .arg(format!("--format={format}"))
            .args(["--xattrs", "--numeric-owner", "--sort=name"])
            .args(leave_out)
            .arg("-cf")
            .arg(&archive)
            .arg("-C")
            .arg(&tree)
            .arg(".")
            .status()
            .expect("tar runs");
        assert!(status.success(), "{format}");
        let bytes = std::fs::read(&archive).expect("the archive");
        let (mine, python) = (ours(&bytes), theirs(&archive));
        assert!(mine.len() >= 7, "{format}: {mine:?}");
        assert_eq!(mine, python, "{format}");
    }
    let _ = std::fs::remove_dir_all(&at);
}

/// A member the `tar` crate writes: a name, contents, an owner, a mode.
fn member() -> impl Strategy<Value = (String, Vec<u8>, u64, u32)> {
    (
        // No `.` or `..` component, which the writer would leave out or refuse.
        "[a-z][a-z0-9._-]{0,9}(/[a-z][a-z0-9._-]{0,39}){0,8}",
        prop::collection::vec(any::<u8>(), 0..1200),
        0u64..2_097_151,
        0u32..0o7777,
    )
}

proptest! {
    #[test]
    fn what_the_tar_crate_writes_is_what_this_reads(
        members in prop::collection::vec(member(), 0..6),
        gnu in any::<bool>(),
    ) {
        let mut builder = tar::Builder::new(Vec::new());
        for (name, contents, owner, mode) in &members {
            let mut header = if gnu { tar::Header::new_gnu() } else { tar::Header::new_ustar() };
            header.set_size(contents.len() as u64);
            header.set_mode(*mode);
            header.set_uid(*owner);
            header.set_gid(owner / 2);
            header.set_entry_type(tar::EntryType::Regular);
            // A name too long for the header goes as the format says: a GNU
            // long name, or POSIX's prefix -- or, past that, a PAX record.
            builder.append_data(&mut header, name, contents.as_slice()).expect("written");
        }
        let bytes = builder.into_inner().expect("finished");
        let mut reader = Reader::new(bytes.as_slice());
        for (name, contents, owner, mode) in &members {
            let read = reader.next_member().expect("it reads").expect("a member");
            prop_assert_eq!(&read.name, name.as_bytes());
            prop_assert_eq!(read.kind, Kind::Regular);
            prop_assert_eq!((read.uid, read.gid, read.mode), (*owner, owner / 2, *mode));
            prop_assert_eq!(&reader.contents(u64::MAX).expect("contents"), contents);
        }
        prop_assert!(reader.next_member().expect("the end").is_none());
    }

    #[test]
    fn any_bytes_are_read_or_refused(bytes in prop::collection::vec(any::<u8>(), 0..3000)) {
        let mut reader = Reader::new(bytes.as_slice());
        while let Ok(Some(_)) = reader.next_member() {
            let _ = reader.contents(1 << 20);
        }
    }
}
