// SPDX-License-Identifier: Apache-2.0

//! Verifies: REQ-BUILD-6, REQ-BUILD-7, REQ-BUILD-8, REQ-BUILD-9. Technique: property. Oracle: invariant.
//! The caches the build makes from an image's finished tree (§7: every
//! parser boundary; roadmap M15.102): the linker's configuration and every
//! file it includes, its library directories' libraries by their sonames,
//! the journal's catalogue files, an icon theme's directories, and every unit
//! that asks whether `/etc` or `/var` needs an update, and the accounts a
//! `sysusers.d` file names with the image's own -- each written by whoever
//! wrote the package that ships it. The input is the files' texts, one after
//! another, separated by a NUL byte, each given to the next place of
//! [`PLACES`], and then a soname; beside them libraries are laid as a linker
//! lays them out, one with a soname and its link, one without, and one named
//! by that soname, whose other bytes `read_elf` fuzzes. The making ends in caches or in a message, never in a
//! panic, and what it makes holds: the stamps are laid last, every cache it
//! names is in the tree, and made again from the same tree it is the same
//! bytes. Its seeds are Debian's linker configuration with an include, a
//! catalogue entry, a theme of one icon, a unit nobody knows, and accounts
//! all made beside a soname whose numbers pass 2^31.

use atomos_modulekit::rootfs::Rootfs;

/// Where the input's files are written, in order: the linker's
/// configuration and an included file, a catalogue file, an icon theme's
/// description and an icon, a unit and a unit's drop-in, the accounts to
/// make and the image's users and groups.
const PLACES: [&str; 10] = [
    "/etc/ld.so.conf",
    "/etc/ld.so.conf.d/fuzzed.conf",
    "/usr/lib/systemd/catalog/fuzzed.de.catalog",
    "/usr/share/icons/fuzzed/index.theme",
    "/usr/share/icons/fuzzed/scalable/apps/fuzzed.svg",
    "/usr/lib/systemd/system/ldconfig.service",
    "/etc/systemd/system/fuzzed.service.d/fuzzed.conf",
    "/usr/lib/sysusers.d/fuzzed.conf",
    "/etc/passwd",
    "/etc/group",
];

/// A 64-bit x86 shared library as a linker lays one out, its soname
/// `soname` where it has one: the ELF header, a loadable segment and the
/// dynamic one, the dynamic section -- its string table, the table's size,
/// the soname -- and the strings.
fn library(soname: Option<&str>) -> Vec<u8> {
    const LOADED: u64 = 0x40_0000;
    let mut file = vec![0_u8; 64];
    file[..4].copy_from_slice(b"\x7fELF");
    file[4] = 2;
    file[5] = 1;
    file[6] = 1;
    file[16..18].copy_from_slice(&3_u16.to_le_bytes());
    file[18..20].copy_from_slice(&62_u16.to_le_bytes());
    file[32..40].copy_from_slice(&64_u64.to_le_bytes());
    file[54..56].copy_from_slice(&56_u16.to_le_bytes());
    file[56..58].copy_from_slice(&2_u16.to_le_bytes());
    let dynamic: u64 = 64 + 2 * 56;
    let strings = dynamic + 4 * 16;
    let names = [b"\0", soname.unwrap_or_default().as_bytes(), b"\0"].concat();
    for (kind, offset, address, length) in [
        (1_u32, 0, LOADED, 4096_u64),
        (2, dynamic, LOADED + dynamic, 4 * 16),
    ] {
        let mut header = vec![0_u8; 56];
        header[..4].copy_from_slice(&kind.to_le_bytes());
        header[8..16].copy_from_slice(&offset.to_le_bytes());
        header[16..24].copy_from_slice(&address.to_le_bytes());
        header[32..40].copy_from_slice(&length.to_le_bytes());
        file.extend(header);
    }
    let soname_entry = if soname.is_some() { (14, 1) } else { (21, 0) };
    for (tag, value) in [
        (5_u64, LOADED + strings),
        (10, names.len() as u64),
        soname_entry,
        (0, 0),
    ] {
        file.extend(tag.to_le_bytes());
        file.extend(value.to_le_bytes());
    }
    file.extend(names);
    file
}

/// The tree the input's files make, beside the libraries.
fn tree(data: &[u8]) -> Rootfs {
    let mut tree = Rootfs::new();
    for (place, contents) in [
        (
            "/usr/lib/x86_64-linux-gnu/libfuzzed.so.1.0",
            library(Some("libfuzzed.so.1")),
        ),
        ("/usr/local/lib/libother.so", library(None)),
    ] {
        tree.write(place, &contents, 0o644).expect("written");
    }
    tree.link(
        "/usr/lib/x86_64-linux-gnu/libfuzzed.so.1",
        "libfuzzed.so.1.0",
    )
    .expect("linked");
    let mut pieces = data.split(|byte| *byte == 0);
    for (place, contents) in PLACES.iter().zip(pieces.by_ref()) {
        if tree.write(place, contents, 0o644).is_err() {
            return tree;
        }
    }
    if let Some(soname) = pieces
        .next()
        .and_then(|soname| std::str::from_utf8(soname).ok())
    {
        tree.write(
            "/usr/lib/x86_64-linux-gnu/libnamed.so.2",
            &library(Some(soname)),
            0o644,
        )
        .expect("written");
    }
    tree
}

/// One run: the caches made from the input's tree.
fn exercise(data: &[u8]) {
    let mut tree = tree(data);
    let mut again = self::tree(data);
    match atomos_engine::image_caches::made(&mut tree) {
        Ok(written) => {
            assert_eq!(
                written[written.len() - 2..],
                ["/etc/.updated", "/var/.updated"]
            );
            assert!(written.iter().all(|path| tree.read(path).is_some()));
            atomos_engine::image_caches::made(&mut again).expect("made again");
            assert_eq!(again.entries(), tree.entries());
        }
        Err(error) => {
            let _ = error.to_string();
        }
    }
}

/// Under AFL — `cargo afl build` sets this — the loop is AFL's.
#[cfg(fuzzing)]
fn main() {
    afl::fuzz!(|data: &[u8]| {
        exercise(data);
    });
}

/// Without it, one input from stdin: how a crash gets reproduced.
#[cfg(not(fuzzing))]
fn main() {
    use std::io::Read as _;
    let mut data = Vec::new();
    if std::io::stdin().read_to_end(&mut data).is_err() {
        eprintln!("make_image_caches: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}
