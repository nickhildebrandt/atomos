// SPDX-License-Identifier: Apache-2.0

//! The finished image as the build's audit reads it for makeshifts (§7:
//! every parser boundary; CONTRIBUTING §3, "Nothing makeshift ships"): the
//! files of the tree are whoever wrote them -- a package, a module, a
//! `files:` copy -- and each is read as its reader reads it, a unit, a
//! drop-in, a udev rule, a PAM stack, sshd's configuration, a key's
//! options, a bus activation file, a desktop entry, `/etc/passwd`, kmod's
//! configuration, a template unit, and a program by its first line; a
//! unit, a rule and a program again through links to them. The readers'
//! grammars are all reached: systemd's continued lines, escapes,
//! specifiers and variables, udev's keys, operators and `e"..."` values,
//! and every wrapper's options.
//!
//! The input is the files' texts, one after another, separated by a NUL
//! byte, each given to the next place of [`PLACES`]. The reader answers,
//! never panics, and what it answers holds: every finding is a file of the
//! tree, every member it lists covers the finding it lists it for, and a
//! finding is listed, declared or unlisted, once. Its seeds are a unit
//! starting a shell through `env`, a unit with a privileged prefix, a udev
//! rule running a shell line, a PAM stack running a script, a project's
//! own service, a unit's escapes and a comment inside its continued line,
//! a udev rule's `e"..."` value, wrappers one inside another, a
//! template's specifiers, lines a carriage return ends, a PAM line
//! continued past a comment, a unit looked up elsewhere, and lookups a
//! `PATH`, a hidden path, `xargs`' input and another root move.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::LazyLock;

use atomos_config::makeshift::Makeshift;
use atomos_engine::makeshift::{audited, declared_units, found};
use atomos_modulekit::rootfs::{Content, Entry, Rootfs};

/// The units of the services the fuzzed machine declares: one,
/// `fuzzed`, read once from its configuration.
static DECLARED: LazyLock<BTreeSet<String>> = LazyLock::new(|| {
    let config = atomos_config::recommended::alone(
        "fuzz.atomos.yaml",
        "fuzz",
        "services:\n  - name: fuzzed\n    command: [/usr/bin/true]\n",
    )
    .expect("the fuzzed machine's configuration reads");
    declared_units(&config.services)
});

/// Where the input's files are written, in order, each with its mode.
const PLACES: [(&str, u32); 12] = [
    ("etc/systemd/system/fuzzed.service", 0o644),
    ("etc/systemd/system/ssh.service.d/fuzzed.conf", 0o644),
    ("usr/lib/udev/rules.d/90-fuzzed.rules", 0o644),
    ("etc/pam.d/fuzzed", 0o644),
    ("etc/ssh/sshd_config", 0o644),
    ("root/.ssh/authorized_keys", 0o600),
    ("usr/share/dbus-1/system-services/org.fuzzed.service", 0o644),
    ("usr/share/applications/fuzzed.desktop", 0o644),
    ("etc/passwd", 0o644),
    ("usr/lib/atomos/fuzzed", 0o755),
    ("etc/modprobe.d/fuzzed.conf", 0o644),
    ("etc/systemd/system/fuzzed@.service", 0o644),
];

/// A program of the tree's that is no script.
const BINARY: &[u8] = b"\x7fELF\x02\x01\x01\x00";

/// The tree of `data`: a shell, `env`, `busybox` and a binary, the links
/// every Debian image has, and the input's files.
fn tree(data: &[u8]) -> Option<Rootfs> {
    let mut entries = BTreeMap::new();
    for program in [
        "usr/bin/dash",
        "usr/bin/env",
        "usr/bin/busybox",
        "usr/bin/true",
    ] {
        entries.insert(program.to_owned(), Entry::file(BINARY, 0o755));
    }
    for (path, target) in [
        ("bin", "usr/bin"),
        ("usr/bin/sh", "dash"),
        ("usr/lib/atomos/helper", "/usr/bin/dash"),
    ] {
        let mut entry = Entry::file(Vec::new(), 0o777);
        entry.content = Content::Symlink(target.to_owned());
        entries.insert(path.to_owned(), entry);
    }
    for ((path, mode), text) in PLACES.iter().zip(data.split(|byte| *byte == 0)) {
        entries.insert((*path).to_owned(), Entry::file(text, *mode));
    }
    // A unit, a rule and a script each read again through a link of its
    // own, a drop-in through a linked directory, and a unit masked.
    for (path, target) in [
        ("etc/systemd/system/alias.service", "fuzzed.service"),
        (
            "etc/udev/rules.d/90-linked.rules",
            "/usr/lib/udev/rules.d/90-fuzzed.rules",
        ),
        ("usr/libexec/fuzzed", "/usr/lib/atomos/fuzzed"),
        ("etc/systemd/system/masked.service", "/dev/null"),
        ("etc/systemd/system/linked.service.d", "ssh.service.d"),
    ] {
        let mut entry = Entry::file(Vec::new(), 0o777);
        entry.content = Content::Symlink(target.to_owned());
        entries.insert(path.to_owned(), entry);
    }
    let directories: Vec<String> = entries
        .keys()
        .flat_map(|path| {
            path.match_indices('/')
                .map(|(at, _)| path[..at].to_owned())
                .collect::<Vec<_>>()
        })
        .collect();
    for directory in directories {
        entries
            .entry(directory)
            .or_insert_with(|| Entry::directory(0o755));
    }
    Rootfs::seeded(entries).ok()
}

fn exercise(data: &[u8]) {
    let Some(image) = tree(data) else {
        return;
    };
    // The fuzzed service is the project's own; the drop-in over sshd's is
    // not, whatever its text says.
    let declared = &*DECLARED;
    let every = match found(&image, declared) {
        Ok(every) => every,
        // A path round the tree's links ends the reading, said alike by both.
        Err(error) => {
            assert_eq!(
                audited(&image, declared).err(),
                Some(error),
                "a loop the judging said otherwise"
            );
            return;
        }
    };
    // A finding is at a file of the tree, or at the place a linked
    // directory gives one.
    let entries = image.entries();
    let placed = |path: &str| {
        entries.contains_key(path)
            || path.match_indices('/').any(|(at, _)| {
                matches!(
                    entries.get(&path[..at]).map(|entry| &entry.content),
                    Some(Content::Symlink(_))
                )
            })
    };
    for one in &every {
        assert!(
            placed(&one.finding.path),
            "a finding of no file of the tree: {:?}",
            one.finding
        );
    }
    let judged = audited(&image, declared).expect("as found read the tree");
    for (member, finding) in &judged.listed {
        assert_eq!(
            Makeshift::covering(finding),
            Some(*member),
            "a finding listed for a member that does not cover it"
        );
    }
    assert_eq!(
        judged.listed.len() + judged.declared.len() + judged.unlisted.len(),
        every.len(),
        "a finding judged other than once"
    );
}

/// Under AFL -- `cargo afl build` sets this -- the loop is AFL's.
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
        eprintln!("find_makeshifts: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}
