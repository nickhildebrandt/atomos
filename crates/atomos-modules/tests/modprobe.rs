// SPDX-License-Identifier: Apache-2.0

//! Every `modprobe.d` file atomos writes, read as kmod reads it: every module
//! that writes one in every case its golden copies hold, and the one
//! `atomos-init` writes of the ARC's share on the machine.
//!
//! kmod reads a backslash in its configuration as an escape and drops it, and
//! runs an `install` command through a shell: a shell's expression there is
//! not the expression the shell is given. The ARC's `install` command lost
//! its `sed`'s backslashes so, and ZFS no longer loaded (stage 3,
//! 2026-12-13). So no such file holds a backslash, a `$` or a backquote, and
//! `modprobe --showconfig` says back every line of it as it was written.

use std::path::{Path, PathBuf};

/// `/proc/meminfo` of a machine of 2 GiB, its first line.
const MEMINFO: &str = "MemTotal:        2014412 kB\n";

/// Each `modprobe.d` file the golden copies hold, by the copy and the path,
/// with its text; and the one `atomos-init` writes of the storage module's
/// share.
fn written() -> Vec<(String, String)> {
    let golden = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/golden");
    let mut copies = Vec::new();
    let mut directories = vec![golden.clone()];
    while let Some(directory) = directories.pop() {
        for entry in std::fs::read_dir(&directory).expect("the golden copies") {
            let path: PathBuf = entry.expect("an entry").path();
            if path.is_dir() {
                directories.push(path);
            } else {
                copies.push(path);
            }
        }
    }
    copies.sort();
    let mut files = Vec::new();
    for copy in &copies {
        let text = std::fs::read_to_string(copy).expect("a golden copy");
        let name = copy
            .strip_prefix(&golden)
            .unwrap_or(copy)
            .display()
            .to_string();
        let mut current: Option<(String, String)> = None;
        for line in text.lines() {
            if let Some(header) = line.strip_prefix("== ") {
                files.extend(current.take());
                current = header
                    .split_once("  ")
                    .map(|(path, _)| path)
                    .filter(|path| path.contains("/modprobe.d/"))
                    .map(|path| (format!("{name}: {path}"), String::new()));
            } else if let Some((_, text)) = current.as_mut() {
                text.push_str(line);
                text.push('\n');
            }
        }
        files.extend(current);
    }
    let share =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/golden/storage/office-gateway.txt");
    let share = std::fs::read_to_string(share).expect("the storage module's golden copy");
    let share = share
        .split("== /etc/atomos/zfs-arc-share ")
        .nth(1)
        .and_then(|rest| rest.split_once('\n'))
        .map(|(_, rest)| rest.split("\n== ").next().unwrap_or(rest))
        .expect("the ARC's share in the storage module's golden copy");
    let arc = atomos_init::arc::arc(share, MEMINFO).expect("the ARC's most");
    files.push((
        format!("atomos-init: /{}", atomos_init::arc::OPTIONS),
        arc.options(),
    ));
    files
}

/// The lines of `text` kmod acts on: neither empty nor a comment.
fn said(text: &str) -> impl Iterator<Item = &str> {
    text.lines()
        .map(str::trim)
        .filter(|line| !line.is_empty() && !line.starts_with('#'))
}

#[test]
fn no_modprobe_d_file_atomos_writes_holds_what_kmod_or_a_shell_would_change() {
    let files = written();
    // The bonding driver's option, the wireless country and the ARC's most
    // at least: a guard that finds nothing guards nothing.
    for wanted in [
        "90-atomos-bonding.conf",
        "90-atomos-wireless.conf",
        "atomos-zfs.conf",
    ] {
        assert!(
            files.iter().any(|(name, _)| name.ends_with(wanted)),
            "no {wanted} among {:?}",
            files.iter().map(|(name, _)| name).collect::<Vec<_>>()
        );
    }
    for (name, text) in &files {
        for line in said(text) {
            assert!(
                !line.contains(['\\', '$', '`']),
                "{name} says {line:?}: kmod drops a backslash, and a shell works out the rest"
            );
        }
    }
    // What this guard was written for, found.
    let garbled = "install zfs /sbin/modprobe --ignore-install zfs \
                   zfs_arc_max=$(( $(sed -n 's/^MemTotal: *\\([0-9]*\\) kB$/\\1/p' /proc/meminfo) \
                   * 1024 * 50 / 100 ))";
    assert!(said(garbled).all(|line| line.contains(['\\', '$'])));
}

/// What `modprobe --showconfig` says of `text`, read as its only file: the
/// image's modprobe, Debian's pinned (decision 0077).
fn configuration_read(text: &str) -> String {
    let temporary = tempfile::Builder::new()
        .prefix("atomos-modprobe-")
        .suffix(".conf")
        .tempfile_in(env!("CARGO_TARGET_TMPDIR"))
        .expect("a file of the test's own");
    std::fs::write(temporary.path(), text).expect("a file for modprobe to read");
    let out = atomos_testkit::run::pinned("/usr/sbin/modprobe")
        .arg(format!("--config={}", temporary.path().display()))
        .arg("--showconfig")
        .output()
        .expect("modprobe runs");
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).into_owned()
}

/// kmod's own reader says back every line of every file, as it was written.
#[test]
#[ignore = "an oracle: needs the pinned modprobe, and the mechanism stage runs it"]
fn modprobe_reads_every_file_atomos_writes_for_it_as_written() {
    for (name, text) in written() {
        let read_back = configuration_read(&text);
        for line in said(&text) {
            // kmod spells a module's name, every command's second word,
            // with underscores.
            let line = line
                .split_whitespace()
                .enumerate()
                .map(|(at, word)| {
                    if at == 1 {
                        word.replace('-', "_")
                    } else {
                        word.to_owned()
                    }
                })
                .collect::<Vec<_>>()
                .join(" ");
            assert!(
                read_back.lines().any(|read| read == line),
                "modprobe did not read {name}'s {line:?} as written"
            );
        }
    }
    // The line stage 3 found garbled, garbled here too: the oracle sees it.
    let garbled = "install zfs /bin/sh -c 's/\\(x\\)/\\1/'\n";
    assert!(
        !configuration_read(garbled)
            .lines()
            .any(|read| read == garbled.trim_end()),
        "modprobe read a backslash as written"
    );
}
