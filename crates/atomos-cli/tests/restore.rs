// SPDX-License-Identifier: Apache-2.0

//! `atomos restore`, as `docs/cli.md` shows it (Q-300, M10.7): its
//! transcript, which writes a restore order beside a machine's keys and is
//! therefore not one `tests/documented.rs` runs in the repository, run here
//! in a copy of `examples/` and held by the one rule of
//! `atomos_testkit::transcript` -- and the order it wrote, as the build
//! reads it.

#[expect(
    dead_code,
    reason = "the transcripts' reader alone: this target runs one page's transcript"
)]
mod common;

use std::path::Path;

use atomos_testkit::timeout::Timeout;

use common::manual::{blocks_of, reader};
use common::transcript::{held, shown};

/// The page the transcript is on.
const PAGE: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../../docs/cli.md");

/// The example projects it names.
const EXAMPLES: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../../examples");

/// `from` copied whole to `to`.
fn copied(from: &Path, to: &Path) {
    std::fs::create_dir_all(to).expect("a directory");
    for entry in std::fs::read_dir(from).expect("a directory of examples/") {
        let entry = entry.expect("listed");
        let path = entry.path();
        if path.is_dir() {
            copied(&path, &to.join(entry.file_name()));
        } else {
            std::fs::copy(&path, to.join(entry.file_name())).expect("copied");
        }
    }
}

#[test]
fn the_restore_transcript_says_what_atomos_restore_says_and_writes_the_order_the_build_reads() {
    let text = std::fs::read_to_string(PAGE).expect("docs/cli.md");
    let blocks = blocks_of(Path::new(PAGE), &text);
    let transcript = blocks
        .iter()
        .find(|block| block.fenced && block.text.starts_with("$ atomos restore "))
        .expect("docs/cli.md shows `atomos restore`");
    let own = tempfile::Builder::new()
        .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
        .expect("a directory of the test's own");
    let home = own.path().join("home");
    std::fs::create_dir(&home).expect("a home of the reader's own");
    copied(Path::new(EXAMPLES), &own.path().join("examples"));
    let commands = shown(&transcript.text);
    assert_eq!(commands.len(), 3, "{}", transcript.text);
    let mut wrong = Vec::new();
    for command in &commands {
        let ran = reader(env!("CARGO_BIN_EXE_atomos"), own.path(), &home)
            .args(&command.command[1..])
            .timeout(Timeout::Start.duration())
            .output()
            .expect("atomos runs");
        wrong.extend(held(&transcript.at, command, &ran));
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n\n"));
    // The order the last of them left: the confirmation of the restore the
    // first ordered, which `atomos build` carries into the next image.
    let order = std::fs::read_to_string(
        own.path()
            .join("examples/studio/atomos.project.keys/files/restore.order"),
    )
    .expect("the order");
    let lines: Vec<&str> = order
        .lines()
        .filter(|line| !line.starts_with('#'))
        .collect();
    let [line] = lines.as_slice() else {
        panic!("one order a pool: {order}");
    };
    assert!(line.starts_with("confirm projects "), "{order}");
    assert!(
        atomos_config::schema::backup::Order::read(line).is_ok(),
        "{order}"
    );
}
