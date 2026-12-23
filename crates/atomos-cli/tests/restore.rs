// SPDX-License-Identifier: Apache-2.0

//! `atomos restore`, as `docs/cli.md` shows it (Q-300, M10.7): its
//! transcript, which writes a restore order beside a machine's keys and is
//! therefore not one `tests/documented.rs` runs in the repository, run here
//! in a copy of `examples/` and held by the one rule of
//! `atomos_testkit::transcript` -- and the order it wrote, as the build
//! reads it; and a moment no backup can be at, refused in the command's own
//! words.

#[expect(
    dead_code,
    reason = "the transcripts' reader alone: this target runs one page's transcript"
)]
mod common;

use std::path::Path;

use atomos_testkit::timeout::Timeout;

use common::copied;
use common::manual::{blocks_of, reader};
use common::transcript::{Shown, held, shown};

/// The page the transcript is on.
const PAGE: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../../docs/cli.md");

/// The example projects it names.
const EXAMPLES: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../../examples");

/// A directory of the test's own holding a copy of `examples/` and a home
/// of the reader's own beside it, and what each of the `commands` of a
/// transcript shown at `at` did there that is not what it shows.
fn ran_in_a_copy(at: &str, commands: &[Shown]) -> (tempfile::TempDir, Vec<String>) {
    let own = tempfile::Builder::new()
        .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
        .expect("a directory of the test's own");
    let home = own.path().join("home");
    std::fs::create_dir(&home).expect("a home of the reader's own");
    copied(Path::new(EXAMPLES), &own.path().join("examples"));
    let mut wrong = Vec::new();
    for command in commands {
        let ran = reader(env!("CARGO_BIN_EXE_atomos"), own.path(), &home)
            .args(&command.command[1..])
            .timeout(Timeout::Start)
            .output()
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        wrong.extend(held(at, command, &ran));
    }
    (own, wrong)
}

#[test]
fn the_restore_transcript_says_what_atomos_restore_says_and_writes_the_order_the_build_reads() {
    let text = std::fs::read_to_string(PAGE).expect("docs/cli.md");
    let blocks = blocks_of(Path::new(PAGE), &text);
    let transcript = blocks
        .iter()
        .find(|block| block.fenced && block.text.starts_with("$ atomos restore "))
        .expect("docs/cli.md shows `atomos restore`");
    let commands = shown(&transcript.text);
    assert_eq!(commands.len(), 3, "{}", transcript.text);
    let (own, wrong) = ran_in_a_copy(&transcript.at, &commands);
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

/// Verifies: REQ-ENGINE-1. Technique: boundary. Oracle: specification
/// (`atomos restore`'s own refusal of a moment that is none, and its
/// failure's status, 1).
#[test]
fn a_moment_in_a_year_before_any_backup_is_refused_in_restore_s_own_words() {
    // The year 0000's January: a date whose day count once went below the
    // calendar's first year, which aborted the command.
    let transcript = "$ atomos restore examples/studio/files.atomos.yaml --at 00000101T000000Z
? 1
error: \"00000101T000000Z\" is not a moment as a backup's snapshot names one: YYYYMMDDTHHMMSSZ, \
in UTC, as `atomos restore` and the hub's list say them -- 20261214T020000Z
";
    let commands = shown(transcript);
    assert_eq!(commands.len(), 1, "{transcript}");
    let (own, wrong) = ran_in_a_copy(file!(), &commands);
    assert!(wrong.is_empty(), "{}", wrong.join("\n\n"));
    assert!(
        !own.path()
            .join("examples/studio/atomos.project.keys/files/restore.order")
            .exists(),
        "a refused restore orders nothing"
    );
}
