// SPDX-License-Identifier: Apache-2.0

//! `atomos restore` (Q-300, M10.7): the three commands a person runs to
//! order a restore of a machine's pools, confirm it and mistype a moment,
//! run in a copy of `examples/` -- the order is written beside a machine's
//! keys, so not in the repository -- and held by the one rule of
//! `atomos_testkit::transcript` to what each says; then the order it wrote,
//! as the build reads it.

#[expect(
    dead_code,
    reason = "the transcripts' reader alone: this target runs one transcript of its own"
)]
mod common;

use std::path::Path;

use atomos_testkit::timeout::Timeout;

use common::copied;
use common::manual::reader;
use common::transcript::{held, shown};

/// The example projects it names.
const EXAMPLES: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../../examples");

/// What a person runs and what each command says, in trycmd's notation:
/// `[..]` one field of a line -- here the order's id --, `? failed` after
/// a command that fails.
const TRANSCRIPT: &str = "\
$ atomos restore examples/studio/files.atomos.yaml --at 20261214T020000Z
note: The order [..] restores the pool projects of files as it was at 20261214T020000Z, from intranet's backups
note: It is in examples/studio/atomos.project.keys/files/restore.order, and the next image of files carries it: `atomos publish`, or `atomos build`, then `atomos install`
note: As it starts, files fetches the backups, holds each to being a snapshot it took and reads it whole, starts again and puts them in place; what they replace stays in projects/atomos-replaced, never mounted, until `atomos restore --confirm`
$ atomos restore examples/studio/files.atomos.yaml --confirm
note: It confirms the restore [..] of the pool projects: what that kept aside in projects/atomos-replaced is destroyed
note: It is in examples/studio/atomos.project.keys/files/restore.order, and the next image of files carries it: `atomos publish`, or `atomos build`, then `atomos install`
$ atomos restore examples/studio/files.atomos.yaml --at yesterday
? failed
error: \"yesterday\" is not a moment as a backup's snapshot names one: YYYYMMDDTHHMMSSZ, in UTC, as `atomos restore` and the hub's list say them -- 20261214T020000Z
";

/// Where a failure names the transcript.
const AT: &str = "tests/restore.rs, TRANSCRIPT";

/// Technique: state transition (an order, its confirmation, a refused
/// moment). Oracle: the notes and the refusal `atomos restore` is specified
/// to say, and the order's grammar (`Order::read`).
///
/// Verifies: Q-300.
#[test]
fn the_restore_transcript_says_what_atomos_restore_says_and_writes_the_order_the_build_reads() {
    let own = tempfile::Builder::new()
        .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
        .expect("a directory of the test's own");
    let home = own.path().join("home");
    std::fs::create_dir(&home).expect("a home of the reader's own");
    copied(Path::new(EXAMPLES), &own.path().join("examples"));
    let commands = shown(TRANSCRIPT);
    assert_eq!(commands.len(), 3, "{TRANSCRIPT}");
    let mut wrong = Vec::new();
    for command in &commands {
        let ran = reader(env!("CARGO_BIN_EXE_atomos"), own.path(), &home)
            .args(&command.command[1..])
            .timeout(Timeout::Start)
            .output()
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        wrong.extend(held(AT, command, &ran));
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
