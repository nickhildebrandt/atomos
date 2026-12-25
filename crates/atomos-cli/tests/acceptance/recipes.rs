// SPDX-License-Identifier: Apache-2.0

//! `atomos build --recipes-only`, as docs/cli.md shows it: a configuration's
//! recipes -- what its steps build from source -- said of a cache that holds
//! them, as the effect stage's recipes job leaves the store every test
//! shares.

use std::path::Path;

use atomos_testkit::timeout::Timeout;

use super::atomos_test::shared_with_every_test;
use crate::common::copied;
use crate::common::manual::{blocks_of, reader};
use crate::common::transcript::{held, shown};

/// The page the transcript is on.
const PAGE: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../../docs/cli.md");

/// The example projects it names.
const EXAMPLES: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../../examples");

/// The transcript of `--recipes-only` run in `at` by a reader whose cache is
/// the one every test shares, which the effect stage's recipes job warmed
/// and the test only reads (its recipes served only), run once first as
/// the page shows a cache that holds them: each command's status and output
/// held to the page's.
pub(crate) fn said_as_the_page_shows(at: &Path) {
    let text = std::fs::read_to_string(PAGE).expect("docs/cli.md");
    let blocks = blocks_of(Path::new(PAGE), &text);
    let transcript = blocks
        .iter()
        .find(|block| block.fenced && block.text.contains(" --recipes-only"))
        .expect("docs/cli.md shows `atomos build --recipes-only`");
    let home = at.join("home");
    shared_with_every_test(&home.join(".cache/atomos"));
    copied(Path::new(EXAMPLES), &at.join("examples"));
    let commands = shown(&transcript.text);
    assert_eq!(commands.len(), 1, "{}", transcript.text);
    let run = |words: &[String]| {
        reader(crate::common::released::alone(), at, &home)
            .args(&words[1..])
            .timeout(Timeout::Build)
            .output()
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
    };
    let warmed = run(&commands[0].command);
    assert!(
        warmed.status.success(),
        "{}",
        String::from_utf8_lossy(&warmed.stdout)
    );
    let wrong: Vec<String> = commands
        .iter()
        .flat_map(|command| held(&transcript.at, command, &run(&command.command)))
        .collect();
    assert!(wrong.is_empty(), "{}", wrong.join("\n\n"));
}
