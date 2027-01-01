// SPDX-License-Identifier: Apache-2.0

//! `atomos build --recipes-only`: a configuration's recipes -- what its
//! steps build from source -- said of a cache that holds them, as the
//! effect stage's recipes job leaves the store every test shares.

use std::path::Path;

use atomos_testkit::timeout::Timeout;

use super::atomos_test::shared_with_every_test;
use crate::common::copied;
use crate::common::manual::reader;
use crate::common::transcript::{held, shown};

/// The example projects it names.
const EXAMPLES: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../../examples");

/// What the command says of a cache that holds its recipes, in trycmd's
/// notation: `[..]` one field of a line -- on the kernel's two lines, the
/// box's edge after the white space its column leaves, and the rule after a
/// section's title --, white space beside one any run of it, `...` lines
/// left out.
const TRANSCRIPT: &str = "\
$ atomos build examples/office/gw01.atomos.yaml --recipes-only
\u{250c}\u{2500} Recipes [..]
...
\u{2502} OpenZFS 2.4.5, its userland [..] the cache [..] \u{2502}
\u{2502} OpenZFS 2.4.5, its modules for [..] [..] the cache [..] \u{2502}
\u{2502} the XDP ingress program [..] the cache [..] \u{2502}
\u{251c}\u{2500} Steps kept whole [..]
\u{2502} kernel: Install Linux kernel, firmware and microcode [..] the cache, its step's whole result with [..]
\u{2502} [..] recipes [..]
\u{2514}[..]
...
";

/// Where a failure names the transcript.
const AT: &str = "tests/acceptance/recipes.rs, TRANSCRIPT";

/// The transcript run in `at` by a reader whose cache is the one every test
/// shares, which the effect stage's recipes job warmed and the test only
/// reads (its recipes served only), run once first so that the cache holds
/// them: each command's status and output held to the transcript's.
///
/// Technique: example. Oracle: each recipe said in the cache once a build
/// kept it (the cache's specification, docs/build/cache.md).
pub(crate) fn said_of_a_cache_that_holds_them(at: &Path) {
    let home = at.join("home");
    shared_with_every_test(&home.join(".cache/atomos"));
    copied(Path::new(EXAMPLES), &at.join("examples"));
    let commands = shown(TRANSCRIPT);
    assert_eq!(commands.len(), 1, "{TRANSCRIPT}");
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
        .flat_map(|command| held(AT, command, &run(&command.command)))
        .collect();
    assert!(wrong.is_empty(), "{}", wrong.join("\n\n"));
}
