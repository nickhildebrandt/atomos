// SPDX-License-Identifier: Apache-2.0

//! Every `atomos` command the README shows is one the command line takes
//! (CONTRIBUTING §8, the owner's of 2026-12-17: the front door kept
//! current, always), read by the parser the program parses with,
//! `atomos_cli::command_line::command`, and the README read as the manual's pages are,
//! by the one reader of their blocks (`common::manual`).
//!
//! - **A command of a block** -- a line of a fenced block, read as a shell
//!   reads it by the one reader of a page's commands
//!   (`common::command_lines`): its continuations joined, each command of
//!   it apart (`&&`, `||`, `;`, `|`), `sudo` and a prompt's `$ ` before it
//!   set aside -- whose program is `atomos` or a path ending in `/atomos`
//!   is taken by the grammar whole, as a reader would type it: `--help`
//!   and `--version` answer, and nothing else may be refused.
//! - **A command in the prose** -- an inline code span that begins with
//!   `atomos` -- names a command: the grammar takes its words and every
//!   option it shows, and it may leave out what the command requires, as
//!   a sentence naming `atomos publish` does.
//! - **The steps a new Debian 13 runs** are the blocks this reader sees
//!   under a `<!-- debian-13: <step> -->` line, each a `sh` block, and as
//!   many as the README has such lines: ci/readme.py, which writes them for
//!   the machine and holds their order, reads no block this reader does not.
//!   The `build` step builds the programs by the one entry point
//!   (`atomos_programs::BUILT_BY`, decision 0318).
//!
//! The paths, the status table and the steps' order are `ci/readme.py`'s,
//! in the same contract stage.

#[expect(
    dead_code,
    reason = "the reader of a page's blocks and its parser's options alone: this target runs \
              no transcript"
)]
mod common;

use std::path::Path;

use pulldown_cmark::{Event, Parser, Tag, TagEnd};

use common::command_lines::{Shown, refused, shown_in};
use common::manual::{Block, blocks_of, options};

/// The README, by the path ci/affected.py reads to run this test again
/// when it changes.
const README: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../../README.md");

/// What the line above a block a new Debian 13 runs says, before its step.
const STEP: &str = "debian-13:";

/// The README's text.
fn readme() -> String {
    std::fs::read_to_string(README).expect("the README is readable")
}

/// The line of `text` that `at`, a byte of it, is on.
fn line_at(text: &str, at: usize) -> usize {
    text[..at].matches('\n').count() + 1
}

/// Every `atomos` command `text`, the README, shows: its blocks' and its
/// prose's.
fn shown(text: &str) -> Vec<Shown> {
    let mut found = Vec::new();
    for block in blocks_of(Path::new("README.md"), text) {
        let begins: usize = block
            .at
            .rsplit(':')
            .next()
            .and_then(|line| line.parse().ok())
            .expect("a block's place ends in its line");
        found.extend(shown_in(&block.text, "README.md", begins + 1, false));
    }
    let mut inside = false;
    for (event, range) in Parser::new_ext(text, options()).into_offset_iter() {
        match event {
            Event::Start(Tag::CodeBlock(_)) => inside = true,
            Event::End(TagEnd::CodeBlock) => inside = false,
            Event::Code(span) if !inside => {
                let words: Vec<String> = span.split_whitespace().map(str::to_owned).collect();
                if words.first().is_some_and(|word| word == "atomos") {
                    found.push(Shown {
                        at: format!("README.md:{}", line_at(text, range.start)),
                        words,
                        whole: false,
                    });
                }
            }
            _ => {}
        }
    }
    found
}

/// The blocks a new Debian 13 runs, as this reader sees them, and what is
/// wrong with them: one that is no `sh` block, and a marking line no block
/// is under.
fn steps(text: &str) -> (Vec<Block>, Vec<String>) {
    let marked: Vec<Block> = blocks_of(Path::new("README.md"), text)
        .into_iter()
        .filter(|block| {
            block
                .said_above
                .as_deref()
                .is_some_and(|said| said.starts_with(STEP))
        })
        .collect();
    let mut wrong: Vec<String> = marked
        .iter()
        .filter(|block| !block.fenced || block.language() != Some("sh"))
        .map(|block| format!("{}: a step a new Debian 13 runs is a sh block", block.at))
        .collect();
    let lines = text
        .lines()
        .filter(|line| line.starts_with(&format!("<!-- {STEP}")))
        .count();
    if lines != marked.len() {
        wrong.push(format!(
            "the README marks {lines} steps, and {} blocks are under a mark",
            marked.len()
        ));
    }
    (marked, wrong)
}

#[test]
fn every_atomos_command_the_readme_shows_is_one_the_command_line_takes() {
    let text = readme();
    let commands = shown(&text);
    let wrong: Vec<String> = commands.iter().filter_map(refused).collect();
    println!(
        "{} commands of the README held to the grammar, {} of them typed whole",
        commands.len(),
        commands.iter().filter(|command| command.whole).count()
    );
    assert!(
        commands.iter().any(|command| command.whole),
        "the README shows no atomos command to type"
    );
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// Verifies: REQ-CI-493.
/// Requirement: the README builds the programs as a release builds them,
/// by the one entry point (decision 0318): its `build` step's first command
/// is that command, whole, and the only one of the step that builds --
/// never a `cargo build` of a part of the set, which cargo would resolve
/// with other features. Technique: the step's commands, read as a shell
/// reads them by the one reader of a page's commands. Oracle:
/// `atomos_programs::BUILT_BY`.
#[test]
fn the_readme_builds_the_programs_by_the_one_entry_point() {
    let (marked, _) = steps(&readme());
    let build = marked
        .iter()
        .find(|block| block.said_above.as_deref() == Some(format!("{STEP} build").as_str()))
        .expect("the README's build step");
    let commands: Vec<Vec<String>> = common::command_lines::lines_run(&build.text, false)
        .into_iter()
        .flat_map(|(_, line)| common::command_lines::commands_of(&line))
        .collect();
    let entry: Vec<String> = atomos_programs::BUILT_BY
        .split(' ')
        .map(str::to_owned)
        .collect();
    assert_eq!(commands.first(), Some(&entry), "{}", build.text);
    assert_eq!(
        commands
            .iter()
            .filter(|words| words.first().map(String::as_str) == Some("cargo"))
            .collect::<Vec<_>>(),
        [&entry],
        "{}",
        build.text
    );
}

#[test]
fn every_step_a_new_machine_runs_is_a_block_this_reader_sees() {
    let (marked, wrong) = steps(&readme());
    assert!(!marked.is_empty(), "the README marks no step");
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

#[test]
fn a_command_is_read_from_blocks_and_prose_alike() {
    let text = "# A\n\nRun `atomos publish` or `atomos --nonsense`, not `ls`.\n\n\
                ```sh\nmkdir x && cd x\nsudo atomos init --administrator ada # a comment\n\
                target/release/atomos \\\n    --version\n$ atomos build | tee log\n```\n";
    let words = |line: &str| -> Vec<String> { line.split(' ').map(str::to_owned).collect() };
    assert_eq!(
        shown(text),
        [
            Shown {
                at: "README.md:7".to_owned(),
                words: words("atomos init --administrator ada"),
                whole: true,
            },
            Shown {
                at: "README.md:8".to_owned(),
                words: words("atomos --version"),
                whole: true,
            },
            Shown {
                at: "README.md:10".to_owned(),
                words: words("atomos build"),
                whole: true,
            },
            Shown {
                at: "README.md:3".to_owned(),
                words: words("atomos publish"),
                whole: false,
            },
            Shown {
                at: "README.md:3".to_owned(),
                words: words("atomos --nonsense"),
                whole: false,
            },
        ]
    );
}

#[test]
fn a_command_the_grammar_refuses_is_named_where_it_stands() {
    let command = |line: &str, whole: bool| Shown {
        at: "README.md:1".to_owned(),
        words: line.split(' ').map(str::to_owned).collect(),
        whole,
    };
    for taken in [
        command("atomos --version", true),
        command("atomos --help", true),
        command("atomos validate", true),
        command("atomos init --administrator ada", true),
        command("atomos publish", false),
        command("atomos vault", false),
        command("atomos", false),
    ] {
        assert_eq!(refused(&taken), None, "{taken:?}");
    }
    for (wrong, why) in [
        (command("atomos publish", true), "--at"),
        (command("atomos vault", true), "Usage: atomos vault"),
        (command("atomos frobnicate", true), "frobnicate"),
        (command("atomos frobnicate", false), "frobnicate"),
        (command("atomos validate --nonsense", false), "--nonsense"),
    ] {
        let said = refused(&wrong).expect("refused");
        assert!(
            said.starts_with(&format!(
                "README.md:1: `{}` is not a command atomos takes: ",
                wrong.words.join(" ")
            )) && said.contains(why),
            "{said}"
        );
    }
}

#[test]
fn a_step_is_a_sh_block_under_its_mark() {
    let good = "# A\n\n<!-- debian-13: source -->\n```sh\ngit clone x\n```\n";
    let (marked, wrong) = steps(good);
    assert_eq!(marked.len(), 1);
    assert_eq!(wrong, Vec::<String>::new());
    let (_, wrong) = steps("# A\n\n<!-- debian-13: source -->\n```text\nx\n```\n");
    assert_eq!(
        wrong,
        ["README.md:4: a step a new Debian 13 runs is a sh block"]
    );
    let (_, wrong) = steps("# A\n\n<!-- debian-13: source -->\n\nSome words.\n\n```sh\nx\n```\n");
    assert_eq!(
        wrong,
        ["the README marks 1 steps, and 0 blocks are under a mark"]
    );
}
