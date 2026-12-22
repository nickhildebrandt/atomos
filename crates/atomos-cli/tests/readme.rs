// SPDX-License-Identifier: Apache-2.0

//! Every `atomos` command the README shows is one the command line takes
//! (CONTRIBUTING §8, the owner's of 2026-12-17: the front door kept
//! current, always), read by the parser the program parses with,
//! `atomos_cli::command_line::command`, and the README read as the manual's pages are,
//! by the one reader of their blocks (`common::manual`).
//!
//! - **A command of a block** -- a line of a fenced block, its
//!   continuations joined, each command of it apart (`&&`, `||`, `;`,
//!   `|`), `sudo` and a prompt's `$ ` before it set aside -- whose program
//!   is `atomos` or a path ending in `/atomos` is taken by the grammar
//!   whole, as a reader would type it: `--help` and `--version` answer,
//!   and nothing else may be refused.
//! - **A command in the prose** -- an inline code span that begins with
//!   `atomos` -- names a command: the grammar takes its words and every
//!   option it shows, and it may leave out what the command requires, as
//!   a sentence naming `atomos publish` does.
//! - **The steps a new Debian 13 runs** are the blocks this reader sees
//!   under a `<!-- debian-13: <step> -->` line, each a `sh` block, and as
//!   many as the README has such lines: ci/readme.py, which writes them for
//!   the machine and holds their order, reads no block this reader does not.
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

use clap::error::ErrorKind;
use pulldown_cmark::{Event, Parser, Tag, TagEnd};

use common::manual::{Block, blocks_of, options};

/// The README, by the path ci/affected.py reads to run this test again
/// when it changes.
const README: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../../README.md");

/// What the line above a block a new Debian 13 runs says, before its step.
const STEP: &str = "debian-13:";

/// One `atomos` command the README shows.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Shown {
    /// Where: the README and the line.
    at: String,
    /// Its words, the program's first.
    words: Vec<String>,
    /// Whether it is a block's, typed whole, or the prose's, a name.
    whole: bool,
}

/// The README's text.
fn readme() -> String {
    std::fs::read_to_string(README).expect("the README is readable")
}

/// Whether a word is the atomos program: `atomos`, or a path to it.
fn is_atomos(word: &str) -> bool {
    word == "atomos" || word.ends_with("/atomos")
}

/// The words of one command of a block, from its program on, where it is
/// atomos: `sudo` and a prompt before it set aside.
fn atomos_words(command: &str) -> Option<Vec<String>> {
    let mut words: Vec<&str> = command.split_whitespace().collect();
    while words
        .first()
        .is_some_and(|word| matches!(*word, "$" | "sudo"))
    {
        words.remove(0);
    }
    let program = words.first()?;
    is_atomos(program).then(|| {
        std::iter::once("atomos")
            .chain(words.iter().skip(1).copied())
            .map(str::to_owned)
            .collect()
    })
}

/// The commands a block's text shows, each with the line it begins on,
/// counted from the block's first: continuations joined, comments gone,
/// each command of a line apart.
fn block_commands(text: &str) -> Vec<(usize, String)> {
    let mut found = Vec::new();
    let mut current = String::new();
    let mut first = None;
    for (offset, line) in text.lines().enumerate() {
        let line = if line.trim_start().starts_with('#') {
            ""
        } else {
            line.split(" #").next().unwrap_or(line).trim_end()
        };
        first.get_or_insert(offset);
        if let Some(continued) = line.strip_suffix('\\') {
            current.push_str(continued.trim());
            current.push(' ');
            continue;
        }
        current.push_str(line.trim());
        let begins = first.take().unwrap_or(offset);
        for command in current.split(['&', '|', ';']) {
            if !command.trim().is_empty() {
                found.push((begins, command.trim().to_owned()));
            }
        }
        current.clear();
    }
    found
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
        for (offset, command) in block_commands(&block.text) {
            if let Some(words) = atomos_words(&command) {
                found.push(Shown {
                    at: format!("README.md:{}", begins + 1 + offset),
                    words,
                    whole: true,
                });
            }
        }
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

/// Why the command line refuses a command shown, or nothing where it takes
/// it.
fn refused(command: &Shown) -> Option<String> {
    let Err(error) = atomos_cli::command_line::command().try_get_matches_from(&command.words)
    else {
        return None;
    };
    let answered = matches!(
        error.kind(),
        ErrorKind::DisplayHelp | ErrorKind::DisplayVersion
    );
    let named = !command.whole
        && matches!(
            error.kind(),
            ErrorKind::MissingRequiredArgument
                | ErrorKind::MissingSubcommand
                | ErrorKind::DisplayHelpOnMissingArgumentOrSubcommand
        );
    (!answered && !named).then(|| {
        format!(
            "{}: `{}` is not a command atomos takes: {}",
            command.at,
            command.words.join(" "),
            atomos_error::said(&error).trim_end()
        )
    })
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
