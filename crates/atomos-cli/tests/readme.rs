// SPDX-License-Identifier: Apache-2.0

//! Every `atomos` command the README shows is one the command line takes
//! (CONTRIBUTING §8, the owner's of 2026-12-17: the front door kept
//! current, always), each read by the one reader of a Markdown page's
//! commands, `atomos_conformance::command_line::shown::shown_on_page` -- a
//! block's typed whole, the prose's a name -- and held to the parser the
//! program parses with, `atomos_cli::command_line::command`
//! (`common::command_lines::refused`).
//! - **The steps a new Debian 13 runs** are the blocks this reader sees
//!   under a `<!-- debian-13: <step> -->` line, each a `sh` block, and as
//!   many as the README has such lines: ci/readme.py, which writes them for
//!   the machine and holds their order, reads no block this reader does not.
//!   The `build` step builds the programs by the one entry point
//!   (`atomos_programs::BUILT_BY`, decision 0318). Every command of every
//!   step is one the step means: a program of a closed list, and the one
//!   build as its own reader takes it -- so a lost `\` or a stray option
//!   line is refused at its line.
//! - **Every Debian package it names** -- in the table of what each activity
//!   needs, and after `apt install` -- is a `package` row of ci/tools.tsv,
//!   the one list of what a machine needs, or the first step's own. The
//!   manual's requirements page shows the same table, line for line.
//!
//! The status table and the steps' order are `ci/readme.py`'s, in the
//! same contract stage; the paths it names are the `docs` stage's rule
//! C-DOCS-5's, as every hand-written page's.

#[expect(
    dead_code,
    reason = "the reader of a page's blocks and its parser's options alone: this target runs \
              no transcript"
)]
mod common;

use std::path::Path;

use atomos_conformance::command_line::shown::{Shown, shown_on_page};

use common::command_lines::{ATOMOS, refused};
use common::manual::{Block, blocks_of};

/// The README, by the path the affected selection reads to run this test again
/// when it changes.
const README: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../../README.md");

/// What the line above a block a new Debian 13 runs says, before its step.
const STEP: &str = "debian-13:";

/// The README's text.
fn readme() -> String {
    std::fs::read_to_string(README).expect("the README is readable")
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
    let commands = shown_on_page("README.md", &text, ATOMOS);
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
    let commands: Vec<Vec<String>> =
        atomos_conformance::command_line::shown::lines_run(&build.text, false)
            .into_iter()
            .flat_map(|(_, line)| atomos_conformance::command_line::shown::commands_of(&line))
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

/// The programs a step a new Debian 13 runs may start, by name: the
/// package manager, Git, the shell's `cd`, cargo and atomos -- each also
/// after `sudo`.
const RUN: [&str; 5] = ["apt", "git", "cd", "cargo", "atomos"];

/// And by the place they are in: the repository's scripts and the
/// programs the build wrote.
const RUN_FROM: [&str; 2] = ["ci/", "target/release/"];

/// What is wrong with the commands of `block`, a step a new Debian 13 runs,
/// each at its line of the README: every logical line, its continuations
/// joined, read as a shell reads it; a command whose program is none the
/// step may run ([`RUN`], [`RUN_FROM`]) -- an option on a line of its own,
/// where a line's `\` was lost --, and a `cargo xtask build programs`
/// whose words after `programs` the command's own flags refuse, read by the
/// one reader of command lines (`atomos_programs::built_by::read`).
fn misrun(block: &Block) -> Vec<String> {
    let begins: usize = block
        .at
        .rsplit(':')
        .next()
        .and_then(|line| line.parse().ok())
        .expect("a block's place ends in its line");
    let entry: Vec<&str> = atomos_programs::BUILT_BY.split(' ').collect();
    let mut wrong = Vec::new();
    for (offset, line) in atomos_conformance::command_line::shown::lines_run(&block.text, false) {
        let at = format!("README.md:{}", begins + 1 + offset);
        for words in atomos_conformance::command_line::shown::commands_of(&line) {
            let run = match words.as_slice() {
                [sudo, rest @ ..] if sudo == "sudo" => rest,
                all => all,
            };
            let Some(program) = run.first() else {
                wrong.push(format!("{at}: `sudo` runs nothing"));
                continue;
            };
            if !RUN.contains(&program.as_str())
                && !RUN_FROM.iter().any(|place| program.starts_with(place))
            {
                wrong.push(format!(
                    "{at}: `{program}` is no program a step may run ({}, or one under {}): \
                     a line whose `\\` was lost?",
                    RUN.join(", "),
                    RUN_FROM.join(" or ")
                ));
                continue;
            }
            if run.len() >= entry.len()
                && run.iter().zip(&entry).all(|(word, part)| word == part)
                && atomos_programs::built_by::read(&run[entry.len()..]).is_none()
            {
                wrong.push(format!(
                    "{at}: `{}` is refused: see `{} --help`",
                    run.join(" "),
                    atomos_programs::BUILT_BY
                ));
            }
        }
    }
    wrong
}

/// Verifies: REQ-CI-6191. Technique: exhaustive. Oracle: specification.
///
/// Every command of every step a new Debian 13 runs is one the step
/// means: a program of the closed list, and the one build of the programs
/// as its own reader takes it -- the README's own blocks, every one.
#[test]
fn every_command_a_new_machine_runs_is_one_its_step_means() {
    let (marked, _) = steps(&readme());
    let wrong: Vec<String> = marked.iter().flat_map(misrun).collect();
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// Verifies: REQ-CI-6191. Technique: partition. Oracle: specification.
///
/// A stray option line, a lost `\` and a word the one build refuses are
/// each refused at their line (readmebuild, 2026-12-29: three `-p` lines
/// under the build of the programs ran as commands of their own),
/// beside the forms a step takes: a class each, one representative.
#[test]
fn a_stray_option_line_a_lost_continuation_and_a_refused_word_are_refused_at_their_line() {
    let page = "# A\n\n<!-- debian-13: build -->\n```sh\n\
                sudo apt install git\n\
                cd atomos && git log -1\n\
                cargo xtask build programs \\\n    --tested\n\
                cargo xtask build programs\n    -p atomos-node \\\n    -p atomos-power\n\
                cargo xtask build programs -p atomos-node\n\
                ci/release-package.sh --compile target/debian\n\
                target/release/atomos --version # a comment\n\
                sudo\n\
                rm -rf target\n\
                ```\n";
    let (marked, wrong) = steps(page);
    assert_eq!(wrong, Vec::<String>::new());
    let wrong = misrun(&marked[0]);
    let lost = "is no program a step may run (apt, git, cd, cargo, atomos, or one under ci/ or \
                target/release/): a line whose `\\` was lost?";
    assert_eq!(
        wrong,
        [
            format!("README.md:10: `-p` {lost}"),
            format!(
                "README.md:12: `cargo xtask build programs -p atomos-node` is refused: see `{} \
                 --help`",
                atomos_programs::BUILT_BY
            ),
            "README.md:15: `sudo` runs nothing".to_owned(),
            format!("README.md:16: `rm` {lost}"),
        ]
    );
}

#[test]
fn every_step_a_new_machine_runs_is_a_block_this_reader_sees() {
    let (marked, wrong) = steps(&readme());
    assert!(!marked.is_empty(), "the README marks no step");
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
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

/// The one list of what a machine needs (decision 0200).
const TOOLS: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../../ci/tools.tsv");

/// The heading of the table of what each activity needs, whose last column
/// names Debian's packages.
const NEEDED: &str = "## What you need";

/// Every Debian package `text` names, each at its line of the README: what
/// an `apt install` of any block installs, a package's file aside, and what
/// the last column of the table under [`NEEDED`] names; and, second, the
/// ones the step `source` installs.
fn packages(text: &str) -> (Vec<(usize, String)>, Vec<String>) {
    let (mut named, mut first) = (Vec::new(), Vec::new());
    for block in blocks_of(Path::new("README.md"), text) {
        let begins: usize = block
            .at
            .rsplit(':')
            .next()
            .and_then(|line| line.parse().ok())
            .expect("a block's place ends in its line");
        for (offset, line) in atomos_conformance::command_line::shown::lines_run(&block.text, false)
        {
            for words in atomos_conformance::command_line::shown::commands_of(&line) {
                let words: Vec<&str> = words.iter().map(String::as_str).collect();
                let (["sudo", "apt", "install", packages @ ..] | ["apt", "install", packages @ ..]) =
                    words.as_slice()
                else {
                    continue;
                };
                for package in packages.iter().filter(|package| !package.contains('/')) {
                    named.push((begins + 1 + offset, (*package).to_owned()));
                    if block.said_above.as_deref() == Some("debian-13: source") {
                        first.push((*package).to_owned());
                    }
                }
            }
        }
    }
    let table = text
        .lines()
        .enumerate()
        .skip_while(|(_, line)| *line != NEEDED)
        .skip(1)
        .take_while(|(_, line)| !line.starts_with("## "))
        .filter(|(_, line)| line.starts_with('|'));
    for (index, line) in table {
        let last = line.trim_end_matches('|').rsplit('|').next();
        let codes = last.unwrap_or_default().split('`').skip(1).step_by(2);
        named.extend(codes.map(|package| (index + 1, package.to_owned())));
    }
    (named, first)
}

/// The packages `text` names that are neither a `package` row of `tools`,
/// the one list's text, nor installed by the README's first step, which the
/// build program needs before it can read that list.
fn unlisted(text: &str, tools: &str) -> Vec<String> {
    let listed: Vec<&str> = tools
        .lines()
        .filter_map(|row| row.strip_prefix("package\t")?.split('\t').next())
        .collect();
    let (named, first) = packages(text);
    named
        .into_iter()
        .filter(|(_, package)| !listed.contains(&package.as_str()) && !first.contains(package))
        .map(|(line, package)| {
            format!("README.md:{line}: {package} is no package row of ci/tools.tsv")
        })
        .collect()
}

#[test]
fn every_debian_package_the_readme_names_is_one_the_host_s_list_has() {
    let text = readme();
    let tools = std::fs::read_to_string(TOOLS).expect("ci/tools.tsv is readable");
    let table = text.find(NEEDED).expect("the table of what is needed");
    assert!(
        packages(&text[table..]).0.len() > 10,
        "the table of what is needed names Debian's packages"
    );
    let wrong = unlisted(&text, &tools);
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// The manual's page that shows the same table, for who reads no README.
const REQUIREMENTS: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../manual/src/overview/requirements.md"
);

/// The table of what each activity needs, as `text` shows it: from its
/// heading row to its last.
fn needs(text: &str) -> Vec<&str> {
    text.lines()
        .skip_while(|line| !line.starts_with("| To | You need |"))
        .take_while(|line| line.starts_with('|'))
        .collect()
}

#[test]
fn the_manual_shows_the_readme_s_table_of_what_each_activity_needs() {
    let (readme, page) = (
        readme(),
        std::fs::read_to_string(REQUIREMENTS).expect("the manual's page is readable"),
    );
    assert!(needs(&readme).len() > 10, "the README shows the table");
    // The manual is built from its own directory alone, so the table is in
    // both, line for line.
    assert_eq!(
        needs(&page),
        needs(&readme),
        "manual/src/overview/requirements.md shows another table than README.md: copy the README's"
    );
}

#[test]
fn a_package_the_host_s_list_lacks_is_named_at_its_line() {
    let page = "# A\n\n<!-- debian-13: source -->\n```sh\nsudo apt install git rustup\n```\n\n\
                ```sh\nsudo apt install ./a_*.deb qemu other\n```\n\n\
                ## What you need\n\n| To | You need | Package |\n| --- | --- | --- |\n\
                | Get it | `git` and `curl` | `git` `rustup` |\n| Test it | | `qemux` |\n\n\
                ## Next\n\n| A | `b` |\n";
    assert_eq!(
        unlisted(
            page,
            "# kind\tname\npackage\tgit\t-\npackage\tqemu\t-\ncargo\tother\t1\n"
        ),
        [
            "README.md:9: other is no package row of ci/tools.tsv",
            "README.md:17: qemux is no package row of ci/tools.tsv",
        ]
    );
}
