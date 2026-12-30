// SPDX-License-Identifier: Apache-2.0

//! The README held to the tree and to the command line (CONTRIBUTING §8,
//! the owner's of 2026-12-17: the front door kept current, always).
//!
//! - **Every `atomos` command it shows is one the command line takes**,
//!   each read by the one reader of a Markdown page's commands,
//!   `common::command_lines::shown_on_page` -- a block's typed whole, the
//!   prose's a name -- and held to the parser the program parses with,
//!   `atomos_cli::command_line::command`.
//! - **The steps a new Debian 13 runs** are the blocks this reader sees
//!   under a `<!-- debian-13: <step> -->` line, each a `sh` block, and as
//!   many as the README has such lines: `common::readme`, which writes them
//!   for the rehearsal and holds their order, reads no block this reader
//!   does not. The `build` step builds the programs by the one entry point
//!   (`atomos_programs::BUILT_BY`, decision 0318). Every command of every
//!   step is one the step means: a program of a closed list, and the one
//!   build as its own reader takes it -- so a lost `\` or a stray option
//!   line is refused at its line.
//! - **What it says of the tree is the tree's**, by `common::readme`: its
//!   fences at the first column, the steps a new Debian 13 runs (source,
//!   host, build, package, each a `sh` block directly under its
//!   `<!-- debian-13: <step> -->` line), the clone from the workspace's
//!   repository, and its status table the roadmap's share done. A test for
//!   each over the README, and the cases of each over a README of the
//!   test's own, every finding as it is said.
//!
//! The paths it names are the `docs` stage's rule C-DOCS-5's, as every
//! hand-written page's.

#[expect(
    dead_code,
    reason = "the README's reader and the commands' alone: this target runs no transcript"
)]
mod common;

use std::collections::BTreeMap;
use std::path::Path;

use common::command_lines::{Shown, refused, shown_on_page};
use common::manual::{Block, blocks_of};
use common::readme::{Inspection, Property, STEPS, Tree, findings, roadmap_shares, script};

/// The README, by the path the affected selection reads to run this test again
/// when it changes.
const README: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../../README.md");

/// The roadmap, whose rows' share done the status table is held to.
const ROADMAP: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../docs/planning/roadmap.md"
);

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

/// The README held to the tree: the workspace's `repository`, which this
/// package's manifest takes from `[workspace.package]`, and the roadmap's
/// rows.
fn inspected() -> Inspection {
    let text = readme();
    let roadmap =
        roadmap_shares(&std::fs::read_to_string(ROADMAP).expect("the roadmap is readable"));
    findings(
        &text,
        &Tree {
            repository: env!("CARGO_PKG_REPOSITORY"),
            roadmap: &roadmap,
        },
    )
}

/// What the README holds of `property`, its findings said and the test
/// failed where it has one.
fn holds(property: Property) -> Inspection {
    let inspection = inspected();
    let wrong = inspection.of(property);
    assert!(
        wrong.is_empty(),
        "{}\nthe README says what the tree is: mend the README, or the tree it names",
        wrong.join("\n")
    );
    inspection
}

#[test]
fn every_atomos_command_the_readme_shows_is_one_the_command_line_takes() {
    let text = readme();
    let commands = shown_on_page("README.md", &text);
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
/// where a line's `\` was lost --, and a `cargo xtask release programs`
/// whose words after `programs` the command's own reader refuses
/// (`atomos_programs::built_by::read`).
fn misrun(block: &Block) -> Vec<String> {
    let begins: usize = block
        .at
        .rsplit(':')
        .next()
        .and_then(|line| line.parse().ok())
        .expect("a block's place ends in its line");
    let entry: Vec<&str> = atomos_programs::BUILT_BY.split(' ').collect();
    let mut wrong = Vec::new();
    for (offset, line) in common::command_lines::lines_run(&block.text, false) {
        let at = format!("README.md:{}", begins + 1 + offset);
        for words in common::command_lines::commands_of(&line) {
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
                    "{at}: `{}` is refused: usage: cargo xtask release {}",
                    run.join(" "),
                    atomos_programs::built_by::USAGE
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
/// under `cargo xtask release programs` ran as commands of their own),
/// beside the forms a step takes: a class each, one representative.
#[test]
fn a_stray_option_line_a_lost_continuation_and_a_refused_word_are_refused_at_their_line() {
    let page = "# A\n\n<!-- debian-13: build -->\n```sh\n\
                sudo apt install git\n\
                cd atomos && git log -1\n\
                cargo xtask release programs \\\n    --tested\n\
                cargo xtask release programs\n    -p atomos-node \\\n    -p atomos-power\n\
                cargo xtask release programs -p atomos-node\n\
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
                "README.md:12: `cargo xtask release programs -p atomos-node` is refused: usage: \
                 cargo xtask release {}",
                atomos_programs::built_by::USAGE
            ),
            "README.md:15: `sudo` runs nothing".to_owned(),
            format!("README.md:16: `rm` {lost}"),
        ]
    );
}

#[test]
fn every_fence_of_the_readme_starts_at_its_line_s_first_column() {
    holds(Property::Fences);
}

#[test]
fn the_readme_shows_the_steps_a_new_debian_13_runs_each_once_in_order() {
    let inspection = holds(Property::Steps);
    println!(
        "the README: {} steps, {} rows inspected",
        inspection.steps, inspection.rows
    );
    assert_eq!(inspection.steps, STEPS.len());
}

#[test]
fn the_readme_clones_the_workspace_s_repository() {
    holds(Property::Source);
}

#[test]
fn every_status_row_of_the_readme_is_what_its_roadmap_rows_make_it() {
    holds(Property::Status);
}

#[test]
fn a_command_is_read_from_blocks_and_prose_alike() {
    let text = "# A\n\nRun `atomos publish` or `atomos --nonsense`, not `ls`.\n\n\
                ```sh\nmkdir x && cd x\nsudo atomos init --administrator ada # a comment\n\
                target/release/atomos \\\n    --version\n$ atomos build | tee log\n```\n";
    let words = |line: &str| -> Vec<String> { line.split(' ').map(str::to_owned).collect() };
    assert_eq!(
        shown_on_page("README.md", text),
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

/// A README as its tree says, of each property: a paragraph of inline code,
/// the four steps, the clone, the one build, and a status of each kind.
const GOOD: &str = "# x

`ci/run-all.sh` and `target/release/atomos` and `/usr/bin/atomos`, `a/<b>`.

<!-- debian-13: source -->
```sh
git clone https://example.org/x.git
cd x
```

<!-- debian-13: host -->
```sh
sudo bash ci/host-setup.sh   # the host
```

<!-- debian-13: build -->
```sh
cargo xtask release programs
```

<!-- debian-13: package -->
```sh
ci/release-package.sh --compile target/debian
```

## Status

| Capability | Status |
| --- | --- |
| Done | Available <!-- roadmap: M1.1 M1.2 --> |
| Half | In progress <!-- roadmap: M1.1 M1.3 --> |
| None | Planned <!-- roadmap: M1.3 --> |
";

/// A roadmap of four rows: two complete, one of them with a ` | ` in its
/// item, one not begun, and one whose share done is no number.
const ROADMAP_OF_GOOD: &str = "| ID | Item | Days | Done | Source |
| --- | --- | --- | --- | --- |
| M1.1 | a `x | y` in it | 1 | 100 | here |
| M1.2 | b | 0.5 | 100 | here |
| M1.3 | c | 2 | 0 | here |
| M1.4 | d | 2 | soon | here |
";

/// What is said of `readme`, held to the repository
/// `https://example.org/x` and [`ROADMAP_OF_GOOD`].
fn findings_of(readme: &str) -> Inspection {
    let roadmap: BTreeMap<String, Option<f64>> = roadmap_shares(ROADMAP_OF_GOOD);
    findings(
        readme,
        &Tree {
            repository: "https://example.org/x",
            roadmap: &roadmap,
        },
    )
}

/// What is said of [`GOOD`] with `from` replaced by `to`.
fn said_of_good_with(from: &str, to: &str) -> Vec<String> {
    assert!(GOOD.contains(from), "{from:?} is in the good README");
    findings_of(&GOOD.replacen(from, to, 1))
        .said()
        .into_iter()
        .map(str::to_owned)
        .collect()
}

#[test]
fn a_readme_the_tree_says_has_no_finding_and_is_read_whole() {
    let inspection = findings_of(GOOD);
    assert_eq!(inspection.said(), Vec::<&str>::new());
    assert_eq!((inspection.steps, inspection.rows), (4, 3));
}

#[test]
fn the_roadmap_s_share_done_is_read_from_the_right_and_none_where_it_is_no_number() {
    let shares = roadmap_shares(ROADMAP_OF_GOOD);
    assert_eq!(
        shares.into_iter().collect::<Vec<_>>(),
        [
            ("M1.1".to_owned(), Some(100.0)),
            ("M1.2".to_owned(), Some(100.0)),
            ("M1.3".to_owned(), Some(0.0)),
            ("M1.4".to_owned(), None),
        ]
    );
    assert_eq!(
        roadmap_shares("| M2.1 | a | 1 | 101 | here |\n| M2.2 | b | 1 | -1 | here |\n"),
        BTreeMap::from([("M2.1".to_owned(), None), ("M2.2".to_owned(), None)])
    );
}

#[test]
fn a_fence_indented_is_named_at_its_line() {
    assert_eq!(
        said_of_good_with("```sh\nsudo", "  ```sh\nsudo"),
        [
            "README.md:12: a fence starts at the line's first column, so that every reader reads \
          the same blocks"
        ]
    );
}

#[test]
fn a_step_missing_apart_from_its_block_or_marked_amiss_is_named() {
    assert_eq!(
        said_of_good_with("<!-- debian-13: host -->\n", ""),
        [
            "README.md: the steps a new Debian 13 runs are source, build, package, and are source, \
          host, build, package, each once, in that order"
        ]
    );
    assert_eq!(
        said_of_good_with(
            "<!-- debian-13: host -->\n```sh",
            "<!-- debian-13: host -->\n\n```sh"
        ),
        ["README.md:11: step host is not directly above a sh block"]
    );
    assert_eq!(
        said_of_good_with(
            "<!-- debian-13: host -->\n```sh",
            "<!-- debian-13: host -->\n```text"
        ),
        ["README.md:11: step host is not directly above a sh block"]
    );
    assert_eq!(
        said_of_good_with("<!-- debian-13: host -->", "<!-- debian-13: Host -->"),
        [
            "README.md:11: a step's mark is the line `<!-- debian-13: <step> -->`, its step of \
             lower-case letters and hyphens",
            "README.md: the steps a new Debian 13 runs are source, build, package, and are \
             source, host, build, package, each once, in that order",
        ]
    );
    assert_eq!(
        said_of_good_with("debian-13: build", "debian-13: package"),
        [
            "README.md: the steps a new Debian 13 runs are source, host, package, package, and are \
          source, host, build, package, each once, in that order"
        ]
    );
}

#[test]
fn a_clone_from_elsewhere_than_the_workspace_s_repository_is_named() {
    assert_eq!(
        said_of_good_with("https://example.org/x.git", "https://elsewhere.org/x.git"),
        [
            "README.md:7: `git clone https://elsewhere.org/x.git` fetches from elsewhere than the \
          workspace's repository, https://example.org/x.git"
        ]
    );
}

#[test]
fn a_status_row_its_roadmap_rows_do_not_make_is_named() {
    assert_eq!(
        said_of_good_with("| Half | In progress", "| Half | Available"),
        [
            "README.md:31: says Available, and its roadmap items (M1.1 100 %, M1.3 0 %) make it In \
          progress"
        ]
    );
    assert_eq!(
        said_of_good_with("| None | Planned", "| None | Soon"),
        ["README.md:32: \"Soon\" is no status; one of Available, In progress, Planned"]
    );
    assert_eq!(
        said_of_good_with("roadmap: M1.3 -->", "roadmap: M9.9 -->"),
        ["README.md:32: M9.9 is no row of docs/planning/roadmap.md"]
    );
    assert_eq!(
        said_of_good_with("roadmap: M1.3 -->", "roadmap: M1.4 -->"),
        ["README.md:32: M1.4 has no share done that can be read in docs/planning/roadmap.md"]
    );
    assert_eq!(
        said_of_good_with("roadmap: M1.3 -->", "roadmap: X1.3 -->"),
        ["README.md:32: the row names no roadmap item"]
    );
    assert_eq!(
        said_of_good_with(" <!-- roadmap: M1.3 -->", ""),
        ["README.md:32: a status row is `| <capability> | <status> <!-- roadmap: <id> ... --> |`"]
    );
    assert_eq!(
        said_of_good_with("## Status", "## State"),
        ["README.md: no `## Status` section, the table of what is built and what is planned"]
    );
}

#[test]
fn the_steps_are_one_script_each_after_the_line_that_names_it() {
    assert_eq!(
        script(GOOD),
        "printf '%s\\n' '### step: source'\ngit clone https://example.org/x.git\ncd x\n\
         printf '%s\\n' '### step: host'\nsudo bash ci/host-setup.sh   # the host\n\
         printf '%s\\n' '### step: build'\ncargo xtask release programs\n\
         printf '%s\\n' '### step: package'\nci/release-package.sh --compile target/debian\n"
    );
}
