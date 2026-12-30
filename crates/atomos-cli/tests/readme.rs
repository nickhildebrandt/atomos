// SPDX-License-Identifier: Apache-2.0

//! The README held to the tree and to the command line (CONTRIBUTING §8,
//! the owner's of 2026-12-17: the front door kept current, always).
//!
//! - **Every `atomos` command it shows is one the command line takes**,
//!   each read by the one reader of a Markdown page's commands,
//!   `common::command_lines::shown_on_page` -- a block's typed whole, the
//!   prose's a name -- and held to the parser the program parses with,
//!   `atomos_cli::command_line::command`.
//! - **What it says of the tree is the tree's**, by `common::readme`: its
//!   fences at the first column, every path it names, the steps a new
//!   Debian 13 runs (source, host, build, package, each a `sh` block
//!   directly under its `<!-- debian-13: <step> -->` line), the clone from
//!   the workspace's repository, the packages it builds the release's
//!   programs', and its status table the roadmap's share done. A test for
//!   each over the README, and the cases of each over a README of the
//!   test's own, every finding as it is said.

#[expect(
    dead_code,
    reason = "the README's reader and the commands' alone: this target runs no transcript"
)]
mod common;

use std::collections::BTreeMap;
use std::path::Path;

use common::command_lines::{Shown, refused, shown_on_page};
use common::readme::{Inspection, Property, STEPS, Tree, findings, roadmap_shares, script};

/// The README, by the path ci/affected.py reads to run this test again
/// when it changes.
const README: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../../README.md");

/// The roadmap, whose rows' share done the status table is held to.
const ROADMAP: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../docs/planning/roadmap.md"
);

/// The README's text.
fn readme() -> String {
    std::fs::read_to_string(README).expect("the README is readable")
}

/// The README held to the tree: a path to the repository's files, from
/// the directory the README is in, as a Markdown page's relative paths are
/// read; the workspace's `repository`, which this package's manifest takes
/// from `[workspace.package]`; the packages of the programs a release
/// ships -- this package's `atomos` and every program the one table of
/// programs puts beside it (`atomos_programs::beside`, decision 0264),
/// which `tests/released.rs` holds to the Debian package's assets -- and
/// the roadmap's rows.
fn inspected() -> Inspection {
    let text = readme();
    let directory = Path::new(README)
        .parent()
        .expect("the README is in a directory");
    let exists = |path: &str| directory.join(path).exists();
    let packages: Vec<&str> = std::iter::once(env!("CARGO_PKG_NAME"))
        .chain(
            atomos_programs::beside()
                .into_iter()
                .map(|program| program.package),
        )
        .collect();
    let roadmap =
        roadmap_shares(&std::fs::read_to_string(ROADMAP).expect("the roadmap is readable"));
    findings(
        &text,
        &Tree {
            exists: &exists,
            repository: env!("CARGO_PKG_REPOSITORY"),
            packages: &packages,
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

#[test]
fn every_fence_of_the_readme_starts_at_its_line_s_first_column() {
    holds(Property::Fences);
}

#[test]
fn every_path_the_readme_names_is_the_repository_s() {
    let inspection = holds(Property::Paths);
    println!(
        "the README: {} paths, {} steps, {} rows inspected",
        inspection.paths, inspection.steps, inspection.rows
    );
    assert!(inspection.paths > 0, "the README names no path");
}

#[test]
fn the_readme_shows_the_steps_a_new_debian_13_runs_each_once_in_order() {
    let inspection = holds(Property::Steps);
    assert_eq!(inspection.steps, STEPS.len());
}

#[test]
fn the_readme_clones_the_workspace_s_repository() {
    holds(Property::Source);
}

#[test]
fn the_readme_builds_the_packages_of_the_release_s_programs() {
    holds(Property::Programs);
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

/// A README as the tree of [`THERE`] says, of each property: a path that
/// is there and three that are none of the repository's (a build's, an
/// absolute one, a placeholder), the four steps, the clone, the build of
/// the packages `one` and `two`, and a status of each kind.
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
cargo build --locked --release \\
    -p one -p two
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

/// The files of the tree [`GOOD`] is held to.
const THERE: [&str; 3] = ["ci/run-all.sh", "ci/host-setup.sh", "ci/release-package.sh"];

/// What is said of `readme`, held to the tree of [`THERE`], the
/// repository `https://example.org/x`, the packages `one` and `two` and
/// [`ROADMAP_OF_GOOD`].
fn findings_of(readme: &str) -> Inspection {
    let roadmap: BTreeMap<String, Option<f64>> = roadmap_shares(ROADMAP_OF_GOOD);
    findings(
        readme,
        &Tree {
            exists: &|path: &str| THERE.contains(&path),
            repository: "https://example.org/x",
            packages: &["one", "two"],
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
    assert_eq!(
        (inspection.paths, inspection.steps, inspection.rows),
        (3, 4, 3)
    );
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
fn a_path_the_tree_has_not_is_named_in_the_prose_and_in_a_block() {
    assert_eq!(
        said_of_good_with("`ci/run-all.sh`", "`ci/gone.sh`"),
        ["README.md:3: `ci/gone.sh` is no file or directory of the repository"]
    );
    assert_eq!(
        said_of_good_with("sudo bash ci/host-setup.sh", "sudo bash ./ci/nowhere.sh"),
        ["README.md:13: `ci/nowhere.sh` is no file or directory of the repository"]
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
fn a_build_of_other_packages_than_the_release_s_programs_is_named() {
    assert_eq!(
        said_of_good_with("-p one -p two", "-p one"),
        [
            "README.md:18: `cargo build` builds one, and the packages of the release's programs \
          are one two"
        ]
    );
    assert_eq!(
        said_of_good_with("-p one -p two", "-p one -p two -p one"),
        [
            "README.md:18: `cargo build` builds one two one, and the packages of the release's \
          programs are one two"
        ]
    );
}

#[test]
fn a_status_row_its_roadmap_rows_do_not_make_is_named() {
    assert_eq!(
        said_of_good_with("| Half | In progress", "| Half | Available"),
        [
            "README.md:32: says Available, and its roadmap items (M1.1 100 %, M1.3 0 %) make it In \
          progress"
        ]
    );
    assert_eq!(
        said_of_good_with("| None | Planned", "| None | Soon"),
        ["README.md:33: \"Soon\" is no status; one of Available, In progress, Planned"]
    );
    assert_eq!(
        said_of_good_with("roadmap: M1.3 -->", "roadmap: M9.9 -->"),
        ["README.md:33: M9.9 is no row of docs/planning/roadmap.md"]
    );
    assert_eq!(
        said_of_good_with("roadmap: M1.3 -->", "roadmap: M1.4 -->"),
        ["README.md:33: M1.4 has no share done that can be read in docs/planning/roadmap.md"]
    );
    assert_eq!(
        said_of_good_with("roadmap: M1.3 -->", "roadmap: X1.3 -->"),
        ["README.md:33: the row names no roadmap item"]
    );
    assert_eq!(
        said_of_good_with(" <!-- roadmap: M1.3 -->", ""),
        ["README.md:33: a status row is `| <capability> | <status> <!-- roadmap: <id> ... --> |`"]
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
         printf '%s\\n' '### step: build'\ncargo build --locked --release \\\n    -p one -p two\n\
         printf '%s\\n' '### step: package'\nci/release-package.sh --compile target/debian\n"
    );
}
