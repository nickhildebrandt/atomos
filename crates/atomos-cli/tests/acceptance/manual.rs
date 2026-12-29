// SPDX-License-Identifier: Apache-2.0

//! The manual's pages followed as their reader follows them, in stage 3:
//! every transcript of a page that shows one stage 3 runs -- a build, a
//! boot -- in the page's order, as the page writes it (decision 0072).
//!
//! Nothing is added to a command. The reader's computer is made as an
//! installed atomos makes it: the program in a directory with the programs
//! it puts into images beside it, as the Debian package lays them out
//! (Q-042), a home of the reader's own, and a cache of its own where the
//! reader's would be, `$XDG_CACHE_HOME/atomos`, with the downloads and
//! recipes every acceptance test shares linked into it. `atomos
//! init` gets the passphrase typed twice and `atomos build` once, as the
//! page says each asks; every other command gets nothing on its standard
//! input and no terminal, so that one that asks for anything the page does
//! not say fails here.
//! `mkdir` and `cd` are done as a shell does them. Before a block, where the
//! reader has a project, the files of the block's listing are written over
//! it -- what the prose around the block has the reader write. Every
//! command's status and output are held to what the page shows, by the
//! same reader of the page and the same comparison as stage 2's.

use std::path::{Path, PathBuf};

use atomos_testkit::qemu::workspace;
use atomos_testkit::run::Run;
use atomos_testkit::timeout::Timeout;

use super::atomos_test::shared_with_every_test;
use super::building::shipped;
use crate::common::manual::{PASSPHRASE, blocks, overlaid, pages, reader};
use crate::common::transcript::held;

/// A page followed: what went other than it says, and what each command
/// said.
struct Followed {
    /// What the page shows that did not happen, a line each.
    wrong: Vec<String>,
    /// Each command run, with what it said.
    said: Vec<(Vec<String>, String)>,
    /// The directory the reader is in at the end.
    reader: PathBuf,
}

/// Every page of the manual with a transcript stage 3 runs, followed, each
/// in the test's workspace emptied for it; and of *Your first image*, the
/// three files its build names beside the project and a test that passed
/// with its breakers.
pub(crate) fn every_page_followed() {
    let pages = pages_for_stage_3();
    assert!(
        !pages.is_empty(),
        "no page of the manual has a step for stage 3"
    );
    for page in pages {
        // The test's workspace, taken again for each page: emptied as it is
        // taken, and kept where a page failed.
        let at = workspace();
        let followed = followed(&page, &at);
        assert!(
            followed.wrong.is_empty(),
            "{}:\n{}",
            page.display(),
            followed.wrong.join("\n")
        );
        if page.ends_with("get-started/first-image.md") {
            for file in [
                "first-image.img",
                "first-image.manifest.json",
                "first-image.cdx.json",
            ] {
                assert!(followed.reader.join(file).is_file(), "{file}");
            }
            let (_, tested) = followed
                .said
                .iter()
                .find(|(command, _)| command.get(1).map(String::as_str) == Some("test"))
                .expect("the page tests the machine");
            assert!(
                tested.contains("Test passed") && tested.contains("Breaking passed"),
                "{tested}"
            );
        }
    }
}

/// Every page of the manual with a transcript stage 3 runs.
#[must_use]
fn pages_for_stage_3() -> Vec<PathBuf> {
    pages()
        .into_iter()
        .filter(|page| {
            blocks(page)
                .iter()
                .any(|block| block.is_transcript() && !block.run_here())
        })
        .collect()
}

/// What the reader types to `atomos <arguments>`: what the page says the
/// command asks -- to `init` the project's consent, `true`, and the
/// passphrase twice, which makes the key; once to `build`, which opens it --
/// and nothing anywhere else.
fn typed_to(arguments: &[String]) -> String {
    match arguments {
        [first, ..] if first == "init" => format!("true\n{PASSPHRASE}\n{PASSPHRASE}\n"),
        [only] if only == "build" => format!("{PASSPHRASE}\n"),
        _ => String::new(),
    }
}

/// How long the `atomos` command of `arguments` may take: `atomos test`, or
/// a build that tests what it built, through to its verdict
/// ([`Timeout::Acceptance`]) -- the getting-started page tests its machine
/// and breaks every claim -- and any other command a scenario's time.
fn bound_of(arguments: &[String]) -> Timeout {
    let tests = match arguments {
        [first, ..] if first == "test" => true,
        [first, rest @ ..] if first == "build" => rest.iter().any(|word| word == "--test"),
        _ => false,
    };
    if tests {
        Timeout::Acceptance
    } else {
        Timeout::Scenario
    }
}

#[test]
fn a_page_s_atomos_test_is_bounded_as_a_whole_run_and_every_other_command_as_a_scenario() {
    let words = |line: &str| -> Vec<String> { line.split(' ').map(str::to_owned).collect() };
    for (line, bound) in [
        ("test first-image.img --keys keys", Timeout::Acceptance),
        ("build first-image.atomos.yaml --test", Timeout::Acceptance),
        ("build first-image.atomos.yaml", Timeout::Scenario),
        ("validate first-image.atomos.yaml", Timeout::Scenario),
        ("init", Timeout::Scenario),
    ] {
        assert_eq!(bound_of(&words(line)), bound, "{line}");
    }
    assert_eq!(bound_of(&[]), Timeout::Scenario);
}

/// `atomos <arguments>` of a page, run by `run` in `at` as its reader runs
/// it: what the page has them type, and a new recovery key's words typed
/// back as a reader types them from the paper.
fn ran_as_reader(run: Run, at: &Path, arguments: &[String]) -> std::process::Output {
    let mut run = run
        .args(arguments)
        .stdin(typed_to(arguments))
        .timeout(bound_of(arguments));
    let words: Vec<&str> = arguments.iter().map(String::as_str).collect();
    if let Some(answering) = crate::common::recovery::typing_back(at, &words) {
        run = run.answering(answering);
    }
    run.output()
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
}

/// A reader's computer, made as an installed atomos makes it: the program
/// in a directory with the programs it puts into images beside it, as the
/// Debian package lays them out (Q-042), a home of the reader's own, and a
/// cache of its own where the reader's would be, `$XDG_CACHE_HOME/atomos`,
/// with the downloads and recipes every acceptance test shares linked into
/// it ([`shared_with_every_test`]). What the manual's pages are followed
/// on, and what the start page's build is run on (`warmed`).
pub(crate) struct Computer {
    /// The installed `atomos`.
    atomos: PathBuf,
    /// The reader's home.
    home: PathBuf,
    /// Where the reader's caches are, `XDG_CACHE_HOME`.
    cache_home: PathBuf,
}

impl Computer {
    /// A reader's computer, made in `at`.
    pub(crate) fn installed(at: &Path) -> Self {
        let computer = Self {
            atomos: at.join("lib/atomos/atomos"),
            home: at.join("home"),
            cache_home: at.join("cache"),
        };
        let installed = computer.atomos.parent().expect("a directory it is in");
        for directory in [computer.home.as_path(), installed] {
            std::fs::create_dir_all(directory).expect("a directory of the reader's");
        }
        // Written by a process of its own: the reader starts it, and a fork on
        // another thread must not hold it open for writing then (§5d rule 36).
        atomos_testkit::executable::write(
            &computer.atomos,
            std::fs::read(env!("CARGO_BIN_EXE_atomos")).expect("atomos, read"),
            0o755,
        );
        // Every program a release puts beside it (decision 0069): what an
        // installed atomos finds there.
        for program in crate::common::released::beside() {
            std::fs::copy(shipped(program), installed.join(program)).expect("a program beside it");
        }
        shared_with_every_test(&computer.cache_home.join("atomos"));
        computer
    }

    /// The reader's home.
    pub(crate) fn home(&self) -> &Path {
        &self.home
    }

    /// The installed `atomos`, run in `directory` as the reader runs it
    /// ([`reader`]), its cache where the reader's is.
    pub(crate) fn atomos_in(&self, directory: &Path) -> Run {
        reader(&self.atomos, directory, &self.home).env("XDG_CACHE_HOME", &self.cache_home)
    }
}

/// `page`, followed in `at` as its reader follows it.
#[must_use]
fn followed(page: &Path, at: &Path) -> Followed {
    let computer = Computer::installed(at);
    let start = at.join("reader");
    std::fs::create_dir_all(&start).expect("a directory of the reader's");

    let mut followed = Followed {
        wrong: Vec::new(),
        said: Vec::new(),
        reader: start,
    };
    for block in blocks(page)
        .into_iter()
        .filter(crate::common::manual::Block::is_transcript)
    {
        if let Some(listing) = &block.listing
            && followed.reader.join("atomos.project.yaml").is_file()
        {
            overlaid(listing, &followed.reader);
        }
        for shown in block.shown() {
            let Some((program, arguments)) = shown.command.split_first() else {
                continue;
            };
            let named = || {
                let [name] = arguments else {
                    panic!("{}: `{program}` takes one directory", block.at);
                };
                followed.reader.join(name)
            };
            match program.as_str() {
                "mkdir" => std::fs::create_dir(named()).expect("the reader's directory"),
                "cd" => {
                    let into = named();
                    assert!(
                        into.is_dir(),
                        "{}: no directory {}",
                        block.at,
                        into.display()
                    );
                    followed.reader = into;
                }
                "atomos" => {
                    let ran = ran_as_reader(
                        computer.atomos_in(&followed.reader),
                        &followed.reader,
                        arguments,
                    );
                    let wrong = held(&block.at, &shown, &ran);
                    followed.said.push((
                        shown.command.clone(),
                        String::from_utf8_lossy(&ran.stdout).into_owned(),
                    ));
                    // What the page does next builds on this: followed
                    // further, a build that failed is reported as the image
                    // the next command does not find (QA, 2026-12-17).
                    if !wrong.is_empty() {
                        followed.wrong.extend(wrong);
                        followed.wrong.push(format!(
                            "{}: the page is followed no further than `{}`, which what comes \
                             after it builds on",
                            block.at,
                            shown.command.join(" ")
                        ));
                        return followed;
                    }
                    continue;
                }
                other => {
                    followed.wrong.push(format!(
                        "{}: `{other}` is no command stage 3 follows",
                        block.at
                    ));
                    continue;
                }
            }
            if !shown.output.is_empty() {
                followed.wrong.push(format!(
                    "{}: `{}` prints nothing, and the page shows it printing",
                    block.at,
                    shown.command.join(" ")
                ));
            }
        }
    }
    followed
}
