// SPDX-License-Identifier: Apache-2.0

//! Every transcript the documentation beside the code shows is run, or
//! named as one that is not (CONTRIBUTING.md §8): a block of a page of the
//! brain, `docs/`, that begins with `$ atomos `, read by the reader of the
//! manual's transcripts, `common::transcript`, and held by the one rule of
//! `atomos_testkit::transcript` -- each `[..]` one field of its line, `...`
//! on a line of its own lines left out, every other line whole and in
//! order. The manual's own are run by `tests/manual.rs`.
//!
//! - **What is run:** a transcript whose every command reads and writes
//!   nothing but files the repository holds or a page shows --
//!   `atomos validate`, `atomos settings check`, `atomos coverage show`,
//!   `atomos --version`. Each
//!   is run as a reader runs it, from the repository's root.
//! - **The files it reads:** an argument with a `/` in it is a path from the
//!   repository's root, beneath `docs/` or `examples/`, and is there. A
//!   file's name alone is the file a page shows under that name -- the one
//!   fenced block whose first line names it, `# <file>` -- written to a
//!   directory of its own, where the command is then run.
//! - **What is not run:** a transcript of a command that builds, boots,
//!   writes a key or asks a person. Each is named in this test's output, so
//!   that what is not run here is never a silent count.

#[expect(
    dead_code,
    reason = "the transcripts' reader alone: this target runs nothing through `run`"
)]
mod common;

use std::path::{Path, PathBuf};

use atomos_testkit::timeout::Timeout;

use common::manual::{Block, blocks_of, reader};
use common::transcript::{Shown, held};

/// The brain, `docs/`: its pages, and the projects of `docs/listings/` its
/// transcripts run on -- by the path ci/affected.py reads to run this test
/// again when one of them changes.
const DOCS: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../../docs");

/// The example projects a transcript may name, `examples/`.
const EXAMPLES: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../../examples");

/// What a transcript's command begins with, for it to be one of atomos's.
const ATOMOS: &str = "$ atomos ";

/// The repository's root, from which every transcript is run as its reader
/// runs it: where `docs/` is.
fn root() -> &'static Path {
    Path::new(DOCS)
        .parent()
        .expect("docs/ is in the repository")
}

/// Every page of the brain, `docs/`, as a path from the repository's root.
fn pages() -> Vec<PathBuf> {
    let mut found = Vec::new();
    let mut waiting = vec![PathBuf::from(DOCS)];
    while let Some(directory) = waiting.pop() {
        for entry in std::fs::read_dir(&directory).expect("a directory of docs/") {
            let path = entry.expect("listed").path();
            if path.is_dir() {
                waiting.push(path);
            } else if path.extension().is_some_and(|ending| ending == "md") {
                found.push(
                    path.strip_prefix(root())
                        .expect("beneath the root")
                        .to_owned(),
                );
            }
        }
    }
    found.sort();
    assert!(!found.is_empty(), "the pages of {DOCS}");
    found
}

/// Every block of every page, each with its page.
fn every_block(pages: &[PathBuf]) -> Vec<Block> {
    pages
        .iter()
        .flat_map(|page| {
            let text = std::fs::read_to_string(root().join(page)).expect("a page is readable");
            blocks_of(page, &text)
        })
        .collect()
}

/// Whether a command reads and writes nothing but the files it names, and
/// says what a page shows: the only commands a transcript run here shows.
/// `--version` says the revision the build was stated (decision 0068); a
/// build stated none -- a plain `cargo test` -- says `unknown`, which no
/// page shows, and its transcript is named as not run.
fn runnable(command: &[String]) -> bool {
    match command {
        [atomos, rest @ ..] if atomos == "atomos" => {
            let words = rest.iter().map(String::as_str).collect::<Vec<_>>();
            matches!(
                words.as_slice(),
                ["validate", ..] | ["settings", "check", ..] | ["coverage", "show", ..]
            ) || (matches!(words.as_slice(), ["--version" | "-V"])
                && atomos_version::COMMIT.is_some())
        }
        _ => false,
    }
}

/// The file a page shows under `name`, from the blocks of every page: the
/// one fenced block whose first line is `# <name>`, without that line's
/// being taken away -- a machine's file names itself so.
fn shown_file(name: &str, blocks: &[Block]) -> Result<String, String> {
    let named = format!("# {name}");
    let found: Vec<&Block> = blocks
        .iter()
        .filter(|block| block.fenced && block.text.lines().next() == Some(named.as_str()))
        .collect();
    match found.as_slice() {
        [one] => Ok(one.text.clone()),
        [] => Err(format!(
            "no page shows {name}: a block whose first line is `{named}`, or a path to a file the \
             repository holds"
        )),
        more => Err(format!(
            "{} pages show {name}, at {}: one alone may, so that a transcript reads one file",
            more.len(),
            more.iter()
                .map(|block| block.at.as_str())
                .collect::<Vec<_>>()
                .join(", ")
        )),
    }
}

/// Where a command is run, from the repository's root or from a directory
/// of its own: each file it names as a name alone, written there as a page
/// shows it.
fn prepared(command: &[String], blocks: &[Block], own: &Path) -> Result<PathBuf, String> {
    let mut directory = root().to_owned();
    for argument in command.iter().skip(1) {
        if argument.starts_with('-') {
            continue;
        }
        if argument.contains('/') {
            // Beneath the two places this test is run again for alone.
            let beneath = root().join(argument).canonicalize().is_ok_and(|file| {
                [DOCS, EXAMPLES].iter().any(|place| {
                    Path::new(place)
                        .canonicalize()
                        .is_ok_and(|place| file.starts_with(place))
                })
            });
            if !beneath {
                return Err(format!(
                    "{argument} is no file of docs/ or examples/, and a transcript run here \
                     reads those or the ones a page shows"
                ));
            }
            continue;
        }
        // A word of the command -- `validate`, `check` -- or a file's name.
        let a_file = Path::new(argument)
            .extension()
            .is_some_and(|ending| ending.eq_ignore_ascii_case("yaml"));
        if !a_file {
            continue;
        }
        std::fs::write(own.join(argument), shown_file(argument, blocks)?)
            .expect("the file a page shows, written");
        own.clone_into(&mut directory);
    }
    Ok(directory)
}

/// What is wrong with running one transcript, a line each: every command
/// as the page writes it, where [`prepared`] runs it.
fn run_transcript(block: &Block, blocks: &[Block]) -> Vec<String> {
    let own = tempfile::Builder::new()
        .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
        .expect("a directory of the test's own");
    let home = own.path().join("home");
    std::fs::create_dir(&home).expect("a home of the reader's own");
    let files = own.path().join("files");
    std::fs::create_dir(&files).expect("a directory for the files a page shows");
    let mut wrong = Vec::new();
    for shown in common::transcript::shown(&block.text) {
        let directory = match prepared(&shown.command, blocks, &files) {
            Ok(directory) => directory,
            Err(why) => {
                wrong.push(format!("{}: {why}", block.at));
                continue;
            }
        };
        let ran = reader(env!("CARGO_BIN_EXE_atomos"), &directory, &home)
            .args(&shown.command[1..])
            .timeout(Timeout::Start)
            .output()
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        wrong.extend(held(&block.at, &shown, &ran));
    }
    wrong
}

/// The transcripts among `blocks`: each fenced block that begins with
/// atomos's command, and the commands it shows.
fn transcripts(blocks: &[Block]) -> Vec<(&Block, Vec<Shown>)> {
    blocks
        .iter()
        .filter(|block| block.fenced && block.text.starts_with(ATOMOS))
        .map(|block| (block, common::transcript::shown(&block.text)))
        .collect()
}

#[test]
fn every_transcript_the_documentation_shows_is_run_or_named() {
    let blocks = every_block(&pages());
    let (mut run_here, mut wrong, mut elsewhere) = (0, Vec::new(), Vec::new());
    for (block, commands) in transcripts(&blocks) {
        if commands.iter().all(|shown| runnable(&shown.command)) {
            run_here += 1;
            wrong.extend(run_transcript(block, &blocks));
        } else {
            elsewhere.push(format!(
                "{}: {}",
                block.at,
                commands
                    .iter()
                    .map(|shown| shown.command.join(" "))
                    .collect::<Vec<_>>()
                    .join("; ")
            ));
        }
    }
    // What is not run here, by name: never a silent count (§10).
    for named in &elsewhere {
        println!(
            "not run here, as it builds, boots or writes, or says a revision this build was not \
             stated: {named}"
        );
    }
    println!("{run_here} transcripts run, and each says what the program says");
    assert!(run_here > 0, "the documentation shows no transcript to run");
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// The blocks of a page of the test's own, `text`.
fn documentation_page(text: &str) -> Vec<Block> {
    blocks_of(Path::new("docs/test.md"), text)
}

#[test]
fn a_transcript_is_run_where_its_commands_read_nothing_but_files() {
    let words = |line: &str| -> Vec<String> { line.split(' ').map(str::to_owned).collect() };
    for command in [
        "atomos validate",
        "atomos validate examples/ci --plan",
        "atomos settings check gw01.settings.yaml",
        "atomos coverage show -p examples/studio -m intranet",
    ] {
        assert!(runnable(&words(command)), "{command}");
    }
    for command in ["atomos --version", "atomos -V"] {
        assert_eq!(
            runnable(&words(command)),
            atomos_version::COMMIT.is_some(),
            "{command}: run where the build was stated its revision"
        );
    }
    for command in [
        "atomos build x.yaml",
        "atomos settings set x",
        "atomos --version extra",
        "atomos",
        "ls validate",
    ] {
        assert!(!runnable(&words(command)), "{command}");
    }
    let found = documentation_page(
        "# A\n\n```\n$ atomos validate\n```\n\n```\n$ ls\n```\n\n    $ atomos validate\n\n\
         ```\n$ atomos validate\n$ atomos build\n```\n",
    );
    let read = transcripts(&found);
    assert_eq!(
        read.len(),
        2,
        "a fenced block that begins with atomos's command: {read:#?}"
    );
    assert_eq!(read[0].0.at, "docs/test.md:3");
    assert_eq!(read[1].1.len(), 2, "every command of a block");
}

#[test]
fn a_file_named_alone_is_the_one_a_page_shows_under_its_name() {
    let found = documentation_page(
        "# A\n\n```yaml\n# gw.yaml\nname: gw\n```\n\n```yaml\n# twice.yaml\n```\n\n\
         ```yaml\n# twice.yaml\n```\n\n```yaml\nnot # gw.yaml\n```\n",
    );
    assert_eq!(
        shown_file("gw.yaml", &found),
        Ok("# gw.yaml\nname: gw\n".to_owned())
    );
    assert_eq!(
        shown_file("twice.yaml", &found),
        Err(
            "2 pages show twice.yaml, at docs/test.md:8, docs/test.md:12: one alone may, so that \
             a transcript reads one file"
                .to_owned()
        )
    );
    assert!(
        shown_file("none.yaml", &found)
            .is_err_and(|why| why.starts_with("no page shows none.yaml")),
    );
    let own = tempfile::Builder::new()
        .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
        .expect("a directory of the test's own");
    let words = |line: &str| -> Vec<String> { line.split(' ').map(str::to_owned).collect() };
    assert_eq!(
        prepared(&words("atomos validate gw.yaml --plan"), &found, own.path()),
        Ok(own.path().to_owned()),
        "run where the file is written"
    );
    assert_eq!(
        std::fs::read_to_string(own.path().join("gw.yaml")).expect("written"),
        "# gw.yaml\nname: gw\n"
    );
    assert_eq!(
        prepared(&words("atomos validate examples/ci"), &found, own.path()),
        Ok(root().to_owned()),
        "a path of the repository, from its root"
    );
    assert!(
        prepared(
            &words("atomos validate examples/nowhere"),
            &found,
            own.path()
        )
        .is_err_and(|why| why.starts_with("examples/nowhere is no file of docs/ or examples/"))
    );
    assert!(
        prepared(
            &words("atomos validate crates/atomos-cli/Cargo.toml"),
            &found,
            own.path()
        )
        .is_err_and(|why| why.contains("is no file of docs/ or examples/")),
        "a file of the repository this test is not run again for"
    );
    assert!(
        prepared(&words("atomos validate none.yaml"), &found, own.path())
            .is_err_and(|why| why.starts_with("no page shows none.yaml"))
    );
}

#[test]
fn a_transcript_that_cannot_be_run_or_says_another_thing_is_named() {
    let found = documentation_page(
        "# A\n\n```\n$ atomos validate examples/nowhere\n```\n\n\
         ```\n$ atomos --version\natomos [..]\n```\n\n\
         ```\n$ atomos --version\natomos [..] ([..] [..])\n```\n",
    );
    assert_eq!(
        run_transcript(&found[0], &found),
        [
            "docs/test.md:3: examples/nowhere is no file of docs/ or examples/, and a transcript run \
          here reads those or the ones a page shows"
        ]
    );
    let wide = run_transcript(&found[1], &found);
    assert_eq!(wide.len(), 1, "{wide:#?}");
    assert!(
        wide[0].starts_with(
            "docs/test.md:7: `atomos --version` says something else than the page shows: its \
             line 1, `atomos [..]`, is not printed where it stands"
        ),
        "a field is one field and never the rest of the line: {}",
        wide[0]
    );
    // The line of a build stated its revision; a build stated none says
    // `unknown`, which the page does not show.
    let stated = run_transcript(&found[2], &found);
    if atomos_version::COMMIT.is_some() {
        assert_eq!(stated, Vec::<String>::new());
    } else {
        assert_eq!(stated.len(), 1, "{stated:#?}");
        assert!(
            stated[0].starts_with(&format!(
                "{}: `atomos --version` says something else than the page shows",
                found[2].at
            )),
            "{}",
            stated[0]
        );
    }
}
