// SPDX-License-Identifier: Apache-2.0

//! Every transcript the documentation beside the code shows is run, or
//! named as one that is not (CONTRIBUTING.md §8): a fenced block of a page
//! of the brain, `docs/`, of the website's sources, `site/` -- the
//! transcripts its start page plays -- or of an example project's README,
//! `examples/`, one of whose commands, after `$ `, is atomos's, whatever
//! comes before it on its line (`mkdir office && cd office && atomos
//! init`); read by the reader of the manual's transcripts,
//! `common::transcript`, and held by the one rule of
//! `atomos_testkit::transcript` -- each `[..]` one field of its line, `...`
//! on a line of its own lines left out, every other line whole and in
//! order. The manual's own are run by `tests/manual.rs`.
//!
//! - **A page is a golden file:** what each command run here printed is
//!   written into its page as `atomos_testkit::transcript::written` writes
//!   it, and the page held whole by `atomos_testkit::golden`
//!   (`common::transcript::Pages`). A count the program says -- of claims,
//!   of steps -- is shown as it says it: where it moves, this test fails
//!   with the page's difference, and `cargo xtask build golden --package
//!   atomos-cli --test documented` writes it, in the commit that moves it,
//!   and again after a merge of two that each moved it, never their sum. A
//!   finding's page, beneath `docs/warnings/`, is held so and never written
//!   here: a writer of its own writes it whole.
//! - **What is run:** a transcript whose every command reads and writes
//!   nothing but files the repository holds or a page shows --
//!   `atomos validate`, `atomos validate --settings`, `atomos coverage show`,
//!   `atomos module`, `atomos diff`, `atomos --version`. Each is run as a
//!   reader runs it, from the repository's root.
//! - **The files it reads:** an argument with a `/` in it is a path from the
//!   repository's root, beneath `docs/` or `examples/`, and is there. A
//!   file's name alone is the file a page shows under that name -- the one
//!   fenced block whose first line names it, `# <file>` -- written to a
//!   directory of its own, where the command is then run.
//! - **What is not run:** a transcript of a command that builds, boots,
//!   writes a key or asks a person, or of another program beside atomos's.
//!   Each is named in this test's output, so that what is not run here is
//!   never a silent count; and since nothing holds what it shows, it shows
//!   no count of steps or of claims ([`shows_a_count`]): a line that would
//!   is left out, `...`, until a run that builds and boots holds it.
//! - **The network it runs in:** one of its own
//!   (`atomos_testkit::network_namespace`), entered by `main` before any
//!   thread is made. `atomos validate` asks every resolver a configuration
//!   names whether it answers; there the examples' resolvers are stand-ins
//!   of the test's own that answer (`common::RESOLVERS`), and nothing beyond the
//!   loopback is reached, so a transcript says the same whatever the
//!   machine's network: what is left of the world is the test's own
//!   process answering within the probe's patience of 1.5 s, which held in
//!   48 runs of 48 at a load of twice the processors. A resolver that is
//!   silent is said as a note, and the note's words are held by a test of
//!   their own.
//! - **Every command line is one the grammar takes**, run or not (CLI-071
//!   of docs/cli/standard.md): each `$ atomos ...` line of a page of
//!   `docs/` -- but the records, whose commands are what was decided,
//!   measured or planned at the time -- of `site/`, of the examples' READMEs,
//!   of the manual, and of every
//!   command's help, read as a shell reads it and parsed by the grammar
//!   the program parses with (`common::command_lines`). And every command
//!   a sentence of the manual names -- an inline code span that begins
//!   `atomos` and a command's word, up to its first word that stands for a
//!   value -- is one the grammar takes, its required arguments left out as
//!   a sentence leaves them, or one decided and not built yet: its page is
//!   planned (`status: planned`, the one mark of what is not built the
//!   manual's page reader knows), or a row of the roadmap not done names
//!   it, the manual describing the product the rows build. A command the
//!   grammar refuses that no open row decided is one nobody decided: the
//!   reader would type it and be told that atomos has no such command.

#[expect(
    dead_code,
    reason = "the transcripts' reader alone: this target runs nothing through `run`"
)]
mod common;

use std::path::{Path, PathBuf};
use std::process::ExitCode;

use atomos_conformance::command_line::shown::{
    commands_of, named_in_prose, program_words, shown_in,
};
use atomos_terminal_text::transcript::{FIELD, Transcript};
use atomos_testkit::namespaces::Test;
use atomos_testkit::timeout::Timeout;

use common::command_lines::refused;
use common::manual::{Block, blocks_of, planned, reader};
use common::transcript::{Pages, page_written, status_held};

fn main() -> ExitCode {
    atomos_testkit::network_namespace::run(&common::RESOLVERS, TESTS)
}

/// This target's tests, each named as its function is.
const TESTS: &[Test] = &[
    Test {
        name: "every_transcript_the_documentation_shows_is_run_or_named",
        body: every_transcript_the_documentation_shows_is_run_or_named,
    },
    Test {
        name: "a_transcript_is_run_where_its_commands_read_nothing_but_files",
        body: a_transcript_is_run_where_its_commands_read_nothing_but_files,
    },
    Test {
        name: "a_file_named_alone_is_the_one_a_page_shows_under_its_name",
        body: a_file_named_alone_is_the_one_a_page_shows_under_its_name,
    },
    Test {
        name: "a_transcript_that_cannot_be_run_or_says_another_thing_is_named",
        body: a_transcript_that_cannot_be_run_or_says_another_thing_is_named,
    },
    Test {
        name: "a_page_whose_count_moved_is_red_with_its_difference_and_written_by_its_bless",
        body: a_page_whose_count_moved_is_red_with_its_difference_and_written_by_its_bless,
    },
    Test {
        name: "a_count_of_steps_or_claims_is_found_in_a_line_of_its_shapes",
        body: a_count_of_steps_or_claims_is_found_in_a_line_of_its_shapes,
    },
    Test {
        name: "a_finding_s_page_is_held_to_its_transcripts_and_never_written_here",
        body: a_finding_s_page_is_held_to_its_transcripts_and_never_written_here,
    },
    Test {
        name: "a_resolver_that_says_nothing_is_said_as_a_note_and_the_check_still_passes",
        body: a_resolver_that_says_nothing_is_said_as_a_note_and_the_check_still_passes,
    },
    Test {
        name: "every_command_line_the_documentation_the_manual_and_the_help_show_is_one_the_grammar_takes",
        body: every_command_line_the_documentation_the_manual_and_the_help_show_is_one_the_grammar_takes,
    },
    Test {
        name: "a_command_a_sentence_names_is_read_up_to_its_first_value_and_never_a_product_s_name",
        body: a_command_a_sentence_names_is_read_up_to_its_first_value_and_never_a_product_s_name,
    },
    Test {
        name: "a_written_page_names_only_what_is_built",
        body: a_written_page_names_only_what_is_built,
    },
    Test {
        name: "a_shown_command_the_grammar_refuses_is_said_at_its_place",
        body: a_shown_command_the_grammar_refuses_is_said_at_its_place,
    },
];

/// The brain, `docs/`: its pages, and the projects of `docs/listings/` its
/// transcripts run on -- by the path the affected selection reads to run this test
/// again when one of them changes.
const DOCS: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../../docs");

/// The website's sources, whose start page plays transcripts of its own
/// (`site/terminals.md`), by the path the affected selection reads to run this test
/// again when one of them changes.
const SITE: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../../site");

/// The manual, its pages and its guide to writing them, by the path the
/// affected selection reads to run this test again when one of them
/// changes.
const MANUAL: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../../manual");

/// The places of `docs/` whose pages are records -- of a decision, a
/// measurement, a plan -- and show a command as it was, or as it is to be,
/// at the time they were written.
const RECORDS: [&str; 3] = ["docs/decisions", "docs/measurements", "docs/planning"];

/// The questions put to the owner and their answers: a record too, of
/// what was asked, whose sentences name commands as they were then.
const QUESTIONS: &str = "docs/QUESTIONS.md";

/// The example projects a transcript may name, `examples/`, and whose
/// READMEs are pages of their own, by the path the affected selection reads to run
/// this test again when one of them changes.
const EXAMPLES: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../../examples");

/// The repository's root, from which every transcript is run as its reader
/// runs it: where `docs/` is.
fn root() -> &'static Path {
    Path::new(DOCS)
        .parent()
        .expect("docs/ is in the repository")
}

/// Every page of the brain, `docs/`, of the website's sources, `site/`, and
/// of the example projects, `examples/` -- each example's README, which says
/// the steps from a checkout of it to its build -- as a path from the
/// repository's root.
fn pages() -> Vec<PathBuf> {
    let mut pages = pages_of(DOCS);
    pages.extend(pages_of(SITE));
    pages.extend(pages_of(EXAMPLES));
    pages
}

/// Every page beneath `place`, as a path from the repository's root.
fn pages_of(place: &str) -> Vec<PathBuf> {
    let mut found = Vec::new();
    let mut waiting = vec![PathBuf::from(place)];
    while let Some(directory) = waiting.pop() {
        for entry in std::fs::read_dir(&directory).expect("a directory of pages") {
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
    assert!(!found.is_empty(), "the pages of {place}");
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
                ["validate" | "module" | "diff", ..]
                    | ["coverage" | "doc" | "protection", "show", ..]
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
/// as the page writes it, where [`prepared`] runs it, its status held to
/// the page's, and what it printed kept in `pages`, which holds the page
/// whole.
fn run_transcript(block: &Block, blocks: &[Block], printed: &mut Pages) -> Vec<String> {
    let own = tempfile::Builder::new()
        .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
        .expect("a directory of the test's own");
    let home = own.path().join("home");
    std::fs::create_dir(&home).expect("a home of the reader's own");
    let files = own.path().join("files");
    std::fs::create_dir(&files).expect("a directory for the files a page shows");
    let mut wrong = Vec::new();
    for (index, shown) in common::transcript::shown(&block.text)
        .into_iter()
        .enumerate()
    {
        let directory = match prepared(&shown.command, blocks, &files) {
            Ok(directory) => directory,
            Err(why) => {
                wrong.push(format!("{}: {why}", block.at));
                continue;
            }
        };
        let ran = reader(common::released::alone(), &directory, &home)
            .args(&shown.command[1..])
            .timeout(Timeout::Start)
            .output()
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        wrong.extend(status_held(&block.at, &shown, &ran));
        printed.record(block, index, &ran.stdout);
    }
    wrong
}

/// The transcripts among `blocks`: each fenced block one of whose
/// commands, after its prompt, is atomos's, whatever comes before it on
/// its line; with what each of its prompted lines types, as a shell reads
/// it, a command a list.
fn transcripts(blocks: &[Block]) -> Vec<(&Block, Vec<Vec<Vec<String>>>)> {
    blocks
        .iter()
        .filter(|block| block.fenced)
        .map(|block| {
            let typed: Vec<Vec<Vec<String>>> = Transcript::read(&block.text)
                .commands
                .iter()
                .map(|command| commands_of(command.typed))
                .collect();
            (block, typed)
        })
        .filter(|(_, typed)| {
            typed
                .iter()
                .flatten()
                .any(|words| program_words(words, common::command_lines::ATOMOS).is_some())
        })
        .collect()
}

/// Whether a block whose prompted lines type `typed` is run here: each
/// line one command, and that one [`runnable`].
fn run_here(typed: &[Vec<Vec<String>>]) -> bool {
    typed.iter().all(|line| match line.as_slice() {
        [command] => runnable(command),
        _ => false,
    })
}

/// Whether `word`, a word of a line, is a number a run prints or a field
/// standing where one is printed.
fn a_number(word: &str) -> bool {
    word == FIELD || (!word.is_empty() && word.bytes().all(|byte| byte.is_ascii_digit()))
}

/// Whether `line`, a line a transcript shows, shows a count of steps or of
/// claims, in one of the shapes atomos's output gives one:
///
/// - a list of steps' head, `Validate ./a.yaml · 6 steps`;
/// - a step's place among them, `[3/6]`, `[ 3/40]`;
/// - a claim's place among those asked, at the line's end, `1 of 136`;
/// - claims counted, `136 claims`;
/// - a box's row whose value is a number alone, `│ Claims     136 │`.
///
/// A field standing where the number is printed is a count all the same:
/// a count is shown as the program says it, never as `[..]`.
fn shows_a_count(line: &str) -> bool {
    let words: Vec<&str> = line.split_whitespace().collect();
    let head = words
        .windows(3)
        .any(|three| three[0] == "\u{b7}" && a_number(three[1]) && three[2].starts_with("step"));
    let claims = words
        .windows(2)
        .any(|two| a_number(two[0]) && two[1].starts_with("claim"));
    let place = words.len() >= 3 && {
        let last = &words[words.len() - 3..];
        a_number(last[0]) && last[1] == "of" && a_number(last[2])
    };
    let step = line.match_indices('[').any(|(at, _)| {
        line[at + 1..].split_once(']').is_some_and(|(inside, _)| {
            inside
                .split_once('/')
                .is_some_and(|(done, all)| a_number(done.trim()) && a_number(all.trim()))
        })
    });
    let row = line
        .trim()
        .strip_prefix('\u{2502}')
        .and_then(|inner| inner.strip_suffix('\u{2502}'))
        .is_some_and(|inner| {
            let cells: Vec<&str> = inner
                .trim()
                .split("  ")
                .map(str::trim)
                .filter(|cell| !cell.is_empty())
                .collect();
            cells.len() >= 2 && cells.last().is_some_and(|value| a_number(value))
        });
    head || claims || place || step || row
}

/// Each line of a transcript nobody runs here, `block`, that shows a count
/// of steps or of claims, by its place: what nothing holds.
fn counts_unheld(block: &Block) -> Vec<String> {
    let page = block
        .at
        .rsplit_once(':')
        .map_or(block.at.as_str(), |(page, _)| page);
    let read = Transcript::read(&block.text);
    let mut found = Vec::new();
    // The line of the page each line of the block stands on: the block's
    // text begins on the line after its fence.
    for (offset, line) in block.text.lines().enumerate() {
        let output = read.commands.iter().any(|command| {
            command
                .output
                .iter()
                .any(|shown| std::ptr::eq(*shown, line))
        });
        // The reader hands each command the very lines of the text, so a
        // line is the output's where it is one of them.
        if output && shows_a_count(line) {
            found.push(format!(
                "{page}:{}: `{}` shows a count of steps or claims, and no run here holds it: \
                 left out by a line of `...`, or held by a run that builds and boots \
                 (CONTRIBUTING.md \u{a7}8)",
                block.line + 1 + offset,
                line.trim_end()
            ));
        }
    }
    found
}

#[expect(
    clippy::print_stdout,
    reason = "a test's own lines, which cargo's test harness holds and shows with the test, are no tool's output (CONTRIBUTING.md §6b)"
)]
fn every_transcript_the_documentation_shows_is_run_or_named() {
    let blocks = every_block(&pages());
    let (mut ran, mut wrong, mut elsewhere) = (0, Vec::new(), Vec::new());
    let mut printed = Pages::new(root());
    for (block, typed) in transcripts(&blocks) {
        if run_here(&typed) {
            ran += 1;
            wrong.extend(run_transcript(block, &blocks, &mut printed));
        } else {
            wrong.extend(counts_unheld(block));
            elsewhere.push(format!(
                "{}: {}",
                block.at,
                Transcript::read(&block.text)
                    .commands
                    .iter()
                    .map(|command| command.typed.trim())
                    .collect::<Vec<_>>()
                    .join("; ")
            ));
        }
    }
    // Each page whose transcripts ran held whole to what they printed.
    wrong.extend(printed.held());
    // What is not run here, by name: never a silent count (§10).
    for named in &elsewhere {
        println!(
            "not run here, as it builds, boots or writes, or says a revision this build was not \
             stated: {named}"
        );
    }
    println!("{ran} transcripts run, and each says what the program says");
    assert!(ran > 0, "the documentation shows no transcript to run");
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// The blocks of a page of the test's own, `text`.
fn documentation_page(text: &str) -> Vec<Block> {
    blocks_of(Path::new("docs/test.md"), text)
}

fn a_transcript_is_run_where_its_commands_read_nothing_but_files() {
    let words = |line: &str| -> Vec<String> { line.split(' ').map(str::to_owned).collect() };
    for command in [
        "atomos validate",
        "atomos validate examples/ci --plan",
        "atomos validate --settings gw01.settings.yaml",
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
        "atomos vault set x",
        "atomos --version extra",
        "atomos",
        "ls validate",
    ] {
        assert!(!runnable(&words(command)), "{command}");
    }
    let found = documentation_page(
        "# A\n\n```\n$ atomos validate\n```\n\n```\n$ ls\n```\n\n    $ atomos validate\n\n\
         ```\n$ atomos validate\n$ atomos build\n```\n\n\
         ```\n$ mkdir office && cd office && atomos init\nwords\n```\n\n\
         ```\n$ cargo test -p atomos-cli\n```\n",
    );
    let read = transcripts(&found);
    assert_eq!(
        read.len(),
        3,
        "a fenced block one of whose commands is atomos's: {read:#?}"
    );
    assert_eq!(read[0].0.at, "docs/test.md:3");
    assert!(run_here(&read[0].1));
    assert_eq!(read[1].1.len(), 2, "every command of a block");
    assert!(!run_here(&read[1].1), "one of them builds");
    assert_eq!(read[2].0.at, "docs/test.md:18", "atomos's after another's");
    assert_eq!(read[2].1[0].len(), 3, "three commands on its one line");
    assert!(
        !run_here(&read[2].1),
        "a line of three commands is not run here"
    );
}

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

fn a_transcript_that_cannot_be_run_or_says_another_thing_is_named() {
    let text = "# A\n\n```\n$ atomos validate examples/nowhere\n```\n\n\
                ```\n$ atomos --version\natomos [..]\n```\n\n\
                ```\n$ atomos --version\natomos [..] ([..] [..])\n```\n";
    let found = documentation_page(text);
    let mut pages = Pages::new(root());
    assert_eq!(
        run_transcript(&found[0], &found, &mut pages),
        [
            "docs/test.md:3: examples/nowhere is no file of docs/ or examples/, and a transcript run \
          here reads those or the ones a page shows"
        ]
    );
    assert_eq!(pages.of(Path::new("docs/test.md")), [], "nothing ran");
    // A field is one field and never the rest of the line: the page does
    // not hold, and is written with the line the program said, its one
    // field kept, standing for one word of it.
    assert_eq!(
        run_transcript(&found[1], &found, &mut pages),
        Vec::<String>::new()
    );
    let written = page_written(text, pages.of(Path::new("docs/test.md"))).expect("written");
    let line = written.lines().nth(8).expect("the version's line");
    assert!(
        line.starts_with("atomos ") && line.matches("[..]").count() == 1 && line != "atomos [..]",
        "{written}"
    );
    // The line of a build stated its revision holds the page; a build
    // stated none says `unknown`, which the page does not show.
    let mut stated = Pages::new(root());
    assert_eq!(
        run_transcript(&found[2], &found, &mut stated),
        Vec::<String>::new()
    );
    let written = page_written(text, stated.of(Path::new("docs/test.md"))).expect("written");
    assert_eq!(
        written == text,
        atomos_version::COMMIT.is_some(),
        "{written}"
    );
}

/// Verifies: REQ-CI-6250, REQ-CI-6262.
fn a_page_whose_count_moved_is_red_with_its_difference_and_written_by_its_bless() {
    // Technique: scenario -- two blocks each added a claim, their merge
    // shows the count one of them ran, and the run on the merged tree says
    // the sum's; then blessed, then blessed again. Oracle: the page held to
    // what the program said, never to a sum of the two sides.
    let merged = "# A\n\nBefore.\n\n  ```\n  $ atomos validate x.yaml\n  Validate \
                  [..]\n  \u{2502} Expectations  497 \u{2502}\n  \u{2502} Steps  [..] s\n  \
                  ```\n\nAfter, ```\n";
    let block = documentation_page(merged).remove(0);
    assert_eq!(block.line, 5, "the fence's line");
    let printed = |said: &str| common::transcript::Printed {
        block: block.line,
        command: 0,
        said: said.to_owned(),
    };
    let ran = printed(
        "Validate x.yaml \u{b7} 6 steps\n\u{2502} Expectations  498 \u{2502}\n\u{2502} Steps  0.1 \
         s\n",
    );
    let blessed = page_written(merged, std::slice::from_ref(&ran)).expect("written");
    assert_eq!(
        blessed,
        "# A\n\nBefore.\n\n  ```\n  $ atomos validate x.yaml\n  Validate [..] \u{b7} 6 steps\n  \
         \u{2502} Expectations  498 \u{2502}\n  \u{2502} Steps  [..] s\n  ```\n\nAfter, ```\n",
        "the count as the run says it, at the block's indentation, the prose and the field kept"
    );
    // Held as a golden: red with the page's difference where it does not
    // hold, and a page that holds is written as it is -- blessing twice
    // writes nothing.
    let difference = atomos_testkit::golden::difference(
        Path::new("docs/a.md"),
        merged.as_bytes(),
        blessed.as_bytes(),
    );
    for changed in [
        "\n-  \u{2502} Expectations  497 \u{2502}\n",
        "\n+  \u{2502} Expectations  498 \u{2502}\n",
    ] {
        assert!(difference.contains(changed), "{difference}");
    }
    assert_eq!(page_written(&blessed, &[ran]).expect("written"), blessed);
    // A block not where its fence is said to be, and a command it does
    // not show, are said, never written.
    let mut astray = printed("x\n");
    astray.block = 3;
    assert_eq!(
        page_written(merged, &[astray]),
        Err("line 3: no fence starts a block there".to_owned())
    );
    let mut second = printed("x\n");
    second.command = 1;
    assert_eq!(
        page_written(merged, &[second]),
        Err("line 5: the block shows no command 2".to_owned())
    );
}

/// Verifies: REQ-CI-6250.
fn a_count_of_steps_or_claims_is_found_in_a_line_of_its_shapes() {
    // Technique: partition over the shapes of a count and lines of none.
    // Oracle: atomos's output as `site/terminals.md` shows it.
    for counted in [
        "Build [..]/.cache/atomos/prober/prober.atomos.yaml \u{b7} 40 steps",
        "Test gw.efi \u{b7} 1 step",
        " \u{2713} [ 1/40] Read configuration and resolve variables        0.0 s",
        " \u{2713} [1/4] Start the prober                      6.0 s",
        "     \u{2713} system:hostname/live [hostname:4] 1 of 136",
        "note: [..] claims, each said as it is answered",
        "\u{2502} Claims     136                                \u{2502}",
        "\u{2502} Build steps   [..]                            \u{2502}",
        "note: gw counts 1 publications by ada: the project's 1 of 10 and 1 of 40",
        "Verify the build at build/gw.efi \u{b7} [..] steps",
    ] {
        assert!(shows_a_count(counted), "{counted}");
    }
    for uncounted in [
        "\u{2502} 1      balance  2      child    3      anger      \u{2502}",
        "\u{2502} Image      gw.efi                                \u{2502}",
        "\u{251c}\u{2500} The 27 words \u{2500}\u{2500}\u{2500}\u{2524}",
        "note: gw runs 20261216T0900Z, marked good",
        "\u{2502} Fingerprint  SHA256:hmkAbP2roVdDQodIUuqcRlfy5AS \u{2502}",
        "error: refused: 1 refusal above",
        "  | ^^^^^^^ [x]",
        "...",
    ] {
        assert!(!shows_a_count(uncounted), "{uncounted}");
    }
    // A block not run here: each line of its output that shows one named
    // with its place, its commands' lines never.
    let found = documentation_page(
        "# A\n\n```\n$ atomos test gw.efi\nTest gw.efi \u{b7} 4 steps\n...\n\
         \u{2502} Image   gw.efi \u{2502}\n```\n",
    );
    assert_eq!(
        counts_unheld(&found[0]),
        [
            "docs/test.md:5: `Test gw.efi \u{b7} 4 steps` shows a count of steps or claims, and \
             no run here holds it: left out by a line of `...`, or held by a run that builds and \
             boots (CONTRIBUTING.md \u{a7}8)"
        ]
    );
}

/// Verifies: REQ-CI-6250, REQ-CI-6262.
fn a_finding_s_page_is_held_to_its_transcripts_and_never_written_here() {
    // Technique: partition -- a finding's page beneath docs/warnings/, and
    // another page -- over a transcript whose output moved. Oracle:
    // specification (the review's decision 1 (a)): a finding's page is its
    // own writer's, red with its difference and left as it is, in either
    // mode the run was asked for; another page is the bless's, never said
    // to be another writer's.
    let own = tempfile::Builder::new()
        .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
        .expect("a directory of the test's own");
    let text = "# A\n\n```\n$ atomos validate\nold\n```\n";
    let mut held = Vec::new();
    for page in ["docs/warnings/a.md", "docs/a.md"] {
        let path = own.path().join(page);
        std::fs::create_dir_all(path.parent().expect("a directory")).expect("made");
        std::fs::write(&path, text).expect("written");
        let block = blocks_of(Path::new(page), text).remove(0);
        let mut pages = Pages::new(own.path());
        pages.record(&block, 0, b"new\n");
        let wrong = pages.held();
        let now = std::fs::read_to_string(&path).expect("read");
        held.push((wrong, now));
    }
    let (finding, finding_now) = &held[0];
    assert_eq!(finding.len(), 1, "{finding:#?}");
    assert!(
        finding[0].starts_with("docs/warnings/a.md: ")
            && finding[0].contains("its own writer writes it, never this test's bless")
            && finding[0].contains("+new"),
        "{}",
        finding[0]
    );
    assert_eq!(finding_now, text, "a finding's page is left as it is");
    let (other, _) = &held[1];
    assert!(
        other.iter().all(|wrong| !wrong.contains("its own writer")),
        "{other:#?}"
    );
}

/// What `atomos validate` says of a resolver that takes the question and
/// says nothing, in the words a reader is shown: a note, never an error,
/// and of that resolver alone -- the office's gateway, its first resolver
/// the network's silent stand-in and its second Quad9's, which answers.
fn a_resolver_that_says_nothing_is_said_as_a_note_and_the_check_still_passes() {
    let own = tempfile::Builder::new()
        .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
        .expect("a directory of the test's own");
    let project = own.path().join("office");
    std::fs::create_dir(&project).expect("the project's directory");
    for entry in std::fs::read_dir(Path::new(EXAMPLES).join("office")).expect("the office") {
        let entry = entry.expect("listed");
        std::fs::copy(entry.path(), project.join(entry.file_name())).expect("copied");
    }
    let gateway = project.join("gw01.atomos.yaml");
    let written = std::fs::read_to_string(&gateway).expect("the gateway's file");
    let asked = "  upstream: [9.9.9.9, 149.112.112.112]\n";
    assert_eq!(written.lines().nth(62), Some(asked.trim_end()), "line 63");
    std::fs::write(
        &gateway,
        written.replace(
            asked,
            "  upstream: [192.0.2.53, 9.9.9.9]\n  tls_name: dns.quad9.net\n",
        ),
    )
    .expect("the gateway's resolvers");
    let home = own.path().join("home");
    std::fs::create_dir(&home).expect("a home of the reader's own");

    let ran = reader(common::released::alone(), &project, &home)
        .args(["validate", "gw01.atomos.yaml"])
        .timeout(Timeout::Start)
        .output()
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let said = String::from_utf8_lossy(&ran.stdout);
    assert!(ran.status.success(), "{said}");
    let lines: Vec<&str> = said.lines().collect();
    let noted: Vec<[&str; 2]> = lines
        .windows(2)
        .filter(|pair| pair[0].starts_with("note[resolver-silent-from-here]: "))
        .map(|pair| [pair[0], pair[1]])
        .collect();
    assert_eq!(
        noted,
        [[
            "note[resolver-silent-from-here]: 192.0.2.53 did not answer from this machine: the \
             machine that boots this image is on a different network than the one that built \
             it, so this is worth knowing and not worth stopping for. The image claims it can \
             reach this resolver, and that claim is checked on the machine itself",
            "  from dns.upstream:63",
        ]],
        "{said}"
    );
}

/// Every `$ atomos ...` line of `pages`' fenced blocks.
fn command_lines_of(pages: &[PathBuf]) -> Vec<atomos_conformance::command_line::shown::Shown> {
    let mut found = Vec::new();
    for page in pages {
        let text = std::fs::read_to_string(root().join(page)).expect("a page is readable");
        for block in blocks_of(page, &text).iter().filter(|block| block.fenced) {
            let (at, line) = block
                .at
                .rsplit_once(':')
                .expect("a block's place ends in its line");
            let line: usize = line.parse().expect("a line's number");
            found.extend(shown_in(
                &block.text,
                at,
                line + 1,
                true,
                common::command_lines::ATOMOS,
            ));
        }
    }
    found
}

/// Every command a sentence of a written page names, of the brain but its
/// records or of the manual: the prose's inline code of each page of
/// `pages` but one whose front matter says it is planned, and but a
/// requirement's row whose status says it is planned or passing
/// ([`planned_row`]).
fn named_in_sentences(pages: &[PathBuf]) -> Vec<atomos_conformance::command_line::shown::Shown> {
    pages
        .iter()
        .flat_map(|page| {
            let text = std::fs::read_to_string(root().join(page)).expect("a page is readable");
            if planned(&text) {
                return Vec::new();
            }
            let lines: Vec<&str> = text.lines().collect();
            named_in_prose(
                &page.display().to_string(),
                &text,
                common::command_lines::ATOMOS,
            )
            .into_iter()
            .filter(|named| {
                let line = named
                    .at
                    .rsplit_once(':')
                    .and_then(|(_, line)| line.parse::<usize>().ok())
                    .and_then(|line| lines.get(line - 1));
                !line.is_some_and(|line| planned_row(line))
            })
            .collect()
        })
        .collect()
}

/// Whether `line` is a requirement's row of the specification whose status
/// says it is not what is built: in force but not met until a roadmap row
/// (planned), in force only until a row supersedes it, or superseded --
/// as the specification's README writes a status.
fn planned_row(line: &str) -> bool {
    line.starts_with("| REQ-")
        && line.split(" | ").any(|cell| {
            let cell = cell.trim();
            cell.starts_with("superseded")
                || cell.starts_with("in force until ")
                || cell.starts_with("in force; not met until ")
        })
}

/// Every `$ atomos ...` line of every help a command for people gives: what
/// it says it does, and what each of its arguments is.
fn command_lines_of_the_help() -> Vec<atomos_conformance::command_line::shown::Shown> {
    let grammar = atomos_cli::command_line::command();
    let mut found = Vec::new();
    for (words, command) in atomos_cli::command_line::documented(&grammar) {
        let at = format!("`{} --help`", words.join(" "));
        let texts = [
            command.get_about(),
            command.get_long_about(),
            command.get_before_help(),
            command.get_before_long_help(),
            command.get_after_help(),
            command.get_after_long_help(),
        ]
        .into_iter()
        .chain(
            command
                .get_arguments()
                .flat_map(|argument| [argument.get_help(), argument.get_long_help()]),
        )
        .flatten()
        .map(ToString::to_string);
        for text in texts {
            found.extend(shown_in(&text, &at, 1, true, common::command_lines::ATOMOS));
        }
    }
    found
}

/// Verifies: CLI-071, REQ-DOCS-275.
#[expect(
    clippy::print_stdout,
    reason = "a test's own lines, which cargo's test harness holds and shows with the test, are no tool's output (CONTRIBUTING.md §6b)"
)]
fn every_command_line_the_documentation_the_manual_and_the_help_show_is_one_the_grammar_takes() {
    // Technique: model check over every documented command line. Oracle:
    // the grammar the program parses with -- a line it refuses names a
    // command, a flag or a value the program does not take (CLI-071).
    let pages: Vec<PathBuf> = pages()
        .into_iter()
        .filter(|page| !RECORDS.iter().any(|record| page.starts_with(record)))
        .chain(pages_of(MANUAL))
        .collect();
    let mut shown = command_lines_of(&pages);
    let from_pages = shown.len();
    shown.extend(command_lines_of_the_help());
    let from_the_help = shown.len() - from_pages;
    let named = named_in_sentences(
        &pages
            .iter()
            .filter(|page| {
                (page.starts_with("docs") && !page.starts_with(QUESTIONS))
                    || page.starts_with("manual")
            })
            .cloned()
            .collect::<Vec<_>>(),
    );
    let from_sentences = named.len();
    shown.extend(named);
    let wrong: Vec<String> = shown.iter().filter_map(refused).collect();
    println!(
        "{} command lines held to the grammar: {from_pages} of {} pages, {from_the_help} of the \
         help, {from_sentences} named by the sentences of the brain and the manual",
        shown.len(),
        pages.len(),
    );
    assert!(from_pages > 0, "no page shows an atomos command line");
    assert!(
        from_sentences > 0,
        "no sentence of the brain or the manual names an atomos command"
    );
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// Verifies: CLI-071.
fn a_shown_command_the_grammar_refuses_is_said_at_its_place() {
    // Technique: one command of a transcript the grammar refuses, behind a
    // wrapper. Oracle: the page and line it stands at, its words from the
    // program on, and that atomos does not take it (CLI-071).
    let refused_line = shown_in(
        "$ sudo atomos frobnicate\n",
        "docs/y.md",
        1,
        true,
        common::command_lines::ATOMOS,
    );
    assert_eq!(refused_line.len(), 1);
    assert!(
        refused(&refused_line[0])
            .is_some_and(|why| why.starts_with("docs/y.md:1: `atomos frobnicate` is not a command")),
        "{refused_line:?}"
    );
}

/// Verifies: REQ-DOCS-275. Technique: partition. Oracle: specification.
fn a_command_a_sentence_names_is_read_up_to_its_first_value_and_never_a_product_s_name() {
    // Partition over what follows `atomos` in a span: a command's word, an
    // option, nothing, a product's name, a value to fill in, an option's
    // value to fill in, an option's value quoted; and a span in a block,
    // which is the block's. The words are those a reader would type, as far
    // as the sentence gives them.
    let text = "# A\n\nRun `atomos vault`, `atomos --version`, `atomos`, \
                `atomos status <item>`, `atomos <verb>`, `atomos project set threats=[...]` \
                `atomos key create secure-boot-db --machine <name>`, `atomos status --at=<time> x` \
                or `atomos admin confirm anna --because \"the key was lost\"`;\n\
                not `atomos Setup: <machine>`, `atomos-cli`, `atomosx` or `the atomos`.\n\n\
                ```console\n$ atomos `atomos frobnicate`\n```\n";
    let named: Vec<(String, String)> = named_in_prose("a.md", text, common::command_lines::ATOMOS)
        .into_iter()
        .map(|shown| {
            assert!(!shown.whole, "{shown:?}");
            (shown.at, shown.words.join(" "))
        })
        .collect();
    let at = |line: usize, words: &str| (format!("a.md:{line}"), words.to_owned());
    assert_eq!(
        named,
        [
            at(3, "atomos vault"),
            at(3, "atomos --version"),
            at(3, "atomos"),
            at(3, "atomos status"),
            at(3, "atomos"),
            at(3, "atomos project set"),
            at(3, "atomos key create secure-boot-db --machine"),
            at(3, "atomos status --at"),
            at(3, "atomos admin confirm anna --because"),
        ]
    );
}

/// Verifies: REQ-DOCS-275. Technique: decision-table. Oracle: specification.
fn a_written_page_names_only_what_is_built() {
    // A page planned or written, naming a command the grammar takes, one it
    // does not, one whose words it takes with a value left out, one whose
    // fixed value it does not take; a front matter never closed, which
    // plans nothing; and a requirement's row planned, passing, superseded
    // or in force. Held to the grammar the program parses with and the
    // front matter's `status: planned`.
    let directory = tempfile::tempdir().expect("a directory of the test's own");
    let page = |name: &str, front: &str, body: &str| {
        let path = directory.path().join(name);
        std::fs::write(&path, format!("---\n{front}---\n\n# {name}\n\n{body}\n")).expect("written");
        path
    };
    let pages = [
        page(
            "written.md",
            "type: how-to\n",
            "`atomos vault`, `atomos machine out-of-service --because <why>`, `atomos machine`, \
             `atomos site promote`, `atomos plan`, `atomos cloud`, `atomos teleport` and \
             `atomos vault frobnicate`.",
        ),
        page(
            "planned.md",
            "type: how-to\nstatus: planned\n",
            "`atomos machine out-of-service`.",
        ),
        page(
            "value.md",
            "type: reference\n",
            "`atomos key create secure-boot-db --machine <name>`, `atomos doctor --for <role>`, \
             `atomos doctor --for=frobnicate` and `atomos init --frobnicate <name>`.",
        ),
        page(
            "open.md",
            "type: how-to\nstatus: planned",
            "`atomos frobnicate`, a front matter never closed.",
        ),
        page(
            "rows.md",
            "type: reference\n",
            "| REQ-A-1 | `atomos teleport` shall go. | M1.1 | in force; not met until M1.1 | q | minor | test |\n\
             | REQ-A-2 | `atomos teleport` shall stay. | M1.1 | in force until M1.1; then superseded by Q-1 | q | minor | test |\n\
             | REQ-A-3 | `atomos teleport` went. | M1.1 | superseded by Q-1 | q | minor | test |\n\
             | REQ-A-4 | `atomos teleport` shall be. | M1.1 | in force | q | minor | test |",
        ),
    ];
    assert!(planned("---\nstatus: planned\n---\n"));
    assert!(!planned("status: planned\n"));
    assert!(!planned("---\ntype: how-to\n---\nstatus: planned\n"));
    let refused_where: Vec<String> = named_in_sentences(&pages)
        .iter()
        .filter(|shown| refused(shown).is_some())
        .map(|shown| {
            let page = shown.at.rsplit('/').next().unwrap_or(&shown.at);
            format!("{page}: {}", shown.words.join(" "))
        })
        .collect();
    assert_eq!(
        refused_where,
        [
            "written.md:7: atomos machine out-of-service --because",
            "written.md:7: atomos machine",
            "written.md:7: atomos site promote",
            "written.md:7: atomos plan",
            "written.md:7: atomos cloud",
            "written.md:7: atomos teleport",
            "written.md:7: atomos vault frobnicate",
            "value.md:7: atomos doctor --for=frobnicate",
            "value.md:7: atomos init --frobnicate",
            "open.md:7: atomos frobnicate",
            "rows.md:10: atomos teleport",
        ]
    );
}
