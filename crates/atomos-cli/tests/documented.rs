// SPDX-License-Identifier: Apache-2.0

//! Every transcript the documentation beside the code shows is run, or
//! named as one that is not (CONTRIBUTING.md §8): a block of a page of the
//! brain, `docs/`, of the website's sources, `site/` -- the transcripts its
//! start page plays -- or of an example project's README, `examples/`, that
//! begins with `$ atomos `, read by the reader of the
//! manual's transcripts, `common::transcript`, and held by the one rule of
//! `atomos_testkit::transcript` -- each `[..]` one field of its line, `...`
//! on a line of its own lines left out, every other line whole and in
//! order. The manual's own are run by `tests/manual.rs`.
//!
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
//!   writes a key or asks a person. Each is named in this test's output, so
//!   that what is not run here is never a silent count.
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

use atomos_testkit::namespaces::Test;
use atomos_testkit::timeout::Timeout;

use common::command_lines::{
    atomos_words, commands_of, lines_run, named_in_prose, refused, shown_in,
};
use common::manual::{Block, blocks_of, planned, reader};
use common::transcript::{Shown, as_a_page_shows, block_of, held, with_output};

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
        name: "a_command_line_is_read_as_a_shell_reads_it",
        body: a_command_line_is_read_as_a_shell_reads_it,
    },
    Test {
        name: "a_command_s_program_is_found_past_its_prompt_assignments_and_wrappers",
        body: a_command_s_program_is_found_past_its_prompt_assignments_and_wrappers,
    },
    Test {
        name: "a_transcript_s_commands_are_its_prompted_lines_and_a_script_s_every_line",
        body: a_transcript_s_commands_are_its_prompted_lines_and_a_script_s_every_line,
    },
    Test {
        name: "what_a_build_printed_is_written_as_a_page_shows_it",
        body: what_a_build_printed_is_written_as_a_page_shows_it,
    },
    Test {
        name: "a_page_s_transcript_is_found_by_its_command_and_its_output_written_in_place",
        body: a_page_s_transcript_is_found_by_its_command_and_its_output_written_in_place,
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

/// What a transcript's command begins with, for it to be one of atomos's.
const ATOMOS: &str = "$ atomos ";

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
        let ran = reader(common::released::alone(), &directory, &home)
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

#[expect(
    clippy::print_stdout,
    reason = "a test's own lines, which cargo's test harness holds and shows with the test, are no tool's output (CONTRIBUTING.md §6b)"
)]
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
fn command_lines_of(pages: &[PathBuf]) -> Vec<common::command_lines::Shown> {
    let mut found = Vec::new();
    for page in pages {
        let text = std::fs::read_to_string(root().join(page)).expect("a page is readable");
        for block in blocks_of(page, &text).iter().filter(|block| block.fenced) {
            let (at, line) = block
                .at
                .rsplit_once(':')
                .expect("a block's place ends in its line");
            let line: usize = line.parse().expect("a line's number");
            found.extend(shown_in(&block.text, at, line + 1, true));
        }
    }
    found
}

/// Every command a sentence of a written page names, of the brain but its
/// records or of the manual: the prose's inline code of each page of
/// `pages` but one whose front matter says it is planned, and but a
/// requirement's row whose status says it is planned or passing
/// ([`planned_row`]).
fn named_in_sentences(pages: &[PathBuf]) -> Vec<common::command_lines::Shown> {
    pages
        .iter()
        .flat_map(|page| {
            let text = std::fs::read_to_string(root().join(page)).expect("a page is readable");
            if planned(&text) {
                return Vec::new();
            }
            let lines: Vec<&str> = text.lines().collect();
            named_in_prose(&page.display().to_string(), &text)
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
fn command_lines_of_the_help() -> Vec<common::command_lines::Shown> {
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
            found.extend(shown_in(&text, &at, 1, true));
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
fn a_command_line_is_read_as_a_shell_reads_it() {
    // Technique: partition over the shell's quoting (XCU 2.2): plain
    // words, single and double quotes, escapes inside and outside them, a
    // comment, the separators, and a quote left open. Oracle: the words
    // POSIX's shell would hand the program.
    let own = |commands: &[&[&str]]| -> Vec<Vec<String>> {
        commands
            .iter()
            .map(|command| command.iter().map(|word| (*word).to_owned()).collect())
            .collect()
    };
    for (line, said) in [
        ("atomos build  gw", own(&[&["atomos", "build", "gw"]])),
        (
            "atomos approve --because \"ada's laptop was wiped\"",
            own(&[&["atomos", "approve", "--because", "ada's laptop was wiped"]]),
        ),
        (
            "atomos x 'a \\ \"b\"' c",
            own(&[&["atomos", "x", "a \\ \"b\"", "c"]]),
        ),
        (
            "atomos x \"a \\\" \\$ \\q\"",
            own(&[&["atomos", "x", "a \" $ \\q"]]),
        ),
        ("atomos x a\\ b \"\"", own(&[&["atomos", "x", "a b", ""]])),
        ("atomos x # a comment", own(&[&["atomos", "x"]])),
        ("atomos x a#b", own(&[&["atomos", "x", "a#b"]])),
        (
            "cd x && atomos build | tee log; ls",
            own(&[&["cd", "x"], &["atomos", "build"], &["tee", "log"], &["ls"]]),
        ),
        ("atomos x 'open", own(&[&["atomos", "x", "open"]])),
        ("atomos build >log 2>&1", own(&[&["atomos", "build"]])),
        ("atomos build 2> err < in", own(&[&["atomos", "build"]])),
        ("atomos scan x>>out", own(&[&["atomos", "scan", "x"]])),
        ("atomos build &> log", own(&[&["atomos", "build"]])),
        ("atomos x '>' \\>", own(&[&["atomos", "x", ">", ">"]])),
        ("atomos x \"\">out", own(&[&["atomos", "x", ""]])),
        (
            "atomos x >; atomos y",
            own(&[&["atomos", "x"], &["atomos", "y"]]),
        ),
        ("", own(&[])),
    ] {
        assert_eq!(commands_of(line), said, "{line}");
    }
}

/// Verifies: CLI-071.
fn a_command_s_program_is_found_past_its_prompt_assignments_and_wrappers() {
    // Technique: partition over what stands before a program (XCU 2.9.1):
    // a prompt, assignments, `sudo` and `env` with options that take a
    // value and options that take none; and commands of another program.
    // Oracle: the program a shell runs and the words it hands it.
    let words = |line: &str| {
        commands_of(line)
            .into_iter()
            .next()
            .and_then(|words| atomos_words(&words))
    };
    let atomos = |rest: &[&str]| {
        Some(
            std::iter::once("atomos")
                .chain(rest.iter().copied())
                .map(str::to_owned)
                .collect::<Vec<_>>(),
        )
    };
    for (line, said) in [
        ("atomos build", atomos(&["build"])),
        ("/usr/bin/atomos build", atomos(&["build"])),
        ("$ atomos build", atomos(&["build"])),
        (
            "ATOMOS_CACHE_SIZE=1GiB _A1=x atomos build",
            atomos(&["build"]),
        ),
        ("sudo -E atomos install -n", atomos(&["install", "-n"])),
        ("sudo -u root atomos doctor", atomos(&["doctor"])),
        ("env -C /tmp A=1 atomos validate", atomos(&["validate"])),
        ("sudo ls atomos", None),
        ("A=1 ls", None),
        ("=x atomos", None),
        ("1A=x atomos", None),
        ("A-B=x atomos", None),
        ("sudo", None),
    ] {
        assert_eq!(words(line), said, "{line}");
    }
}

/// Verifies: CLI-071.
fn a_transcript_s_commands_are_its_prompted_lines_and_a_script_s_every_line() {
    // Technique: partition -- a prompted line, its continuation, an output
    // line, an indented prompt; and a block without prompts. Oracle: what
    // a reader types, the prompt not among it.
    let block = "$ atomos build \\\n    --fresh\natomos 0.1.0\n  $ atomos validate\n";
    assert_eq!(
        lines_run(block, true),
        [
            (0, "atomos build --fresh".to_owned()),
            (3, "atomos validate".to_owned()),
        ]
    );
    assert_eq!(
        lines_run("atomos build\nls \\", false),
        [(0, "atomos build".to_owned()), (1, "ls ".to_owned())]
    );
    let shown = shown_in(block, "docs/x.md", 7, true);
    let at: Vec<&str> = shown.iter().map(|one| one.at.as_str()).collect();
    assert_eq!(at, ["docs/x.md:7", "docs/x.md:10"]);
    assert!(shown.iter().all(|one| one.whole));
    let refused_line = shown_in("$ sudo atomos frobnicate\n", "docs/y.md", 1, true);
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
    let named: Vec<(String, String)> = named_in_prose("a.md", text)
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

/// Verifies: REQ-DOCS-272. Technique: partition. Oracle: specification.
fn what_a_build_printed_is_written_as_a_page_shows_it() {
    // Technique: partition -- a line with no time, a step's line timed in
    // seconds and padded to its column, one naming a place of the run, one
    // timed in minutes, a key's fingerprint, a hexadecimal digest beside a
    // version, the summary's row the page shows through, and what follows
    // it; a run on a loaded machine and one on an idle machine; a time
    // written otherwise than `atomos_output::duration` writes one. Oracle:
    // CONTRIBUTING.md section 8, what moves from run to run shown as `[..]`
    // -- a whole duration one field -- and every other character as
    // printed; and the transcripts' one rule, by which the page's form
    // holds of what was printed.
    let said = "Build gw01.atomos.yaml \u{b7} 5 steps\n \
                \u{2713} [1/5] Read configuration            0.0 s\n \
                \u{2713} [2/5] Open build cache in /srv/run/cache/atomos 0.4 s\n \
                \u{2713} [3/5] Build OpenZFS 2.4.5 for the kernel 3 min 07 s\n \
                \u{2713} [4/5] Trust the SSH host authority SHA256:BBHtZu4+/x=    0.0 s\n \
                \u{2713} [5/5] Pin it to 0123456789abcdef0123456789ABCDEF and not 2.4.5\n\
                \u{2502} Steps     5 run, 0 from the cache \u{2502}\n\
                \u{2502} Took      3 min 08 s              \u{2502}\n";
    let shown = as_a_page_shows(said, &[Path::new("/srv/run")], Some("\u{2502} Steps "));
    assert_eq!(
        shown,
        "Build gw01.atomos.yaml \u{b7} 5 steps\n \
         \u{2713} [1/5] Read configuration [..]\n \
         \u{2713} [2/5] Open build cache in [..] [..]\n \
         \u{2713} [3/5] Build OpenZFS 2.4.5 for the kernel [..]\n \
         \u{2713} [4/5] Trust the SSH host authority [..] [..]\n \
         \u{2713} [5/5] Pin it to [..] and not 2.4.5\n\
         \u{2502} Steps     5 run, 0 from the cache \u{2502}\n\
         ...\n"
    );
    assert_eq!(atomos_testkit::transcript::holds(&shown, said), Ok(()));
    // Without a line to show through, every line, each one's time at its
    // end left open.
    assert_eq!(
        as_a_page_shows("Took 0.4 s\nTook\n", &[], None),
        "Took [..]\nTook\n"
    );
    // A run on a loaded machine, whose step took a minute, writes the page
    // a run on an idle one does, and the page holds of both.
    let idle = " \u{2713} [1/2] Build OpenZFS 0.4 s\n \u{2713} [2/2] Sign it  59.9 s\n";
    let loaded = " \u{2713} [1/2] Build OpenZFS 1 min 03 s\n \u{2713} [2/2] Sign it  75 min 00 s\n";
    let written = as_a_page_shows(idle, &[], None);
    assert_eq!(written, as_a_page_shows(loaded, &[], None));
    assert_eq!(atomos_testkit::transcript::holds(&written, idle), Ok(()));
    assert_eq!(atomos_testkit::transcript::holds(&written, loaded), Ok(()));
    // A time that is none as `atomos_output::duration` writes one is
    // printed as it is.
    assert_eq!(
        as_a_page_shows("Took 3 min 7 s\nTook 75.0 s\n", &[], None),
        "Took 3 min 7 s\nTook 75.0 s\n"
    );
}

/// Verifies: REQ-DOCS-272. Technique: partition. Oracle: specification.
fn a_page_s_transcript_is_found_by_its_command_and_its_output_written_in_place() {
    // Technique: partition -- the command in the prose above, the fenced
    // block that begins with it, another block before it, the page after
    // it, and a page that opens with front matter. Oracle: the fenced block alone is the transcript, as the
    // one reader of a page's blocks reads them, and only what it shows
    // printed is written.
    let page = "Type `atomos build y`:\n$ atomos build y\n\n```\n$ atomos validate x\nvalid\n```\n\n\
                ```\n$ atomos build y\nan old line\n...\n```\n\nThe end.\n";
    let block = block_of(Path::new("site/x.md"), page, "$ atomos build y")
        .expect("the page's transcript of the command");
    assert_eq!(block.text, "$ atomos build y\nan old line\n...\n");
    assert_eq!(
        with_output(page, &block, "built\n...\n").as_deref(),
        Some(
            "Type `atomos build y`:\n$ atomos build y\n\n```\n$ atomos validate x\nvalid\n```\n\n\
             ```\n$ atomos build y\nbuilt\n...\n```\n\nThe end.\n"
        )
    );
    // A page with front matter: the block is found where it is in the
    // page, not where it is after the front matter.
    let page = "---\nlisting: x\n---\n\n```\n$ atomos build y\nan old line\n```\n";
    let block = block_of(Path::new("site/x.md"), page, "$ atomos build y")
        .expect("the transcript of a page with front matter");
    assert_eq!(&page[block.held_at.clone()], block.text);
    assert_eq!(
        with_output(page, &block, "built\n").as_deref(),
        Some("---\nlisting: x\n---\n\n```\n$ atomos build y\nbuilt\n```\n")
    );
}
