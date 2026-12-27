// SPDX-License-Identifier: Apache-2.0

//! Every command its example, and every example run or parsed (C-DOCS-2,
//! CONTRIBUTING.md §8; the examples are `atomos_cli::examples`).
//!
//! - **Both ways** (class P, set equality): every command people see -- a
//!   group of commands as well as each command in it -- has at least one
//!   example, and every command the table names is one people see.
//! - **Each parsed** (class T): the grammar takes every example's line to
//!   the very command it is an example of -- a group's to a command in it
//!   -- each value through its parser.
//! - **Each run where it can be**: an example that reads only what the
//!   project holds is run in the directory of a project made as a reader
//!   of the manual makes one -- `atomos init` and the manual's first
//!   listing (decision 0072) -- and succeeds; one that makes or changes the
//!   project is run there too, in the order a person runs them, its
//!   answers on its standard input ([`STORY`], held to the table both
//!   ways); each one that is not says where it runs instead, named in this
//!   test's output.
//! - **Derived everywhere**: the grammar's help, the program's `--help`
//!   and the manual page say the table's examples, as written there; the
//!   manual's page of each command, `atomos-manual-build`'s test of the
//!   command reference.
//!
//! Verifies: STD-DOC-10.

#[expect(
    dead_code,
    reason = "the manual's project and its reader alone: this target reads no page"
)]
mod common;

use std::collections::BTreeSet;

use atomos_cli::examples::{EXAMPLES, Example, Runs, of, said};
use atomos_testkit::timeout::Timeout;

use common::manual::{PASSPHRASE, prepared, reader};

/// The listing a reader's project is made from: the manual's first.
const LISTING: &str = "get-started/first-image";

/// The words of every command people see, each a group of commands or not.
fn visible_commands() -> Vec<(String, bool)> {
    atomos_cli::command_line::documented(&atomos_cli::command_line::command())
        .into_iter()
        .map(|(words, command)| {
            let group = command.get_subcommands().any(|sub| !sub.is_hide_set());
            (words.join(" "), group)
        })
        .collect()
}

/// `line` split into its words as a shell splits it: at white space, but
/// within double quotes.
fn words(line: &str) -> Vec<String> {
    let mut words = Vec::new();
    let mut word = String::new();
    let mut quoted = false;
    let mut started = false;
    for character in line.chars() {
        match character {
            '"' => {
                quoted = !quoted;
                started = true;
            }
            white if white.is_whitespace() && !quoted => {
                if started {
                    words.push(std::mem::take(&mut word));
                    started = false;
                }
            }
            other => {
                word.push(other);
                started = true;
            }
        }
    }
    if started {
        words.push(word);
    }
    words
}

/// The words of the command the grammar takes `line` to, from the top: or
/// what the grammar says of it, where it refuses it.
fn parsed(line: &str) -> Result<String, String> {
    let mut matches = atomos_cli::command_line::command()
        .try_get_matches_from(words(line))
        .map_err(|error| atomos_error::said(&error))?;
    let mut named = vec!["atomos".to_owned()];
    while let Some((name, beneath)) = matches.remove_subcommand() {
        named.push(name);
        matches = beneath;
    }
    Ok(named.join(" "))
}

#[test]
fn every_command_people_see_has_an_example_and_every_example_a_command() {
    let seen = visible_commands();
    let commands: BTreeSet<String> = seen.iter().map(|(words, _)| words.clone()).collect();
    assert!(
        seen.iter().filter(|(_, group)| *group).count() >= 9,
        "the groups: {seen:?}"
    );
    let named: BTreeSet<String> = EXAMPLES
        .iter()
        .map(|(command, _)| (*command).to_owned())
        .collect();
    let without: Vec<&String> = commands.difference(&named).collect();
    let unknown: Vec<&String> = named.difference(&commands).collect();
    assert!(
        without.is_empty() && unknown.is_empty(),
        "commands without an example: {without:?}; examples of no command people see: {unknown:?}"
    );
    assert_eq!(named.len(), EXAMPLES.len(), "a command named twice");
    assert!(commands.len() > 40, "{} commands", commands.len());
    for (command, examples) in EXAMPLES {
        assert!(
            !examples.is_empty(),
            "{command}: an entry without an example"
        );
        for example in *examples {
            assert!(
                example.does.ends_with('.') && example.does.starts_with(char::is_uppercase),
                "{command}: what an example does is a sentence: {:?}",
                example.does
            );
        }
    }
}

/// Whether `parsed`, the command the grammar took a line to, is `command`
/// -- or, where `command` is a group of commands, one in it.
fn is_its_own(parsed: &str, command: &str, group: bool) -> bool {
    parsed == command
        || (group
            && parsed
                .strip_prefix(command)
                .is_some_and(|rest| rest.starts_with(' ')))
}

#[test]
fn every_example_is_taken_by_the_grammar_to_its_own_command() {
    let seen = visible_commands();
    for (command, examples) in EXAMPLES {
        let group = seen.iter().any(|(words, group)| words == command && *group);
        for example in *examples {
            let taken = parsed(example.line);
            assert!(
                taken
                    .as_deref()
                    .is_ok_and(|taken| is_its_own(taken, command, group)),
                "the example `{}` of {command}: {taken:?}",
                example.line
            );
        }
    }
}

/// Partition of a command's own: itself, a command in it where it is a
/// group, one in it where it is not, one that only begins with its words,
/// and another.
#[test]
fn a_group_s_example_is_one_of_a_command_in_it() {
    assert!(is_its_own("atomos vault", "atomos vault", false));
    assert!(is_its_own("atomos vault list", "atomos vault", true));
    assert!(!is_its_own("atomos vault list", "atomos vault", false));
    assert!(!is_its_own("atomos vaults list", "atomos vault", true));
    assert!(!is_its_own("atomos admin list", "atomos vault", true));
}

#[test]
fn every_example_that_reads_only_the_project_runs_in_a_reader_s_project() {
    let directory = tempfile::Builder::new()
        .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
        .expect("a directory of the test's own");
    let home = directory.path().join("home");
    std::fs::create_dir(&home).expect("a home");
    let project = prepared(LISTING, directory.path(), &home);
    let mut ran = 0;
    for example in EXAMPLES.iter().flat_map(|(_, examples)| examples.iter()) {
        let Runs::InTheProject = example.runs else {
            if let Runs::Elsewhere(why) = example.runs {
                println!("not run here, {why}: {}", example.line);
            }
            continue;
        };
        let arguments = words(example.line);
        let said = reader(env!("CARGO_BIN_EXE_atomos"), &project, &home)
            .args(&arguments[1..])
            .timeout(Timeout::Start)
            .output()
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        assert!(
            said.status.success(),
            "`{}` in the reader's project: {:?}\n{}",
            example.line,
            said.status,
            String::from_utf8_lossy(&said.stdout)
        );
        ran += 1;
    }
    println!("{ran} example(s) run in the reader's project");
    assert!(ran >= 5, "{ran} run");
}

/// Who runs a step of the [`STORY`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum By {
    /// The reader of the manual, in their project's directory: its first
    /// administrator.
    Reader,
    /// Another person, with a home and a key of their own, in the reader's
    /// project's directory.
    Anna,
    /// The reader, in an empty directory of their own: a project not yet
    /// made.
    Founder,
}

/// One example that makes or changes the project, as a person runs it: by
/// whom, and what they type when it asks, a line each.
struct Making {
    /// The example's line, as the table says it.
    line: &'static str,
    /// Who runs it, and where.
    by: By,
    /// What they type.
    typed: &'static [&'static str],
}

/// The secret the reader puts in the vault, on standard input after the
/// passphrase, to its end: the newline that ends it is part of it.
const SECRET: &str = "the provider's password";

/// Every example that makes or changes the project ([`Runs::InOrder`]), in
/// the order a person runs them: a project made; an administrator admitted,
/// given every right and removed; another person asking to be admitted;
/// the reader's key rotated and the one before it retired, and the recovery
/// key made anew; a secret put in, shown, listed, renamed and deleted, and
/// one generated; the vault verified; a machine's host key recorded and
/// revoked.
const STORY: &[Making] = &[
    Making {
        line: "atomos init --mail you@example.org --people 1 --organisation \"Example Workshop\" --title \"My first atomos image\"",
        by: By::Founder,
        typed: &["true", PASSPHRASE, PASSPHRASE],
    },
    Making {
        line: "atomos admin add bert --right diagnostics --mail bert@example.org --key \
               \"ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAID6DYPdutFFRzyN7Dd21NItmXusqxONngsVrKPwy3VOk\"",
        by: By::Reader,
        typed: &[PASSPHRASE],
    },
    Making {
        line: "atomos admin set bert --right full",
        by: By::Reader,
        typed: &[PASSPHRASE],
    },
    Making {
        line: "atomos admin remove bert",
        by: By::Reader,
        typed: &[PASSPHRASE],
    },
    Making {
        line: "atomos admin init anna --mail anna@example.org",
        by: By::Anna,
        typed: &[PASSPHRASE, PASSPHRASE],
    },
    Making {
        line: "atomos key rotate administrator",
        by: By::Reader,
        typed: &[PASSPHRASE],
    },
    Making {
        line: "atomos key retire administrator",
        by: By::Reader,
        typed: &[PASSPHRASE],
    },
    Making {
        line: "atomos key rotate recovery --recovery-key-file ../recovery.txt",
        by: By::Reader,
        typed: &[PASSPHRASE],
    },
    Making {
        line: "atomos vault set pppoe-isp --file -",
        by: By::Reader,
        typed: &[PASSPHRASE, SECRET],
    },
    Making {
        line: "atomos vault show pppoe-isp --reveal",
        by: By::Reader,
        typed: &[PASSPHRASE],
    },
    Making {
        line: "atomos vault list",
        by: By::Reader,
        typed: &[PASSPHRASE],
    },
    Making {
        line: "atomos vault set database-password --generate --length 48",
        by: By::Reader,
        typed: &[PASSPHRASE],
    },
    Making {
        line: "atomos vault rename pppoe-isp pppoe-provider",
        by: By::Reader,
        typed: &[PASSPHRASE],
    },
    Making {
        line: "atomos vault verify",
        by: By::Reader,
        typed: &[PASSPHRASE],
    },
    Making {
        line: "atomos ssh admit first-image --key \"ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOdiMRjTDPBWOZAP+b8PFBlwCcI94ghGc7M9oiBsTLKp\" --fingerprint SHA256:ffwZ+Cf9gOyestVVF5z1r9GZPmehemGDY6vuk5tcBp4",
        by: By::Reader,
        typed: &[],
    },
    Making {
        line: "atomos ssh revoke first-image",
        by: By::Reader,
        typed: &[],
    },
    // Every write before it -- `init`'s files, the administrators' entries,
    // the recovery key's block, the host keys -- is in the canonical form
    // already (S-FORM-1): the check finds nothing to write.
    Making {
        line: "atomos format --verify",
        by: By::Reader,
        typed: &[],
    },
    Making {
        line: "atomos vault delete pppoe-provider",
        by: By::Reader,
        typed: &[PASSPHRASE],
    },
    Making {
        line: "atomos format",
        by: By::Reader,
        typed: &[],
    },
];

/// The story and the table's examples that change the project, held to
/// each other both ways (class P, set equality): no such example goes
/// unrun, and no step runs a line the table does not say.
#[test]
fn the_story_runs_every_example_that_changes_the_project_and_nothing_else() {
    let asking: BTreeSet<&str> = EXAMPLES
        .iter()
        .flat_map(|(_, examples)| examples.iter())
        .filter(|example| example.runs == Runs::InOrder)
        .map(|example| example.line)
        .collect();
    let told: BTreeSet<&str> = STORY.iter().map(|step| step.line).collect();
    assert_eq!(told.len(), STORY.len(), "a step told twice");
    assert_eq!(
        asking.difference(&told).collect::<Vec<_>>(),
        Vec::<&&str>::new(),
        "examples that change the project, and no step runs"
    );
    assert_eq!(
        told.difference(&asking).collect::<Vec<_>>(),
        Vec::<&&str>::new(),
        "steps that run no example that changes the project"
    );
}

/// Every example that changes the project, run in [`STORY`]'s order as a
/// person runs it, each succeeding: the founder's in an empty directory,
/// the rest in the reader's project, Anna's under a home of their own.
#[test]
fn every_example_that_changes_the_project_runs_in_order_in_a_reader_s_project() {
    let directory = tempfile::Builder::new()
        .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
        .expect("a directory of the test's own");
    let home = |name: &str| {
        let home = directory.path().join("homes").join(name);
        std::fs::create_dir_all(&home).expect("a home");
        home
    };
    let (reader_s, anna_s, founder_s) = (home("reader"), home("anna"), home("founder"));
    let project = prepared(LISTING, directory.path(), &reader_s);
    let empty = directory.path().join("new-project");
    std::fs::create_dir(&empty).expect("an empty directory");
    for step in STORY {
        let (at, home) = match step.by {
            By::Reader => (&project, &reader_s),
            By::Anna => (&project, &anna_s),
            By::Founder => (&empty, &founder_s),
        };
        let arguments = words(step.line);
        let arguments: Vec<&str> = arguments[1..].iter().map(String::as_str).collect();
        let mut run = reader(env!("CARGO_BIN_EXE_atomos"), at, home).args(&arguments);
        // A new recovery key's words, typed back from the paper as they were
        // shown: its input kept open for them.
        if let Some(answering) = common::recovery::typing_back(at, &arguments) {
            run = run.answering(answering);
        }
        let said = run
            .stdin(
                step.typed
                    .iter()
                    .flat_map(|line| [*line, "\n"])
                    .collect::<String>(),
            )
            .timeout(Timeout::Start)
            .output()
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        let text = String::from_utf8_lossy(&said.stdout);
        assert!(
            said.status.success(),
            "`{}`, by {:?}: {:?}\n{text}",
            step.line,
            step.by,
            said.status
        );
        println!("ran, by {:?}: {}", step.by, step.line);
    }
    assert!(
        directory.path().join("recovery.txt").is_file(),
        "the recovery key written where the example names"
    );
}

/// What `atomos <command> --help` says, as the program says it.
#[test]
fn the_program_s_help_says_a_command_s_examples() {
    let directory = tempfile::Builder::new()
        .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
        .expect("a directory of the test's own");
    let said = reader(
        env!("CARGO_BIN_EXE_atomos"),
        directory.path(),
        directory.path(),
    )
    .args(["validate", "--help"])
    .timeout(Timeout::Start)
    .output()
    .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let help = String::from_utf8_lossy(&said.stdout);
    assert!(said.status.success(), "{help}");
    assert!(
        help.contains(&said_examples(&["atomos", "validate"])),
        "{help}"
    );
}

/// The examples of the command `words`, as the help says them.
fn said_examples(words: &[&str]) -> String {
    let words: Vec<String> = words.iter().map(|word| (*word).to_owned()).collect();
    said(of(&words))
}

#[test]
fn the_grammar_s_help_and_the_manual_page_say_the_examples() {
    let grammar = atomos_cli::command_line::command();
    let pages = atomos_cli::man::pages(&grammar, "0.1.0", "2026-12-22");
    for (words, command) in atomos_cli::command_line::documented(&grammar) {
        let examples: &[Example] = of(&words);
        let help = command.get_after_long_help().map(ToString::to_string);
        // The page as roff's escapes read: a dash, an apostrophe.
        let page = String::from_utf8_lossy(&pages[&format!("{}.1", words.join("-"))])
            .replace("\\-", "-")
            .replace("\\*(Aq", "'");
        if examples.is_empty() {
            assert_eq!(help, None, "{words:?}");
            assert!(!page.contains(".SH EXAMPLES"), "{words:?}");
            continue;
        }
        assert_eq!(help, Some(said(examples)), "{words:?}");
        // The heading begins the first example's paragraph: no paragraph
        // macro after it, as mandoc's lint asks.
        assert!(
            page.contains(&format!("\n.SH EXAMPLES\n{}\n", examples[0].does)),
            "{words:?}: {page}"
        );
        for example in examples {
            assert!(
                page.contains(&format!("\n{}\n.RS 4\n", example.does))
                    && page.contains(&format!("\n\\fB$ {}\\fR\n", example.line)),
                "{words:?}: {} in {page}",
                example.line
            );
        }
    }
    assert!(said_examples(&["atomos", "validate"]).starts_with("Examples:\n  "));
}

/// Partition of the splitter's input: plain words, runs of white space, a
/// quoted word with white space in it, an empty quoted word, and a quote
/// inside a word.
#[test]
fn a_line_is_split_as_a_shell_splits_it() {
    assert_eq!(
        words("atomos  validate\tfirst-image"),
        ["atomos", "validate", "first-image"]
    );
    assert_eq!(
        words("atomos approve x --because \"bert joins the team\""),
        ["atomos", "approve", "x", "--because", "bert joins the team"]
    );
    assert_eq!(words("a \"\" b"), ["a", "", "b"]);
    assert_eq!(words("--at=\"a b\""), ["--at=a b"]);
    assert_eq!(
        parsed("atomos validate --no-such-option")
            .map_err(|said| said.contains("--no-such-option")),
        Err(true)
    );
}
