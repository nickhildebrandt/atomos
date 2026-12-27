// SPDX-License-Identifier: Apache-2.0

//! How the command line speaks (CONTRIBUTING §6b): one switch for detail on
//! every command, one for running without a person, and the completion
//! scripts a shell gets. Run through the built binary, because what is tested
//! is what a person sees.
//!
//! Its network is one of its own (`atomos_testkit::network_namespace`,
//! CONTRIBUTING §5d rule 33), entered by `main` before any thread is made:
//! the example's resolvers, which `atomos validate` asks, are stand-ins of
//! the target's own there (`common::RESOLVERS`), and nothing past the
//! loopback is reached.

#[expect(
    dead_code,
    reason = "the project directory alone: this target runs nothing through `run`"
)]
mod common;

use std::process::ExitCode;
use std::process::Output;

use atomos_testkit::network_namespace::Test;
use atomos_testkit::timeout::Timeout;

use common::Workspace;

const EXAMPLE: &str = "../../examples/office/gw01.atomos.yaml";

fn ran(arguments: &[&str]) -> Output {
    common::atomos()
        .args(arguments)
        .env(
            "ATOMOS_ADMIN_KEY",
            concat!(env!("CARGO_TARGET_TMPDIR"), "/says-administrator/id_atomos"),
        )
        .output()
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
}

fn stderr(out: &Output) -> String {
    String::from_utf8_lossy(&out.stderr).into_owned()
}

/// Every command a person can run, as its words below `atomos`: the
/// commands without commands of their own among those the grammar has for
/// people (`atomos_cli::command_line::documented`), walked rather than read
/// back from `--help`, whose layout is clap's.
fn every_command() -> Vec<Vec<String>> {
    let grammar = atomos_cli::command_line::command();
    atomos_cli::command_line::documented(&grammar)
        .into_iter()
        .filter(|(_, command)| !command.has_subcommands())
        .map(|(words, _)| words[1..].to_vec())
        .collect()
}

fn a_sector_size_is_512_or_4096_bytes_and_anything_else_is_said_why_not() {
    // Decision 0133: a disk is laid out in its own logical sectors, of the
    // two sizes a disk that boots answers in -- given in bytes, as a person
    // reads them off `lsblk -o LOG-SEC`.
    use atomos_cli::command_line::arguments::a_sector_size;
    use atomos_image::sector::Size;
    assert_eq!(a_sector_size("512"), Ok(Size::Bytes512));
    assert_eq!(a_sector_size("4096"), Ok(Size::Bytes4096));
    let why = a_sector_size("1024").expect_err("no such disk");
    assert!(
        why.contains("a disk of 1024-byte logical sectors") && why.contains("512 bytes or of 4096"),
        "{why}"
    );
    assert_eq!(
        a_sector_size("4k"),
        Err("\"4k\" is no number of bytes: 512 or 4096".to_owned())
    );
    // And as the command line says it, before anything else is read.
    let said = ran(&["install", "gw.atomos.yaml", "--sector-size", "2048"]);
    assert!(!said.status.success());
    assert!(
        stderr(&said).contains("invalid value '2048' for '--sector-size <BYTES>'"),
        "{}",
        stderr(&said)
    );
}

fn a_program_named_wrongly_or_twice_is_refused_naming_it_before_anything_is_read() {
    // Requirement (finding 4, decision (a)): `--program NAME=PATH` takes the
    // programs of the one table, each once, and refuses an unknown name, a
    // name given twice and the test's daemon for a build not tested -- each
    // naming the program, before the configuration is read. Technique: one
    // equivalence class each, run through the built binary on a
    // configuration that is no project's, which would be refused next.
    // Oracle: the refusal's words. A program not where it is said to be is
    // refused naming it by `tests/vault.rs`, on a project whose build
    // reaches the programs.
    let at = Workspace::new("program-refused");
    std::fs::write(at.join("gw.atomos.yaml"), "name: gw\n").expect("a configuration");
    for (arguments, said) in [
        (
            &["build", "gw.atomos.yaml", "--program", "atomos-nothing=/x"][..],
            "atomos-nothing is no program this command builds an image with",
        ),
        (
            &[
                "build",
                "gw.atomos.yaml",
                "--program",
                "atomos-init=/one",
                "--program",
                "atomos-init=/two",
            ][..],
            "--program names atomos-init twice, at /one and at /two: once each",
        ),
        (
            &["build", "gw.atomos.yaml", "--program", "atomos-testd=/x"][..],
            "--program names atomos-testd for a build that is not tested",
        ),
    ] {
        let (ended, words) = unattended(&at, arguments);
        assert_eq!(ended, Some(false), "{arguments:?}: {words}");
        assert!(words.contains(said), "{arguments:?}: {words}");
    }
    assert!(!at.join("gw.efi").exists(), "nothing was built");
}

fn every_command_takes_one_switch_for_detail_and_one_for_nobody_there() {
    let every = every_command();
    assert!(!every.is_empty(), "the grammar has commands for people");
    for words in &every {
        let mut arguments: Vec<&str> = words.iter().map(String::as_str).collect();
        arguments.push("--help");
        let help = String::from_utf8_lossy(&ran(&arguments).stdout).into_owned();
        assert!(help.contains("-v, --verbose"), "{words:?}:\n{help}");
        assert!(help.contains("-y, --yes"), "{words:?}:\n{help}");
    }
}

fn a_name_given_to_yes_is_read_only_where_a_name_confirms() {
    // `--yes=<name>` confirms writing over the device of that name, which
    // `installer write` does, deleting the vault of the machine of that
    // name, which `vault delete` does, or locking the infrastructure
    // machine of that name, which `device lock` does; anywhere else it is
    // refused, not ignored. Without `=`, `--yes` takes no value: the
    // command after it is the command.
    let named = ran(&["--yes=sdc", "validate", EXAMPLE]);
    assert!(!named.status.success(), "{}", stderr(&named));
    assert!(
        stderr(&named).contains(
            "--yes=sdc names a device to write over, a machine whose vault is deleted or an \
             infrastructure machine to lock, and this command confirms none of these"
        ),
        "{}",
        stderr(&named)
    );
    let plain = ran(&["--yes", "validate", EXAMPLE]);
    assert!(plain.status.success(), "{}", stderr(&plain));
    let help = String::from_utf8_lossy(&ran(&["installer", "write", "--help"]).stdout).into_owned();
    assert!(help.contains("-y, --yes[=<NAME>]"), "{help}");
}

fn detail_is_a_switch_and_not_a_count() {
    for counted in [
        &["-vv", "validate", EXAMPLE][..],
        &["-v", "-v", "validate", EXAMPLE],
    ] {
        let out = ran(counted);
        assert!(!out.status.success(), "{counted:?} is refused");
        assert!(
            stderr(&out).contains("cannot be used multiple times"),
            "{}",
            stderr(&out)
        );
    }
    let quiet = ran(&["-q", "validate", EXAMPLE]);
    assert!(
        !quiet.status.success(),
        "and there is no level below the default"
    );
}

fn every_shell_it_writes_for_gets_a_script_with_every_command_for_people() {
    for shell in ["bash", "zsh", "fish", "elvish", "powershell"] {
        let out = ran(&["completion", shell]);
        assert!(out.status.success(), "{shell}: {}", stderr(&out));
        let script = String::from_utf8_lossy(&out.stdout);
        for command in ["validate", "build", "vault", "key", "scan", "completion"] {
            assert!(script.contains(command), "{shell} has no {command}");
        }
        assert!(script.contains("verbose"), "{shell} has no --verbose");
        assert!(script.contains("yes"), "{shell} has no --yes");
        assert!(
            !script.contains("__sandbox"),
            "{shell} offers the command that is not for people"
        );
    }
    let out = ran(&["completion", "tcsh"]);
    assert!(
        !out.status.success(),
        "a shell it has no script for is refused"
    );
}

/// The operands a manual page's synopsis names -- `[CONFIG]`, `<ENTRY>`,
/// bold, italic or plain -- and those its OPTIONS section describes, each
/// an entry of its own: `<\fICONFIG ENTRY\fR>`.
fn operands_of(page: &str) -> (Vec<String>, Vec<String>) {
    let plain = |line: &str| {
        line.replace("\\fI", "")
            .replace("\\fR", "")
            .replace("\\fB", "")
    };
    let words = |line: &str| -> Vec<String> {
        line.split(|c: char| c.is_whitespace() || "[]<>|.".contains(c))
            .filter(|word| {
                !word.is_empty()
                    && *word != "OPTIONS"
                    && word.chars().all(|c| c.is_ascii_uppercase() || c == '_')
            })
            .map(str::to_owned)
            .collect()
    };
    let mut lines = page.lines();
    let synopsis = lines
        .by_ref()
        .skip_while(|line| *line != ".SH SYNOPSIS")
        .nth(1)
        .map(|line| words(&plain(line)))
        .expect("every page has a synopsis");
    let described = lines
        .skip_while(|line| *line != ".SH OPTIONS")
        .take_while(|line| !line.starts_with(".SH ") || *line == ".SH OPTIONS")
        .filter(|line| line.starts_with('<') || line.starts_with('['))
        .flat_map(|line| words(&plain(line)))
        .collect();
    (synopsis, described)
}

/// The pages `atomos __manual` writes into a directory of its own, by
/// name, with `environment` added to the test's own.
fn manual_pages(
    name: &str,
    environment: &[(&str, &str)],
) -> std::collections::BTreeMap<String, Vec<u8>> {
    let pages = Workspace::new(name);
    let out = environment
        .iter()
        .fold(
            common::atomos().args(["__manual".as_ref(), pages.as_os_str()]),
            |run, (key, value)| run.env(key, value),
        )
        .output()
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert!(out.status.success(), "{}", stderr(&out));
    assert!(out.stdout.is_empty(), "the pages go into their files alone");
    std::fs::read_dir(&*pages)
        .expect("read")
        .map(|entry| {
            let entry = entry.expect("entry");
            (
                entry.file_name().to_string_lossy().into_owned(),
                std::fs::read(entry.path()).expect("a page"),
            )
        })
        .collect()
}

/// A build no revision was stated for -- a plain `cargo test` -- writes no
/// manual page, since a page is dated by its commit's day: `atomos __manual`
/// refuses, and says how to state one (decision 0068).
fn refused_without_a_day(name: &str) {
    assert_eq!(atomos_version::DAY, None, "a build that knows its day");
    let pages = Workspace::new(name);
    let out = ran(&["__manual", &pages.display().to_string()]);
    assert!(
        !out.status.success()
            && stderr(&out).contains("does not know the commit it was built from")
            && stderr(&out).contains("ATOMOS_COMMIT_DATE"),
        "{}",
        stderr(&out)
    );
    assert_eq!(
        std::fs::read_dir(&*pages).expect("read").count(),
        0,
        "no page is written"
    );
}

fn the_manual_has_a_page_for_every_command_for_people_and_none_for_the_others() {
    let Some(day) = atomos_version::DAY else {
        refused_without_a_day("manual");
        return;
    };
    let written = manual_pages("manual", &[]);
    let page = |name: &str| String::from_utf8_lossy(&written[name]).into_owned();
    let root = page("atomos.1");
    assert!(
        root.starts_with(".ie \\n(.g .ds Aq \\(aq")
            && root.contains(&format!(
                ".TH ATOMOS 1 {day} \"atomos {}\"",
                env!("CARGO_PKG_VERSION")
            )),
        "a manual page of section 1, dated by the commit's day: {root}"
    );
    for command in every_command() {
        let name = format!("atomos-{}.1", command.join("-"));
        assert!(written.contains_key(&name), "{name} is written");
        assert!(
            page(&name).contains(&format!(
                ".TH ATOMOS-{} 1",
                command.join("-").to_uppercase()
            )),
            "{name} is the page of its command"
        );
        // Listed as roff writes a hyphen, where a command's name has one.
        let listed = format!("atomos\\-{}(1)", command[0].replace('-', "\\-"));
        assert!(root.contains(&listed), "atomos.1 lists {listed}");
    }
    // Exactly one page for atomos, one for every command for people, and
    // one for each command of a command: no page for `help`, for
    // `__sandbox` or for `__manual`.
    let mut expected: Vec<String> = every_command()
        .iter()
        .flat_map(|command| {
            (1..=command.len()).map(|depth| format!("atomos-{}.1", command[..depth].join("-")))
        })
        .chain(["atomos.1".to_owned()])
        .collect();
    expected.sort();
    expected.dedup();
    assert_eq!(
        written.keys().cloned().collect::<Vec<_>>(),
        expected,
        "the pages written"
    );
    assert!(
        !root.contains("__sandbox") && !root.contains("__manual"),
        "atomos.1 lists no command that is not for people"
    );
    for name in written.keys() {
        let (synopsis, operands) = operands_of(&page(name));
        for operand in &synopsis {
            assert!(
                operands.contains(operand),
                "{name} names {operand} in its synopsis and says nowhere what it is: {operands:?}"
            );
        }
    }

    let closed = Workspace::new("manual-closed");
    atomos_testkit::mode::set(&*closed, 0o500).expect("closed");
    let out = ran(&["__manual", &closed.display().to_string()]);
    atomos_testkit::mode::set(&*closed, 0o700).expect("opened again");
    assert!(
        !out.status.success() && stderr(&out).contains("writing the manual page "),
        "a directory it cannot write into: {}",
        stderr(&out)
    );

    let nowhere = Workspace::new("manual-nowhere").join("not-there");
    let out = ran(&["__manual", &nowhere.display().to_string()]);
    assert!(
        !out.status.success(),
        "a directory that is not there is refused"
    );
    assert!(
        stderr(&out).contains("writing the manual pages into")
            && stderr(&out).contains("no directory"),
        "{}",
        stderr(&out)
    );
}

fn the_manual_pages_are_the_same_bytes_whatever_the_clock_the_zone_or_the_language() {
    if atomos_version::DAY.is_none() {
        refused_without_a_day("manual-unknown");
        return;
    }
    // Two runs in two directories, with what a build machine's environment
    // could differ in: the time a packager states, the zone, the language.
    let first = manual_pages(
        "manual-first",
        &[
            ("TZ", "UTC"),
            ("LC_ALL", "C.UTF-8"),
            ("SOURCE_DATE_EPOCH", "0"),
        ],
    );
    let second = manual_pages(
        "manual-second",
        &[
            ("TZ", "Pacific/Kiritimati"),
            ("LC_ALL", "de_DE.UTF-8"),
            ("SOURCE_DATE_EPOCH", "4102444800"),
        ],
    );
    assert!(!first.is_empty());
    assert_eq!(first, second);
}

fn without_verbose_the_route_is_said_and_nothing_logged() {
    // Standard error is not a terminal here, so nothing is drawn: every step
    // that ended is a line, and the summary is on standard output.
    let out = ran(&["validate", EXAMPLE]);
    assert!(out.status.success(), "{}", stderr(&out));
    let said = stderr(&out);
    let lines: Vec<&str> = said.lines().collect();
    assert!(
        lines[0].starts_with("Validate ../../examples/office/gw01.atomos.yaml \u{b7} 6 steps"),
        "the route first, with its length: {said}"
    );
    for (index, line) in lines[1..=6].iter().enumerate() {
        assert!(
            line.starts_with(&format!(" \u{2713} [{}/6] ", index + 1)),
            "each step with its check mark and its place: {said}"
        );
    }
    assert!(
        !said.contains(" debug "),
        "no log without --verbose: {said}"
    );
    let summary = String::from_utf8_lossy(&out.stdout);
    assert!(
        summary.starts_with("\u{250c}\u{2500} Configuration valid "),
        "{summary}"
    );
}

fn with_verbose_everything_is_logged_between_the_steps() {
    let out = ran(&["--verbose", "validate", EXAMPLE]);
    assert!(out.status.success(), "{}", stderr(&out));
    let said = stderr(&out);
    let planned = said
        .lines()
        .position(|line| line.contains(" debug engine::plan ") && line.contains("planned 1: "))
        .unwrap_or_else(|| panic!("every step of the plan, with its key: {said}"));
    let derived = said
        .lines()
        .position(|line| line.contains("[6/6] Derive build plan"))
        .unwrap_or_else(|| panic!("{said}"));
    assert!(
        planned < derived,
        "logged while the step ran, above its line: {said}"
    );
    // What a command answers is the same either way.
    assert_eq!(
        ran(&["-v", "validate", EXAMPLE]).stdout,
        ran(&["validate", EXAMPLE]).stdout
    );
}

fn a_timeline_asked_for_holds_every_step_and_one_that_cannot_be_made_stops_the_command() {
    // Technique: example, and fault injection for the file. Oracle:
    // docs/cli.md "Its timeline" -- the Trace Event Format's complete
    // events, one a step of the route, named as the route names them, the
    // route itself a track and an event; a file that cannot be made stops
    // the command before its first step (roadmap M15.49).
    let at = Workspace::new("says-timeline");
    let timeline = at.join("timeline.json");
    let out = common::atomos()
        .env(atomos_output::timeline::VARIABLE, &timeline)
        .args(["validate", EXAMPLE])
        .output()
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert!(out.status.success(), "{}", stderr(&out));
    let text = std::fs::read_to_string(&timeline).expect("the timeline");
    let events: Vec<atomos_json::Value> =
        atomos_json::from_str(&format!("{text}\n]")).expect("a JSON array, once closed");
    let route = format!("Validate {EXAMPLE}");
    let steps: Vec<&str> = events
        .iter()
        .filter(|event| event["ph"] == "X" && event["cat"] != "route")
        .filter_map(|event| event["name"].as_str())
        .collect();
    let said = stderr(&out);
    let shown: Vec<&str> = said
        .lines()
        .filter_map(|line| line.strip_prefix(" \u{2713} ["))
        .filter_map(|line| line.split_once("] "))
        .map(|(_, rest)| {
            rest.trim_end()
                .rsplit_once("  ")
                .map_or(rest, |(name, _)| name)
                .trim()
        })
        .collect();
    assert_eq!(
        steps, shown,
        "every step the route showed, in its order: {text}"
    );
    assert!(
        events
            .iter()
            .any(|event| event["cat"] == "route" && event["name"] == route.as_str()),
        "{text}"
    );
    assert!(
        events
            .iter()
            .filter(|event| event["ph"] == "X")
            .all(|event| event["args"]["route"] == route.as_str() || event["cat"] == "route"),
        "{text}"
    );

    let refused = common::atomos()
        .env(
            atomos_output::timeline::VARIABLE,
            at.join("nowhere/timeline.json"),
        )
        .args(["validate", EXAMPLE])
        .output()
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let said = stderr(&refused);
    assert!(!refused.status.success(), "{said}");
    assert!(
        said.contains("ATOMOS_TIMINGS names") && !said.contains("\u{2713}"),
        "refused before its first step: {said}"
    );
}

/// Run `atomos` in `at` with nobody there: no terminal to read, standard
/// input at its end, in a process group of its own so that a read of the
/// terminal it was started from would stop it rather than wait
/// ([`Run`]). Answers whether it ended in time -- within [`Timeout::Start`]
/// of its own time, its whole process group ended otherwise -- and what it
/// said, read while it runs, so that an answer larger than a pipe holds
/// (the completion script for bash is) is not taken for a wait.
fn unattended(at: &std::path::Path, arguments: &[&str]) -> (Option<bool>, String) {
    let ran = common::atomos()
        .env("ATOMOS_ADMIN_KEY", at.join(".administrator/id_atomos"))
        .args(arguments)
        .args(["--yes"])
        .current_dir(at)
        .timeout(Timeout::Start)
        .output();
    match ran {
        Ok(ran) => (
            Some(ran.status.success()),
            format!(
                "{}{}",
                String::from_utf8_lossy(&ran.stdout),
                String::from_utf8_lossy(&ran.stderr)
            ),
        ),
        Err(error @ atomos_testkit::run::Error::TimedOut { .. }) => {
            (None, atomos_error::said(&error))
        }
        Err(error) => panic!("atomos could not be run: {}", atomos_error::said(&error)),
    }
}

fn an_installation_nobody_is_there_to_confirm_is_refused_before_its_build_or_its_disks() {
    // Requirement: §6b, a run that would stop to ask is refused before
    // anything else where nobody is there to answer -- for `atomos
    // install`, before the build and before its disks are looked for or
    // waited for (setupinstall review, finding 1). Technique: example of a
    // pool's disk whose serial `--disk` names nothing, which udev is to
    // find, run without --yes as nobody runs it ([`unattended`]'s way, but
    // unconfirmed). Oracle: the refusal's words, the disk the settings
    // name counted, within the time of a start, which no build or wait
    // for udev fits in.
    let at = Workspace::new("install-unattended");
    for (file, text) in [
        (
            "atomos.project.yaml",
            "name: x\nsites:\n  - name: here\n    timezone: UTC\n    people: 4\nmachines:\n  - \
             name: gw\n    instances: one\n",
        ),
        (
            "gw.atomos.yaml",
            "pools:\n  - name: data\n    disks: 1\n    mirrored: false\n    datasets:\n      - \
             name: srv\n        path: /srv\n",
        ),
        (
            "gw.settings.yaml",
            "hostname: gw\npools:\n  - pool: data\n    disks: [S1]\n",
        ),
    ] {
        std::fs::write(at.join(file), text).expect("written");
    }
    atomos_config::recommended::write(&at).expect("its choices written");
    let ran = common::atomos()
        .args([
            "install",
            "gw.atomos.yaml",
            "--settings",
            "gw.settings.yaml",
        ])
        .current_dir(&*at)
        .timeout(Timeout::Start)
        .output()
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let said = stderr(&ran);
    assert!(
        !ran.status.success()
            && said.contains(
                "installing gw onto 1 disk(s) has to be confirmed by a person, and there is no \
                 terminal to ask one on: --yes confirms it in advance"
            ),
        "{said}"
    );
}

fn a_test_that_leaves_out_the_breaking_run_and_names_claims_it_leaves_unbroken_is_refused() {
    // Each says how the breaking run goes, and the two cannot both hold:
    // refused before anything is read or built.
    let at = Workspace::new("unbroken");
    let (ended, said) = unattended(
        &at,
        &[
            "test",
            "gw.img",
            "--leave-out",
            "breaking",
            "--unbroken",
            "firewall:answers/",
        ],
    );
    assert_eq!(ended, Some(false), "{said}");
    assert!(
        said.contains(
            "--unbroken names claims the breaking run does not break, and --leave-out breaking \
             leaves the run out: give one or the other"
        ),
        "{said}"
    );
}

fn a_test_of_one_machine_of_a_project_of_several_reads_the_others_first() {
    // One machine of a project of several is tested beside the rest of it,
    // so what the project derives is made for all of them before any is
    // built, each machine read for it: one whose file is not there refuses
    // the test, naming the file, before anything is built.
    let at = common::vault::project_of_gw("beside");
    std::fs::write(
        at.join("atomos.project.yaml"),
        format!(
            "{}  - name: fw\n    instances: one\n",
            common::vault::PROJECT
        ),
    )
    .expect("a project of two machines");
    atomos_config::recommended::write(&at).expect("its choices written");
    let (ended, said) = unattended(&at, &["test", "gw.atomos.yaml"]);
    assert_eq!(ended, Some(false), "{said}");
    assert!(said.contains("fw.atomos.yaml"), "{said}");
}

/// Each of `commands` by the words that name it: the command, and the
/// verb of one that has verbs.
fn by_their_words(commands: &[&[&str]]) -> Vec<String> {
    commands
        .iter()
        .map(|words| {
            words
                .iter()
                .take(
                    if [
                        "vault",
                        "admin",
                        "key",
                        "lock",
                        "dns",
                        "cache",
                        "journal",
                        "brake",
                        "reach",
                        "doc",
                        "installer",
                        "ssh",
                        "module",
                        "device",
                        "protection",
                    ]
                    .contains(&words[0])
                    {
                        2
                    } else {
                        1
                    },
                )
                .copied()
                .collect::<Vec<_>>()
                .join(" ")
        })
        .collect()
}

/// Every command, with what it is given to end at before it would ask a
/// person anything.
const UNATTENDED: &[&[&str]] = &[
    &["validate", "gw.atomos.yaml"],
    // Ends at the configuration, a machine of no project, before a build
    // is read or a byte written.
    &["installer", "write", "medium.img", "gw.atomos.yaml"],
    // Ends at the first thing it cannot have, which is all that is asked
    // here: a build without its init stops before it fetches anything.
    &[
        "build",
        "gw.atomos.yaml",
        "--program",
        "atomos-init=missing",
    ],
    // Ends at what this machine lacks to start one, or at the image, which
    // has no ESP: it asks nobody either way.
    &["test", "gw.img"],
    // Ends at the configuration that is there already.
    &["init"],
    &["vault", "init", "gw.atomos.yaml"],
    &["vault", "set", "gw.atomos.yaml", "entry"],
    &["vault", "delete", "gw.atomos.yaml", "entry"],
    &["vault", "list", "gw.atomos.yaml"],
    &["vault", "set", "gw.atomos.yaml", "entry", "--generate"],
    &["vault", "rename", "gw.atomos.yaml", "entry", "other"],
    &["admin", "init", "gw.atomos.yaml", "ada"],
    &["admin", "add", "gw.atomos.yaml", "anna"],
    &["admin", "remove", "gw.atomos.yaml", "anna"],
    &["admin", "list", "gw.atomos.yaml"],
    &["admin", "set", "anna", "-p", "gw.atomos.yaml"],
    &[
        "admin",
        "confirm",
        "anna",
        "-p",
        "gw.atomos.yaml",
        "--because",
        "a reason",
    ],
    &["admin", "add", "gw.atomos.yaml", "anna", "--recovery"],
    &["vault", "verify", "gw.atomos.yaml"],
    &["vault", "show", "gw.atomos.yaml", "entry", "--reveal"],
    // Each ends at the project, a machine of no project: a key is made,
    // replaced and retired for a project.
    &["key", "create", "recovery", "-p", "gw.atomos.yaml"],
    &[
        "key",
        "create",
        "pcr-policy",
        "-p",
        "gw.atomos.yaml",
        "--machine",
        "gw",
    ],
    &["key", "rotate", "recovery", "-p", "gw.atomos.yaml"],
    &["key", "rotate", "administrator", "-p", "gw.atomos.yaml"],
    &[
        "key",
        "rotate",
        "wireguard",
        "-p",
        "gw.atomos.yaml",
        "--of",
        "vpn",
    ],
    &["key", "retire", "administrator", "-p", "gw.atomos.yaml"],
    &[
        "key",
        "retire",
        "ssh-host-authority",
        "-p",
        "gw.atomos.yaml",
    ],
    // Each ends at the configuration, a machine of no project: a host key
    // is recorded, revoked and trusted for a project.
    &[
        "ssh",
        "admit",
        "gw.atomos.yaml",
        "gw",
        "--key",
        "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOdiMRjTDPBWOZAP+b8PFBlwCcI94ghGc7M9oiBsTLKp",
        "--fingerprint",
        "SHA256:x",
    ],
    &["ssh", "revoke", "gw.atomos.yaml", "gw"],
    &["ssh", "trust", "gw.atomos.yaml"],
    &["completion", "bash"],
    &["validate", "--settings", "machine.yaml"],
    // Ends at the configuration, a machine of no project, before any
    // feed is fetched.
    &["dns", "why", "c2.example.net", "gw.atomos.yaml"],
    // Each reads the registry atomos was built with, and nothing else.
    &["module", "list"],
    &["module", "show", "zfs"],
    // Ends at the project, which is not there, before anything is read.
    &["protection", "show", "-p", "gw.atomos.yaml"],
    // Ends at the settings, which put no pool on a disk, before any is
    // asked for -- a machine whose disks are not there asks nobody.
    &["install", "gw.atomos.yaml", "--settings", "machine.yaml"],
    // Ends at the first machine's build, which stops without its init
    // before it fetches anything.
    &["lock", "update", "--program", "atomos-init=missing"],
    // Ends at the report whose feeds it is to take, which is not there,
    // before anything is fetched.
    &[
        "scan",
        "--feeds",
        "gw.scan.json",
        "--cache",
        "cache",
        "--bill-of-materials",
        "gw.cdx.json",
    ],
    // Ends at the configuration, a machine of no project: a restore is
    // of a machine of a project, refused before any order is written.
    &["restore", "gw.atomos.yaml"],
    // Each ends at the cache it is given, which holds nothing.
    &["cache", "show", "--cache", "cache"],
    &["cache", "prune", "--cache", "cache"],
    &["cache", "clean", "--cache", "cache"],
    // Ends at the record to keep, which is not there.
    &["cache", "keep", "gw.manifest.json", "--cache", "cache"],
    // Ends at the configuration, a machine of no project: a journal is
    // a machine's of a project.
    &["journal", "verify", "gw.atomos.yaml"],
    // Ends at the record of the build it is to hold the machine to,
    // which is not there, before any hardware is read.
    &["doctor", "--image", "gw.efi"],
    // Each ends at the configuration, a machine of no project: an
    // approval is of a project's publications, refused before any key is
    // asked for.
    &[
        "approve",
        "--config",
        "gw.atomos.yaml",
        "--machine",
        "gw",
        "--because",
        "a reason",
    ],
    &["brake", "show", "gw.atomos.yaml"],
    // Ends at the project, a machine of no project: the reach is of a
    // project's machines, refused before anything is read of a record.
    &["reach", "show", "-p", "gw.atomos.yaml"],
    // Each ends at the project, a machine of no project: an act is logged
    // in a project's admission register, refused before any key is asked
    // for.
    &[
        "device",
        "admit",
        "gw",
        "-p",
        "gw.atomos.yaml",
        "--identity",
        "gw.img",
    ],
    &["device", "lock", "gw", "-p", "gw.atomos.yaml"],
    &["device", "unlock", "gw", "-p", "gw.atomos.yaml"],
    &["device", "revoke", "gw", "-p", "gw.atomos.yaml"],
    &["device", "lift", "gw", "-p", "gw.atomos.yaml"],
    &["device", "wipe", "gw", "-p", "gw.atomos.yaml"],
    // Ends at the project's metadata, a machine of no project: the release
    // document is of a project, whose organisation and title a machine
    // read alone has none of (Q-504).
    &["doc", "show", "-p", "gw.atomos.yaml"],
    // Ends at the project, a machine of no project: a project's files are
    // formatted, refused before any file is read.
    &["format", "-p", "gw.atomos.yaml"],
    // Ends at the configuration, a machine of no project: a version is
    // published to a machine of a project, refused before any key is
    // asked for or the machine reached.
    &[
        "publish",
        "gw.atomos.yaml",
        "--image",
        "gw.efi",
        "--at",
        "gw",
    ],
];

fn every_command_runs_to_its_end_without_a_person() {
    let at = Workspace::new("unattended");
    std::fs::write(at.join("gw.atomos.yaml"), "name: gw\n").expect("a configuration");
    let mut image = vec![0u8; 1 << 20];
    image[510..512].copy_from_slice(&[0x55, 0xaa]);
    image[512..520].copy_from_slice(b"EFI PART");
    std::fs::write(at.join("gw.img"), &image).expect("an image");
    std::fs::write(at.join("machine.yaml"), "hostname: gw01\n").expect("settings");
    std::fs::write(at.join("gw.cdx.json"), "{\"bomFormat\": \"CycloneDX\"}").expect("a bill");

    let commands = UNATTENDED;
    let covered = by_their_words(commands);
    for words in every_command() {
        assert!(
            covered.contains(&words.join(" ")),
            "{words:?} is not run without a person here"
        );
    }
    for arguments in commands {
        let (ended, said) = unattended(&at, arguments);
        assert!(
            ended.is_some(),
            "{arguments:?} waited for somebody:\n{said}"
        );
    }
    assert!(
        !at.join("medium.img").exists(),
        "and nothing was written past a refusal"
    );
}

/// Where the doctor's answers of each role are kept, as a real run gave
/// them with this machine's own found normalised ([`normalised`]).
const DOCTOR_GOLDEN: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/golden/doctor");

/// The rows whose state and what was found are this machine's own -- the
/// room in the cache, the memory, the clock, the processor, KVM and the
/// firmware -- each said as [`THIS_MACHINE_S`] in a golden answer.
const OF_THE_MACHINE: [&str; 6] = [
    "build.space",
    "build.memory",
    "build.clock",
    "host.cpu",
    "test.kvm",
    "test.firmware",
];

/// What stands in a golden answer for what one machine found.
const THIS_MACHINE_S: &str = "<this machine's>";

/// `answer` with what this machine found of each row of
/// [`OF_THE_MACHINE`] -- its state and what was found -- said as
/// [`THIS_MACHINE_S`], and the findings that say those rows short left
/// out: what every machine answers alike.
fn normalised(mut answer: atomos_json::Value) -> atomos_json::Value {
    let of_the_machine = |id: &str| OF_THE_MACHINE.contains(&id);
    // Read by `get_mut`: a role not asked stays absent, as answered.
    for role in ["build", "test"] {
        let rows = answer
            .get_mut("result")
            .and_then(|result| result.get_mut(role))
            .and_then(atomos_json::Value::as_array_mut);
        for row in rows.into_iter().flatten() {
            if row["id"].as_str().is_some_and(of_the_machine) {
                row["state"] = THIS_MACHINE_S.into();
                row["found"] = THIS_MACHINE_S.into();
            }
        }
    }
    let findings = answer
        .get_mut("findings")
        .and_then(atomos_json::Value::as_array_mut);
    if let Some(findings) = findings {
        findings.retain(|finding| {
            !finding["text"]
                .as_str()
                .and_then(|text| text.split_once(':'))
                .is_some_and(|(id, _)| of_the_machine(id))
        });
    }
    answer
}

/// `answer`, normalised, held to the golden answer `name` -- or written
/// as it, with `ATOMOS_BLESS=1`.
fn as_kept(name: &str, answer: &atomos_json::Value) {
    let text = atomos_json::to_string_pretty(&normalised(answer.clone())).expect("serialised");
    let text = format!("{text}\n");
    let path = std::path::Path::new(DOCTOR_GOLDEN).join(format!("{name}.json"));
    atomos_testkit::golden::held(path, text);
}

/// What `atomos doctor --for <role> --json` answers here, with the cache
/// in `at` and a proxy that refuses on the loopback named for both
/// schemes, and how it ended.
fn the_doctor(at: &Workspace, role: &str) -> (atomos_json::Value, Output) {
    let said = common::atomos()
        .args(["doctor", "--for", role, "--json", "--cache"])
        .args([at.join("cache")])
        .env("https_proxy", "http://127.0.0.1:9")
        .env("http_proxy", "http://127.0.0.1:9")
        .env_remove("no_proxy")
        .env_remove("NO_PROXY")
        .output()
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let answer: atomos_json::Value = atomos_json::from_slice(&said.stdout)
        .unwrap_or_else(|error| panic!("{}: {}", atomos_error::said(&error), stderr(&said)));
    (answer, said)
}

/// Requirement: `atomos doctor --for build --json` answers every row of
/// the build's by its id, the archive asked through the proxy the
/// environment names (Q-568), the probe's step beside the sandbox's row it
/// is short of, and exits 4 exactly where a row that refuses is short
/// (M15.54 B3, M3.42). Technique: state transition through a real run --
/// the sandbox probed in this target's own user namespace, where
/// `newuidmap` maps nothing, and a proxy that refuses on the loopback --
/// and a golden answer, this machine's own found normalised. Oracle: the
/// requirements table's ids, `user_namespaces(7)` (a set-user-ID helper
/// whose owner the namespace does not map has no privilege), M3.42's
/// codes; a change of the golden answer is read as one in review.
fn the_doctor_answers_a_build_machine_by_the_table_s_ids_through_the_proxy_named() {
    let at = Workspace::new("doctor");
    let (answer, said) = the_doctor(&at, "build");
    as_kept("build", &answer);
    let rows = answer["result"]["build"]
        .as_array()
        .expect("the build's rows");
    let ids: Vec<&str> = rows
        .iter()
        .map(|row| row["id"].as_str().expect("an id"))
        .collect();
    let table: Vec<&str> = atomos_engine::host::REQUIREMENTS
        .iter()
        .filter(|row| row.role == atomos_engine::host::Role::Build)
        .map(|row| row.id)
        .collect();
    assert_eq!(ids, table);
    assert!(answer["result"].get("test").is_none() && answer["result"].get("target").is_none());
    let row = |id: &str| {
        rows.iter()
            .find(|row| row["id"] == id)
            .unwrap_or_else(|| panic!("{id}"))
    };
    let network = row("build.network");
    assert_eq!(network["state"], "short", "{network}");
    assert!(
        network["found"]
            .as_str()
            .is_some_and(|found| found.contains("through http://127.0.0.1:9 did not answer")),
        "{network}"
    );
    // The ids are newuidmap's to map, and it maps none here: the step is
    // said beside their row, and the sandbox's own row is not reached.
    let ids = row("build.subordinate-ids");
    assert_eq!(ids["state"], "short", "{ids}");
    assert_eq!(ids["refused"]["step"], "mapping", "{ids}");
    assert_eq!(row("build.sandbox")["state"], "unreached");
    let refusing = rows
        .iter()
        .any(|row| row["failing"] == "refuses" && row["state"] == "short");
    assert_eq!(
        said.status.code(),
        Some(if refusing { 4 } else { 0 }),
        "{}",
        stderr(&said)
    );
}

/// Requirement: `atomos doctor --for test --json` answers the rows of
/// the machine `atomos test` starts machines on, by their ids, and none
/// of the build's (M15.54 B3). Technique: a real run, and a golden answer
/// with this machine's own found normalised. Oracle: the requirements
/// table's ids; a change of the golden answer is read as one in review.
fn the_doctor_answers_a_test_machine_by_the_table_s_ids() {
    let at = Workspace::new("doctor-test");
    let (answer, said) = the_doctor(&at, "test");
    as_kept("test", &answer);
    let ids: Vec<&str> = answer["result"]["test"]
        .as_array()
        .expect("the test's rows")
        .iter()
        .map(|row| row["id"].as_str().expect("an id"))
        .collect();
    let table: Vec<&str> = atomos_engine::host::REQUIREMENTS
        .iter()
        .filter(|row| row.role == atomos_engine::host::Role::Test)
        .map(|row| row.id)
        .collect();
    assert_eq!(ids, table);
    assert!(answer["result"].get("build").is_none(), "{answer}");
    assert!(
        matches!(said.status.code(), Some(0 | 4)),
        "{}",
        stderr(&said)
    );
}

// --- a summary read back -----------------------------------------------

/// A summary as `atomos-output` frames it at forty columns, pasted from a
/// real run: a label wrapped in its column; a path wider than its column,
/// and one wider than the frame, each on lines of its own from the left
/// edge; a middle cell set so, with the cell after it under its column; a
/// cell's double space said as one; and a row with an empty label under
/// another.
const FRAMED: &str = concat!(
    "\u{250c}\u{2500} Project made \u{2500}\u{2500}\u{2500}\u{2500}\u{2500}\u{2500}\u{2500}\u{2500}\u{2500}\u{2500}\u{2500}\u{2500}\u{2500}\u{2500}\u{2500}\u{2500}\u{2500}\u{2500}\u{2500}\u{2500}\u{2500}\u{2500}\u{2500}\u{2510}\n",
    "\u{2502} Root         18706 paths, 234.4 MiB  \u{2502}\n",
    "\u{2502} filesystem   (245833728 bytes)       \u{2502}\n",
    "\u{2502} Key                                  \u{2502}\n",
    "\u{2502} /home/someone/a-project-of-some-length/id_atomos, \u{2502}\n",
    "\u{2502} made now                             \u{2502}\n",
    "\u{2502} Secure Boot  db key made in          \u{2502}\n",
    "\u{2502}              ./keys/gw               \u{2502}\n",
    "\u{2502} Vault        sealed for two          \u{2502}\n",
    "\u{2502} A label of   and its value           \u{2502}\n",
    "\u{2502} many short                           \u{2502}\n",
    "\u{2502} words                                \u{2502}\n",
    "\u{2502}              and \u{e9}t\u{e9} one more        \u{2502}\n",
    "\u{251c}\u{2500} Files \u{2500}\u{2500}\u{2500}\u{2500}\u{2500}\u{2500}\u{2500}\u{2500}\u{2500}\u{2500}\u{2500}\u{2500}\u{2500}\u{2500}\u{2500}\u{2500}\u{2500}\u{2500}\u{2500}\u{2500}\u{2500}\u{2500}\u{2500}\u{2500}\u{2500}\u{2500}\u{2500}\u{2500}\u{2500}\u{2500}\u{2524}\n",
    "\u{2502} verity  4.5 MiB                      \u{2502}\n",
    "\u{2502}         (4759552                     \u{2502}\n",
    "\u{2502}         bytes)                       \u{2502}\n",
    "\u{2502} /var/tmp/3fe239/root-verity.raw      \u{2502}\n",
    "\u{2502} raw                                  \u{2502}\n",
    "\u{2502} a-size-word-far-too-wide-for-it      \u{2502}\n",
    "\u{2502}                     /srv/raw.img     \u{2502}\n",
    "\u{2502} record              /srv/x.json      \u{2502}\n",
    "\u{2514}\u{2500}\u{2500}\u{2500}\u{2500}\u{2500}\u{2500}\u{2500}\u{2500}\u{2500}\u{2500}\u{2500}\u{2500}\u{2500}\u{2500}\u{2500}\u{2500}\u{2500}\u{2500}\u{2500}\u{2500}\u{2500}\u{2500}\u{2500}\u{2500}\u{2500}\u{2500}\u{2500}\u{2500}\u{2500}\u{2500}\u{2500}\u{2500}\u{2500}\u{2500}\u{2500}\u{2500}\u{2500}\u{2500}\u{2518}\n",
);

fn a_cell_on_lines_of_its_own_after_the_last_column_is_read_with_its_row() {
    // Every path too wide beside its size, as a long workspace's are: no
    // line has a column for it, and each is told from the next row's label
    // by the room it would have needed -- after the widest size, not after
    // its own: the UKI's path would fit after its row's line.
    let line = |inside: &str| format!("\u{2502} {inside:<50} \u{2502}\n");
    let framed = [
        format!("\u{250c}{}\u{2510}\n", "\u{2500}".repeat(52)),
        line("uki     1.5 MiB (1 bytes)"),
        line("/var/tmp/workspace/i.efi"),
        line("qcow2   222.8 MiB (233635840 bytes)"),
        line("/var/tmp/workspace/image.qcow2"),
        line("sbom    3 KiB (3072 bytes)"),
        format!("\u{2514}{}\u{2518}\n", "\u{2500}".repeat(52)),
    ]
    .concat();
    for (label, value) in [
        ("uki", "1.5 MiB (1 bytes) /var/tmp/workspace/i.efi"),
        (
            "qcow2",
            "222.8 MiB (233635840 bytes) /var/tmp/workspace/image.qcow2",
        ),
        ("sbom", "3 KiB (3072 bytes)"),
    ] {
        assert_eq!(
            common::summary::report_line(&framed, label),
            value,
            "{label}:\n{framed}"
        );
    }
}

fn a_summary_is_read_back_row_by_row_however_it_was_laid_out() {
    for (label, value) in [
        (
            "Root filesystem",
            "18706 paths, 234.4 MiB (245833728 bytes)",
        ),
        (
            "Key",
            "/home/someone/a-project-of-some-length/id_atomos, made now",
        ),
        ("Secure Boot", "db key made in ./keys/gw"),
        ("Vault", "sealed for two"),
        (
            "A label of many short words",
            "and its value and \u{e9}t\u{e9} one more",
        ),
        (
            "verity",
            "4.5 MiB (4759552 bytes) /var/tmp/3fe239/root-verity.raw",
        ),
        ("raw", "a-size-word-far-too-wide-for-it /srv/raw.img"),
        ("record", "/srv/x.json"),
    ] {
        assert_eq!(
            common::summary::report_line(FRAMED, label),
            value,
            "{label}"
        );
    }
}

/// Every file and directory under `at`, with the bytes of each file.
fn tree(at: &std::path::Path) -> Vec<(std::path::PathBuf, Option<Vec<u8>>)> {
    let mut found = Vec::new();
    let mut directories = vec![at.to_path_buf()];
    while let Some(directory) = directories.pop() {
        for entry in std::fs::read_dir(&directory).expect("a directory") {
            let path = entry.expect("an entry").path();
            if path.is_dir() {
                directories.push(path.clone());
                found.push((path, None));
            } else {
                let bytes = std::fs::read(&path).expect("a file");
                found.push((path, Some(bytes)));
            }
        }
    }
    found.sort();
    found
}

fn a_rehearsed_pruning_says_what_it_would_take_and_writes_nothing() {
    // Oracle: CLI-060 -- a rehearsal checks everything, changes nothing and
    // says what would be done.
    let at = Workspace::new("pruned-rehearsed");
    let missing = at.join("nowhere");
    let out = ran(&[
        "cache",
        "prune",
        "-n",
        "--cache",
        &missing.display().to_string(),
    ]);
    assert!(
        !out.status.success() && stderr(&out).contains("a rehearsal makes none"),
        "{}",
        stderr(&out)
    );
    assert!(!missing.exists(), "no cache made");

    // A cache with a lease nobody holds, which a pruning takes away.
    let cache = at.join("cache");
    let cache_text = cache.display().to_string();
    assert!(
        ran(&["cache", "show", "--cache", &cache_text])
            .status
            .success()
    );
    let leases = cache.join(atomos_cache::lease::DIRECTORY);
    std::fs::create_dir_all(&leases).expect("made");
    std::fs::write(leases.join("killed"), "").expect("a lease nobody holds");
    let before = tree(&cache);
    let out = ran(&["cache", "prune", "-n", "--cache", &cache_text]);
    let said = String::from_utf8_lossy(&out.stdout);
    assert!(
        out.status.success() && said.contains("Cache would be pruned"),
        "{said}{}",
        stderr(&out)
    );
    assert_eq!(tree(&cache), before, "nothing written");
    let out = ran(&["cache", "prune", "--cache", &cache_text]);
    assert!(
        out.status.success() && !leases.join("killed").exists(),
        "the act takes it: {}",
        stderr(&out)
    );
}

fn main() -> ExitCode {
    atomos_testkit::network_namespace::run(&common::RESOLVERS, TESTS)
}

/// This target's tests, each named as its function is.
const TESTS: &[Test] = &[
    Test {
        name: "a_sector_size_is_512_or_4096_bytes_and_anything_else_is_said_why_not",
        body: a_sector_size_is_512_or_4096_bytes_and_anything_else_is_said_why_not,
    },
    Test {
        name: "a_program_named_wrongly_or_twice_is_refused_naming_it_before_anything_is_read",
        body: a_program_named_wrongly_or_twice_is_refused_naming_it_before_anything_is_read,
    },
    Test {
        name: "every_command_takes_one_switch_for_detail_and_one_for_nobody_there",
        body: every_command_takes_one_switch_for_detail_and_one_for_nobody_there,
    },
    Test {
        name: "a_name_given_to_yes_is_read_only_where_a_name_confirms",
        body: a_name_given_to_yes_is_read_only_where_a_name_confirms,
    },
    Test {
        name: "detail_is_a_switch_and_not_a_count",
        body: detail_is_a_switch_and_not_a_count,
    },
    Test {
        name: "every_shell_it_writes_for_gets_a_script_with_every_command_for_people",
        body: every_shell_it_writes_for_gets_a_script_with_every_command_for_people,
    },
    Test {
        name: "the_manual_has_a_page_for_every_command_for_people_and_none_for_the_others",
        body: the_manual_has_a_page_for_every_command_for_people_and_none_for_the_others,
    },
    Test {
        name: "the_manual_pages_are_the_same_bytes_whatever_the_clock_the_zone_or_the_language",
        body: the_manual_pages_are_the_same_bytes_whatever_the_clock_the_zone_or_the_language,
    },
    Test {
        name: "without_verbose_the_route_is_said_and_nothing_logged",
        body: without_verbose_the_route_is_said_and_nothing_logged,
    },
    Test {
        name: "with_verbose_everything_is_logged_between_the_steps",
        body: with_verbose_everything_is_logged_between_the_steps,
    },
    Test {
        name: "a_test_of_one_machine_of_a_project_of_several_reads_the_others_first",
        body: a_test_of_one_machine_of_a_project_of_several_reads_the_others_first,
    },
    Test {
        name: "a_test_that_leaves_out_the_breaking_run_and_names_claims_it_leaves_unbroken_is_refused",
        body:
            a_test_that_leaves_out_the_breaking_run_and_names_claims_it_leaves_unbroken_is_refused,
    },
    Test {
        name: "an_installation_nobody_is_there_to_confirm_is_refused_before_its_build_or_its_disks",
        body: an_installation_nobody_is_there_to_confirm_is_refused_before_its_build_or_its_disks,
    },
    Test {
        name: "the_doctor_answers_a_build_machine_by_the_table_s_ids_through_the_proxy_named",
        body: the_doctor_answers_a_build_machine_by_the_table_s_ids_through_the_proxy_named,
    },
    Test {
        name: "the_doctor_answers_a_test_machine_by_the_table_s_ids",
        body: the_doctor_answers_a_test_machine_by_the_table_s_ids,
    },
    Test {
        name: "every_command_runs_to_its_end_without_a_person",
        body: every_command_runs_to_its_end_without_a_person,
    },
    Test {
        name: "a_cell_on_lines_of_its_own_after_the_last_column_is_read_with_its_row",
        body: a_cell_on_lines_of_its_own_after_the_last_column_is_read_with_its_row,
    },
    Test {
        name: "a_rehearsed_pruning_says_what_it_would_take_and_writes_nothing",
        body: a_rehearsed_pruning_says_what_it_would_take_and_writes_nothing,
    },
    Test {
        name: "a_summary_is_read_back_row_by_row_however_it_was_laid_out",
        body: a_summary_is_read_back_row_by_row_however_it_was_laid_out,
    },
    Test {
        name: "a_timeline_asked_for_holds_every_step_and_one_that_cannot_be_made_stops_the_command",
        body: a_timeline_asked_for_holds_every_step_and_one_that_cannot_be_made_stops_the_command,
    },
];
