// SPDX-License-Identifier: Apache-2.0

//! GNU's own programs as black-box oracles of what the scanner cannot
//! show: gnulib's `argmatch` -- a value named whole, by a synonym or by an
//! unambiguous prefix, its refusal's lines and GNU's pointer to `--help`.
//! The flags of GNU `ls` and `cp` that take a closed list of values are
//! declared in the model with the lists the programs say they take (each
//! program's own "Valid arguments are:", coreutils 9.7); each word of a
//! set that reaches every partition -- every value's every word and each of
//! its prefixes, the empty word, words of no value, bytes quoted in octal
//! -- is given to the program and to the reader, and both must accept it
//! or refuse it with the same bytes on standard error and the program's
//! usage status.

use std::ffi::{OsStr, OsString};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::process::CommandExt as _;

use atomos_arguments::{Argument, Asked, Command, Environment, Exit, Flag, Kind, Program, read};

/// `ls`'s `--color[=WHEN]`.
static COLOUR: Flag = Flag::long("color", "colourise").may_take(Argument::new(
    "WHEN",
    Kind::Choice(&[
        &["always", "yes", "force"],
        &["never", "no", "none"],
        &["auto", "tty", "if-tty"],
    ]),
));
/// `ls`'s `--format=WORD`.
static FORMAT: Flag = Flag::long("format", "the format").takes(Argument::new(
    "WORD",
    Kind::Choice(&[
        &["verbose", "long"],
        &["commas"],
        &["horizontal", "across"],
        &["vertical"],
        &["single-column"],
    ]),
));
/// `ls`'s `--sort=WORD`.
static SORT: Flag = Flag::long("sort", "the order").takes(Argument::new(
    "WORD",
    Kind::Choice(&[
        &["none"],
        &["size"],
        &["time"],
        &["version"],
        &["extension"],
        &["name"],
        &["width"],
    ]),
));
/// `ls`'s `--time=WORD`.
static TIME: Flag = Flag::long("time", "the time shown").takes(Argument::new(
    "WORD",
    Kind::Choice(&[
        &["atime", "access", "use"],
        &["ctime", "status"],
        &["mtime", "modification"],
        &["birth", "creation"],
    ]),
));
/// `ls`'s `--quoting-style=WORD`.
static QUOTING_STYLE: Flag =
    Flag::long("quoting-style", "how names are quoted").takes(Argument::new(
        "WORD",
        Kind::Choice(&[
            &["literal"],
            &["shell"],
            &["shell-always"],
            &["shell-escape"],
            &["shell-escape-always"],
            &["c"],
            &["c-maybe"],
            &["escape"],
            &["locale"],
            &["clocale"],
        ]),
    ));
/// `cp`'s `--reflink[=WHEN]`.
static REFLINK: Flag = Flag::long("reflink", "clone").may_take(Argument::new(
    "WHEN",
    Kind::Choice(&[&["auto"], &["always"], &["never"]]),
));
/// `cp`'s `--sparse=WHEN`.
static SPARSE: Flag = Flag::long("sparse", "sparse files").takes(Argument::new(
    "WHEN",
    Kind::Choice(&[&["never"], &["auto"], &["always"]]),
));

static OK: Exit = Exit {
    status: 0,
    meaning: "if OK",
};
static FAILED: Exit = Exit {
    status: 1,
    meaning: "if it failed",
};
static LS_ROOT: Command = Command {
    flags: &[&COLOUR, &FORMAT, &SORT, &TIME, &QUOTING_STYLE],
    ..Command::named("ls", "List directory contents")
};
/// `ls`, as its arguments are refused: coreutils' `ARGMATCH_DIE` is
/// `usage (EXIT_FAILURE)`, so that a refused argument exits 1 in every
/// coreutils program, `ls` among them, whose other refusals exit 2. A
/// program of atomos has one usage status for every refusal, the one its
/// tree declares (decision 0285, CLI-050's table).
static LS: Program = Program {
    root: &LS_ROOT,
    usage: 1,
    exits: &[&OK, &FAILED],
};
static CP_ROOT: Command = Command {
    flags: &[&REFLINK, &SPARSE],
    ..Command::named("cp", "Copy files")
};
/// `cp`, whose usage status is 1.
static CP: Program = Program {
    root: &CP_ROOT,
    usage: 1,
    exits: &[&OK, &FAILED],
};

/// Every word of every value of `flag`, each of its prefixes, and words of
/// no value.
fn words_of(flag: &Flag) -> Vec<Vec<u8>> {
    let mut words: Vec<Vec<u8>> = vec![
        Vec::new(),
        b"x".to_vec(),
        b"ALWAYS".to_vec(),
        b"it's".to_vec(),
        b"\xc3\xa9\n".to_vec(),
    ];
    if let Some(Argument {
        kind: Kind::Choice(groups),
        ..
    }) = flag.argument()
    {
        for word in groups.iter().flat_map(|group| group.iter()) {
            for cut in 1..=word.len() {
                words.push(word.as_bytes()[..cut].to_vec());
            }
            let mut longer = word.as_bytes().to_vec();
            longer.push(b'x');
            words.push(longer);
        }
    }
    words.sort();
    words.dedup();
    words
}

/// Verifies: REQ-ARG-4, REQ-ARG-2. Technique: differential, every word of
/// every value and each prefix of it. Oracle: reference (GNU ls and cp,
/// coreutils 9.7, gnulib's argmatch in them, the C locale).
#[test]
#[ignore = "an oracle: needs ls cp, and the mechanism stage runs it"]
fn a_value_is_taken_or_refused_as_gnu_s_own_programs_take_or_refuse_it() {
    let place = atomos_syscall_process::temporary::TemporaryDirectory::for_test(option_env!(
        "CARGO_TARGET_TMPDIR"
    ))
    .expect("a directory of the test's own");
    let directory = place.path();
    let source = directory.join("source");
    std::fs::write(&source, b"copied").expect("a file to copy");
    let cases: &[(&Program, &str, &Flag)] = &[
        (&LS, "/usr/bin/ls", &COLOUR),
        (&LS, "/usr/bin/ls", &FORMAT),
        (&LS, "/usr/bin/ls", &SORT),
        (&LS, "/usr/bin/ls", &TIME),
        (&LS, "/usr/bin/ls", &QUOTING_STYLE),
        (&CP, "/usr/bin/cp", &REFLINK),
        (&CP, "/usr/bin/cp", &SPARSE),
    ];
    let mut differences = Vec::new();
    let mut compared = 0;
    for (program, path, flag) in cases {
        let long = flag.long.unwrap_or_default();
        for word in words_of(flag) {
            let mut given = format!("--{long}=").into_bytes();
            given.extend_from_slice(&word);
            let given = OsStr::from_bytes(&given).to_os_string();
            // Called by its name, as a shell calls it from PATH: GNU's
            // pointer to the help names the program as it was called.
            let mut command = atomos_testkit::run::cleared(path);
            command
                .arg0(program.root.name)
                .env("LC_ALL", "C")
                .arg(&given);
            if program.root.name == "cp" {
                command.arg(&source).arg(directory.join("copy"));
            } else {
                command.arg("-d").arg(directory);
            }
            let output = command.output().unwrap_or_else(|error| {
                panic!("{path} cannot be started: {}", atomos_error::said(&error))
            });
            let refused_by_gnu = output
                .stderr
                .windows(9)
                .any(|window| window == b"argument ");
            let ours = read(
                program,
                std::slice::from_ref(&given),
                &Environment::default(),
            );
            compared += 1;
            match ours {
                Err(error) => {
                    let report = error.report(OsStr::new(program.root.name));
                    if !refused_by_gnu
                        || output.stderr != report
                        || output.status.code() != Some(i32::from(error.status))
                    {
                        differences.push(format!(
                            "{given:?}: {} said {:?} (status {:?}), the reader {:?} (status {})",
                            program.root.name,
                            String::from_utf8_lossy(&output.stderr),
                            output.status.code(),
                            String::from_utf8_lossy(&report),
                            error.status
                        ));
                    }
                }
                Ok(Asked::Run(_)) => {
                    if refused_by_gnu {
                        differences.push(format!(
                            "{given:?}: {} refused it, the reader took it: {:?}",
                            program.root.name,
                            String::from_utf8_lossy(&output.stderr)
                        ));
                    }
                }
                Ok(Asked::Help(_) | Asked::Version) => {
                    differences.push(format!("{given:?}: the reader asked the help"));
                }
            }
        }
    }
    assert!(compared > 300, "{compared} words compared");
    assert!(
        differences.is_empty(),
        "the reader departs from GNU:\n{}",
        differences.join("\n")
    );
}

/// Verifies: REQ-ARG-4. Technique: partition. Oracle: specification (the
/// words the oracle is asked reach every partition: whole words,
/// synonyms, prefixes, the empty word, words of no value).
#[test]
fn the_words_asked_reach_every_partition_of_a_choice() {
    let words = words_of(&COLOUR);
    for wanted in [
        &b""[..],
        b"always",
        b"yes",
        b"al",
        b"a",
        b"alwaysx",
        b"x",
        b"\xc3\xa9\n",
    ] {
        assert!(
            words.iter().any(|word| word == wanted),
            "{:?}",
            OsString::from(OsStr::from_bytes(wanted))
        );
    }
}
