// SPDX-License-Identifier: Apache-2.0

//! What a claim runs: its argument vector, a program and its arguments, run
//! with no shell between -- and never an interpreter handed a script.
//!
//! The owner's rule (D-20261223-0745: "shell scripts, sh -c and plus
//! prefixes ... are no longer shipped ... No new one is landed"; and
//! D-20261227-1526-3 of 15:26: "those that exist may stand on the dated list
//! for now ... New ones are not allowed") is held here by construction:
//! [`Argv::new`], the one public way to write a claim's command, refuses a
//! program that is an interpreter -- directly, or the command a runner such
//! as `timeout` or `env` starts. The claims whose command was a script when
//! the owner spoke are the members of [`Scripted`], a closed set of claim
//! families, each its last day's debt to the block that types it; only
//! [`Scripted::claim`] writes their scripts, with the claim's id.

use crate::schema::units::Program;

pub(crate) use self::scripted::Scripted;

mod scripted;

/// The programs that read and run a script or a line of a shell: the
/// shells, `awk`, the languages a Debian userland brings, and what hands
/// a line to a shell -- `su` its account's, `ssh` the remote one's (but
/// asked for its configuration alone, `ssh -G`, which connects to nobody),
/// `watch` and `capsh` their own, `sg` its command to `sh -c` with or
/// without `-c`, and `newgrp` no command at all but a login shell. By the
/// program's file name, so that `/bin/sh` is `sh`, and by the name a
/// version follows, so that `python3.13` is `python3` and `perl5.40` is
/// `perl`, but `ssh.service` is no `ssh`.
const INTERPRETERS: [&str; 34] = [
    "aosh", "ash", "awk", "bash", "busybox", "capsh", "csh", "dash", "fish", "gawk", "ksh", "lua",
    "mawk", "mksh", "nawk", "newgrp", "node", "nodejs", "perl", "php", "posh", "python", "python3",
    "rbash", "ruby", "sg", "sh", "ssh", "su", "tclsh", "tcsh", "watch", "yash", "zsh",
];

/// The programs that run a command their later words name -- `timeout 5
/// sh -c ...`, `env LC_ALL=C bash -c ...`, `unshare --net sh -c ...`,
/// `find / -exec sh -c ...` -- so that an interpreter behind one of them is
/// as much the claim's program as one written first; each with the options
/// by which it hands a line to a shell itself, `flock -c` and `env -S`
/// among them.
const RUNNERS: [(&str, &[&str]); 27] = [
    ("chroot", &[]),
    ("chrt", &[]),
    ("dbus-run-session", &[]),
    ("doas", &["-s"]),
    ("env", &["-S", "--split-string"]),
    ("find", &[]),
    ("flock", &["-c", "--command"]),
    ("ionice", &[]),
    ("nice", &[]),
    ("nohup", &[]),
    ("nsenter", &[]),
    ("prlimit", &[]),
    ("run0", &[]),
    ("runuser", &["-c", "--command", "-s", "--shell"]),
    ("script", &["-c", "--command"]),
    ("setpriv", &[]),
    ("setsid", &[]),
    ("stdbuf", &[]),
    ("strace", &[]),
    ("sudo", &["-s", "--shell", "-i", "--login"]),
    ("systemd-inhibit", &[]),
    ("systemd-run", &[]),
    ("taskset", &[]),
    ("time", &[]),
    ("timeout", &[]),
    ("unshare", &[]),
    ("xargs", &[]),
];

/// What the test daemon runs for a claim of a command's kind: a program and
/// its arguments, in their order, with no shell between -- never none at
/// all, which no claim's line can carry and no command runs.
///
/// Made by [`Argv::new`], which refuses an interpreter; for the claim
/// families whose script stood at the owner's word of 2026-12-27 15:26 by
/// `Scripted::claim` alone; and for a person's own test by
/// `Scripted::persons_test` alone, the `tests:{}` family's.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Argv(Vec<String>);

impl Argv {
    /// `words` as a claim's command: its program first, then its arguments.
    ///
    /// # Panics
    ///
    /// Where `words` are none; where its program -- the first word, or the
    /// command a runner among its words starts, `timeout`, `env`, `nice`,
    /// `unshare` and their like -- is an interpreter, a shell, `awk`, `perl`,
    /// `python3` and their like; and where a runner's own option hands it a
    /// line for a shell, `flock -c` or `env -S`: a claim written so is a
    /// programming error, the new shell claim the owner forbade
    /// (D-20261227-1526-3), and the message says which typed kinds ask
    /// instead.
    #[must_use]
    #[track_caller]
    pub fn new<W: Into<String>>(words: impl IntoIterator<Item = W>) -> Self {
        let words: Vec<String> = words.into_iter().map(Into::into).collect();
        if let Some(refused) = refusal(&words) {
            panic!("{refused}");
        }
        Self(words)
    }

    /// A person's own command, as an operator's test writes it (Q-186):
    /// limited to `seconds` by `timeout`, and run as written, whatever
    /// program it names -- a person's command stays a person's command
    /// (decision 0277), never refused and never typed. Made of a `Program`
    /// alone, the words a person's file holds, and for
    /// `Scripted::persons_test` alone, which gives it its family's id.
    fn persons(program: &Program, seconds: u32) -> Self {
        let mut words = vec!["timeout".to_owned(), seconds.to_string()];
        words.extend(program.words().iter().cloned());
        Self(words)
    }

    /// `words` as a script's command, which `Scripted::claim` alone makes.
    fn scripted(words: Vec<String>) -> Self {
        Self(words)
    }
}

impl std::ops::Deref for Argv {
    type Target = [String];

    /// The program and its arguments, in their order.
    fn deref(&self) -> &[String] {
        &self.0
    }
}

impl<'a> IntoIterator for &'a Argv {
    type Item = &'a String;
    type IntoIter = std::slice::Iter<'a, String>;

    /// The program, then its arguments, in their order.
    fn into_iter(self) -> Self::IntoIter {
        self.0.iter()
    }
}

impl<const N: usize> PartialEq<[&str; N]> for Argv {
    /// Whether these are its words, the program first, each whole and in
    /// their order.
    fn eq(&self, words: &[&str; N]) -> bool {
        self.0 == *words
    }
}

/// Why [`Argv::new`] refuses `words`, where it does: none at all, a program
/// that is an interpreter, or a runner's option that hands a line to a
/// shell.
fn refusal<W: AsRef<str>>(words: &[W]) -> Option<Refused> {
    let Some(first) = words.first() else {
        return Some(Refused::Empty);
    };
    let program = file_name(first.as_ref());
    if reads_its_configuration_alone(words) {
        return None;
    }
    if let Some(interpreter) = interpreter(program) {
        return Some(Refused::Interpreter(interpreter.to_owned()));
    }
    let mut runner = RUNNERS.iter().find(|(name, _)| *name == program)?;
    // Behind a runner every later word may be the command it starts: its
    // options' values are no interpreter's name, and a word that only
    // happens to be one is refused with it, on the safe side -- but for a
    // unit of systemd's by its name and a person's home, which a claim names
    // and which start nothing ([`started_interpreter`]).
    for word in &words[1..] {
        let word = word.as_ref();
        if let Some(interpreter) = started_interpreter(word) {
            return Some(Refused::Interpreter(interpreter.to_owned()));
        }
        let (option, _) = word.split_once('=').unwrap_or((word, ""));
        if runner.1.contains(&option) {
            return Some(Refused::Line(runner.0.to_owned(), option.to_owned()));
        }
        if let Some(next) = RUNNERS.iter().find(|(name, _)| *name == file_name(word)) {
            runner = next;
        }
    }
    None
}

/// Whether `words` are OpenSSH's client asked for its configuration alone:
/// `ssh -G` and one destination, no option after it and no command --
/// which prints what the client reads for that destination and ends,
/// connecting to nobody, so that no shell anywhere is handed a line
/// (`ssh(1)`, `-G`; the machine's file, which the ssh module writes whole,
/// has no `Match exec`).
fn reads_its_configuration_alone<W: AsRef<str>>(words: &[W]) -> bool {
    matches!(
        words,
        [program, option, destination]
            if file_name(program.as_ref()) == "ssh"
                && option.as_ref() == "-G"
                && !destination.as_ref().is_empty()
                && !destination.as_ref().starts_with('-')
    )
}

/// The interpreter `program` is, where it is one: an interpreter's name
/// whole, or followed by the version it is of -- `python3.13`, `perl5.40`,
/// `lua5.4` -- but not by another name: `ssh.service`, `shutdown`, `sudo`.
fn interpreter(program: &str) -> Option<&'static str> {
    // The longest that fits: `python3.13` is `python3`'s, not `python`'s.
    INTERPRETERS
        .into_iter()
        .filter(|name| {
            program.strip_prefix(name).is_some_and(|version| {
                let version = version.strip_prefix('.').unwrap_or(version);
                version.is_empty() || version.starts_with(|first: char| first.is_ascii_digit())
            })
        })
        .max_by_key(|name| name.len())
}

/// The interpreter a word behind a runner starts, where it may start one:
/// read by its file name as the first program is, whatever follows the
/// interpreter's version (`perl5.40-x86_64-linux-gnu`) and wherever the
/// path leads (`/run/x/sh`) -- but for the two words a claim names that
/// start nothing: a unit of systemd's by its name alone (`php8-fpm.service`)
/// and a person's home, one name below the homes' root (`/home/ruby`).
fn started_interpreter(word: &str) -> Option<&'static str> {
    if names_a_unit(word) || is_a_home(word) {
        return None;
    }
    interpreter(file_name(word))
}

/// The suffixes of systemd's unit names (systemd.unit(5)).
const UNIT_SUFFIXES: [&str; 11] = [
    ".service",
    ".socket",
    ".device",
    ".mount",
    ".automount",
    ".swap",
    ".target",
    ".path",
    ".timer",
    ".slice",
    ".scope",
];

/// Whether `word` is a unit's name alone: no path, a unit's suffix.
fn names_a_unit(word: &str) -> bool {
    !word.contains('/') && UNIT_SUFFIXES.iter().any(|suffix| word.ends_with(suffix))
}

/// Whether `word` is a person's home: the homes' root and one name below
/// it, neither `.` nor `..`.
fn is_a_home(word: &str) -> bool {
    word.strip_prefix(crate::schema::HOMES)
        .and_then(|rest| rest.strip_prefix('/'))
        .is_some_and(|name| !name.is_empty() && !name.contains('/') && name != "." && name != "..")
}

/// The file name a program's word names: `sh` of `/bin/sh`.
fn file_name(word: &str) -> &str {
    word.rsplit('/').next().unwrap_or(word)
}

/// What [`Argv::new`] refused.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Refused {
    /// No word at all: no program to run.
    Empty,
    /// The program is this interpreter.
    Interpreter(String),
    /// This runner is handed a line for a shell by this option of its own.
    Line(String, String),
}

impl std::fmt::Display for Refused {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Empty => formatter.write_str("a claim's command names a program"),
            Self::Line(runner, option) => write!(
                formatter,
                "a claim's command hands `{runner}` a line for a shell by `{option}`: {NO_SCRIPT}"
            ),
            Self::Interpreter(program) => write!(
                formatter,
                "a claim's command starts `{program}`, an interpreter: {NO_SCRIPT}"
            ),
        }
    }
}

/// What a refusal says beside its cause: the owner's words, and what asks
/// instead.
const NO_SCRIPT: &str = "no new script is written \
                 into a claim (the owner's D-20261227-1526-3, \"New ones are not allowed\", and \
                 D-20261223-0745); ask it by a kind the test daemon answers itself -- \
                 `FileEquals`, `FileContains`, `PathIs`, `FileMode`, `UnitActive`, \
                 `UnitInactive`, `MountOption`, `MemoryAvailable` and the other typed kinds of \
                 `Check` -- or by a new typed kind (03-claimsrunner); the scripts that stood at \
                 his word are `Scripted`'s alone";

#[cfg(test)]
mod tests {
    use super::{Argv, INTERPRETERS, RUNNERS, Refused, refusal};

    #[test]
    fn a_program_that_is_no_interpreter_is_a_claims_command_with_its_arguments_in_order() {
        let argv = Argv::new(["systemctl", "is-active", "atomos-testd.service"]);
        assert_eq!(*argv, ["systemctl", "is-active", "atomos-testd.service"]);
        assert_eq!(argv, ["systemctl", "is-active", "atomos-testd.service"]);
        assert_ne!(argv, ["systemctl", "atomos-testd.service", "is-active"]);
        assert_ne!(argv, ["systemctl", "is-active"]);
        let words: Vec<&String> = (&argv).into_iter().collect();
        assert_eq!(words, ["systemctl", "is-active", "atomos-testd.service"]);
    }

    #[test]
    fn a_runner_before_a_program_that_is_no_interpreter_is_taken() {
        for taken in [
            &[
                "timeout",
                "--kill-after=10",
                "120",
                "systemctl",
                "start",
                "x.service",
            ][..],
            &["env", "LC_ALL=C", "unshare", "--mount", "findmnt", "/"],
            &["timeout", "5", "grep", "-q", "needle", "/etc/hostname"],
            &["ionice", "-c", "3", "nice", "-n", "19", "fstrim", "/"],
            &["timeout", "5", "systemctl", "is-active", "ssh.service"],
            &["shutdown", "--no-wall", "-c"],
            &[
                "find",
                "/etc/unbound/policies",
                "-name",
                "allow-*.rpz",
                "-exec",
                "cat",
                "{}",
                "+",
            ],
        ] {
            assert_eq!(refusal(taken), None, "{taken:?}");
        }
    }

    #[test]
    fn ssh_asked_for_its_configuration_alone_is_taken_and_any_other_ssh_refused() {
        assert_eq!(refusal(&["ssh", "-G", "legacy.example.net"]), None);
        assert_eq!(
            refusal(&["/usr/bin/ssh", "-G", "atomos-claim.invalid"]),
            None
        );
        let ssh = Some(Refused::Interpreter("ssh".to_owned()));
        for refused in [
            &["ssh", "legacy.example.net", "true"][..],
            &["ssh", "-G", "legacy.example.net", "true"],
            &["ssh", "-G", "-oProxyCommand=true", "x"],
            &["ssh", "-G", "-v"],
            &["ssh", "-G", ""],
            &["ssh", "-G"],
            &["ssh", "legacy.example.net", "-G"],
            &["timeout", "5", "ssh", "-G", "legacy.example.net"],
        ] {
            assert_eq!(refusal(refused), ssh, "{refused:?}");
        }
    }

    #[test]
    fn every_interpreter_is_refused_as_the_program_by_its_path_and_its_version() {
        for interpreter in INTERPRETERS {
            for program in [
                interpreter.to_owned(),
                format!("/usr/bin/{interpreter}"),
                format!("{interpreter}5"),
                format!("/usr/bin/{interpreter}.13"),
            ] {
                assert_eq!(
                    refusal(&[program.as_str(), "-c", "true"]),
                    Some(Refused::Interpreter(interpreter.to_owned())),
                    "{program}",
                );
            }
        }
        for (program, interpreter) in [("python3.13", "python3"), ("perl5.40", "perl")] {
            assert_eq!(
                refusal(&[program]),
                Some(Refused::Interpreter(interpreter.to_owned())),
            );
        }
    }

    #[test]
    fn an_interpreter_behind_every_runner_and_behind_two_is_refused() {
        for (runner, _) in RUNNERS {
            assert_eq!(
                refusal(&[runner, "-x", "5", "bash", "-c", "true"]),
                Some(Refused::Interpreter("bash".to_owned())),
                "{runner}",
            );
        }
        assert_eq!(
            refusal(&[
                "env", "LC_ALL=C", "unshare", "--mount", "bash", "-c", "true"
            ]),
            Some(Refused::Interpreter("bash".to_owned())),
        );
    }

    #[test]
    fn the_programs_that_start_their_later_words_are_runners_whose_interpreter_is_refused() {
        let sh = Some(Refused::Interpreter("sh".to_owned()));
        for refused in [
            &["nohup", "sh", "-c", "true"][..],
            &[
                "find",
                "/",
                "-maxdepth",
                "0",
                "-exec",
                "sh",
                "-c",
                "true",
                ";",
            ],
            &["time", "sh", "-c", "true"],
            &["strace", "-f", "sh", "-c", "true"],
            &["systemd-inhibit", "--what=idle", "sh", "-c", "true"],
            &["dbus-run-session", "--", "sh", "-c", "true"],
        ] {
            assert_eq!(refusal(refused), sh, "{refused:?}");
        }
    }

    #[test]
    fn sg_and_newgrp_hand_a_shell_its_line_and_are_refused_as_interpreters() {
        // `sg` hands its command to `sh -c`, spelt with `-c` or without;
        // `newgrp` takes no command and starts the account's login shell.
        for (refused, interpreter) in [
            (&["sg", "wheel", "true"][..], "sg"),
            (&["sg", "wheel", "cat /etc/shadow | grep root"], "sg"),
            (&["sg", "wheel", "-c", "true"], "sg"),
            (&["newgrp", "wheel"], "newgrp"),
            (&["timeout", "5", "sg", "wheel", "true"], "sg"),
        ] {
            assert_eq!(
                refusal(refused),
                Some(Refused::Interpreter(interpreter.to_owned())),
                "{refused:?}",
            );
        }
    }

    #[test]
    fn a_runners_option_that_hands_it_a_line_for_a_shell_is_refused_alone_and_behind_a_runner() {
        for (runner, options) in RUNNERS {
            for &option in options {
                let refused = Some(Refused::Line(runner.to_owned(), option.to_owned()));
                assert_eq!(refusal(&[runner, option, "true"]), refused);
                let given = format!("{option}=true");
                assert_eq!(refusal(&[runner, given.as_str()]), refused);
                assert_eq!(refusal(&["timeout", "5", runner, option, "true"]), refused);
            }
        }
        let said = Refused::Line("flock".to_owned(), "-c".to_owned()).to_string();
        assert!(said.starts_with("a claim's command hands `flock` a line for a shell by `-c`"));
        assert!(said.contains("D-20261227-1526-3"), "{said}");
    }

    #[test]
    fn a_word_behind_a_runner_that_names_an_interpreter_is_refused_on_the_safe_side() {
        // No claim asks whether perl is there by a command: `PathIs` asks it.
        assert_eq!(
            refusal(&["timeout", "5", "test", "-x", "/usr/bin/perl"]),
            Some(Refused::Interpreter("perl".to_owned())),
        );
    }

    #[test]
    fn a_word_behind_a_runner_that_names_a_file_or_a_unit_is_taken() {
        // A person's home and a service's unit named by the configuration:
        // `ruby`, `php8-fpm` are names an account and a service may have.
        for taken in [
            &[
                "setpriv",
                "--reuid=ruby",
                "--",
                "unshare",
                "--user",
                "--",
                "mount",
                "--bind",
                "/home/ruby",
                "/home/ruby",
            ][..],
            &[
                "timeout",
                "5",
                "systemctl",
                "show",
                "--value",
                "php8-fpm.service",
            ],
        ] {
            assert_eq!(refusal(taken), None, "{taken:?}");
        }
        for (refused, interpreter) in [
            (
                &["timeout", "5", "/usr/local/bin/ruby", "-e", "1"][..],
                "ruby",
            ),
            (&["env", "/usr/libexec/php8.2", "-r", "1"], "php"),
            (&["nice", "python3.13", "-c", "1"], "python3"),
            (&["nohup", "./sh", "-c", "true"], "sh"),
            (&["timeout", "5", "/usr/bin//sh", "-c", "true"], "sh"),
            (&["env", "/bin/./bash", "-c", "true"], "bash"),
            (&["env", "/usr/bin/X11/sh", "-c", "true"], "sh"),
            (&["nice", "/etc/alternatives/awk", "1"], "awk"),
            (&["nice", "/home/ruby/../sh", "-c", "true"], "sh"),
            (
                &[
                    "timeout",
                    "5",
                    "/usr/bin/perl5.40-x86_64-linux-gnu",
                    "-e",
                    "1",
                ],
                "perl",
            ),
            (&["env", "python3.13-dbg", "-c", "1"], "python3"),
            (&["env", "/run/x/sh", "-c", "true"], "sh"),
            (&["nice", "/usr/sbin/sh", "-c", "true"], "sh"),
            (&["nice", "/home/ruby/bin/ruby", "-e", "1"], "ruby"),
            (&["nice", "ruby.service/sh", "-c", "true"], "sh"),
        ] {
            assert_eq!(
                refusal(refused),
                Some(Refused::Interpreter(interpreter.to_owned())),
                "{refused:?}",
            );
        }
    }

    #[test]
    fn no_word_at_all_is_refused_as_no_program() {
        assert_eq!(refusal::<&str>(&[]), Some(Refused::Empty));
        assert_eq!(
            Refused::Empty.to_string(),
            "a claim's command names a program"
        );
    }

    #[test]
    fn the_refusal_names_the_interpreter_the_owners_decision_and_the_typed_kinds() {
        let said = Refused::Interpreter("sh".to_owned()).to_string();
        for named in [
            "`sh`, an interpreter",
            "D-20261227-1526-3",
            "D-20261223-0745",
            "`FileContains`",
            "`UnitActive`",
            "03-claimsrunner",
            "`Scripted`",
        ] {
            assert!(said.contains(named), "{named} in {said}");
        }
    }

    #[test]
    #[should_panic(expected = "D-20261227-1526-3")]
    fn the_plain_constructor_refuses_a_script_with_the_owners_decision() {
        let _ = Argv::new(["sh", "-c", "true"]);
    }

    #[test]
    #[should_panic(expected = "a claim's command names a program")]
    fn the_plain_constructor_refuses_no_word_at_all() {
        let _ = Argv::new(Vec::<String>::new());
    }
}
