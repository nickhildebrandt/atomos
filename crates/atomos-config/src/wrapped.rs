// SPDX-License-Identifier: Apache-2.0

//! The command a wrapper runs: a program that takes a command in its words,
//! after options of its own -- `env`, `nice`, `timeout`, `setpriv`,
//! `systemd-run` and their kind -- read by each one's own grammar (its
//! manual's synopsis), so that the closed list of makeshifts
//! ([`crate::makeshift`]) judges the command it runs, not the wrapper.
//!
//! Each wrapper's options are read as `getopt_long` reads them with a `+`
//! -- the first word that is no option ends them, and `--` does too -- an
//! option with a value taking it attached (`-n5`, `--adjustment=5`) or as
//! the next word; a long option only as written whole, never shortened
//! (`--adj=5`), which `getopt_long` would take. A word the grammar does not
//! know is no guess: the command cannot be read, and the reader says so
//! ([`Wrapped::Unread`]). A program that runs a shell whatever its words --
//! `sg`, `newgrp`, `capsh`, `script` -- is read as one ([`ALWAYS_SHELL`]).

/// How many wrappers deep a command is read: a wrapper in a wrapper in a
/// wrapper is a start nobody writes but to hide one, and past it the
/// command is not read.
pub const DEPTH: usize = 8;

/// What a wrapper given its words runs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Wrapped {
    /// The program is no wrapper this module knows.
    Not,
    /// The command it runs, its words: a program and its arguments.
    Command(Vec<String>),
    /// A line or a login it hands to a shell: `su -c`, `watch`, `chroot`
    /// with no command.
    Shell,
    /// It runs no command: a query, or a process it acts on by its number.
    Nothing,
    /// Its words cannot be read as its grammar reads them: why.
    Unread(String),
}

/// How a wrapper's words go: its options, the words before the command,
/// and what it runs where there is no command.
struct Grammar {
    /// The program's file name.
    name: &'static str,
    /// Options without a value, each as written: `-f`, `--fork`.
    flags: &'static [&'static str],
    /// Options with a value, attached or the next word.
    valued: &'static [&'static str],
    /// Options whose value is only ever attached (`-m[file]`,
    /// `--mount[=file]`).
    optional: &'static [&'static str],
    /// Options that hand their value, a line, to a shell.
    lines: &'static [&'static str],
    /// Options after which it runs no command.
    queries: &'static [&'static str],
    /// Options after which it hands its command, or itself, to a shell.
    shells: &'static [&'static str],
    /// Options after which it runs its command itself (`watch -x`).
    direct: &'static [&'static str],
    /// The words between its options and the command: a duration, a
    /// priority, a file to lock.
    positionals: usize,
    /// Whether those words are numbers, which it refuses otherwise
    /// (`chrt`'s priority).
    numeric: bool,
    /// The words before its options: `setarch`'s architecture.
    leading: usize,
    /// What it runs where no command follows.
    bare: Bare,
    /// Whether `NAME=VALUE` words before the command set variables (`env`).
    assignments: bool,
    /// Whether it hands its command to a shell unless an option of
    /// [`Grammar::direct`] says otherwise (`watch`).
    shell_by_default: bool,
}

/// What a wrapper with no command runs.
#[derive(Clone, Copy)]
enum Bare {
    /// Nothing: it prints, or acts on what its options name.
    Nothing,
    /// The account's shell (`chroot`, `unshare`, `nsenter`, `su`).
    Shell,
}

/// The defaults every grammar starts from.
const PLAIN: Grammar = Grammar {
    numeric: false,
    leading: 0,
    name: "",
    flags: &[],
    valued: &[],
    optional: &[],
    lines: &[],
    queries: &[],
    shells: &[],
    direct: &[],
    positionals: 0,
    bare: Bare::Nothing,
    assignments: false,
    shell_by_default: false,
};

/// A word only the machine fills in: what `xargs` reads from its input.
pub const UNKNOWN: char = '\0';

/// The settings of a unit that move where its programs are looked up --
/// another root, images or directories laid over its tree, paths bound or
/// hidden over others -- which `systemd-run` takes as properties.
pub const MOVING: &[&str] = &[
    "ExecSearchPath",
    "RootDirectory",
    "RootImage",
    "MountImages",
    "ExtensionImages",
    "ExtensionDirectories",
    "BindPaths",
    "BindReadOnlyPaths",
    "TemporaryFileSystem",
    "InaccessiblePaths",
    "NoExecPaths",
];

/// The wrappers, each by its grammar.
const GRAMMARS: &[Grammar] = &[
    Grammar {
        name: "env",
        flags: &[
            "-",
            "-i",
            "--ignore-environment",
            "-0",
            "--null",
            "-v",
            "--debug",
            "--list-signal-handling",
        ],
        valued: &["-u", "--unset", "-C", "--chdir", "-S", "--split-string"],
        optional: &["--default-signal", "--ignore-signal", "--block-signal"],
        assignments: true,
        ..PLAIN
    },
    Grammar {
        name: "nice",
        valued: &["-n", "--adjustment"],
        ..PLAIN
    },
    Grammar {
        name: "ionice",
        flags: &["-t", "--ignore"],
        valued: &["-c", "--class", "-n", "--classdata"],
        queries: &["-p", "--pid", "-P", "--pgid", "-u", "--uid"],
        ..PLAIN
    },
    Grammar {
        name: "nohup",
        ..PLAIN
    },
    Grammar {
        name: "setsid",
        flags: &["-c", "--ctty", "-f", "--fork", "-w", "--wait"],
        ..PLAIN
    },
    Grammar {
        name: "setpriv",
        flags: &[
            "--nnp",
            "--no-new-privs",
            "--clear-groups",
            "--keep-groups",
            "--init-groups",
            "--reset-env",
        ],
        valued: &[
            "--reuid",
            "--regid",
            "--ruid",
            "--euid",
            "--rgid",
            "--egid",
            "--groups",
            "--inh-caps",
            "--ambient-caps",
            "--bounding-set",
            "--securebits",
            "--pdeathsig",
            "--selinux-label",
            "--apparmor-profile",
            "--landlock-access",
            "--landlock-rule",
            "--seccomp-filter",
        ],
        queries: &["-d", "--dump", "-L", "--list-caps"],
        ..PLAIN
    },
    Grammar {
        name: "timeout",
        flags: &["--foreground", "--preserve-status", "-v", "--verbose"],
        valued: &["-s", "--signal", "-k", "--kill-after"],
        positionals: 1,
        ..PLAIN
    },
    Grammar {
        name: "stdbuf",
        valued: &["-i", "--input", "-o", "--output", "-e", "--error"],
        ..PLAIN
    },
    Grammar {
        name: "chrt",
        flags: &[
            "-a",
            "--all-tasks",
            "-b",
            "--batch",
            "-d",
            "--deadline",
            "-f",
            "--fifo",
            "-i",
            "--idle",
            "-o",
            "--other",
            "-r",
            "--rr",
            "-R",
            "--reset-on-fork",
            "-v",
            "--verbose",
        ],
        valued: &[
            "-T",
            "--sched-runtime",
            "-P",
            "--sched-period",
            "-D",
            "--sched-deadline",
        ],
        queries: &["-p", "--pid", "-m", "--max"],
        positionals: 1,
        numeric: true,
        ..PLAIN
    },
    Grammar {
        name: "taskset",
        flags: &["-a", "--all-tasks", "-c", "--cpu-list"],
        queries: &["-p", "--pid"],
        positionals: 1,
        ..PLAIN
    },
    Grammar {
        name: "flock",
        flags: &[
            "-s",
            "--shared",
            "-x",
            "-e",
            "--exclusive",
            "-u",
            "--unlock",
            "-n",
            "--nb",
            "--nonblock",
            "-o",
            "--close",
            "-F",
            "--no-fork",
            "--verbose",
        ],
        valued: &["-w", "--wait", "--timeout", "-E", "--conflict-exit-code"],
        lines: &["-c", "--command"],
        positionals: 1,
        ..PLAIN
    },
    Grammar {
        name: "chroot",
        flags: &["--skip-chdir"],
        valued: &["--userspec", "--groups"],
        positionals: 1,
        bare: Bare::Shell,
        ..PLAIN
    },
    Grammar {
        name: "unshare",
        flags: &[
            "-f",
            "--fork",
            "-r",
            "--map-root-user",
            "-c",
            "--map-current-user",
            "--map-auto",
            "--keep-caps",
        ],
        valued: &[
            "--propagation",
            "--setgroups",
            "-R",
            "--root",
            "-w",
            "--wd",
            "-S",
            "--setuid",
            "-G",
            "--setgid",
            "--map-user",
            "--map-group",
            "--map-users",
            "--map-groups",
            "--monotonic",
            "--boottime",
        ],
        optional: &[
            "-m",
            "--mount",
            "-u",
            "--uts",
            "-i",
            "--ipc",
            "-n",
            "--net",
            "-p",
            "--pid",
            "-U",
            "--user",
            "-C",
            "--cgroup",
            "-T",
            "--time",
            "--kill-child",
            "--mount-proc",
            "--mount-binfmt",
        ],
        bare: Bare::Shell,
        ..PLAIN
    },
    Grammar {
        name: "nsenter",
        flags: &[
            "-a",
            "--all",
            "-F",
            "--no-fork",
            "--preserve-credentials",
            "-Z",
            "--follow-context",
            "-e",
            "--env",
        ],
        valued: &["-t", "--target", "-S", "--setuid", "-G", "--setgid"],
        optional: &[
            "-m", "--mount", "-u", "--uts", "-i", "--ipc", "-n", "--net", "-p", "--pid", "-U",
            "--user", "-C", "--cgroup", "-T", "--time", "-r", "--root", "-w", "--wd", "-W",
            "--wdns",
        ],
        bare: Bare::Shell,
        ..PLAIN
    },
    Grammar {
        name: "xargs",
        flags: &[
            "-0",
            "--null",
            "-p",
            "--interactive",
            "-r",
            "--no-run-if-empty",
            "-t",
            "--verbose",
            "-x",
            "--exit",
            "--open-tty",
            "-o",
        ],
        valued: &[
            "-a",
            "--arg-file",
            "-d",
            "--delimiter",
            "-E",
            "-I",
            "-L",
            "-n",
            "--max-args",
            "-P",
            "--max-procs",
            "-s",
            "--max-chars",
            "--process-slot-var",
        ],
        optional: &["-e", "--eof", "-i", "--replace", "-l", "--max-lines"],
        ..PLAIN
    },
    Grammar {
        name: "su",
        flags: &[
            "-",
            "-l",
            "--login",
            "-m",
            "-p",
            "--preserve-environment",
            "-P",
            "--pty",
        ],
        valued: &[
            "-g",
            "--group",
            "-G",
            "--supp-group",
            "-s",
            "--shell",
            "-w",
            "--whitelist-environment",
        ],
        lines: &["-c", "--command", "--session-command"],
        shell_by_default: true,
        ..PLAIN
    },
    Grammar {
        name: "runuser",
        flags: &[
            "-",
            "-l",
            "--login",
            "-m",
            "-p",
            "--preserve-environment",
            "-P",
            "--pty",
        ],
        valued: &[
            "-u",
            "--user",
            "-g",
            "--group",
            "-G",
            "--supp-group",
            "-s",
            "--shell",
            "-w",
            "--whitelist-environment",
        ],
        lines: &["-c", "--command", "--session-command"],
        shell_by_default: true,
        ..PLAIN
    },
    Grammar {
        name: "sudo",
        assignments: true,
        flags: &[
            "-A",
            "--askpass",
            "-b",
            "--background",
            "-E",
            "--preserve-env",
            "-H",
            "--set-home",
            "-k",
            "--reset-timestamp",
            "-n",
            "--non-interactive",
            "-P",
            "--preserve-groups",
            "-S",
            "--stdin",
            "-B",
            "--bell",
        ],
        valued: &[
            "-C",
            "--close-from",
            "-D",
            "--chdir",
            "-g",
            "--group",
            "-h",
            "--host",
            "-p",
            "--prompt",
            "-R",
            "--chroot",
            "-r",
            "--role",
            "-t",
            "--type",
            "-T",
            "--command-timeout",
            "-U",
            "--other-user",
            "-u",
            "--user",
        ],
        queries: &[
            "-K",
            "--remove-timestamp",
            "-l",
            "--list",
            "-V",
            "--version",
            "-v",
            "--validate",
        ],
        shells: &["-s", "--shell", "-i", "--login"],
        ..PLAIN
    },
    Grammar {
        name: "doas",
        flags: &["-n"],
        valued: &["-a", "-C", "-u"],
        queries: &["-L"],
        shells: &["-s"],
        ..PLAIN
    },
    Grammar {
        name: "watch",
        flags: &[
            "-b",
            "--beep",
            "-c",
            "--color",
            "-C",
            "--no-color",
            "-d",
            "--differences",
            "-e",
            "--errexit",
            "-g",
            "--chgexit",
            "-p",
            "--precise",
            "-t",
            "--no-title",
            "-w",
            "--no-wrap",
            "-r",
            "--no-rerun",
        ],
        valued: &["-n", "--interval", "-q", "--equexit"],
        direct: &["-x", "--exec"],
        shell_by_default: true,
        ..PLAIN
    },
    Grammar {
        name: "systemd-run",
        flags: &[
            "--user",
            "--system",
            "--scope",
            "-r",
            "--remain-after-exit",
            "--wait",
            "-G",
            "--collect",
            "-P",
            "--pipe",
            "-t",
            "--pty",
            "-q",
            "--quiet",
            "--no-block",
            "--no-ask-password",
            "--slice-inherit",
            "--send-sighup",
            "--same-dir",
            "-d",
            "--expand-environment=no",
            "--ignore-failure",
            "--background",
        ],
        valued: &[
            "-u",
            "--unit",
            "-p",
            "--property",
            "--description",
            "--slice",
            "-E",
            "--setenv",
            "--uid",
            "--gid",
            "--nice",
            "-M",
            "--machine",
            "-H",
            "--host",
            "--working-directory",
            "--service-type",
            "--path-property",
            "--socket-property",
            "--timer-property",
            "--on-active",
            "--on-boot",
            "--on-startup",
            "--on-unit-active",
            "--on-unit-inactive",
            "--on-calendar",
            "--on-timezone-change",
            "--on-clock-change",
            "--json",
        ],
        shells: &["-S", "--shell"],
        ..PLAIN
    },
    Grammar {
        name: "systemd-inhibit",
        flags: &["--no-pager", "--no-legend", "--no-ask-password"],
        valued: &["--what", "--who", "--why", "--mode"],
        queries: &["--list"],
        ..PLAIN
    },
    Grammar {
        name: "run0",
        flags: &["--no-ask-password", "--slice-inherit"],
        valued: &[
            "--machine",
            "--unit",
            "--property",
            "--description",
            "--slice",
            "-u",
            "--user",
            "-g",
            "--group",
            "--nice",
            "-D",
            "--chdir",
            "--setenv",
            "--background",
            "--shell-prompt-prefix",
            "--lightweight",
        ],
        queries: &["-h", "--help", "--version"],
        bare: Bare::Shell,
        ..PLAIN
    },
    Grammar {
        name: "pkexec",
        flags: &["--keep-cwd", "--disable-internal-agent"],
        valued: &["--user"],
        queries: &["--help", "--version"],
        bare: Bare::Shell,
        ..PLAIN
    },
    Grammar {
        name: "prlimit",
        flags: &["--noheadings", "--raw", "--verbose"],
        valued: &["-o", "--output"],
        optional: &[
            "-c",
            "--core",
            "-d",
            "--data",
            "-e",
            "--nice",
            "-f",
            "--fsize",
            "-i",
            "--sigpending",
            "-l",
            "--memlock",
            "-m",
            "--rss",
            "-n",
            "--nofile",
            "-q",
            "--msgqueue",
            "-r",
            "--rtprio",
            "-s",
            "--stack",
            "-t",
            "--cpu",
            "-u",
            "--nproc",
            "-v",
            "--as",
            "-x",
            "--locks",
            "-y",
            "--rttime",
        ],
        queries: &["-p", "--pid", "-h", "--help", "-V", "--version"],
        ..PLAIN
    },
    Grammar {
        name: "setarch",
        leading: 1,
        ..SETARCH
    },
    Grammar {
        name: "linux32",
        ..SETARCH
    },
    Grammar {
        name: "linux64",
        ..SETARCH
    },
    Grammar {
        name: "x86_64",
        ..SETARCH
    },
    Grammar {
        name: "i386",
        ..SETARCH
    },
    Grammar {
        name: "ld-linux-x86-64.so.2",
        ..LOADER
    },
    Grammar {
        name: "ld-linux.so.2",
        ..LOADER
    },
];

/// `setarch`'s grammar, and its links' by an architecture's name: with no
/// command, it runs `/bin/sh`.
const SETARCH: Grammar = Grammar {
    name: "setarch",
    flags: &[
        "-v",
        "--verbose",
        "-B",
        "--32bit",
        "-F",
        "--fdpic-funcptrs",
        "-I",
        "--short-inode",
        "-L",
        "--addr-compat-layout",
        "-R",
        "--addr-no-randomize",
        "-S",
        "--whole-seconds",
        "-T",
        "--sticky-timeouts",
        "-X",
        "--read-implies-exec",
        "-Z",
        "--mmap-page-zero",
        "-3",
        "--3gb",
        "-4",
        "--4gb",
        "--uname-2.6",
    ],
    queries: &["--list", "-h", "--help", "-V", "--version"],
    bare: Bare::Shell,
    ..PLAIN
};

/// The dynamic loader's grammar (ld.so(8)), which runs the program it is
/// given.
const LOADER: Grammar = Grammar {
    name: "ld.so",
    flags: &["--inhibit-cache"],
    valued: &[
        "--library-path",
        "--inhibit-rpath",
        "--audit",
        "--preload",
        "--argv0",
        "--glibc-hwcaps-prepend",
        "--glibc-hwcaps-mask",
    ],
    queries: &[
        "--list",
        "--verify",
        "--list-tunables",
        "--list-diagnostics",
        "--help",
        "--version",
    ],
    ..PLAIN
};

/// The programs that run a shell whatever their words: `sg` and `newgrp`
/// a line or a login, `capsh` its `--` and `==`, `script` a session.
pub const ALWAYS_SHELL: &[&str] = &["sg", "newgrp", "capsh", "script"];

/// The file names of the wrappers this module reads.
pub fn names() -> impl Iterator<Item = &'static str> {
    GRAMMARS
        .iter()
        .map(|grammar| grammar.name)
        .chain(ALWAYS_SHELL.iter().copied())
}

/// What the wrapper of the file name `name` runs, given `arguments`, the
/// words after its program.
#[must_use]
pub fn wrapped<W: AsRef<str>>(name: &str, arguments: &[W]) -> Wrapped {
    if ALWAYS_SHELL.contains(&name) {
        return Wrapped::Shell;
    }
    let Some(grammar) = GRAMMARS.iter().find(|grammar| grammar.name == name) else {
        return Wrapped::Not;
    };
    let words: Vec<String> = arguments
        .iter()
        .map(|word| word.as_ref().to_owned())
        .collect();
    read(grammar, &words)
}

/// Why a wrapper's options are not read.
#[derive(Debug, thiserror::Error)]
enum Error {
    /// An option its grammar does not know.
    #[error("{wrapper} has no option {name} it is known to read")]
    Unknown {
        /// The wrapper.
        wrapper: &'static str,
        /// The option, as written.
        name: String,
    },
    /// An option that takes a value, given none.
    #[error("{wrapper}'s {name} has no value")]
    NoValue {
        /// The wrapper.
        wrapper: &'static str,
        /// The option, as written.
        name: String,
    },
}

/// How an option of `grammar` reads, by its name as written.
enum Reads {
    Flag,
    Valued,
    Optional,
    Line,
    Query,
    Shell,
    Direct,
}

impl Grammar {
    fn option(&self, name: &str) -> Option<Reads> {
        let of = |list: &[&str]| list.contains(&name);
        if of(self.flags) {
            Some(Reads::Flag)
        } else if of(self.valued) {
            Some(Reads::Valued)
        } else if of(self.optional) {
            Some(Reads::Optional)
        } else if of(self.lines) {
            Some(Reads::Line)
        } else if of(self.queries) {
            Some(Reads::Query)
        } else if of(self.shells) {
            Some(Reads::Shell)
        } else if of(self.direct) {
            Some(Reads::Direct)
        } else {
            None
        }
    }
}

/// What an option says of what the wrapper runs.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Told {
    /// Its value is a line a shell runs.
    Line,
    /// The wrapper runs no command.
    Query,
    /// The wrapper hands its command, or itself, to a shell.
    Shell,
    /// The wrapper runs its command itself.
    Direct,
}

/// What `grammar`'s options in `words` say beyond themselves.
#[derive(Default)]
struct Said {
    /// What each option said of what the wrapper runs.
    told: Vec<Told>,
    /// The words `env -S` splits its string into, which come first.
    split: Vec<String>,
    /// Why a value cannot be read, if one cannot.
    unread: Option<String>,
    /// `xargs`'s replacement string, where it has one.
    replaced: Option<String>,
}

/// `words` read by `grammar`.
fn read(grammar: &Grammar, words: &[String]) -> Wrapped {
    let mut said = Said::default();
    let mut words = words.to_vec();
    // `setarch`'s architecture comes before its options.
    let mut at = if words.first().is_some_and(|first| !first.starts_with('-')) {
        grammar.leading.min(words.len())
    } else {
        0
    };
    while let Some(word) = words.get(at) {
        at += 1;
        if word == "--" {
            break;
        }
        if word == "-" && grammar.option("-").is_some() {
            continue;
        }
        let Some(rest) = word.strip_prefix('-').filter(|rest| !rest.is_empty()) else {
            at -= 1;
            break;
        };
        let taken = if let Some(long) = rest.strip_prefix('-') {
            long_option(grammar, long, words.get(at), &mut said)
        } else {
            short_options(grammar, rest, words.get(at), &mut said)
        };
        match taken {
            Ok(consumed) => at += consumed,
            Err(error) => return Wrapped::Unread(atomos_error::said(&error)),
        }
        // `env -S`'s words are read again where they stand, options too.
        let split = std::mem::take(&mut said.split);
        words.splice(at..at, split);
    }
    if let Some(why) = said.unread {
        return Wrapped::Unread(why);
    }
    let mut rest = words.split_off(at);
    let mut assigned = Vec::new();
    if grammar.assignments {
        // env takes every word with a `=` for an assignment, `=x` too;
        // sudo one with a name before it that is no path.
        let set = rest
            .iter()
            .take_while(|word| {
                word.split_once('=').is_some_and(|(name, _)| {
                    grammar.name == "env" || (!name.is_empty() && !word.starts_with('/'))
                })
            })
            .count();
        assigned = rest.drain(..set).collect();
    }
    if said.told.contains(&Told::Line) {
        return Wrapped::Shell;
    }
    if said.told.contains(&Told::Query) {
        return Wrapped::Nothing;
    }
    if rest.len() < grammar.positionals {
        return Wrapped::Unread(format!(
            "{} wants {} word(s) before its command, and has {}",
            grammar.name,
            grammar.positionals,
            rest.len()
        ));
    }
    let command = rest.split_off(grammar.positionals);
    if grammar.numeric
        && !rest
            .iter()
            .all(|word| !word.is_empty() && word.bytes().all(|byte| byte.is_ascii_digit()))
    {
        return Wrapped::Unread(format!("{}'s {rest:?} is no number", grammar.name));
    }
    // `flock file -c line`: the line after the file is a shell's.
    if grammar.name == "flock"
        && command
            .first()
            .is_some_and(|word| matches!(word.as_str(), "-c" | "--command"))
    {
        return Wrapped::Shell;
    }
    if said.told.contains(&Told::Shell)
        || (grammar.shell_by_default && !said.told.contains(&Told::Direct))
    {
        return Wrapped::Shell;
    }
    let Some(program) = command.first() else {
        return match grammar.bare {
            Bare::Nothing => Wrapped::Nothing,
            Bare::Shell => Wrapped::Shell,
        };
    };
    if let Some(root) = rest
        .first()
        .filter(|root| grammar.name == "chroot" && *root != "/")
    {
        return Wrapped::Unread(format!(
            "chroot runs its command in the root {root:?}, which the image's tree does not show"
        ));
    }
    if let Some(why) = undetermined(grammar, &said, &assigned, program) {
        return Wrapped::Unread(why);
    }
    Wrapped::Command(filled_in(grammar, &said, command))
}

/// The command `command` of `grammar`'s wrapper as it runs it: `xargs`'s
/// with the words it reads from its input, each a word only the machine
/// fills in ([`UNKNOWN`]) -- in place of its replacement string, or after
/// its words.
fn filled_in(grammar: &Grammar, said: &Said, mut command: Vec<String>) -> Vec<String> {
    if grammar.name == "xargs" {
        match &said.replaced {
            Some(replaced) => {
                for word in &mut command {
                    *word = word.replace(replaced.as_str(), &UNKNOWN.to_string());
                }
            }
            None => command.push(UNKNOWN.to_string()),
        }
    }
    command
}

/// Why the program `program` of the command `grammar`'s wrapper runs is
/// not the one its word names, if it is not: a `PATH` it sets is where it
/// looks a name up, and `xargs`'s replacement string is filled in from its
/// input.
fn undetermined(
    grammar: &Grammar,
    said: &Said,
    assigned: &[String],
    program: &str,
) -> Option<String> {
    if !program.contains('/') && assigned.iter().any(|word| word.starts_with("PATH=")) {
        return Some(format!(
            "{} sets the PATH it looks {program} up in",
            grammar.name
        ));
    }
    said.replaced
        .as_deref()
        .filter(|replaced| program.contains(replaced))
        .map(|_| format!("{program:?} is filled in from {}'s input", grammar.name))
}

/// The long option `long` (past its `--`), with `next` the word after it:
/// how many words it takes beyond itself.
fn long_option(
    grammar: &Grammar,
    long: &str,
    next: Option<&String>,
    said: &mut Said,
) -> Result<usize, Error> {
    let (name, value) = match long.split_once('=') {
        Some((name, value)) => (format!("--{name}"), Some(value)),
        None => (format!("--{long}"), None),
    };
    let option = grammar
        .option(&name)
        .or_else(|| grammar.option(&format!("--{long}")))
        .ok_or_else(|| Error::Unknown {
            wrapper: grammar.name,
            name: name.clone(),
        })?;
    let (value, consumed) = match (value, &option) {
        (Some(value), _) => (Some(value.to_owned()), 0),
        (None, Reads::Valued | Reads::Line) => {
            let value = next.ok_or_else(|| Error::NoValue {
                wrapper: grammar.name,
                name: name.clone(),
            })?;
            (Some(value.clone()), 1)
        }
        (None, _) => (None, 0),
    };
    noted(grammar, &name, &option, value, said);
    Ok(consumed)
}

/// The cluster of short options `cluster` (past its `-`), with `next` the
/// word after it: how many words it takes beyond itself.
fn short_options(
    grammar: &Grammar,
    cluster: &str,
    next: Option<&String>,
    said: &mut Said,
) -> Result<usize, Error> {
    // `nice -10` is `nice -n 10`, as its manual keeps it.
    if grammar.name == "nice" && cluster.chars().all(|c| c.is_ascii_digit()) {
        return Ok(0);
    }
    for (at, letter) in cluster.char_indices() {
        let name = format!("-{letter}");
        let option = grammar.option(&name).ok_or_else(|| Error::Unknown {
            wrapper: grammar.name,
            name: name.clone(),
        })?;
        let attached = &cluster[at + letter.len_utf8()..];
        match option {
            Reads::Valued | Reads::Line => {
                if attached.is_empty() {
                    let value = next.ok_or_else(|| Error::NoValue {
                        wrapper: grammar.name,
                        name: name.clone(),
                    })?;
                    noted(grammar, &name, &option, Some(value.clone()), said);
                    return Ok(1);
                }
                noted(grammar, &name, &option, Some(attached.to_owned()), said);
                return Ok(0);
            }
            Reads::Optional => {
                let value = (!attached.is_empty()).then(|| attached.to_owned());
                noted(grammar, &name, &option, value, said);
                return Ok(0);
            }
            _ => noted(grammar, &name, &option, None, said),
        }
    }
    Ok(0)
}

/// What the option `name` of `grammar` says, with its value.
fn noted(grammar: &Grammar, name: &str, option: &Reads, value: Option<String>, said: &mut Said) {
    match option {
        Reads::Line => said.told.push(Told::Line),
        Reads::Query => said.told.push(Told::Query),
        Reads::Shell => said.told.push(Told::Shell),
        Reads::Direct => said.told.push(Told::Direct),
        Reads::Valued if grammar.name == "env" && matches!(name, "-S" | "--split-string") => {
            let value = value.unwrap_or_default();
            // env reads quotes, escapes, `${NAME}` and `#` in its string;
            // a string that has none splits at its blanks alone.
            if value.contains(['\'', '"', '\\', '$', '#']) {
                said.unread = Some(format!(
                    "env's {name} {value:?} quotes, escapes, substitutes or comments"
                ));
            } else {
                said.split
                    .extend(value.split_whitespace().map(str::to_owned));
            }
        }
        // `runuser -u` runs its command itself; without it, a shell.
        Reads::Valued if grammar.name == "runuser" && matches!(name, "-u" | "--user") => {
            said.told.push(Told::Direct);
        }
        // A property of the unit `systemd-run` makes may be a command of
        // its own (`-p ExecStartPre=...`), which a unit's reader reads, or
        // move where its command is looked up.
        Reads::Valued
            if matches!(grammar.name, "systemd-run" | "run0") && name.ends_with("property")
                || (grammar.name == "systemd-run" && name == "-p") =>
        {
            let value = value.unwrap_or_default();
            let key = value.split('=').next().unwrap_or_default().trim();
            if key.starts_with("Exec") || MOVING.contains(&key) {
                said.unread = Some(format!(
                    "{}'s {name} {value:?} is a command of the unit it makes, or moves where it \
                     looks its command up",
                    grammar.name
                ));
            }
        }
        // Another machine's, a container's or another root's command is
        // not the tree's.
        Reads::Valued | Reads::Optional
            if matches!(
                (grammar.name, name),
                ("systemd-run" | "run0", "-M" | "--machine" | "-H" | "--host")
                    | ("unshare" | "sudo", "-R" | "--root" | "--chroot")
                    | ("nsenter", "-r" | "--root" | "-m" | "--mount")
            ) && value.as_deref() != Some("/") =>
        {
            said.unread = Some(format!(
                "{}'s {name} runs its command where the image's tree does not show",
                grammar.name
            ));
        }
        // `xargs -I R`, `-i[R]` and `--replace[=R]`: R, `{}` without one,
        // is filled in from its input.
        Reads::Valued | Reads::Optional
            if grammar.name == "xargs" && matches!(name, "-I" | "-i" | "--replace") =>
        {
            said.replaced = Some(value.unwrap_or_else(|| "{}".to_owned()));
        }
        // Entering every namespace enters the target's mount namespace,
        // whose root the command runs in.
        Reads::Flag if grammar.name == "nsenter" && matches!(name, "-a" | "--all") => {
            said.unread = Some(format!(
                "nsenter's {name} runs its command where the image's tree does not show"
            ));
        }
        Reads::Flag | Reads::Valued | Reads::Optional => {}
    }
}

#[cfg(test)]
mod tests {
    //! Each wrapper's grammar against its manual's synopsis (technique:
    //! equivalence partitioning of the options -- a flag, a value attached
    //! and apart, a long one with `=`, `--`, an unknown one, none; oracle:
    //! the manuals of coreutils, util-linux, sudo and systemd).

    use super::{Wrapped, names, wrapped};

    fn of(words: &[&str]) -> Wrapped {
        wrapped(words[0], &words[1..])
    }

    fn command(words: &[&str]) -> Wrapped {
        Wrapped::Command(words.iter().map(|word| (*word).to_owned()).collect())
    }

    #[test]
    fn a_wrapper_runs_the_command_after_its_options() {
        for (words, runs) in [
            (
                &["env", "-i", "A=b", "sh", "-c", "x"][..],
                &["sh", "-c", "x"][..],
            ),
            (&["env", "-u", "HOME", "-C", "/srv", "bash"], &["bash"]),
            (&["env", "-S", "sh -c", "x"], &["sh", "-c", "x"]),
            (&["env", "--split-string=sh -c", "x"], &["sh", "-c", "x"]),
            (&["nice", "-n5", "x"], &["x"]),
            (&["nice", "-10", "x"], &["x"]),
            (&["nice", "--adjustment=3", "--", "x"], &["x"]),
            (&["timeout", "-k", "5", "10", "x", "y"], &["x", "y"]),
            (&["timeout", "--signal=TERM", "10", "x"], &["x"]),
            (&["setpriv", "--reuid=1", "--nnp", "x"], &["x"]),
            (&["setsid", "-fw", "x"], &["x"]),
            (&["flock", "-w", "3", "/run/lock", "x"], &["x"]),
            (&["chroot", "--userspec=a:b", "/", "x"], &["x"]),
            (&["unshare", "-m/run/ns", "--fork", "x"], &["x"]),
            (&["nsenter", "-t", "1", "-n", "x"], &["x"]),
            (&["runuser", "-u", "a", "--", "x"], &["x"]),
            (&["sudo", "-u", "a", "x"], &["x"]),
            (&["watch", "-x", "x"], &["x"]),
            (&["systemd-run", "-p", "A=b", "--wait", "x"], &["x"]),
            (&["systemd-inhibit", "--what=sleep", "x"], &["x"]),
            (&["ionice", "-c2", "-n", "7", "x"], &["x"]),
            (&["stdbuf", "-oL", "x"], &["x"]),
            (&["chrt", "-f", "10", "x"], &["x"]),
            (&["taskset", "-c", "0-3", "x"], &["x"]),
            (&["xargs", "-0", "-n", "1", "x"], &["x", "\0"]),
            (&["doas", "-u", "a", "x"], &["x"]),
            (&["nohup", "x"], &["x"]),
        ] {
            assert_eq!(of(words), command(runs), "{words:?}");
        }
    }

    #[test]
    fn a_line_a_login_or_a_bare_root_is_a_shell_s() {
        for words in [
            &["su", "-c", "true", "root"][..],
            &["su", "root"],
            &["runuser", "--command=true"],
            &["flock", "/run/lock", "-c", "true"],
            &["flock", "-c", "true", "/run/lock"],
            &["runuser", "a"],
            &["watch", "true"],
            &["chroot", "/srv"],
            &["unshare", "-m"],
            &["nsenter", "-t", "1", "-n"],
            &["sudo", "-s"],
            &["sudo", "-i", "x"],
            &["systemd-run", "--shell"],
            &["doas", "-s"],
        ] {
            assert_eq!(of(words), Wrapped::Shell, "{words:?}");
        }
    }

    #[test]
    fn a_query_runs_nothing() {
        for words in [
            &["env"][..],
            &["ionice", "-p", "1"],
            &["chrt", "-p", "1"],
            &["taskset", "-p", "1"],
            &["setpriv", "--dump"],
            &["sudo", "-l"],
            &["systemd-inhibit", "--list"],
        ] {
            assert_eq!(of(words), Wrapped::Nothing, "{words:?}");
        }
    }

    #[test]
    fn the_forms_a_reader_of_names_alone_would_miss_are_read() {
        // Technique: error guessing from the manuals' less known forms;
        // oracle: coreutils' env (`-` is `-i`, `-S` re-read for options),
        // sudo's assignments, ld.so(8), setarch(8), run0(1), pkexec(1),
        // prlimit(1), xargs(1).
        for (words, runs) in [
            (&["env", "-", "sh", "-c", "x"][..], &["sh", "-c", "x"][..]),
            (&["env", "-S", "-i A=b sh", "-c", "x"], &["sh", "-c", "x"]),
            (&["env", "-S", "-u HOME", "sh"], &["sh"]),
            (&["sudo", "A=b", "sh", "-c", "x"], &["sh", "-c", "x"]),
            (
                &["ld-linux-x86-64.so.2", "--argv0", "a", "/bin/dash"],
                &["/bin/dash"],
            ),
            (&["setarch", "x86_64", "-R", "sh"], &["sh"]),
            (&["linux64", "-R", "sh"], &["sh"]),
            (&["run0", "-u", "a", "sh"], &["sh"]),
            (&["pkexec", "--user", "a", "sh"], &["sh"]),
            (&["prlimit", "--nofile=1", "-n1", "--cpu", "sh"], &["sh"]),
            (&["chrt", "-f", "10", "sh"], &["sh"]),
            (&["xargs", "-i", "echo", "a{}"], &["echo", "a\0"]),
            (
                &["xargs", "-a", "list", "/usr/bin/env"],
                &["/usr/bin/env", "\0"],
            ),
            (&["env", "PATH=/opt", "/bin/sh"], &["/bin/sh"]),
            (
                &["env", "=x", "/bin/sh", "-c", "y"],
                &["/bin/sh", "-c", "y"],
            ),
            (&["sudo", "/a=b", "x"], &["/a=b", "x"]),
            (
                &["systemd-run", "--slice-inherit", "/bin/bash", "x.sh"],
                &["/bin/bash", "x.sh"],
            ),
        ] {
            assert_eq!(of(words), command(runs), "{words:?}");
        }
        for words in [
            &["setarch", "x86_64"][..],
            &["linux32"],
            &["run0"],
            &["pkexec"],
            &["sg", "a", "-c", "x"],
            &["newgrp", "a"],
            &["capsh", "--print"],
            &["script", "-q"],
        ] {
            assert_eq!(of(words), Wrapped::Shell, "{words:?}");
        }
        for words in [
            &["ld-linux-x86-64.so.2", "--list", "/bin/x"][..],
            &["prlimit", "--pid", "1"],
            &["ld-linux-x86-64.so.2"],
        ] {
            assert_eq!(of(words), Wrapped::Nothing, "{words:?}");
        }
        for words in [
            &["env", "PATH=/opt", "sh"][..],
            &[
                "systemd-run",
                "-p",
                "ExecStartPre=/bin/sh -c x",
                "/usr/bin/true",
            ],
            &["systemd-run", "--property=ExecStopPost=x", "/usr/bin/true"],
            &["run0", "--property=ExecStartPre=x", "true"],
            &["chrt", "-o", "sh", "-c", "x"],
            &["xargs", "-I", "{}", "{}"],
            &["xargs", "--replace=R", "R"],
            &["xargs", "-i", "{}"],
            &["chroot", "/srv", "x"],
            &["unshare", "-R", "/srv", "x"],
            &["unshare", "--root=/srv", "x"],
            &["nsenter", "-t", "1", "-r", "x"],
            &["nsenter", "-t", "1", "-m", "x"],
            &["nsenter", "--mount=/run/ns/mnt", "x"],
            &["nsenter", "-t", "1", "-a", "x"],
            &["sudo", "--chroot=/srv", "x"],
            &["systemd-run", "-M", "box", "x"],
            &["run0", "--host=far", "x"],
            &["systemd-run", "-p", "RootDirectory=/srv", "x"],
            &["systemd-run", "--property=BindPaths=/opt:/usr/bin", "x"],
        ] {
            assert!(matches!(of(words), Wrapped::Unread(_)), "{words:?}");
        }
    }

    #[test]
    fn what_its_grammar_does_not_read_is_unread() {
        for words in [
            &["env", "--frobnicate", "sh"][..],
            &["timeout", "-Z", "5", "x"],
            &["timeout"],
            &["nice", "-n"],
            &["nice", "--adjustment"],
            &["setpriv", "--brand-new", "x"],
            &["systemd-run", "--brand-new", "x"],
            &["env", "-S", "sh -c 'x'"],
            &["env", "-S", "${SHELL}"],
        ] {
            assert!(matches!(of(words), Wrapped::Unread(_)), "{words:?}");
        }
        assert_eq!(wrapped::<&str>("true", &[]), Wrapped::Not);
        assert!(names().any(|name| name == "systemd-run"));
    }
}
