// SPDX-License-Identifier: Apache-2.0

//! The programs a claim runs on the machine it asks, read from the claim
//! itself (archreview-r26 R26-6).
//!
//! A claim's command -- an argument vector, or a script a shell runs -- and
//! its breaker's two scripts are run by the test daemon on the machine
//! under test, so every program they name has to be on the image: a claim
//! that calls a program the image does not carry fails for a reason that is
//! not the image's (`awk`, `bash` and `ip` leave the image with Debian,
//! decision 0300). Which programs those are is **derived** here, by one
//! reader of a command's words, never declared beside the command: a
//! program added to a script is a program the derivation finds.
//!
//! The reader reads a script as the POSIX shell's grammar does (XCU 2.3
//! token recognition, 2.9 shell commands, 2.10 the grammar): quoting,
//! comments, the operators, redirections and their targets, assignments
//! before a command, the reserved words of the compound commands (`if`,
//! `while`, `until`, `for`, `case`, groups and subshells), function
//! definitions, and the command substitutions `$( )` and backquotes, the
//! arithmetic expansion `$(( ))` and the parameter expansion `${ }` with
//! any command substituted inside them. A command word is the program run,
//! but where the shell carries it out itself (XCU 2.14's utilities and
//! dash's built-ins, and bash's `declare`), where it is a function the script defined, and where
//! it is a wrapper that runs the words after its options as a command of
//! their own (`timeout`, `env`, `nice`, `setpriv`, `runuser`, `nsenter`,
//! `unshare`, `systemd-run`, `find`'s `-exec`, a shell's `-c`): those words
//! are read again as a command, which the wrapper starts as a program.
//!
//! A function's body is read where the function is called, as the shell
//! looks a function up where it is called (XCU 2.9.5): a body that names a
//! command by the function's arguments -- `"$@"`, `"$1"`, `"${@:2}"`, a
//! shell's `-c "$3"` -- is read at each call with the words of that call,
//! one whose commands are written out once, at its first. A function never
//! called is read at the script's end, its commands written out, those its
//! arguments would name left: it runs none. A function that calls itself
//! names nothing more by calling itself where its commands are written out
//! (a fork bomb's); one that names a command by its arguments and calls
//! itself, a `shift` or a `set --` in one, which move its arguments, and
//! more calls than [`CALLS`] are refused, by name.
//!
//! What the grammar does not let it follow -- a program named by an
//! expansion, a call through one, a here-document, a file sourced or run as
//! a script -- is refused with its reason, so that a claim cannot run a
//! program the derivation did not see.
//! [`script`] reads a script purely; the afl target
//! `fuzz/targets/derive_claim_programs.rs` feeds it.

use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet};
use std::rc::Rc;

use super::{Breaker, Check, Expectation, Guarded};

/// The programs the first image of atomos's own base carries, by the
/// recipe or the package that lays them, until the engine lays the image
/// from recipes and knows its list itself: the interim of
/// [decision 0300](../../../../docs/decisions/0300-the-exit-from-debian.md)
/// point 4 -- uutils coreutils, GNU findutils, grep and sed, procps-ng, and
/// util-linux's programs only where atomos's code or claims call them --
/// and the system recipes of roadmap row M24.19 (2026-12-23): systemd,
/// util-linux, PAM, kmod, OpenSSH, nftables, Unbound, `wpa_supplicant`, kbd
/// and dash, each with the programs its own build makes -- Unbound's,
/// OpenSSH's and GNU diffutils' named as roadmap row M0.239's note of
/// 2026-12-24 says; the further sources each row's label names; and the
/// daemons that image still takes from Debian, each until the row that
/// replaces it. What neither names is not carried: `awk`, `bash`, iproute2's `ip`
/// and `ss` (a server source of M24.20's, no first image's), `lsblk`
/// (decision 0300 point 4), `fdisk`, `fstrim`, `top`, `dmesg`. atomos's
/// own programs are the table's ([`carried`]).
pub const INTERIM: &[(&str, &[&str])] = &[
    ("dash 0.5.13, the image's /bin/sh", &["dash", "sh"]),
    (
        "uutils coreutils 0.13.0, GNU coreutils' programs",
        &[
            "[",
            "b2sum",
            "base32",
            "base64",
            "basename",
            "basenc",
            "cat",
            "chgrp",
            "chmod",
            "chown",
            "chroot",
            "cksum",
            "comm",
            "cp",
            "csplit",
            "cut",
            "date",
            "dd",
            "df",
            "dir",
            "dircolors",
            "dirname",
            "du",
            "echo",
            "env",
            "expand",
            "expr",
            "factor",
            "false",
            "fmt",
            "fold",
            "groups",
            "head",
            "hostid",
            "id",
            "install",
            "join",
            "link",
            "ln",
            "logname",
            "ls",
            "md5sum",
            "mkdir",
            "mkfifo",
            "mknod",
            "mktemp",
            "mv",
            "nice",
            "nl",
            "nohup",
            "nproc",
            "numfmt",
            "od",
            "paste",
            "pathchk",
            "pinky",
            "pr",
            "printenv",
            "printf",
            "ptx",
            "pwd",
            "readlink",
            "realpath",
            "rm",
            "rmdir",
            "seq",
            "sha1sum",
            "sha224sum",
            "sha256sum",
            "sha384sum",
            "sha512sum",
            "shred",
            "shuf",
            "sleep",
            "sort",
            "split",
            "stat",
            "stdbuf",
            "stty",
            "sum",
            "sync",
            "tac",
            "tail",
            "tee",
            "test",
            "timeout",
            "touch",
            "tr",
            "true",
            "truncate",
            "tsort",
            "tty",
            "uname",
            "unexpand",
            "uniq",
            "unlink",
            "users",
            "vdir",
            "wc",
            "who",
            "whoami",
            "yes",
        ],
    ),
    ("GNU findutils 4.11.0", &["find", "xargs"]),
    ("GNU grep 3.12", &["grep"]),
    ("GNU sed 4.10", &["sed"]),
    (
        "procps-ng 4.0.8, the programs 02-systembase names",
        &[
            "free", "kill", "pgrep", "pkill", "ps", "sysctl", "uptime", "watch",
        ],
    ),
    (
        "util-linux 2.42",
        &[
            "agetty",
            "blkdiscard",
            "blkid",
            "blockdev",
            "chrt",
            "findmnt",
            "flock",
            "fsck",
            "fsfreeze",
            "getopt",
            "hwclock",
            "ionice",
            "logger",
            "losetup",
            "lscpu",
            "lslocks",
            "lsns",
            "mkswap",
            "mount",
            "mountpoint",
            "namei",
            "nsenter",
            "prlimit",
            "renice",
            "rfkill",
            "runuser",
            "script",
            "setpriv",
            "setsid",
            "su",
            "swapoff",
            "swapon",
            "switch_root",
            "taskset",
            "umount",
            "unshare",
            "uuidgen",
            "wipefs",
            "zramctl",
        ],
    ),
    (
        "systemd v263",
        &[
            "bootctl",
            "busctl",
            "coredumpctl",
            "hostnamectl",
            "journalctl",
            "kernel-install",
            "localectl",
            "loginctl",
            "systemctl",
            "systemd-analyze",
            "systemd-ask-password",
            "systemd-bless-boot",
            "systemd-cat",
            "systemd-cgls",
            "systemd-creds",
            "systemd-detect-virt",
            "systemd-escape",
            "systemd-id128",
            "systemd-notify",
            "systemd-run",
            "systemd-sysusers",
            "systemd-tmpfiles",
            "timedatectl",
            "udevadm",
            "userdbctl",
            "varlinkctl",
        ],
    ),
    (
        "GNU C library",
        &["getent", "iconv", "ldconfig", "ldd", "locale"],
    ),
    (
        "shadow",
        &[
            "chage",
            "chpasswd",
            "gpasswd",
            "groupadd",
            "groupdel",
            "groupmod",
            "newgidmap",
            "newuidmap",
            "passwd",
            "useradd",
            "userdel",
            "usermod",
        ],
    ),
    (
        "kmod",
        &[
            "depmod", "insmod", "kmod", "lsmod", "modinfo", "modprobe", "rmmod",
        ],
    ),
    (
        "OpenSSH 10.6p2",
        &[
            "scp",
            "sftp-server",
            "ssh",
            "ssh-add",
            "ssh-agent",
            "ssh-keygen",
            "ssh-keyscan",
            "sshd",
        ],
    ),
    ("nftables, without its command line's shell", &["nft"]),
    (
        "kbd, the console's keymaps and fonts",
        &["dumpkeys", "kbd_mode", "loadkeys", "setfont"],
    ),
    ("Unbound 1.26.3", &["unbound", "unbound-control"]),
    ("GNU diffutils", &["cmp"]),
    (
        "wpa_supplicant and hostapd 2.12.2",
        &["hostapd", "wpa_supplicant"],
    ),
    (
        "e2fsprogs",
        &[
            "chattr",
            "dumpe2fs",
            "e2fsck",
            "lsattr",
            "mke2fs",
            "resize2fs",
            "tune2fs",
        ],
    ),
    ("smartmontools", &["smartctl", "smartd"]),
    (
        "OpenZFS 2.4.5 (D-20261223-0422)",
        &["zdb", "zed", "zfs", "zpool"],
    ),
    ("wireguard-tools (03-claimsrunner keeps `wg`)", &["wg"]),
    (
        "Debian's dbus, until 07-busimages1",
        &["dbus-daemon", "dbus-send"],
    ),
    (
        "Debian's NetworkManager and pppd, until 12-netswitch",
        &["NetworkManager", "nmcli", "pppd"],
    ),
    (
        "Debian's chrony, until the time service replaces it",
        &["chronyc", "chronyd"],
    ),
    (
        "Debian's Kea, until atomos's DHCP server",
        &["kea-dhcp4", "kea-dhcp6"],
    ),
];

/// Where the image lays the programs of [`INTERIM`], each under one of
/// these: a path elsewhere -- in memory, on a mount -- is none of them,
/// whatever its last part.
const LAID_UNDER: [&str; 3] = ["/usr/", "/bin/", "/sbin/"];

/// Whether the image carries `program` -- a name the search path finds, or
/// a path: one of [`INTERIM`]'s, by its name or by a path under the
/// directories the image lays programs in (`/usr`, `/bin`, `/sbin`) whose
/// last part is one, or one of atomos's own programs where the table of them places
/// it.
#[must_use]
pub fn carried(program: &str) -> bool {
    let laid = !program.contains('/') || LAID_UNDER.iter().any(|under| program.starts_with(under));
    let base = base_name(program);
    let named = laid && INTERIM.iter().any(|(_, programs)| programs.contains(&base));
    let own = atomos_programs::PROGRAMS
        .iter()
        .any(|own| own.path == program || own.name == program);
    named || own
}

/// A command the reader cannot follow, with what it met.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{0}")]
pub struct Unread(String);

/// The shell the test daemon runs a script with: a breaker's, a hold's.
const SHELL: &str = "sh";

/// Every program `expectation` runs on the machine it asks -- its check's
/// and its breaker's -- each as the command names it: a name the search
/// path finds, or a path.
///
/// # Errors
///
/// Where a command of either is one the reader cannot follow ([`Unread`]).
pub fn run_by(expectation: &Expectation) -> Result<BTreeSet<String>, Unread> {
    let mut found = BTreeSet::new();
    checked(&expectation.check, &mut found)?;
    for text in broken(&expectation.breaker) {
        shell_runs(text, &mut found)?;
    }
    Ok(found)
}

/// The two scripts a breaker gives the daemon's shell, where it gives any:
/// a module's, a refusing one's, or a voter's guarded ones. A breaker of
/// units held stopped, of a peer taken away, of a peer's preshared key
/// changed or of the claim's kind is the daemon's own, which runs nothing a
/// claim wrote.
fn broken(breaker: &Breaker) -> Vec<&str> {
    match breaker {
        Breaker::Commands { breaks, mends, .. }
        | Breaker::Refusing { breaks, mends, .. }
        | Breaker::TakesAVoter(Guarded::Commands { breaks, mends, .. }) => {
            vec![breaks.as_str(), mends.as_str()]
        }
        Breaker::OfItsKind
        | Breaker::WireguardPeerRemoved { .. }
        | Breaker::WireguardPresharedChanged { .. }
        | Breaker::Stopped(_)
        | Breaker::TakesAVoter(Guarded::Stopped(_))
        | Breaker::Unbreakable(..) => Vec::new(),
    }
}

/// Every script a shell runs for `expectation`, with the shell that runs
/// it, as the shell is given it: the script of an argument vector that runs
/// a shell's `-c`, the scripts a kind holds for the daemon's shell, and its
/// breaker's. For a parse by the image's own shell (`dash -n`).
#[must_use]
pub fn scripts(expectation: &Expectation) -> Vec<(&'static str, Cow<'_, str>)> {
    let mut found = checked_scripts(&expectation.check);
    found.extend(
        broken(&expectation.breaker)
            .into_iter()
            .map(|text| (SHELL, text.into())),
    );
    found
}

/// The scripts of a check, each with its shell: see [`scripts`].
fn checked_scripts(check: &Check) -> Vec<(&'static str, Cow<'_, str>)> {
    match check {
        Check::CommandOutputContains { argv, .. }
        | Check::CommandOutputExcludes { argv, .. }
        | Check::CommandSucceeds { argv }
        | Check::CommandRefused { argv, .. }
        | Check::Attack { argv, .. } => shelled(argv).into_iter().collect(),
        Check::DhcpRestarted { .. } | Check::IngressVlanRemade { .. } => held(check)
            .into_iter()
            .map(|text| (SHELL, text.into()))
            .collect(),
        Check::Unbuilt { claim, .. } => checked_scripts(claim),
        _ => Vec::new(),
    }
}

/// The shell and the script of an argument vector that runs a script,
/// after the wrappers before it: `timeout 30 sh -c '...'`'s, `su -s /bin/sh
/// -c '...' nobody`'s, `watch ls -l`'s.
fn shelled(argv: &[String]) -> Option<(&'static str, Cow<'_, str>)> {
    let words: Vec<Word> = argv.iter().map(|word| Word::literal(word)).collect();
    let mut at = 0;
    loop {
        match wrapped(base_name(argv.get(at)?), &words[at + 1..]).ok()? {
            Runs::Nothing => return None,
            Runs::Command(offset) => at += 1 + offset,
            Runs::Script(offset, shell) => {
                return Some((shell, argv.get(at + 1 + offset)?.into()));
            }
            Runs::Joined(offset) => return Some((SHELL, argv[at + 1 + offset..].join(" ").into())),
        }
    }
}

/// The programs of a check's commands.
fn checked(check: &Check, found: &mut BTreeSet<String>) -> Result<(), Unread> {
    match check {
        Check::CommandOutputContains { argv, .. }
        | Check::CommandOutputExcludes { argv, .. }
        | Check::CommandSucceeds { argv }
        | Check::CommandRefused { argv, .. }
        | Check::Attack { argv, .. } => {
            let words: Vec<Word> = argv.iter().map(|word| Word::literal(word)).collect();
            Reader::new(found).command(&words, false)
        }
        Check::Unbuilt { claim, .. } => checked(claim, found),
        _ => held(check)
            .into_iter()
            .try_for_each(|text| shell_runs(text, found)),
    }
}

/// The scripts a kind holds for the daemon's shell, run by `sh -c` as root:
/// a VLAN's restart's four and its neighbour's two, a VLAN's remaking.
fn held(check: &Check) -> Vec<&str> {
    match check {
        Check::DhcpRestarted {
            taking_down,
            bringing_up,
            stopping,
            starting,
            beside,
            ..
        } => vec![
            taking_down.as_str(),
            bringing_up,
            stopping,
            starting,
            &beside.stopping,
            &beside.starting,
        ],
        Check::IngressVlanRemade { remaking, .. } => vec![remaking.as_str()],
        _ => Vec::new(),
    }
}

/// The daemon's shell and the programs `text` runs in it.
fn shell_runs(text: &str, found: &mut BTreeSet<String>) -> Result<(), Unread> {
    found.insert(SHELL.to_owned());
    script(text, found)
}

/// The programs a script runs, added to `found`.
///
/// # Errors
///
/// Where a command is one the reader cannot follow.
pub fn script(text: &str, found: &mut BTreeSet<String>) -> Result<(), Unread> {
    let tokens = Lexer::new(text).tokens(false)?;
    Reader::new(found).whole(&tokens)
}

/// The shells, whose `-c` runs a script of its own.
const SHELLS: [&str; 3] = ["sh", "dash", "bash"];

/// The utilities the shell carries out itself (XCU 2.14's special built-in
/// utilities, the regular ones dash builds in, and bash's `declare`, which
/// only a script bash runs names), which run no program where a script
/// names them.
const BUILT_IN: [&str; 38] = [
    ".", ":", "[", "alias", "bg", "break", "cd", "command", "continue", "declare", "echo", "eval",
    "exec", "exit", "export", "false", "fg", "getopts", "hash", "jobs", "kill", "local", "printf",
    "pwd", "read", "readonly", "return", "set", "shift", "test", "times", "trap", "true", "type",
    "ulimit", "umask", "unset", "wait",
];

/// The reserved words that begin or go on with a compound command, after
/// which a command begins (XCU 2.4).
const OPENING: [&str; 9] = [
    "if", "then", "else", "elif", "while", "until", "do", "{", "!",
];

/// The reserved words that close a compound command, after which an
/// operator comes.
const CLOSING: [&str; 4] = ["fi", "done", "}", "esac"];

/// The operators a script's words end at, longest first.
const OPERATORS: [&str; 9] = ["&&", "||", ";;", ";", "&", "|", "(", ")", "\n"];

/// The last part of a path, which a wrapper and a shell are known by.
fn base_name(name: &str) -> &str {
    name.rsplit('/').next().unwrap_or(name)
}

/// The options of a wrapper at the start of `after`, those of `valued`
/// taking the next word unless written with `=`, up to `--` or the first
/// operand: how many words they are. An option is known by its text, an
/// expansion in its value or not: `--unit=x-$$.service`. A valued option
/// that ends the words has no value, and is no more than the words.
fn options(after: &[Word], valued: &[&str]) -> usize {
    let mut at = 0;
    while let Some(word) = after.get(at).map(|word| word.text.as_str()) {
        if word == "--" {
            return at + 1;
        }
        if !word.starts_with('-') || word == "-" {
            return at;
        }
        at += if valued.contains(&word) { 2 } else { 1 };
    }
    at.min(after.len())
}

/// The short options a word clusters, `-qec`'s `qec`, up to the first of
/// the letters `valued` names, whose value the rest is: none where it is
/// no cluster of short options.
fn short_options<'w>(word: &'w str, valued: &str) -> &'w str {
    let cluster = word
        .strip_prefix('-')
        .filter(|cluster| !cluster.starts_with('-'))
        .unwrap_or_default();
    // A valued option's value is the rest of the cluster: `-uSSH_AGENT`.
    cluster
        .find(|letter| valued.contains(letter))
        .map_or(cluster, |at| &cluster[..=at])
}

/// Whether `word` is the long option `name`, or an abbreviation of it as
/// `getopt_long(3)` takes one: at least `unique` characters, the fewest no
/// other long option of the program's begins with.
fn long_option(word: &str, name: &str, unique: usize) -> bool {
    let given = word.split_once('=').map_or(word, |(given, _)| given);
    given.len() >= unique && name.starts_with(given)
}

/// What a program runs of the words after its name.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Runs {
    /// None of them as a command.
    Nothing,
    /// The command that begins at this many words after its name.
    Command(usize),
    /// The script that is the word this many after its name, run by this
    /// shell.
    Script(usize, &'static str),
    /// The script that is the words from this many after its name on,
    /// joined by a space, run by `sh -c`.
    Joined(usize),
}

/// The shell a program runs a script with, named by its `-s`: one of
/// [`SHELLS`], or `sh` where it names none of them.
fn shell_named(after: &[Word]) -> &'static str {
    after
        .iter()
        .position(|word| matches!(word.literal_text(), Some("-s" | "--shell")))
        .and_then(|at| after.get(at + 1)?.literal_text())
        .and_then(|shell| SHELLS.into_iter().find(|known| *known == base_name(shell)))
        .unwrap_or(SHELL)
}

/// The word after a program's `-c` or `--command` -- alone, or the last of
/// a cluster of short options, `-qec` -- among its options, which
/// util-linux reads before and after its operands alike (`getopt_long(3)`
/// permutes them: `su nobody -c '...'`): the command line it hands its
/// shell. The options of `su`, `runuser` and `script` that take a value
/// take the next word; `--` ends the options.
fn command_line(after: &[Word]) -> Result<Option<usize>, Unread> {
    const VALUED: [&str; 14] = [
        "-s",
        "--shell",
        "-g",
        "--group",
        "-G",
        "--supp-group",
        "-u",
        "--user",
        "-w",
        "-T",
        "-I",
        "-O",
        "-B",
        "-E",
    ];
    let mut at = 0;
    while let Some(word) = after.get(at).map(|word| word.text.as_str()) {
        if word == "--" {
            return Ok(None);
        }
        if word.starts_with("--command=") {
            return Err(Unread(
                "--command= writes its script into the option".to_owned(),
            ));
        }
        let short = word.starts_with('-') && !word.starts_with("--");
        if word == "--command" || (short && word.ends_with('c')) {
            return Ok((at + 1 < after.len()).then_some(at + 1));
        }
        at += if VALUED.contains(&word) { 2 } else { 1 };
    }
    Ok(None)
}

/// The programs that run the command after their options, each with those
/// of its options that take a value (util-linux, coreutils, systemd,
/// findutils, procps): `nice`, the identity changers and the namespaces,
/// the limits and the schedulers, the journal's writer, `xargs`, `watch`
/// -- which hands the words to `sh -c` unless `-x`, the daemon's shell
/// either way.
const AFTER_OPTIONS: [(&str, &[&str]); 13] = [
    ("nice", &["-n", "--adjustment"]),
    ("nohup", &[]),
    ("setsid", &[]),
    ("stdbuf", &["-i", "-o", "-e"]),
    (
        "ionice",
        &[
            "-c",
            "--class",
            "-n",
            "--classdata",
            "-p",
            "-P",
            "-u",
            "--pid",
            "--pgid",
            "--uid",
        ],
    ),
    ("prlimit", &["-p", "--pid"]),
    (
        "systemd-cat",
        &[
            "-t",
            "--identifier",
            "-p",
            "--priority",
            "--stderr-priority",
        ],
    ),
    (
        "setpriv",
        &[
            "--reuid",
            "--regid",
            "--ruid",
            "--rgid",
            "--euid",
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
    ),
    (
        "unshare",
        &[
            "-S",
            "--setuid",
            "-G",
            "--setgid",
            "-R",
            "--root",
            "-w",
            "--wd",
            "--map-user",
            "--map-group",
            "--map-users",
            "--map-groups",
            "--propagation",
            "--monotonic",
            "--boottime",
            "--load-interp",
        ],
    ),
    (
        "nsenter",
        &["-t", "--target", "-S", "--setuid", "-G", "--setgid"],
    ),
    (
        "runuser",
        &[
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
    ),
    (
        "systemd-run",
        &[
            "-p",
            "-u",
            "-E",
            "-M",
            "--property",
            "--unit",
            "--setenv",
            "--uid",
            "--gid",
            "--slice",
            "--description",
            "--machine",
        ],
    ),
    (
        "xargs",
        &[
            "-a",
            "--arg-file",
            "-d",
            "--delimiter",
            "-E",
            "-I",
            "-L",
            "--max-lines",
            "-n",
            "--max-args",
            "-P",
            "--max-procs",
            "-s",
            "--max-chars",
            "--process-slot-var",
        ],
    ),
];

/// What a program runs of `after`, the words after its name: a wrapper's
/// command, a shell's or `su`'s script, or nothing.
fn wrapped(name: &str, after: &[Word]) -> Result<Runs, Unread> {
    let command = |at: usize| {
        if at < after.len() {
            Runs::Command(at)
        } else {
            Runs::Nothing
        }
    };
    // A command line handed to the account's shell, or to the one `-s`
    // names (`su`, `runuser`), or to `$SHELL` (`script`).
    if matches!(name, "su" | "script" | "runuser")
        && let Some(at) = command_line(after)?
    {
        return Ok(Runs::Script(at, shell_named(after)));
    }
    if let Some((_, valued)) = AFTER_OPTIONS.iter().find(|(program, _)| *program == name) {
        return Ok(command(options(after, valued)));
    }
    Ok(match name {
        "timeout" => command(options(after, &["-k", "--kill-after", "-s", "--signal"]) + 1),
        // The words after its options joined by a space, a command line
        // `sh -c` runs -- or, with `-x`, a command of their own
        // (procps-ng's watch(1)).
        "watch" => {
            let at = options(after, &["-n", "--interval", "-q", "--equexit"]);
            let executed = after[..at]
                .iter()
                .filter_map(Word::literal_text)
                .any(|word| {
                    long_option(word, "--exec", 4) || short_options(word, "nq").contains('x')
                });
            match (executed, after.len() - at) {
                (_, 0) => Runs::Nothing,
                (true, _) => Runs::Command(at),
                (false, 1) => Runs::Script(at, SHELL),
                (false, _) => Runs::Joined(at),
            }
        }
        "env" => {
            let at = options(after, &["-u", "--unset", "-C", "--chdir", "-a", "--argv0"]);
            // `-S` splits a string by rules of env's own into the command it
            // runs (env(1)), which no reader of the shell's grammar reads.
            if after[..at]
                .iter()
                .filter_map(Word::literal_text)
                .any(|word| {
                    long_option(word, "--split-string", 3)
                        || short_options(word, "uCa").contains('S')
                })
            {
                return Err(Unread("env -S splits a string into its command".to_owned()));
            }
            let mut at = at;
            while after
                .get(at)
                .and_then(Word::literal_text)
                .is_some_and(|word| word.contains('='))
            {
                at += 1;
            }
            command(at)
        }
        // A command after its options and the one operand before it: the
        // priority, the mask, the new root -- or, with `-p`, a process's,
        // and nothing run.
        "chrt" | "taskset" | "chroot" => {
            let at = options(after, &["--userspec", "--groups"]);
            let of_a_process = after[..at].iter().any(|word| {
                matches!(
                    word.literal_text(),
                    Some("-p" | "--pid" | "-a" | "--all-tasks")
                )
            });
            match (name, of_a_process, at + 1 < after.len()) {
                (_, true, _) => Runs::Nothing,
                ("chroot", false, false) => {
                    return Err(Unread("chroot runs a shell reading its input".to_owned()));
                }
                _ => command(at + 1),
            }
        }
        // A command after the lock's file, or a script after `-c`.
        "flock" => {
            let at = options(after, &["-w", "--timeout", "-E", "--conflict-exit-code"]);
            match after.get(at + 1).and_then(Word::literal_text) {
                Some("-c" | "--command") if at + 2 < after.len() => Runs::Script(at + 2, SHELL),
                _ => command(at + 1),
            }
        }
        "find" => after
            .iter()
            .position(|word| {
                matches!(
                    word.literal_text(),
                    Some("-exec" | "-execdir" | "-ok" | "-okdir")
                )
            })
            .map_or(Runs::Nothing, |at| command(at + 1)),
        shell if SHELLS.contains(&shell) => shelled_script(shell, after)?,
        _ => Runs::Nothing,
    })
}

/// The script a shell named `shell` runs of `after`: the one after its
/// `-c` (alone or in a cluster of options), never one from a file or its
/// input, which no reader sees.
fn shelled_script(shell: &str, after: &[Word]) -> Result<Runs, Unread> {
    let at = options(after, &["-o", "+o"]);
    let given = after[..at]
        .iter()
        .filter_map(Word::literal_text)
        .any(|word| word.starts_with('-') && !word.starts_with("--") && word.contains('c'));
    let shell = SHELLS
        .into_iter()
        .find(|known| *known == shell)
        .unwrap_or(SHELL);
    match (given, at < after.len()) {
        (true, true) => Ok(Runs::Script(at, shell)),
        (true, false) => Err(Unread(format!("{shell} -c has no script"))),
        (false, true) => Err(Unread(format!("{shell} runs a script from a file"))),
        (false, false) => Err(Unread(format!("{shell} reads its script from its input"))),
    }
}

/// A word as the lexer read it: its text, quotes taken away and every
/// expansion left out; whether an expansion is part of it; and the commands
/// substituted in it.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Word {
    text: String,
    expanded: bool,
    /// The parameter the word is, where it is one expansion of one and
    /// nothing else: `@` for `"$@"`, `0` for `$0`.
    parameter: Option<String>,
    substituted: Vec<Vec<Token>>,
}

impl Word {
    /// A word that is its text: an argument vector's.
    fn literal(text: &str) -> Self {
        Self {
            text: text.to_owned(),
            expanded: false,
            parameter: None,
            substituted: Vec::new(),
        }
    }

    /// A word no reader knows: an argument no call gave.
    fn unknown() -> Self {
        Self {
            text: String::new(),
            expanded: true,
            parameter: None,
            substituted: Vec::new(),
        }
    }

    /// The word's text, where no expansion is part of it.
    fn literal_text(&self) -> Option<&str> {
        (!self.expanded).then_some(self.text.as_str())
    }

    /// Whether the word is a name a function may have: no assignment.
    fn assigns_nothing(&self) -> bool {
        !self.expanded && !self.assigns()
    }

    /// Whether the word assigns a variable: `NAME=` before anything else
    /// (XCU 2.10.2, rule 7) -- or bash's `NAME+=`, which appends to it, and
    /// its `NAME[subscript]=`, which sets an element of an array.
    fn assigns(&self) -> bool {
        self.text.split_once('=').is_some_and(|(name, _)| {
            let name = name.strip_suffix('+').unwrap_or(name);
            is_name(name)
                || name
                    .strip_suffix(']')
                    .and_then(|element| element.split_once('['))
                    .is_some_and(|(array, _)| is_name(array))
        })
    }
}

/// Whether `text` is a name a variable may have (XCU 3.216).
fn is_name(text: &str) -> bool {
    text.starts_with(|c: char| c.is_ascii_alphabetic() || c == '_')
        && text.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
}

/// A token of a script.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Token {
    Word(Word),
    /// `&&`, `||`, `;;`, `;`, `&`, `|`, `(`, `)` or a line's end.
    Operator(&'static str),
    /// A redirection's operator, whose target is the next word.
    Redirection,
}

/// Where the lexer is in the case commands it has met, so that a pattern's
/// `)` is not taken for the end of a substitution (XCU 2.9.4.3).
#[derive(Debug, Default)]
struct Cases {
    /// The cases begun and not ended.
    open: usize,
    /// Whether the next `in` begins a case's first pattern.
    subject: bool,
    /// Whether the lexer is in a pattern, before its `)`.
    pattern: bool,
}

impl Cases {
    fn in_pattern(&self) -> bool {
        self.pattern
    }

    fn word(&mut self, text: Option<&str>) {
        match text {
            Some("case") if !self.pattern => {
                self.open += 1;
                self.subject = true;
            }
            Some("in") if self.subject => {
                self.subject = false;
                self.pattern = true;
            }
            Some("esac") if self.open > 0 => {
                self.open -= 1;
                self.pattern = false;
            }
            _ => {}
        }
    }

    fn operator(&mut self, operator: &str) {
        match operator {
            ")" => self.pattern = false,
            ";;" if self.open > 0 => self.pattern = true,
            _ => {}
        }
    }
}

/// Reads a script into tokens.
struct Lexer {
    chars: Vec<char>,
    at: usize,
    /// How many expansions the one being read is inside.
    nesting: usize,
}

/// How deep the reader follows what nests -- an expansion inside another,
/// a list inside a substitution, a command a wrapper runs, a script `eval`
/// or a shell's `-c` runs -- before it refuses: deeper than any claim
/// nests, and shallow enough for any thread's stack.
const NESTING: usize = 64;

/// What nests deeper than [`NESTING`] said.
fn too_deep() -> Unread {
    Unread(format!("what nests deeper than {NESTING} levels"))
}

impl Lexer {
    fn new(text: &str) -> Self {
        Self {
            chars: text.chars().collect(),
            at: 0,
            nesting: 0,
        }
    }

    fn peek(&self, ahead: usize) -> Option<char> {
        self.chars.get(self.at + ahead).copied()
    }

    fn starts(&self, with: &str) -> bool {
        with.chars()
            .enumerate()
            .all(|(i, c)| self.peek(i) == Some(c))
    }

    /// The tokens up to the end, or -- `closed` -- up to the `)` that closes
    /// a command substitution, which is taken: not a `)` that ends a case's
    /// pattern, which the case's words tell.
    fn tokens(&mut self, closed: bool) -> Result<Vec<Token>, Unread> {
        let mut tokens = Vec::new();
        let mut depth = 0_usize;
        let mut cases = Cases::default();
        loop {
            match self.peek(0) {
                None if closed => return Err(Unread("a substitution is not closed".to_owned())),
                None => return Ok(tokens),
                Some(' ' | '\t') => self.at += 1,
                Some('\\') if self.peek(1) == Some('\n') => self.at += 2,
                Some('#') => {
                    while self.peek(0).is_some_and(|c| c != '\n') {
                        self.at += 1;
                    }
                }
                // bash's here-string: the word after it is read as a
                // redirection's target is, its substitutions run.
                Some('<') if self.starts("<<<") => {
                    self.at += 3;
                    tokens.push(Token::Redirection);
                }
                Some('<' | '>') => {
                    if self.starts("<<") {
                        return Err(Unread("a here-document".to_owned()));
                    }
                    self.at += 1;
                    while self.peek(0).is_some_and(|c| matches!(c, '>' | '&' | '|')) {
                        self.at += 1;
                    }
                    // `>&2`, `<&-`: a descriptor, which is no word to read.
                    if self.chars[self.at - 1] == '&' {
                        while self.peek(0).is_some_and(|c| c.is_ascii_digit() || c == '-') {
                            self.at += 1;
                        }
                    } else {
                        tokens.push(Token::Redirection);
                    }
                }
                Some(_) => {
                    if let Some(operator) = OPERATORS.into_iter().find(|op| self.starts(op)) {
                        self.at += operator.len();
                        match operator {
                            "(" | ")" if cases.in_pattern() => cases.operator(operator),
                            "(" => depth += 1,
                            ")" if depth == 0 && closed => return Ok(tokens),
                            ")" => depth = depth.saturating_sub(1),
                            _ => cases.operator(operator),
                        }
                        tokens.push(Token::Operator(operator));
                    } else {
                        let word = self.word()?;
                        // A descriptor's number just before its redirection,
                        // or bash's `{name}`, the variable it puts the
                        // descriptor it opens in.
                        let named = word
                            .text
                            .strip_prefix('{')
                            .and_then(|name| name.strip_suffix('}'))
                            .is_some_and(is_name);
                        let number = !word.expanded
                            && (named
                                || (!word.text.is_empty()
                                    && word.text.chars().all(|c| c.is_ascii_digit())));
                        if !(number && matches!(self.peek(0), Some('<' | '>'))) {
                            cases.word(word.literal_text());
                            tokens.push(Token::Word(word));
                        }
                    }
                }
            }
        }
    }

    /// A word, from its first character to a blank, an operator or a
    /// redirection outside quotes.
    fn word(&mut self) -> Result<Word, Unread> {
        let mut word = Word {
            text: String::new(),
            expanded: false,
            parameter: None,
            substituted: Vec::new(),
        };
        // The parameters expanded in it, `None` for any other expansion.
        let mut expansions: Vec<Option<String>> = Vec::new();
        while let Some(c) = self.peek(0) {
            match c {
                ' ' | '\t' | '\n' | ';' | '&' | '|' | '(' | ')' | '<' | '>' => break,
                // An escaped character is itself, an escaped newline none
                // (XCU 2.2.1); a backslash that ends the script is itself,
                // as dash reads it.
                '\\' => {
                    let escaped = self.peek(1);
                    match escaped {
                        Some('\n') => {}
                        Some(escaped) => word.text.push(escaped),
                        None => word.text.push('\\'),
                    }
                    self.at += 1 + usize::from(escaped.is_some());
                }
                '\'' => {
                    self.at += 1;
                    loop {
                        match self.peek(0) {
                            None => return Err(Unread("a single quote is not closed".to_owned())),
                            Some('\'') => break,
                            Some(quoted) => word.text.push(quoted),
                        }
                        self.at += 1;
                    }
                    self.at += 1;
                }
                '"' => self.double_quoted(&mut word, &mut expansions)?,
                '$' | '`' => expansions.push(self.expansion(&mut word)?),
                _ => {
                    word.text.push(c);
                    self.at += 1;
                }
            }
        }
        if word.text.is_empty()
            && let [Some(parameter)] = expansions.as_slice()
        {
            word.parameter = Some(parameter.clone());
        }
        Ok(word)
    }

    /// A double-quoted part of a word, from its opening quote (XCU 2.2.3).
    fn double_quoted(
        &mut self,
        word: &mut Word,
        expansions: &mut Vec<Option<String>>,
    ) -> Result<(), Unread> {
        self.at += 1;
        loop {
            match self.peek(0) {
                None => return Err(Unread("a double quote is not closed".to_owned())),
                Some('"') => break,
                Some('\\') => {
                    self.at += 1;
                    match self.peek(0) {
                        Some(escaped @ ('$' | '`' | '"' | '\\')) => {
                            word.text.push(escaped);
                            self.at += 1;
                        }
                        Some('\n') => self.at += 1,
                        _ => word.text.push('\\'),
                    }
                }
                Some('$' | '`') => expansions.push(self.expansion(word)?),
                Some(quoted) => {
                    word.text.push(quoted);
                    self.at += 1;
                }
            }
        }
        self.at += 1;
        Ok(())
    }

    /// An expansion at a `$` or a backquote, with the commands substituted
    /// in it; a `$` before nothing it expands is the character itself. The
    /// parameter, where it is one's plain expansion. Refused [`NESTING`]
    /// expansions deep.
    fn expansion(&mut self, word: &mut Word) -> Result<Option<String>, Unread> {
        if self.nesting == NESTING {
            return Err(too_deep());
        }
        self.nesting += 1;
        let read = self.expanded(word);
        self.nesting -= 1;
        read
    }

    /// [`Lexer::expansion`], within its depth.
    fn expanded(&mut self, word: &mut Word) -> Result<Option<String>, Unread> {
        if self.peek(0) == Some('`') {
            self.at += 1;
            let mut inner = String::new();
            loop {
                match self.peek(0) {
                    None => return Err(Unread("a backquote is not closed".to_owned())),
                    Some('`') => break,
                    Some('\\') if matches!(self.peek(1), Some('$' | '`' | '\\')) => {
                        inner.push(self.chars[self.at + 1]);
                        self.at += 2;
                        continue;
                    }
                    Some(c) => inner.push(c),
                }
                self.at += 1;
            }
            self.at += 1;
            let mut lexer = Lexer::new(&inner);
            lexer.nesting = self.nesting;
            word.substituted.push(lexer.tokens(false)?);
            word.expanded = true;
            return Ok(None);
        }
        self.at += 1;
        let begins = self.at;
        let parameter = match self.peek(0) {
            Some('(') if self.peek(1) == Some('(') => {
                self.at += 2;
                self.enclosed(('(', ')'), 2, word)?;
                None
            }
            Some('(') => {
                self.at += 1;
                let tokens = self.tokens(true)?;
                word.substituted.push(tokens);
                None
            }
            Some('{') => {
                self.at += 1;
                let named = self.positional_braced();
                self.enclosed(('{', '}'), 1, word)?;
                named
            }
            Some(c) if c.is_ascii_alphabetic() || c == '_' => {
                while self
                    .peek(0)
                    .is_some_and(|c| c.is_ascii_alphanumeric() || c == '_')
                {
                    self.at += 1;
                }
                Some(self.chars[begins..self.at].iter().collect())
            }
            Some(c) if c.is_ascii_digit() || "@*#?$!-".contains(c) => {
                self.at += 1;
                Some(c.to_string())
            }
            _ => {
                word.text.push('$');
                return Ok(None);
            }
        };
        word.expanded = true;
        Ok(parameter)
    }

    /// The positional parameters a parameter expansion just after its `{`
    /// is, and nothing else: `${1}`, `${@}`, `${*}`, and `${@:2}` -- bash's
    /// parameters from the second on -- as `1`, `@`, `*` and `@:2`.
    fn positional_braced(&self) -> Option<String> {
        let inside: String = self.chars[self.at..]
            .iter()
            .take_while(|c| **c != '}')
            .collect();
        let digits = |text: &str| !text.is_empty() && text.chars().all(|c| c.is_ascii_digit());
        let plain = inside == "@" || inside == "*" || digits(&inside);
        let from = inside
            .strip_prefix("@:")
            .or_else(|| inside.strip_prefix("*:"))
            .is_some_and(digits);
        (self.chars.len() > self.at + inside.len() && (plain || from)).then_some(inside)
    }

    /// The rest of an arithmetic or a parameter expansion, to the `closes`
    /// that ends it at `depth`, with the commands substituted inside it.
    fn enclosed(
        &mut self,
        (opens, closes): (char, char),
        mut depth: usize,
        word: &mut Word,
    ) -> Result<(), Unread> {
        while depth > 0 {
            match self.peek(0) {
                None => return Err(Unread(format!("an expansion's {closes} is missing"))),
                Some('$' | '`') => {
                    self.expansion(word)?;
                }
                Some(c) => {
                    if c == opens {
                        depth += 1;
                    } else if c == closes {
                        depth -= 1;
                    }
                    self.at += 1;
                }
            }
        }
        Ok(())
    }
}

/// The index of the token that ends the compound command a function's body
/// is, which begins at `begins`: the `}` of a group, the `)` of a subshell
/// -- each where the shell takes it as one, as the first word of a command
/// or after another that closes one. None where nothing ends it, or where
/// the body is neither.
fn body_end(tokens: &[Token], begins: usize) -> Option<usize> {
    let mut depth = 0_usize;
    if tokens.get(begins) == Some(&Token::Operator("(")) {
        for (at, token) in tokens.iter().enumerate().skip(begins) {
            match token {
                Token::Operator("(") => depth += 1,
                Token::Operator(")") => {
                    depth -= 1;
                    if depth == 0 {
                        return Some(at);
                    }
                }
                _ => {}
            }
        }
        return None;
    }
    // Whether a reserved word is one where it stands (XCU 2.4).
    let mut reserved = true;
    let mut at = begins;
    while let Some(token) = tokens.get(at) {
        match token {
            Token::Operator(_) => reserved = true,
            Token::Redirection => {
                at += 1;
                reserved = false;
            }
            Token::Word(word) => {
                let text = word.literal_text().filter(|_| reserved);
                match text {
                    Some("{") => depth += 1,
                    Some("}") => {
                        depth = depth.checked_sub(1)?;
                        if depth == 0 {
                            return Some(at);
                        }
                    }
                    _ => {}
                }
                if at == begins && depth == 0 {
                    return None;
                }
                reserved =
                    text.is_some_and(|text| OPENING.contains(&text) || CLOSING.contains(&text));
            }
        }
        at += 1;
    }
    None
}

/// The files a script may read with `.` that run no command: os-release,
/// which os-release(5) specifies as variable assignments a shell reads,
/// with no expansion or substitution in them.
const ASSIGNMENTS_ONLY: [&str; 2] = ["/etc/os-release", "/usr/lib/os-release"];

/// How many calls of functions whose commands their arguments name the
/// reader reads, in one claim's script and the scripts it runs: far more
/// than a claim makes, and few enough that functions calling each other
/// twice over cannot make the reading take without end.
const CALLS: usize = 1024;

/// A function a script defined.
struct Function {
    /// Its body, the compound command after `name()`.
    body: Rc<[Token]>,
    /// Whether it was called.
    called: bool,
    /// Whether its commands are written out: read once, the same at every
    /// call.
    literal: bool,
}

/// What a positional parameter a word is stands for where it is read.
enum Positional {
    /// The word is no positional parameter.
    Not,
    /// The words it is.
    Given(Vec<Word>),
    /// A function's argument where the function is read uncalled: no words
    /// at all, and no command run by them.
    Unknown,
}

/// Reads tokens into the programs their commands run.
struct Reader<'f> {
    found: &'f mut BTreeSet<String>,
    functions: BTreeMap<String, Function>,
    /// The script's positional parameters, from `$0`: the words after a
    /// shell's `-c` script, or a function's call's.
    positional: Vec<Word>,
    /// Whether the positional parameters are a function's no call gave:
    /// one read uncalled.
    uncalled: bool,
    /// Whether the body being read named a command, a script or a call's
    /// words by its positional parameters.
    referenced: bool,
    /// The functions being read, the innermost last.
    calling: Vec<String>,
    /// Those of them called again while being read.
    recursed: BTreeSet<String>,
    /// How many calls were read whose commands their arguments name.
    calls: usize,
    /// How many lists and commands the one being read is inside.
    nesting: usize,
    /// The actions of the traps set, not yet read.
    trapped: Vec<Vec<Token>>,
    /// Those read.
    sprang: Vec<Vec<Token>>,
}

impl<'f> Reader<'f> {
    fn new(found: &'f mut BTreeSet<String>) -> Self {
        Self {
            found,
            functions: BTreeMap::new(),
            positional: Vec::new(),
            uncalled: false,
            referenced: false,
            calling: Vec::new(),
            recursed: BTreeSet::new(),
            calls: 0,
            nesting: 0,
            trapped: Vec::new(),
            sprang: Vec::new(),
        }
    }

    /// A script of its own -- a shell's `-c`, given `positional` -- read
    /// inside this one: its own functions and parameters, as deep, and the
    /// calls it reads counted with this one's.
    fn script_of(&mut self, tokens: &[Token], positional: Vec<Word>) -> Result<(), Unread> {
        self.script_with(tokens, positional, false)
    }

    /// [`Reader::script_of`], its parameters `uncalled` where they are a
    /// function's read uncalled: words no call gave, which run nothing.
    fn script_with(
        &mut self,
        tokens: &[Token],
        positional: Vec<Word>,
        uncalled: bool,
    ) -> Result<(), Unread> {
        let mut reader = Reader {
            found: &mut *self.found,
            functions: BTreeMap::new(),
            positional,
            uncalled,
            referenced: false,
            calling: Vec::new(),
            recursed: BTreeSet::new(),
            calls: self.calls,
            nesting: self.nesting,
            trapped: Vec::new(),
            sprang: Vec::new(),
        };
        let read = reader.whole(tokens);
        self.calls = reader.calls;
        read
    }

    /// A script's list, then the functions it defined and never called,
    /// each read for the commands it writes out.
    fn whole(&mut self, tokens: &[Token]) -> Result<(), Unread> {
        self.list(tokens)?;
        self.sprung()?;
        let names: Vec<String> = self.functions.keys().cloned().collect();
        for name in names {
            let Some(function) = self.functions.get_mut(&name).filter(|f| !f.called) else {
                continue;
            };
            function.called = true;
            let body = Rc::clone(&function.body);
            self.in_function(&name, Vec::new(), true, &body)?;
        }
        self.sprung()
    }

    /// The actions the script's traps were set to, each read once: run at
    /// a signal or as the shell exits, they call the functions the script
    /// defined by then -- those defined after the `trap` too.
    fn sprung(&mut self) -> Result<(), Unread> {
        while let Some(action) = self.trapped.pop() {
            if self.sprang.contains(&action) {
                continue;
            }
            self.list(&action)?;
            self.sprang.push(action);
        }
        Ok(())
    }

    /// The body of the function `name`, read with `positional` -- or, where
    /// `uncalled`, with arguments no call gave: whether it named anything by
    /// them.
    fn in_function(
        &mut self,
        name: &str,
        positional: Vec<Word>,
        uncalled: bool,
        body: &[Token],
    ) -> Result<bool, Unread> {
        let outer = (
            std::mem::replace(&mut self.positional, positional),
            std::mem::replace(&mut self.uncalled, uncalled),
            std::mem::replace(&mut self.referenced, false),
        );
        self.calling.push(name.to_owned());
        let read = self.list(body);
        self.calling.pop();
        let referenced = std::mem::replace(&mut self.referenced, outer.2);
        self.positional = outer.0;
        self.uncalled = outer.1;
        // Called again inside, it reads as it read: the same commands
        // where none is named by its arguments, others where one is.
        if self.recursed.remove(name) && referenced {
            read?;
            return Err(Unread(format!("the function {name} calls itself")));
        }
        read.map(|()| referenced)
    }

    /// A call of the function `name` with the words `given`: its body read
    /// with them, or not again where its commands are written out.
    fn called(&mut self, name: &str, given: &[Word]) -> Result<(), Unread> {
        // Called inside itself: what that call reads, the body being
        // read reads, unless its arguments name a command.
        if self.calling.iter().any(|calling| calling == name) {
            self.recursed.insert(name.to_owned());
            return Ok(());
        }
        let Some(function) = self.functions.get(name) else {
            return Ok(());
        };
        if function.called && function.literal {
            return Ok(());
        }
        let body = Rc::clone(&function.body);
        let mut words = vec![
            self.positional
                .first()
                .cloned()
                .unwrap_or_else(Word::unknown),
        ];
        for word in given {
            match self.positional(word) {
                Positional::Not => words.push(word.clone()),
                Positional::Given(given) => words.extend(given),
                // A call by a function read uncalled, with its arguments:
                // read where that function is called.
                Positional::Unknown => return Ok(()),
            }
        }
        if self.calls == CALLS {
            return Err(Unread(format!("more than {CALLS} calls of functions")));
        }
        self.calls += 1;
        let referenced = self.in_function(name, words, false, &body)?;
        if let Some(function) = self.functions.get_mut(name) {
            function.called = true;
            function.literal = !referenced;
        }
        Ok(())
    }

    /// What `word` stands for as positional parameters: `"$@"`, `"$*"`,
    /// `"${@:2}"` and `"$1"`, each where it is the whole word.
    fn positional(&mut self, word: &Word) -> Positional {
        /// The parameters a word stands for: those from an index on, or
        /// the one at it.
        enum Of {
            From(usize),
            One(usize),
        }
        let Some(parameter) = word.parameter.as_deref() else {
            return Positional::Not;
        };
        let of = match parameter {
            "@" | "*" => Of::From(1),
            _ => match parameter
                .strip_prefix("@:")
                .or_else(|| parameter.strip_prefix("*:"))
            {
                Some(from) => match from.parse() {
                    Ok(from) => Of::From(from),
                    Err(_) => return Positional::Not,
                },
                None => match parameter.parse() {
                    Ok(one) => Of::One(one),
                    Err(_) => return Positional::Not,
                },
            },
        };
        self.referenced = true;
        if self.uncalled {
            return Positional::Unknown;
        }
        Positional::Given(match of {
            Of::From(from) => self.positional.get(from..).unwrap_or_default().to_vec(),
            // A parameter no call gave expands to nothing: an empty word
            // where it is quoted.
            Of::One(one) => vec![
                self.positional
                    .get(one)
                    .cloned()
                    .unwrap_or_else(|| Word::literal("")),
            ],
        })
    }

    /// Where a function's arguments are moved -- `shift`, `set` with
    /// operands -- inside one: refused, since the reader reads its
    /// arguments where it is called.
    fn moves_arguments(&self, name: &str, rest: &[Word]) -> Result<(), Unread> {
        let Some(function) = self.calling.last() else {
            return Ok(());
        };
        let moved = match name {
            "shift" => true,
            "set" => {
                let mut words = rest.iter().map(|word| word.text.as_str());
                let mut operands = false;
                while let Some(word) = words.next() {
                    if word == "--" || !word.starts_with(['-', '+']) {
                        operands = true;
                        break;
                    }
                    if word == "-o" || word == "+o" {
                        words.next();
                    }
                }
                operands
            }
            _ => false,
        };
        if moved {
            return Err(Unread(format!(
                "`{name}` moves the arguments of the function {function}"
            )));
        }
        Ok(())
    }

    /// What `read` reads, one level deeper: refused [`NESTING`] deep.
    fn nested(&mut self, read: impl FnOnce(&mut Self) -> Result<(), Unread>) -> Result<(), Unread> {
        if self.nesting == NESTING {
            return Err(too_deep());
        }
        self.nesting += 1;
        let read = read(self);
        self.nesting -= 1;
        read
    }

    /// The command line `sh -c` runs of `words` joined by a space, which
    /// `program` hands it.
    fn joined(&mut self, program: &str, words: &[Word]) -> Result<(), Unread> {
        let mut said = Vec::new();
        for word in words {
            let Some(text) = word.literal_text() else {
                return Err(Unread(format!("{program} runs an expansion as its script")));
            };
            said.push(text);
        }
        self.found.insert(SHELL.to_owned());
        let tokens = Lexer::new(&said.join(" ")).tokens(false)?;
        self.script_of(&tokens, Vec::new())
    }

    /// The script `program` hands `shell`, the first of `after`: a shell's
    /// own `-c` script is given the words after it.
    fn handed(&mut self, program: &str, shell: &str, after: &[Word]) -> Result<(), Unread> {
        self.found.insert(shell.to_owned());
        // A script a function was given: `bash -c "$3"`.
        let given = match self.positional(&after[0]) {
            Positional::Given(given) if given.len() == 1 => given.into_iter().next(),
            Positional::Unknown => return Ok(()),
            Positional::Given(_) | Positional::Not => None,
        };
        let script = given.as_ref().unwrap_or(&after[0]);
        let Some(text) = script.literal_text() else {
            return Err(Unread(format!("{program} -c runs an expansion")));
        };
        let tokens = Lexer::new(text).tokens(false)?;
        // A shell's own words after its script are its `$0` and on, each
        // what the function it is called in was given where it is one of
        // the function's: `bash -c '... "$1"' "$0" "$3"`.
        let mut unknown = false;
        let mut positional = Vec::new();
        if SHELLS.contains(&program) {
            for word in &after[1..] {
                // `$0` is the shell's own name, never a function's argument.
                if word.parameter.as_deref() == Some("0") {
                    positional.push(word.clone());
                    continue;
                }
                match self.positional(word) {
                    Positional::Given(given) => positional.extend(given),
                    Positional::Unknown => {
                        unknown = true;
                        positional.push(word.clone());
                    }
                    Positional::Not => positional.push(word.clone()),
                }
            }
        }
        self.script_with(&tokens, positional, unknown)
    }

    /// A list of commands, to its end.
    fn list(&mut self, tokens: &[Token]) -> Result<(), Unread> {
        self.nested(|reader| reader.listed(tokens))
    }

    /// [`Reader::list`], within its depth.
    fn listed(&mut self, tokens: &[Token]) -> Result<(), Unread> {
        let mut at = 0;
        let mut words: Vec<Word> = Vec::new();
        // Whether the next word begins a command.
        let mut opening = true;
        while at < tokens.len() {
            match &tokens[at] {
                // A function's definition: `name() { ...; }`, its body
                // read where it is called.
                Token::Operator("(")
                    if words.len() == 1
                        && words[0].assigns_nothing()
                        && tokens.get(at + 1) == Some(&Token::Operator(")")) =>
                {
                    let begins = (at + 2..tokens.len())
                        .find(|at| tokens[*at] != Token::Operator("\n"))
                        .unwrap_or(tokens.len());
                    let Some(ends) = body_end(tokens, begins) else {
                        return Err(Unread("a function's body is no group closed".to_owned()));
                    };
                    self.functions.insert(
                        std::mem::take(&mut words[0].text),
                        Function {
                            body: tokens[begins..=ends].into(),
                            called: false,
                            literal: false,
                        },
                    );
                    words.clear();
                    opening = false;
                    at = ends;
                }
                Token::Operator(_) => {
                    self.simple(&std::mem::take(&mut words))?;
                    opening = true;
                }
                Token::Redirection => {
                    if let Some(Token::Word(target)) = tokens.get(at + 1) {
                        self.substituted(target)?;
                        at += 1;
                    }
                }
                Token::Word(word) if words.is_empty() && opening => match word.literal_text() {
                    Some(reserved) if OPENING.contains(&reserved) => {}
                    Some(reserved) if CLOSING.contains(&reserved) => opening = false,
                    Some("for") => {
                        at = self.for_clause(tokens, at)?;
                        continue;
                    }
                    Some("case") => {
                        at = self.case_clause(tokens, at)?;
                        opening = false;
                        continue;
                    }
                    _ => words.push(word.clone()),
                },
                Token::Word(word) if words.is_empty() => self.substituted(word)?,
                Token::Word(word) => words.push(word.clone()),
            }
            at += 1;
        }
        self.simple(&words)
    }

    /// `for name [in word...]`, to the separator before its `do`: the index
    /// of that separator. Bash's arithmetic `for (( ...; ...; ... ))` names
    /// no program: read past its `))`.
    fn for_clause(&mut self, tokens: &[Token], mut at: usize) -> Result<usize, Unread> {
        if tokens.get(at + 1) == Some(&Token::Operator("(")) {
            let mut depth = 0_usize;
            for (index, token) in tokens.iter().enumerate().skip(at + 1) {
                match token {
                    Token::Operator("(") => depth += 1,
                    Token::Operator(")") => {
                        depth = depth.saturating_sub(1);
                        if depth == 0 {
                            return Ok(index + 1);
                        }
                    }
                    _ => {}
                }
            }
            return Err(Unread("an arithmetic for has no `))`".to_owned()));
        }
        at += 2;
        while let Some(Token::Word(word)) = tokens.get(at) {
            self.substituted(word)?;
            at += 1;
        }
        Ok(at)
    }

    /// `case word in pattern) list ;; ... esac`: the index after `esac`.
    fn case_clause(&mut self, tokens: &[Token], mut at: usize) -> Result<usize, Unread> {
        let subject = tokens.get(at + 1).and_then(|token| match token {
            Token::Word(subject) => Some(subject),
            _ => None,
        });
        subject.map_or(Ok(()), |subject| self.substituted(subject))?;
        at += 3;
        loop {
            while tokens.get(at) == Some(&Token::Operator("\n")) {
                at += 1;
            }
            match tokens.get(at) {
                None => return Err(Unread("a case has no esac".to_owned())),
                Some(Token::Word(word)) if word.literal_text() == Some("esac") => {
                    return Ok(at + 1);
                }
                _ => {}
            }
            // The pattern, up to its `)`.
            while let Some(token) = tokens.get(at) {
                at += 1;
                match token {
                    Token::Operator(")") => break,
                    Token::Word(pattern) => self.substituted(pattern)?,
                    _ => {}
                }
            }
            // The item's commands, to its `;;` or the `esac`.
            let begins = at;
            let mut depth = 0_usize;
            while let Some(token) = tokens.get(at) {
                let reserved = match token {
                    Token::Word(word) => word.literal_text(),
                    _ => None,
                };
                match (token, reserved) {
                    (Token::Operator(";;"), _) | (_, Some("esac")) if depth == 0 => break,
                    (_, Some("case")) => depth += 1,
                    (_, Some("esac")) => depth -= 1,
                    _ => {}
                }
                at += 1;
            }
            self.list(&tokens[begins..at])?;
            if tokens.get(at) == Some(&Token::Operator(";;")) {
                at += 1;
            }
        }
    }

    /// The commands substituted in a word.
    fn substituted(&mut self, word: &Word) -> Result<(), Unread> {
        for tokens in &word.substituted {
            self.list(tokens)?;
        }
        Ok(())
    }

    /// A simple command's words: its assignments first, then its name and
    /// its arguments.
    fn simple(&mut self, words: &[Word]) -> Result<(), Unread> {
        for word in words {
            self.substituted(word)?;
        }
        let assigned = words.iter().take_while(|word| word.assigns()).count();
        self.command(&words[assigned..], true)
    }

    /// A command's words, from its name, as a shell carries it out -- where
    /// `by_shell` -- or as a program runs another, by its name alone: the
    /// program it runs, and the command a wrapper among them runs.
    fn command(&mut self, words: &[Word], by_shell: bool) -> Result<(), Unread> {
        self.nested(|reader| reader.carried_out(words, by_shell))
    }

    /// [`Reader::command`], within its depth.
    fn carried_out(&mut self, words: &[Word], by_shell: bool) -> Result<(), Unread> {
        let Some(first) = words.first() else {
            return Ok(());
        };
        let rest = &words[1..];
        let Some(name) = first.literal_text() else {
            // `"$@"`, `"${@:2}"` and `"$1"`: the words a shell's `-c` or a
            // function's call was given.
            let given = match self.positional(first) {
                Positional::Given(given) => given,
                Positional::Unknown => return Ok(()),
                Positional::Not => Vec::new(),
            };
            // A word the script was given that is an expansion itself
            // names a command no reader knows.
            if given
                .first()
                .is_none_or(|name| name.literal_text().is_none())
            {
                return Err(Unread("a command named by an expansion".to_owned()));
            }
            let words: Vec<Word> = given.into_iter().chain(rest.iter().cloned()).collect();
            return self.command(&words, by_shell);
        };
        if name.is_empty() {
            return Err(Unread("a command of no name".to_owned()));
        }
        if by_shell {
            match name {
                "exec" | "command" => {
                    let looked_up = rest
                        .first()
                        .is_some_and(|word| matches!(word.literal_text(), Some("-v" | "-V")));
                    return if looked_up {
                        Ok(())
                    } else {
                        self.command(rest, true)
                    };
                }
                // What `eval` runs, read as the script it is: of an
                // expansion in it, the text around -- a substitution's own
                // commands are read where it is made, and what it gives is
                // read as the words it stands among, data -- but a script
                // that begins with an expansion begins with a command no
                // reader can name.
                "eval" => {
                    if rest.first().is_some_and(|word| word.text.trim().is_empty()) {
                        return Err(Unread("eval runs a command an expansion names".to_owned()));
                    }
                    let said: Vec<&str> = rest.iter().map(|word| word.text.as_str()).collect();
                    let tokens = Lexer::new(&said.join(" ")).tokens(false)?;
                    return self.list(&tokens);
                }
                // A trap's action, a script the shell runs at the signal:
                // read once the script's own words are, with the functions
                // it defined by then ([`Reader::sprung`]).
                "trap" => {
                    let Some(action) = rest.first().filter(|_| rest.len() > 1) else {
                        return Ok(());
                    };
                    return match action.literal_text() {
                        // Reset to the default, or a condition first: no
                        // action (XCU 2.14 trap).
                        Some(text) if text == "-" || text.parse::<u32>().is_ok() => Ok(()),
                        Some(text) => {
                            let tokens = Lexer::new(text).tokens(false)?;
                            self.trapped.push(tokens);
                            Ok(())
                        }
                        None => Err(Unread("trap runs an expansion".to_owned())),
                    };
                }
                "." if rest.len() == 1
                    && rest[0]
                        .literal_text()
                        .is_some_and(|file| ASSIGNMENTS_ONLY.contains(&file)) =>
                {
                    return Ok(());
                }
                "." | "source" => return Err(Unread(format!("`{name}` runs a file's commands"))),
                _ if self.functions.contains_key(name) => return self.called(name, rest),
                _ if BUILT_IN.contains(&name) => return self.moves_arguments(name, rest),
                _ => {}
            }
        }
        self.found.insert(name.to_owned());
        let base = base_name(name);
        let offset = match wrapped(base, rest)? {
            Runs::Nothing => return Ok(()),
            Runs::Command(offset) => offset,
            Runs::Joined(offset) => return self.joined(base, &rest[offset..]),
            Runs::Script(offset, shell) => return self.handed(base, shell, &rest[offset..]),
        };
        // `find`'s command ends at its `;` or `+`.
        let ends = if base == "find" {
            rest[offset..]
                .iter()
                .position(|word| matches!(word.literal_text(), Some(";" | "+")))
                .map_or(rest.len(), |end| offset + end)
        } else {
            rest.len()
        };
        self.command(&rest[offset..ends], false)
    }
}

#[cfg(test)]
mod tests {
    //! The reader, by partition of the shell's grammar (XCU 2.3, 2.9,
    //! 2.10): each construct with the programs it runs as the oracle, read
    //! from the grammar.

    use std::borrow::Cow;
    use std::collections::BTreeSet;

    use super::{Unread, script};
    use crate::expectations::{
        Beside, Breaker, Check, Expectation, Level, Origin, Outcome, Scripted,
    };

    fn programs(text: &str) -> Result<Vec<String>, Unread> {
        let mut found = BTreeSet::new();
        script(text, &mut found)?;
        Ok(found.into_iter().collect())
    }

    fn read(text: &str) -> Vec<String> {
        programs(text).unwrap_or_else(|why| panic!("{text}: {why}"))
    }

    /// Scripts, each with its shell, as [`super::scripts`] gives them.
    fn given<'a>(scripts: &[(&'static str, &'a str)]) -> Vec<(&'static str, Cow<'a, str>)> {
        scripts
            .iter()
            .map(|(shell, script)| (*shell, Cow::Borrowed(*script)))
            .collect()
    }

    /// A claim that runs `words` and is broken by `breaker`. Its argument
    /// vector is made by the one door the claims' fence leaves a script's
    /// command ([`Scripted::claim`]), so that the reader meets the shells and
    /// runners it is to read; which family's it is, the reader never asks.
    fn claim(words: &[&str], breaker: Breaker) -> Expectation {
        let (_, argv) = Scripted::TimeKept.claim("", words.iter().copied());
        Expectation {
            id: "x:y".to_owned(),
            level: Level::One,
            origin: Origin::defaulted("x"),
            check: Check::CommandSucceeds { argv },
            breaker,
        }
    }

    #[test]
    fn every_command_of_a_list_and_a_pipeline_is_read() {
        assert_eq!(
            read(
                "cat /proc/meminfo | grep -q x && sed -n p f || head -n 1 f; tail f & wc -l\nsort"
            ),
            ["cat", "grep", "head", "sed", "sort", "tail", "wc"]
        );
    }

    #[test]
    fn quotes_escapes_and_comments_hide_no_command_and_make_none() {
        assert_eq!(
            read("grep -q 'a | awk' f # awk\nprintf '%s\\n' \"x; awk\" && \\\nsed p"),
            ["grep", "sed"]
        );
        assert_eq!(read("echo $ \"$\" && 'cat' f"), ["cat"]);
    }

    #[test]
    fn a_here_string_s_word_is_read_and_a_shell_s_words_are_its_parameters() {
        // bash's here-string: its word's substitution runs, and it is no
        // here-document.
        assert_eq!(
            read("read -r a b <<< \"$(cat f)\"; grep -c x <<< done"),
            ["cat", "grep"]
        );
        // A shell's words after its script, from the function's arguments:
        // the script a call gives is read where the inner shell runs it.
        assert_eq!(
            read(
                "run() { bash -c 'read -r _ < \"$0\"; exec bash -c \"$1\"' \"$2\" \"$1\"; }; \
                 run 'df -h' /run/x"
            ),
            ["bash", "df"]
        );
        // Uncalled, it runs nothing its arguments would name.
        assert_eq!(
            read("run() { bash -c 'exec bash -c \"$1\"' x \"$1\"; }"),
            ["bash"]
        );
    }

    #[test]
    fn substitutions_are_read_wherever_they_are() {
        assert_eq!(
            read(
                "a=$(cut -d: -f1 f) && test \"$(head -n 1 g)\" = `tail -n 1 g` && \
                 echo $(( $(wc -l < f) * 2 )) ${x:-$(id -u)}"
            ),
            ["cut", "head", "id", "tail", "wc"]
        );
        assert_eq!(
            read("echo \"$(stat -c %a \"$(readlink f)\")\""),
            ["readlink", "stat"]
        );
        assert_eq!(read("echo `sort \\`uniq f\\``"), ["sort", "uniq"]);
    }

    #[test]
    fn redirections_their_targets_and_assignments_are_no_commands() {
        assert_eq!(read("LC_ALL=C sort > out 2>&1 < in"), ["sort"]);
        assert_eq!(read("exec 2>&1; ls >/dev/null"), ["ls"]);
        assert_eq!(read("x=1 y=$(id -u)"), ["id"]);
        // Bash's appending assignment, an expansion in its value; a word
        // whose name is none assigns nothing and is a command.
        assert_eq!(read("x+=\" | $at: $(id -u)\"; uname"), ["id", "uname"]);
        assert_eq!(read("1+=x"), ["1+=x"]);
        // Bash's element of an array, its subscript an expansion.
        assert_eq!(read("seen[$at]=$(id -u); uname"), ["id", "uname"]);
        assert_eq!(read("cat <&- f >>g 2>/dev/null"), ["cat"]);
    }

    #[test]
    fn the_compound_commands_run_their_lists_and_not_their_words() {
        assert_eq!(
            read(
                "if grep -q x f; then sed p f; elif test -e g; then :; else ls; fi; \
                 while read -r line; do cut -c1 f; done < f; until false; do sleep 1; done; \
                 for name in a b $(seq 3); do stat \"$name\"; done; { uname; }; (id)"
            ),
            [
                "cut", "grep", "id", "ls", "sed", "seq", "sleep", "stat", "uname"
            ]
        );
        // Bash's arithmetic loop: its expressions are no commands.
        assert_eq!(
            read("for (( i = 1; i + 1 < ${#n[@]}; i += 2 )); do stat \"$i\"; done"),
            ["stat"]
        );
        assert_eq!(read("! grep -q x f"), ["grep"]);
    }

    #[test]
    fn a_case_runs_its_items_and_not_its_patterns() {
        assert_eq!(
            read(
                "case $(uname) in '#'*|'') continue ;; (Linux) sed p f ;;\n\
                 *) printf x >&2; exit 1 ;; esac; tail f"
            ),
            ["sed", "tail", "uname"]
        );
        assert_eq!(read("case x in\nesac"), Vec::<String>::new());
    }

    #[test]
    fn a_case_inside_a_substitution_ends_its_patterns_and_not_the_substitution() {
        assert_eq!(
            read(
                "units=$(for f in /etc/*; do case \"${f##*/}\" in *@.service) continue ;; \
                 (x|y) sed p ;; esac; basename \"$f\"; done) && wc -l"
            ),
            ["basename", "sed", "wc"]
        );
        // Quotes in a pattern, and a pattern's `)` inside backquotes, whose
        // text is read as a script of its own.
        assert_eq!(
            read("x=$(case \"$1\" in 'a)'|\"b)\") awk 1 ;; esac) && ls"),
            ["awk", "ls"]
        );
        assert_eq!(
            read("x=`case $1 in a) awk 1 ;; (b) cut f ;; esac` && ls"),
            ["awk", "cut", "ls"]
        );
    }

    #[test]
    fn os_release_read_by_the_shell_runs_nothing_and_any_other_file_is_refused() {
        assert_eq!(
            read(". /etc/os-release && printf '%s' \"$ID\" && . /usr/lib/os-release; ls"),
            ["ls"]
        );
        assert_eq!(
            programs(". /etc/profile.d/x.sh"),
            Err(Unread("`.` runs a file's commands".to_owned()))
        );
    }

    #[test]
    fn the_words_a_shell_s_script_is_given_are_the_commands_it_runs_by_them() {
        let expectation = claim(
            &[
                "sh",
                "-c",
                "\"$@\"; status=$?; test $status -ne 0",
                "sh",
                "nc",
                "-z",
                "x",
            ],
            Breaker::OfItsKind,
        );
        assert_eq!(
            super::run_by(&expectation)
                .expect("read")
                .into_iter()
                .collect::<Vec<_>>(),
            ["nc", "sh"]
        );
        let named = claim(
            &["sh", "-c", "exec \"$1\" -x", "sh", "uname"],
            Breaker::OfItsKind,
        );
        assert_eq!(
            super::run_by(&named)
                .expect("read")
                .into_iter()
                .collect::<Vec<_>>(),
            ["sh", "uname"]
        );
        // A parameter nothing gave is no command the reader can name.
        assert_eq!(
            super::run_by(&claim(&["sh", "-c", "\"$@\""], Breaker::OfItsKind)),
            Err(Unread("a command named by an expansion".to_owned()))
        );
    }

    #[test]
    fn bash_s_named_descriptor_is_its_redirection_s() {
        assert_eq!(
            read("while exec {fd}</dev/null; do opened=$((opened + 1)); done; cat f 2>{log}x"),
            ["cat"]
        );
    }

    #[test]
    fn an_option_whose_value_holds_an_expansion_is_an_option() {
        assert_eq!(
            read("exec systemd-run --wait --unit=x-$$.service --property=A=b /usr/bin/id"),
            ["/usr/bin/id", "systemd-run"]
        );
    }

    #[test]
    fn a_function_defined_is_no_program_and_its_body_is_read() {
        assert_eq!(
            read("shown() { systemctl show \"$1\"; } && shown x && test \"$(shown y)\" = z"),
            ["systemctl"]
        );
    }

    /// The attack of the layers' claims, `$3` the script each unit runs,
    /// as a claim of the image's shell writes it.
    const ATTACK: &str = "attack() { for i in $(seq 1 \"$1\"); do systemd-run --quiet \
        --property=\"${PROPERTY:-RuntimeMaxSec=$2}\" sh -c \"$3\"; done; }; ";

    /// Verifies: the coordinator's ruling of 2026-12-25 on claimsdash (a
    /// function's arguments are read where it is called). Technique:
    /// partition: a function that names its command by an argument,
    /// uncalled and called with a program the image lacks. Oracle: the
    /// shell's grammar (XCU 2.9.5) and the image's list ([`super::carried`]).
    #[test]
    fn a_function_s_arguments_are_the_commands_of_each_call_and_of_none_uncalled() {
        let uncalled = claim(&["sh", "-c", ATTACK], Breaker::OfItsKind);
        let read = super::run_by(&uncalled).expect("read");
        assert_eq!(
            read.iter().map(String::as_str).collect::<Vec<_>>(),
            ["seq", "sh", "systemd-run"]
        );
        assert!(read.iter().all(|program| super::carried(program)));
        let called = claim(
            &[
                "sh",
                "-c",
                &format!("{ATTACK}attack 1 5 'stress-ng --vm 1'; attack 2 5 \"ls -l\""),
            ],
            Breaker::OfItsKind,
        );
        let read = super::run_by(&called).expect("read");
        let lacking: Vec<&str> = read
            .iter()
            .map(String::as_str)
            .filter(|program| !super::carried(program))
            .collect();
        assert_eq!(lacking, ["stress-ng"]);
        assert!(read.contains("ls"));
    }

    #[test]
    fn a_function_s_words_from_the_second_on_are_the_command_it_runs() {
        let within = "within() { local end=$((SECONDS + $1)); until \"${@:2}\"; do \
                      [ \"$SECONDS\" -lt \"$end\" ] || return 1; sleep 0.2; done; }; ";
        assert_eq!(
            read(&format!(
                "{within}within 10 eval '! systemctl -q is-active x' || exit 1; \
                 starting() {{ journalctl -u \"$1\"; }}; within 5 starting \"$unit\""
            )),
            ["journalctl", "sleep", "systemctl"]
        );
        // `${1}` and `${*}` are the parameters `$1` and `$*`.
        assert_eq!(
            read("run() { \"${1}\" -x; }; all() { \"${*}\"; }; run uname; all id -u"),
            ["id", "uname"]
        );
        // A call's arguments handed on are the outer call's words.
        assert_eq!(
            read("inner() { \"$@\"; }; outer() { inner nice \"$@\"; }; outer cat f"),
            ["cat", "nice"]
        );
    }

    #[test]
    fn a_function_is_looked_up_where_it_is_called() {
        // `noted` defined after the function that calls it, before the
        // call: the shell's function, no program of that name.
        assert_eq!(
            read("fail() { noted x; exit 1; }; noted() { systemd-cat -t y; }; true || fail"),
            ["systemd-cat"]
        );
        // A function called in a trap's action and in a substitution.
        assert_eq!(
            read("cleanup() { rm -f x; }; trap cleanup EXIT; said() { cat f; }; v=$(said)"),
            ["cat", "rm"]
        );
        // A trap's action runs at the exit, its functions those defined by
        // then -- after the `trap` too --; one that sets itself again is
        // read once.
        assert_eq!(
            read("trap 'trap : TERM; cleanup' EXIT; cleanup() { gone; }; gone() { id; }"),
            ["id"]
        );
        assert_eq!(read("f() { trap f EXIT; ls; }; trap f EXIT"), ["ls"]);
        // A function redefined is the new body where it is called next.
        assert_eq!(read("f() { ls; }; f; f() { id; }; f"), ["id", "ls"]);
        // A body that is a subshell.
        assert_eq!(read("f() ( cd /x && pwd -P; uname ); f"), ["uname"]);
    }

    #[test]
    fn what_a_function_s_call_cannot_be_read_by_is_refused_by_name() {
        for (text, why) in [
            (
                "f() { \"$1\"; f \"$2\"; }; f ls cat",
                "the function f calls itself",
            ),
            (
                "f() { \"$1\"; g \"$1\"; }; g() { f \"$1\"; }; f ls",
                "the function f calls itself",
            ),
            ("f() { \"$@\"; f; }", "the function f calls itself"),
            (
                "f() { shift; \"$@\"; }; f x ls",
                "`shift` moves the arguments of the function f",
            ),
            (
                "f() { set -- ls; \"$@\"; }; f",
                "`set` moves the arguments of the function f",
            ),
            (
                "f() { eval 'set x'; }; f",
                "`set` moves the arguments of the function f",
            ),
            (
                "f() { \"$1\"; }; f \"$x\"",
                "a command named by an expansion",
            ),
            ("f() { \"$1\"; }; f", "a command of no name"),
            ("f() { sh -c \"$1\"; }; f \"$x\"", "sh -c runs an expansion"),
            ("f() { ls; }; $f", "a command named by an expansion"),
            ("f() { ls;", "a function's body is no group closed"),
            ("f() ls", "a function's body is no group closed"),
        ] {
            assert_eq!(programs(text), Err(Unread(why.to_owned())), "{text}");
        }
        // Calls that double at each of twelve levels: more than the
        // reader reads.
        let levels: Vec<String> = (1..=12)
            .map(|level: u32| {
                let below = level - 1;
                format!("f{level}() {{ f{below} \"$1\"; f{below} \"$1\"; }}; ")
            })
            .collect();
        let doubling = format!("f0() {{ \"$1\"; }}; {}f12 ls", levels.concat());
        assert_eq!(
            programs(&doubling),
            Err(Unread(format!(
                "more than {} calls of functions",
                super::CALLS
            )))
        );
        // `set` with options alone moves none.
        assert_eq!(read("f() { set -eu -o pipefail; ls; }; f"), ["ls"]);
        // A function whose commands are written out calls itself: a fork
        // bomb, and one through another, names what it names once.
        assert_eq!(
            read("bomb() { bomb | bomb & }; bomb; while :; do wait; done"),
            Vec::<String>::new()
        );
        assert_eq!(read("f() { g ls; }; g() { \"$1\"; f; }; f"), ["ls"]);
    }

    #[test]
    fn a_wrapper_s_command_is_read_as_a_program_s() {
        assert_eq!(read("timeout -s KILL 5 cat f"), ["cat", "timeout"]);
        assert_eq!(read("env -u X LC_ALL=C sort f"), ["env", "sort"]);
        assert_eq!(read("nice -n 19 nproc"), ["nice", "nproc"]);
        assert_eq!(
            read("setpriv --reuid=65534 --regid=65534 --clear-groups id -u"),
            ["id", "setpriv"]
        );
        assert_eq!(read("runuser -u bob -- zfs send x"), ["runuser", "zfs"]);
        assert_eq!(
            read("systemd-run --quiet --unit=x -p DynamicUser=yes sleep 600"),
            ["sleep", "systemd-run"]
        );
        assert_eq!(
            read("nsenter --target \"$pid\" --mount sh -c '[ -z \"$(find /dev)\" ]'"),
            ["find", "nsenter", "sh"]
        );
        assert_eq!(
            read("find /lib -name '*.ko' -exec /usr/sbin/modinfo -F depends {} + | sort"),
            ["/usr/sbin/modinfo", "find", "sort"]
        );
        // A program a wrapper starts is a program, whatever a shell would
        // have done with its name.
        assert_eq!(read("timeout 5 test -e f"), ["test", "timeout"]);
        assert_eq!(
            read("unshare --net sh -ec 'nft list ruleset'"),
            ["nft", "sh", "unshare"]
        );
        assert_eq!(read("find / -name x"), ["find"]);
        assert_eq!(read("env"), ["env"]);
        // A command line handed to a shell by a program that opens a login
        // or a terminal first: the shell `-s` names, else `sh`.
        assert_eq!(
            read("su -s /bin/sh -c 'grep -q x /proc/self/cgroup' nobody"),
            ["grep", "sh", "su"]
        );
        assert_eq!(
            read("script -qec 'agetty --show-issue' /dev/null"),
            ["agetty", "script", "sh"]
        );
        assert_eq!(read("su -s /bin/bash -c 'id' nobody"), ["bash", "id", "su"]);
        assert_eq!(read("su nobody"), ["su"]);
        // Options after the account, as getopt_long(3) permutes them, and
        // the long spelling of `-c`.
        assert_eq!(read("su nobody -c 'awk 1 f'"), ["awk", "sh", "su"]);
        assert_eq!(
            read("runuser --command 'cmp a b' nobody"),
            ["cmp", "runuser", "sh"]
        );
        // Each wrapper with its own options: `unshare -u` is the host
        // name's namespace and takes no value, `runuser -u` an account.
        assert_eq!(read("unshare -u hostname x"), ["hostname", "unshare"]);
        assert_eq!(read("nsenter -t 1 -u hostname"), ["hostname", "nsenter"]);
        // The programs that start a command after their options or their
        // one operand, and those that run none.
        for (text, found) in [
            ("ls | xargs awk 1", &["awk", "ls", "xargs"][..]),
            ("xargs -n 1 -I {} ip link del {}", &["ip", "xargs"]),
            ("xargs", &["xargs"]),
            ("nohup dig x", &["dig", "nohup"]),
            ("setsid -f ss -t", &["setsid", "ss"]),
            ("stdbuf -o L awk 1", &["awk", "stdbuf"]),
            ("ionice -c 3 cmp a b", &["cmp", "ionice"]),
            ("prlimit --nofile=8 man x", &["man", "prlimit"]),
            (
                "systemd-cat -t x bash -c 'y'",
                &["bash", "systemd-cat", "y"],
            ),
            ("echo x | systemd-cat -t claim", &["systemd-cat"]),
            ("watch -n 1 ip a", &["ip", "sh", "watch"]),
            ("watch -n 1 'awk 1 f; ls'", &["awk", "ls", "sh", "watch"]),
            ("watch -x -n 1 ip a", &["ip", "watch"]),
            ("watch -tx ip a", &["ip", "watch"]),
            ("watch --exec ip a", &["ip", "watch"]),
            ("watch -n 1", &["watch"]),
            // A valued option that ends the line has no value.
            ("watch -n", &["watch"]),
            ("env -u", &["env"]),
            ("nice -n", &["nice"]),
            ("env -a x awk 1", &["awk", "env"]),
            // A valued option's value glued to it is no option.
            ("env -uSSH_AUTH_SOCK awk 1", &["awk", "env"]),
            ("env -C/Srv awk 1", &["awk", "env"]),
            ("watch --ex ip a", &["ip", "watch"]),
            ("watch -n1x ip a", &["ip", "sh", "watch"]),
            ("chrt -f 10 awk 1", &["awk", "chrt"]),
            ("chrt -p 10 1", &["chrt"]),
            ("taskset 0x1 dig x", &["dig", "taskset"]),
            ("taskset -p 0x1 1", &["taskset"]),
            (
                "chroot /x unbound-control y",
                &["chroot", "unbound-control"],
            ),
            ("flock /run/l ss -t", &["flock", "ss"]),
            ("flock -w 5 /run/l -c 'ip a'", &["flock", "ip", "sh"]),
            ("flock 9", &["flock"]),
        ] {
            assert_eq!(read(text), found, "{text}");
        }
    }

    /// Verifies: the review of 2026-12-24 (deep nesting is refused, never
    /// a stack overflow). Technique: partition: far beyond
    /// [`super::NESTING`] by each way of nesting, and as deep as scripts
    /// nest. Oracle: the reader's own bound.
    #[test]
    fn what_nests_deeper_than_the_reader_follows_is_refused() {
        let deep = Err(Unread("what nests deeper than 64 levels".to_owned()));
        let nested = |opens: &str, closes: &str, levels: usize| {
            format!(
                "echo {}$(ls){}",
                opens.repeat(levels),
                closes.repeat(levels)
            )
        };
        assert_eq!(programs(&nested("$(echo ", ")", 70)), deep);
        assert_eq!(programs(&nested("${x:-", "}", 70)), deep);
        assert_eq!(programs(&format!("{}ls", "nice ".repeat(70))), deep);
        assert_eq!(programs(&format!("{}ls", "eval ".repeat(70))), deep);
        // What nests as deep as a script does is read.
        assert_eq!(read(&nested("$(echo ", ")", 8)), ["ls"]);
        assert_eq!(read(&format!("{}ls", "nice ".repeat(8))), ["ls", "nice"]);
        // A backslash that ends a script is itself, as dash reads it; one
        // before a newline inside a word joins its lines.
        assert_eq!(read("ls \\"), ["ls"]);
        assert_eq!(read("l\\\ns -l"), ["ls"]);
        assert_eq!(read("\\"), ["\\"]);
    }

    #[test]
    fn a_program_is_carried_by_its_name_or_its_path_where_the_image_lays_programs() {
        assert!(super::carried("cat"));
        assert!(super::carried("/usr/bin/cat"));
        assert!(super::carried("/usr/lib/systemd/systemd-bless-boot"));
        assert!(!super::carried("/tmp/x/cat"));
        assert!(!super::carried("/mnt/i386"));
        assert!(!super::carried("awk"));
        assert!(!super::carried("/usr/bin/awk"));
    }

    #[test]
    fn the_shell_s_own_utilities_run_their_commands_or_none() {
        assert_eq!(
            read("command -v awk; exec cat f; command sort f"),
            ["cat", "sort"]
        );
        assert_eq!(
            read("eval \"set -- $(systemctl show -P Requires x)\""),
            ["systemctl"]
        );
        assert_eq!(read("eval 'sort f'"), ["sort"]);
        // A line continued, inside quotes and out, and a backslash that
        // ends the script: no word of a program's. A case of no subject
        // the shell refuses (dash -n); the reader runs nothing of it.
        assert_eq!(read("case ; in esac"), Vec::<String>::new());
        assert_eq!(read("ls \\\n -l \"a\\\nb\"; sort \\"), ["ls", "sort"]);
        // What `eval` runs around an expansion is read too.
        assert_eq!(read("eval \"awk '{print}' $f\""), ["awk"]);
        // A trap's action is a script; a reset or a condition first is none.
        assert_eq!(
            read("trap 'zpool destroy x; rm -f y' EXIT"),
            ["rm", "zpool"]
        );
        assert_eq!(read("trap - EXIT; trap 1 2; trap"), Vec::<String>::new());
        assert_eq!(
            read("echo x; printf y; test -e f; [ -e f ]; kill 1; true"),
            Vec::<String>::new()
        );
        // bash's own, which a script bash runs names.
        assert_eq!(
            read("declare -A seen; declare -i n=1"),
            Vec::<String>::new()
        );
    }

    #[test]
    fn what_the_grammar_cannot_follow_is_refused_with_its_reason() {
        for (text, why) in [
            ("$command -x", "a command named by an expansion"),
            ("cat <<EOF\nx\nEOF", "a here-document"),
            ("cat <<-EOF\nx\nEOF", "a here-document"),
            (". /etc/profile", "`.` runs a file's commands"),
            ("sh /tmp/x", "sh runs a script from a file"),
            ("sh", "sh reads its script from its input"),
            ("sh -c", "sh -c has no script"),
            ("sh -c \"$x\"", "sh -c runs an expansion"),
            ("eval \"$x\" y", "eval runs a command an expansion names"),
            ("$(echo ls) -l", "a command named by an expansion"),
            ("trap \"$x\" EXIT", "trap runs an expansion"),
            (
                "su --command='id' nobody",
                "--command= writes its script into the option",
            ),
            ("chroot /x", "chroot runs a shell reading its input"),
            ("chroot --userspec", "chroot runs a shell reading its input"),
            ("env -S 'awk 1'", "env -S splits a string into its command"),
            ("env -iS 'awk 1'", "env -S splits a string into its command"),
            (
                "env --split-string='awk 1'",
                "env -S splits a string into its command",
            ),
            ("watch \"$x\" y", "watch runs an expansion as its script"),
            ("''", "a command of no name"),
            ("exec \"\"", "a command of no name"),
            ("sh -c '\"$0\"' ''", "a command of no name"),
            ("sh -c '$0' $0", "a command named by an expansion"),
            (
                "sh -c '\"$@\"' sh \"$@\"",
                "a command named by an expansion",
            ),
            (
                "env --split='awk 1'",
                "env -S splits a string into its command",
            ),
            ("env --s 'awk 1'", "env -S splits a string into its command"),
            ("echo 'x", "a single quote is not closed"),
            ("echo \"x", "a double quote is not closed"),
            ("echo $(cat f", "a substitution is not closed"),
            ("echo `cat f", "a backquote is not closed"),
            ("echo $((1 + 2)", "an expansion's ) is missing"),
            ("echo ${x", "an expansion's } is missing"),
            ("case x in a) ls", "a case has no esac"),
        ] {
            assert_eq!(programs(text), Err(Unread(why.to_owned())), "{text}");
        }
    }

    #[test]
    fn a_claim_s_argument_vector_its_shell_s_script_and_its_breaker_are_read_as_one() {
        let expectation = claim(
            &["timeout", "30", "sh", "-c", "grep -q x \"$0\"", "f"],
            Breaker::Commands {
                breaks: "mv f g".to_owned(),
                mends: "mv g f".to_owned(),
                outcome: Outcome::Otherwise,
            },
        );
        assert_eq!(
            super::run_by(&expectation)
                .expect("read")
                .into_iter()
                .collect::<Vec<_>>(),
            ["grep", "mv", "sh", "timeout"]
        );
        assert_eq!(
            super::scripts(&expectation),
            given(&[
                ("sh", "grep -q x \"$0\""),
                ("sh", "mv f g"),
                ("sh", "mv g f")
            ])
        );
        // An argument vector is no shell's: its first word is a program.
        let plain = claim(&["test", "-e", "f"], Breaker::OfItsKind);
        assert_eq!(
            super::run_by(&plain)
                .expect("read")
                .into_iter()
                .collect::<Vec<_>>(),
            ["test"]
        );
        assert_eq!(super::scripts(&plain), []);
        let login = claim(
            &["su", "-s", "/bin/bash", "-c", "id", "nobody"],
            Breaker::OfItsKind,
        );
        assert_eq!(super::scripts(&login), given(&[("bash", "id")]));
        // `watch`'s words, joined, are the command line `sh -c` runs.
        let watched = claim(&["watch", "-n", "1", "ls", "-l"], Breaker::OfItsKind);
        assert_eq!(super::scripts(&watched), given(&[("sh", "ls -l")]));
    }

    #[test]
    fn the_scripts_a_kind_holds_are_the_daemon_s_shell_s() {
        let restarted = Check::DhcpRestarted {
            interface: "lan".to_owned(),
            taking_down: "nmcli connection down id lan".to_owned(),
            bringing_up: "nmcli connection up id lan".to_owned(),
            stopping: "systemctl stop x".to_owned(),
            starting: "systemctl start x".to_owned(),
            beside: Beside {
                network: "wan".to_owned(),
                address: "192.0.2.1".to_owned(),
                stopping: "systemctl kill y".to_owned(),
                starting: "systemctl start y".to_owned(),
            },
        };
        let remade = Check::IngressVlanRemade {
            interface: "lan.5".to_owned(),
            remaking: "nmcli connection up x".to_owned(),
        };
        let unbuilt = Check::Unbuilt {
            why: "M0.1".to_owned(),
            claim: Box::new(remade.clone()),
        };
        for (check, programs, scripts) in [
            (
                restarted,
                vec!["nmcli", "sh", "systemctl"],
                vec![
                    ("sh", "nmcli connection down id lan"),
                    ("sh", "nmcli connection up id lan"),
                    ("sh", "systemctl stop x"),
                    ("sh", "systemctl start x"),
                    ("sh", "systemctl kill y"),
                    ("sh", "systemctl start y"),
                ],
            ),
            (
                remade,
                vec!["nmcli", "sh"],
                vec![("sh", "nmcli connection up x")],
            ),
            (
                unbuilt,
                vec!["nmcli", "sh"],
                vec![("sh", "nmcli connection up x")],
            ),
        ] {
            let mut found = BTreeSet::new();
            super::checked(&check, &mut found).expect("read");
            assert_eq!(found.into_iter().collect::<Vec<_>>(), programs);
            assert_eq!(super::checked_scripts(&check), given(&scripts));
        }
    }

    /// The programs [`rendered`] scripts are made of: none a wrapper, none
    /// the shell's own.
    const NAMES: [&str; 8] = ["awk", "cat", "cut", "grep", "ls", "nft", "sort", "wc"];

    /// What joins two commands of a rendered script.
    const SEPARATORS: [&str; 4] = [";", "&&", "||", "|"];

    /// A literal word as one of the four ways XCU 2.2 quotes it: bare, in
    /// single quotes, in double quotes, or its first character escaped.
    fn quoted(word: &str, way: usize) -> String {
        match way % 4 {
            0 => word.to_owned(),
            1 => format!("'{word}'"),
            2 => format!("\"{word}\""),
            _ => format!("\\{word}"),
        }
    }

    /// The script of `commands` -- each a program of [`NAMES`], its
    /// arguments and the separator after it -- each word quoted as
    /// `quoting` says, a comment naming programs after each separator
    /// where `commented`, a line broken after each where `broken`, and the
    /// whole in a group or a subshell by `grouped`.
    fn rendered(
        commands: &[(usize, Vec<String>, usize)],
        quoting: &[usize],
        commented: bool,
        broken: bool,
        grouped: usize,
    ) -> String {
        let mut text = String::new();
        let mut ways = quoting.iter().cycle();
        for (at, (name, arguments, separator)) in commands.iter().enumerate() {
            let words = std::iter::once(NAMES[*name]).chain(arguments.iter().map(String::as_str));
            let words: Vec<String> = words
                .map(|word| quoted(word, *ways.next().unwrap_or(&0)))
                .collect();
            text.push_str(&words.join(" "));
            if at + 1 < commands.len() {
                text.push(' ');
                text.push_str(SEPARATORS[*separator]);
                if commented {
                    text.push_str(" # awk | ls; nft");
                }
                text.push(if commented || broken { '\n' } else { ' ' });
            }
        }
        match grouped % 3 {
            0 => text,
            1 => format!("{{ {text}\n}}"),
            _ => format!("( {text} )"),
        }
    }

    /// A rendered script's commands.
    fn commands() -> impl proptest::strategy::Strategy<Value = Vec<(usize, Vec<String>, usize)>> {
        use proptest::prelude::*;
        prop::collection::vec(
            (
                0..NAMES.len(),
                prop::collection::vec("[a-z0-9./=-]{1,6}", 0..4),
                0..SEPARATORS.len(),
            ),
            1..6,
        )
    }

    #[test]
    fn a_rendered_script_is_read_as_its_programs_however_it_is_written() {
        let commands = [
            (0, vec!["-F:".to_owned()], 3),
            (4, Vec::new(), 1),
            (5, vec!["list".to_owned()], 0),
        ];
        for (quoting, commented, broken, grouped) in [
            (&[0][..], false, false, 0),
            (&[1, 2, 3], true, false, 1),
            (&[3, 1], false, true, 2),
        ] {
            let text = rendered(&commands, quoting, commented, broken, grouped);
            assert_eq!(read(&text), ["awk", "ls", "nft"], "{text}");
        }
        assert_eq!(
            rendered(&commands, &[1, 0, 2, 3], true, true, 1),
            "{ 'awk' -F: | # awk | ls; nft\n\"ls\" && # awk | ls; nft\n\\nft 'list'\n}"
        );
    }

    proptest::proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]

        /// Verifies: the review of 2026-12-24 (a shape no example covers
        /// drops no program). Technique: property, by metamorphic
        /// relations: a script of commands whose programs are known by
        /// construction is read as those programs however its words are
        /// quoted, with comments and line breaks where the grammar allows
        /// them, and inside a group or a subshell. Oracle: XCU 2.2
        /// (quoting), 2.3 (comments) and 2.9.3, 2.10 (a line broken after
        /// `&&`, `||` and `|`; a group and a subshell run their list).
        #[test]
        fn a_script_s_programs_hold_however_it_is_quoted_commented_broken_or_grouped(
            commands in commands(),
            quoting in proptest::collection::vec(0..4_usize, 1..24),
            commented in proptest::prelude::any::<bool>(),
            broken in proptest::prelude::any::<bool>(),
            grouped in 0..3_usize,
        ) {
            let known: BTreeSet<String> = commands
                .iter()
                .map(|(name, _, _)| NAMES[*name].to_owned())
                .collect();
            let text = rendered(&commands, &quoting, commented, broken, grouped);
            let mut found = BTreeSet::new();
            proptest::prop_assert_eq!(script(&text, &mut found), Ok(()), "{}", text);
            proptest::prop_assert_eq!(found, known, "{}", text);
        }

        /// Verifies: the review of 2026-12-24 (the reader answers whatever
        /// it is given). Technique: property, over any text, and over text
        /// of the characters the grammar gives a meaning. Oracle: an answer
        /// -- programs or a refusal -- never a panic.
        #[test]
        fn the_reader_answers_any_text_without_a_panic(
            text in "\\PC{0,300}",
            shell_like in "[a-z $'\"\\\\()|;&<>#{}`=\n-]{0,200}",
        ) {
            let _ = script(&text, &mut BTreeSet::new());
            let _ = script(&shell_like, &mut BTreeSet::new());
        }
    }
}
