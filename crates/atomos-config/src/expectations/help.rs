// SPDX-License-Identifier: Apache-2.0

//! The claims of what help an image gives in its terminal: `--help`, and
//! nothing beside it.
//!
//! An image carries no manual: no `man`, no manual page and no info manual
//! (the owner, D-20261227-2253-5 and D-20261227-1912-7). The help of every
//! program, atomos's and every other, is its `--help`, in English, and the
//! documentation is English and on the web. dpkg leaves each package's
//! manual pages, info manuals and documentation out as it unpacks the
//! package, and keeps the package's licence, its copyright file (Debian
//! Policy 12.5; `atomos_modules::apt`).
//!
//! Derived from no declaration: true of every image (`(always)`). Asked of
//! the running machine, so that a page any way brings -- a package, a
//! module, a recipe -- is seen, not only one dpkg unpacks.

use super::{Argv, Breaker, Check, Expectation, Level, Origin, Outcome, Why};

/// The package of `man`, the reader of manual pages, which no image
/// carries: `atomos validate` refuses it in `packages`.
pub const MAN_DB_PACKAGE: &str = "man-db";

/// Why no image carries `man-db`: no image carries a page for it to read,
/// and its trigger on the manual pages' directory, which dpkg alone runs,
/// would be set off by the build's own work there.
pub const NO_MANUAL_TO_READ: &str = "no image carries a manual page or `man`: the help of \
     every program in the terminal is its --help, in English, and the documentation is on the \
     web (D-20261227-2253-5)";

/// Where a manual of any kind would be, or the program that reads one: the
/// manual pages and info manuals below their directories, and `man` in
/// every directory of the search path an image's programs are in (`/bin`
/// and `/sbin` are links into `/usr`).
const MANUALS: [&str; 6] = [
    "/usr/share/man/*",
    "/usr/share/info/*",
    "/usr/bin/man",
    "/usr/sbin/man",
    "/usr/local/bin/man",
    "/usr/local/sbin/man",
];

/// The page the breaker of [`no_manual`] lays, and the directory it lays
/// it in.
const LAID_PAGE: (&str, &str) = ("/usr/share/man/man1", "atomos-broken.1");

/// The programs every image carries whose `--help` is claimed, each with
/// the first line of its help as its release prints it (systemd 257.13,
/// nftables 1.1.3; nft's after the name it was started by), and what breaks
/// the claim: systemd's own two, which every image's service manager and
/// journal are, and the firewall's, which every image has (§12).
const ANSWERING: [(&str, &str, Answering); 3] = [
    (
        "systemctl",
        "systemctl [OPTIONS...] COMMAND ...",
        Answering::StoodOn,
    ),
    (
        "journalctl",
        "journalctl [OPTIONS...] [MATCHES...]",
        Answering::StoodOn,
    ),
    (
        "nft",
        "[ options ] [ cmds... ]",
        Answering::MovedAside("/usr/sbin/nft"),
    ),
];

/// How a claim of a program's help is broken.
#[derive(Debug, Clone, Copy)]
enum Answering {
    /// Not: every breaker and the daemon's own answers run the program.
    StoodOn,
    /// The program moved aside from this path, and put back.
    MovedAside(&'static str),
}

/// The package whose licence is claimed kept: the firewall's, which every
/// image carries (§12).
const LICENSED: &str = "nftables";

/// What every image claims of its help.
pub(super) fn derive() -> Vec<Expectation> {
    let mut out = vec![no_manual()];
    out.extend(
        ANSWERING
            .iter()
            .map(|&(program, first, breaker)| answered(program, first, breaker)),
    );
    out.push(licence_kept());
    out
}

/// No manual and no reader of one: `find` over `/usr` names nothing of
/// [`MANUALS`] that is not a directory -- dpkg may keep the directories
/// themselves, empty. What it names it prints, and then fails (`-exec
/// false {} +`, run once anything is named), so that the claim's failure
/// says what is there. Broken by one manual page laid, as any way that
/// brought one would lay it; mended by taking it away again.
fn no_manual() -> Expectation {
    let (directory, page) = LAID_PAGE;
    let mut argv = vec!["find".to_owned(), "/usr".to_owned(), "(".to_owned()];
    for (at, path) in MANUALS.iter().enumerate() {
        if at > 0 {
            argv.push("-o".to_owned());
        }
        argv.extend(["-path".to_owned(), (*path).to_owned()]);
    }
    argv.extend(
        [
            ")", "!", "-type", "d", "-print", "-exec", "false", "{}", "+",
        ]
        .map(str::to_owned),
    );
    Expectation {
        breaker: Breaker::Commands {
            breaks: format!(
                "mkdir -p {directory} && printf '.TH ATOMOS-BROKEN 1\\n' > {directory}/{page}"
            ),
            mends: format!("rm {directory}/{page} && rmdir {directory}"),
            outcome: Outcome::Otherwise,
        },
        id: "help:no_manual".to_owned(),
        level: Level::Three,
        origin: Origin::defaulted("(always)"),
        check: Check::CommandSucceeds {
            argv: Argv::new(argv),
        },
    }
}

/// That `program --help` prints its help: its first line, `first`, on
/// what it writes to its output, as its release prints it.
fn answered(program: &str, first: &str, breaker: Answering) -> Expectation {
    Expectation {
        breaker: match breaker {
            Answering::StoodOn => Breaker::Unbreakable(
                Why::StoodOn,
                "every breaker and the daemon's own answers run systemctl or journalctl",
            ),
            Answering::MovedAside(path) => Breaker::Commands {
                breaks: format!("mv {path} /run/atomos-broken-{program}"),
                mends: format!("mv /run/atomos-broken-{program} {path}"),
                outcome: Outcome::Otherwise,
            },
        },
        id: format!("help:answered/{program}"),
        level: Level::Three,
        origin: Origin::defaulted("(always)"),
        check: Check::CommandOutputContains {
            argv: Argv::new([program, "--help"]),
            needle: first.to_owned(),
        },
    }
}

/// That a package's licence is kept beside its programs: the firewall's
/// copyright file, a file that holds something, asked of the running
/// machine by `test`, as a package's file is (an image built in process
/// holds no package's). Broken by moving it aside, mended by putting it
/// back.
fn licence_kept() -> Expectation {
    let path = format!("/usr/share/doc/{LICENSED}/copyright");
    Expectation {
        breaker: Breaker::Commands {
            breaks: format!("mv {path} /run/atomos-broken-copyright"),
            mends: format!("mv /run/atomos-broken-copyright {path}"),
            outcome: Outcome::Otherwise,
        },
        id: format!("help:licence_kept/{LICENSED}"),
        level: Level::Three,
        origin: Origin::defaulted("(always)"),
        check: Check::CommandSucceeds {
            argv: Argv::new(["test".to_owned(), "-s".to_owned(), path]),
        },
    }
}
