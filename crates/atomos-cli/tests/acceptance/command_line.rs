// SPDX-License-Identifier: Apache-2.0

//! A command-line session's language (decision 0413 point 6;
//! D-20261227-1936-3, D-20261229-2100-4; roadmap M3.402): what a session is
//! asked and what an English one answers, shared by the SSH logins and
//! `run0`'s sessions of a German machine and the shell the Console starts
//! in a German desktop session; and that shell's own step.

use std::path::Path;

use atomos_testkit::qemu::Machine;

use super::desktop::{as_ada, as_ada_until, every_app_stopped};
use super::desktop_apps::activations;

/// What a session is asked, a line of answer each: the variables of its
/// environment that choose a locale, sorted by their bytes, between
/// brackets; a foreign program's error, coreutils' sentence with the C
/// library's after it, twice -- `mkdir`'s the line clarity round 39 saw in
/// two languages --; a number with a decimal point, as bash's own `printf`
/// reads it, and its status, which a decimal comma's refusal makes 1; and
/// the first day of the epoch, its day's and its month's names.
pub(crate) const ASKED: &str = "printf '[%s]\\n' \"$(env | grep -E '^(LANG|LANGUAGE|LC_[A-Z]+)=' \
                                | LC_ALL=C sort | paste -sd ' ')\"; ls /nonexistent 2>&1; \
                                mkdir /proc/x 2>&1; { printf '%.1f' 3.5; echo \" $?\"; } \
                                2>/dev/null; date -u -d @0 '+%A %B'";

/// The machine's language in the scenarios: Germany's German, a region of
/// decision 0413's table and what a German office's gateway says
/// (`examples/office/gw01.atomos.yaml`).
pub(crate) const GERMAN: &str = "de_DE.UTF-8";

/// What an English session answers [`ASKED`], line for line: `LANG` the
/// command line's locale alone, and coreutils' quotes those of a UTF-8
/// locale with no catalogue.
pub(crate) fn english() -> String {
    format!(
        "[LANG={}]\n\
         ls: cannot access '/nonexistent': No such file or directory\n\
         mkdir: cannot create directory \u{2018}/proc/x\u{2019}: No such file or directory\n\
         3.5 0\n\
         Thursday January\n",
        atomos_gettext::locale::COMMAND_LINE
    )
}

/// `script` as one word of a shell's line, in single quotes.
pub(crate) fn as_one_word(script: &str) -> String {
    format!("'{}'", script.replace('\'', "'\\''"))
}

/// The shell the Console starts in a German desktop session speaks English
/// (decision 0413 point 6): with a person's own language and formats in
/// her service manager's environment beside the machine's -- `LANGUAGE`,
/// `LC_MESSAGES` and `LC_TIME` German, as a session hands a person's values
/// to it --, the Console opened by its own name starts her shell, whose
/// environment holds `LANG=C.UTF-8` and nothing else that chooses a locale,
/// and [`ASKED`] run in exactly that environment answers in English. The
/// counter-claim, the desktop's: a unit of her service manager's, as every
/// app runs in, holds the German values and answers in German. The
/// manager's environment, the Console and its shells are put back after.
pub(crate) fn the_console_s_shell_speaks_english(machine: &Machine, port: u16, key: &Path) {
    const CONSOLE: &str = "de.ts13.atomos.Console";
    let console = format!("app-{CONSOLE}.service");
    let persons = format!("LANGUAGE=de LC_MESSAGES={GERMAN} LC_TIME={GERMAN}");
    every_app_stopped(machine, port, key);
    as_ada(
        port,
        key,
        &format!("systemctl --user set-environment {persons}"),
        "her own language could not be set in her service manager",
    );
    as_ada(
        port,
        key,
        &activations(&[CONSOLE]),
        "the Console could not be opened",
    );
    let shells = as_ada_until(
        port,
        key,
        &format!(
            "for shell in $(systemctl --user list-units --plain --no-legend --state=active \
             '{}*' | cut -d' ' -f1); do systemctl --user show -P MainPID $shell; done",
            atomos_peer::unit::TERMINAL_PREFIX
        ),
        "the Console started no shell",
        |listed| {
            listed
                .lines()
                .any(|line| line.trim().parse::<u32>().is_ok_and(|pid| pid > 0))
        },
    );
    let shell = shells
        .lines()
        .map(str::trim)
        .find(|line| line.parse::<u32>().is_ok_and(|pid| pid > 0))
        .unwrap_or_default();
    // Asked in exactly the shell's environment, as a program it starts.
    let said = as_ada(
        port,
        key,
        &format!(
            "xargs -0 -a /proc/{shell}/environ sh -c 'exec env -i \"$@\" bash -c \"$0\"' {}",
            as_one_word(ASKED)
        ),
        "the Console's shell's environment could not be asked",
    );
    assert_eq!(
        said,
        english(),
        "the Console's shell did not answer in English"
    );
    // The desktop's: an app's unit holds her language and answers in it.
    let desktop = as_ada(
        port,
        key,
        &format!(
            "systemd-run --user --quiet --pipe --wait bash -c {}",
            as_one_word(ASKED)
        ),
        "a unit of her service manager's could not be asked",
    );
    let english = english();
    let wanted: Vec<&str> = english.lines().collect();
    let lines: Vec<&str> = desktop.lines().collect();
    assert_eq!(
        lines.first().copied(),
        Some(format!("[LANG={GERMAN} {persons}]").as_str()),
        "her service manager's unit does not hold her language:\n{desktop}"
    );
    for line in 1..wanted.len() {
        assert_ne!(
            lines.get(line),
            wanted.get(line),
            "her service manager's unit answered in English:\n{desktop}"
        );
    }
    as_ada(
        port,
        key,
        &format!(
            "systemctl --user unset-environment LANGUAGE LC_MESSAGES LC_TIME && \
             systemctl --user stop {console} '{}*'",
            atomos_peer::unit::TERMINAL_PREFIX
        ),
        "her service manager's environment, the Console and its shells could not be put back",
    );
}
