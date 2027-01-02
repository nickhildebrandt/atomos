// SPDX-License-Identifier: Apache-2.0

//! The compositor in the protected dialog's trusted base (decision 0297,
//! point 2; roadmap M22.228), held on a desktop machine: its environment
//! the whole of what its manager and its unit tell it, none of the
//! person's; a crash that leaves no core of its memory, which holds every
//! key typed into the dialog; and the evidence of a crash kept all the
//! same, in the journal.

#![expect(
    clippy::print_stdout,
    reason = "a test's own lines, which cargo's test harness holds and shows with the test, are no tool's output (CONTRIBUTING.md §6b)"
)]

use std::collections::BTreeSet;
use std::path::Path;

use atomos_journal::message::compositor::{COMPOSITOR_STARTS_LOCKED, COMPOSITOR_STARTS_UNLOCKED};
use atomos_program_manifest::{COMPOSITOR_OWN, COMPOSITOR_TOLD, HANDED_BACK};
use atomos_test_image::fitting::Laid;
use atomos_testkit::qemu::Machine;
use atomos_testkit::timeout::Timeout;

use super::compositor;
use super::desktop::instances_of;
use super::pooled::as_root;

/// What root reads of the session's compositor's environment: the names
/// of its variables, those the session's unit file says itself
/// (`Environment=`), those of the file of the drawing unit's it reads
/// (`EnvironmentFile=`), and how many of its values name a place below
/// `/home`; each on a line of its own, the names sorted, apart by spaces.
const ITS_ENVIRONMENT: &str = "\
    pid=$(systemctl show -p MainPID --value atomos-desktop@ada.service); \
    unit=$(systemctl show -p FragmentPath --value atomos-desktop@ada.service); \
    echo \"told $(tr '\\0' '\\n' < /proc/$pid/environ | cut -d= -f1 | sort | tr '\\n' ' ')\"; \
    echo \"unit $(sed -n 's/^Environment=\"\\{0,1\\}\\([A-Za-z_][A-Za-z0-9_]*\\)=.*/\\1/p' \"$unit\" \
        | sort | tr '\\n' ' ')\"; \
    echo \"file $(sed -n 's/^\\([A-Za-z_][A-Za-z0-9_]*\\)=.*/\\1/p' /run/atomos-drawing/drawing.env \
        | sort | tr '\\n' ' ')\"; \
    echo \"homes $(tr '\\0' '\\n' < /proc/$pid/environ | grep -c '=/home\\|:/home')\"";

/// The words of `said`'s line that begins with `what`, as a set.
fn names_after<'a>(said: &'a str, what: &str) -> BTreeSet<&'a str> {
    said.lines()
        .find_map(|line| line.strip_prefix(what)?.strip_prefix(' '))
        .unwrap_or_else(|| panic!("no line of {what}: {said}"))
        .split_whitespace()
        .collect()
}

/// The session's compositor is told its environment whole (decision 0297,
/// point 2; REQ-COMPOSITOR-22), read by root from its process: the names
/// of its variables are exactly those its manager tells it
/// ([`COMPOSITOR_TOLD`]) -- the descriptor it stored handed back
/// ([`HANDED_BACK`]) where it was started again after its own end
/// (`handed_back`), and never at its first start -- and those its unit
/// says, by its own lines and the drawing unit's file, each of
/// [`COMPOSITOR_OWN`]; no value names a place of a home. A variable of
/// PAM's, of a drop-in's or of any other teller's beside them turns this
/// red by its name.
pub(crate) fn the_compositor_is_told_its_environment_whole(
    port: u16,
    root: &Path,
    handed_back: bool,
) {
    let said = as_root(port, root, ITS_ENVIRONMENT);
    println!("the compositor's environment, its unit's and its drawing's:\n{said}");
    let told = names_after(&said, "told");
    let unit = names_after(&said, "unit");
    let file = names_after(&said, "file");
    for name in unit.iter().chain(&file) {
        assert!(
            COMPOSITOR_OWN.contains(name),
            "{name} is said by the compositor's unit, and is no variable of COMPOSITOR_OWN:\n{said}"
        );
    }
    let expected: BTreeSet<&str> = COMPOSITOR_TOLD
        .into_iter()
        .filter(|name| handed_back || !HANDED_BACK.contains(name))
        .chain(unit)
        .chain(file)
        .collect();
    assert_eq!(
        told,
        expected,
        "the compositor was told {:?} beyond its own and lacks {:?}:\n{said}",
        told.difference(&expected).collect::<Vec<_>>(),
        expected.difference(&told).collect::<Vec<_>>()
    );
    assert_eq!(
        names_after(&said, "homes").into_iter().collect::<Vec<_>>(),
        ["0"],
        "a value of the compositor's names a place of a home:\n{said}"
    );
}

/// Where the kernel is told to hand a core while a crash's dump is watched:
/// to a helper it starts for each dump of a process that may be dumped,
/// with the process's number in the initial PID namespace (`%P`,
/// core(5)) -- one that writes nothing of the memory, and leaves an empty
/// file named for the process as the mark that a dump began.
const WATCHED: &str = "|/usr/bin/touch /run/atomos-test-dumped-%P";

/// The image's own, the hardening's, which nothing is dumped to
/// (`kernel.core_pattern`).
const THE_IMAGE_S: &str = "|/bin/false";

/// A crash of the session's compositor leaves no core (REQ-SEC-141;
/// decision 0297, point 2), held on the machine: the kernel told to start
/// a helper for every dump -- a pipe's helper is started whatever a
/// process's `RLIMIT_CORE` -- starts one for a shell of root's that sends
/// itself `SIGABRT` (the control); the compositor runs with no core of any
/// size (`LimitCORE=0`), and ended by root's `SIGABRT` it is started again
/// by its unit, systemd saying it was killed by the signal, not dumped, and
/// no helper was started for it: the kernel starts it undumpable
/// (decision 0365), and it makes itself so. Then the image's own pattern
/// is set again.
///
/// `SIGABRT`, whose action is a core as `SIGSEGV`'s is (signal(7)), and
/// which the compositor neither catches nor blocks: a `SIGSEGV` that
/// kill(2) sends is caught once by Rust's standard library, which keeps the
/// signal for its guard against a stack's overflow and lets a fault's own
/// come again, so that the compositor goes on (the block's QEMU run of
/// 2026-12-29 11:40); a fault's own `SIGSEGV` takes the same way to a core.
pub(crate) fn a_crash_of_the_compositor_leaves_no_core(machine: &Machine, port: u16, root: &Path) {
    let starts = [&COMPOSITOR_STARTS_UNLOCKED, &COMPOSITOR_STARTS_LOCKED];
    let started = compositor::read_by_root(port, root, &starts)
        .unwrap_or_else(|| panic!("the compositor's journal could not be read"));
    let unlocked = instances_of(&started, &COMPOSITOR_STARTS_UNLOCKED);
    let said = as_root(
        port,
        root,
        &format!(
            "echo \"pattern $(cat /proc/sys/kernel/core_pattern)\"; \
             sysctl -q -w 'kernel.core_pattern={WATCHED}'; \
             control=$(sh -c 'echo $$; kill -ABRT $$'); \
             echo \"control $? $(ls /run/atomos-test-dumped-$control)\"; \
             pid=$(systemctl show -p MainPID --value atomos-desktop@ada.service); \
             echo \"limit $(grep '^Max core file size' /proc/$pid/limits)\"; \
             kill -ABRT $pid; echo \"killed $pid\""
        ),
    );
    println!("a crash watched:\n{said}");
    let line = |what: &str| {
        said.lines()
            .find_map(|line| line.strip_prefix(what)?.strip_prefix(' '))
            .unwrap_or_else(|| panic!("no line of {what}: {said}"))
            .to_owned()
    };
    assert_eq!(line("pattern"), THE_IMAGE_S, "{said}");
    let control = line("control");
    assert!(
        control.starts_with("134 /run/atomos-test-dumped-"),
        "no helper was started for a shell of root's that SIGABRT ended: {control}\n{said}"
    );
    assert_eq!(
        line("limit").split_whitespace().collect::<Vec<_>>(),
        ["Max", "core", "file", "size", "0", "0", "bytes"],
        "{said}"
    );
    let killed = line("killed");
    let _again = compositor::awaited(
        machine,
        (port, root),
        &starts,
        Timeout::Boot.duration(),
        |entries| instances_of(entries, &COMPOSITOR_STARTS_UNLOCKED) > unlocked,
    );
    let after = as_root(
        port,
        root,
        &format!(
            "echo \"dumped $(ls /run/atomos-test-dumped-* 2>/dev/null | grep -c -- '-{killed}$')\"; \
             journalctl --sync; \
             echo \"ended $(journalctl --no-pager -b -o cat _PID=1 UNIT=atomos-desktop@ada.service \
                 | grep 'Main process exited' | tail -n 1)\"; \
             sysctl -q -w 'kernel.core_pattern={THE_IMAGE_S}'; \
             echo \"pattern $(cat /proc/sys/kernel/core_pattern)\""
        ),
    );
    println!("the compositor killed by SIGABRT and back:\n{after}");
    let line = |what: &str| {
        after
            .lines()
            .find_map(|line| line.strip_prefix(what)?.strip_prefix(' '))
            .unwrap_or_else(|| panic!("no line of {what}: {after}"))
            .to_owned()
    };
    assert_eq!(
        line("dumped"),
        "0",
        "a helper was started for the compositor's dump:\n{after}"
    );
    assert!(
        line("ended").ends_with("Main process exited, code=killed, status=6/ABRT"),
        "systemd did not say the compositor was killed by SIGABRT, undumped:\n{after}"
    );
    assert_eq!(line("pattern"), THE_IMAGE_S, "{after}");
}

/// Where the stand-in that panics is laid ([`a_stand_in_that_panics`]).
const STAND_IN: &str = "/usr/lib/atomos/atomos-test-panics";

/// What the stand-in says as it panics.
const PANICKED: &str = "the test's stand-in panics under the compositor's unit";

/// The stand-in's source file, by the name its panic gives as its place:
/// [`PANICKED`] said at its second line's fifth column.
const SOURCE: &str = "panics.rs";

/// A program that panics at its start, as a Rust program's panic says
/// itself -- the default hook's line, its place and its message, on
/// standard error -- compiled from [`SOURCE`] in `at` by the toolchain
/// that built the test, standing alone (`crt-static`), laid at
/// [`STAND_IN`]. The compositor is no such program on purpose: it panics
/// at no input, and §6 lets no switch of a test's make it panic; it sets no
/// hook of its own and is built to unwind (`release-compositor`), so that
/// a panic of its says itself as this one does.
pub(crate) fn a_stand_in_that_panics(at: &Path) -> Laid {
    std::fs::write(
        at.join(SOURCE),
        format!("fn main() {{\n    panic!(\"{PANICKED}\");\n}}\n"),
    )
    .unwrap_or_else(|error| panic!("{SOURCE}: {}", atomos_error::said(&error)));
    let built = atomos_testkit::run::command("rustc")
        .current_dir(at)
        .args([
            "--edition",
            "2024",
            "-C",
            "target-feature=+crt-static",
            "-o",
            "panics",
            SOURCE,
        ])
        .output()
        .unwrap_or_else(|error| panic!("rustc: {}", atomos_error::said(&error)));
    assert!(
        built.status.success(),
        "the stand-in was not built: {}",
        String::from_utf8_lossy(&built.stderr)
    );
    let program = std::fs::read(at.join("panics"))
        .unwrap_or_else(|error| panic!("the stand-in: {}", atomos_error::said(&error)));
    Laid::file(STAND_IN, 0o755, program).unwrap_or_else(|why| panic!("{STAND_IN}: {why}"))
}

/// A panic under the session's unit keeps its evidence where nothing is
/// dumped (REQ-SEC-141; decision 0297, point 2): the unit's program
/// replaced by [`a_stand_in_that_panics`] -- a drop-in under `/run`, its
/// restarts off -- and the unit restarted, the journal holds, of the run,
/// the panic's line with its place, its message after it, and systemd's
/// word that the program exited with Rust's status of a panic, 101. Last
/// of a machine's steps: the session does not come back.
///
/// The program's lines are read by the name the unit says them under, its
/// program's (`SYSLOG_IDENTIFIER`): journald learns a stream's unit from
/// its process, and one that ends at once has gone by the time its lines
/// are read, so that they carry no `_SYSTEMD_UNIT` (the block's QEMU run of
/// 2026-12-29 12:08). Its panic's line names its thread by its name and
/// its number, as Rust's standard library writes it.
pub(crate) fn a_panic_under_the_compositor_s_unit_is_kept_in_the_journal(port: u16, root: &Path) {
    // The name the unit says the stand-in's lines under: its program's.
    let identifier = STAND_IN.rsplit('/').next().unwrap_or(STAND_IN);
    let said = as_root(
        port,
        root,
        &format!(
            "mkdir -p /run/systemd/system/atomos-desktop@ada.service.d; \
             printf '[Service]\\nExecStart=\\nExecStart={STAND_IN}\\nRestart=no\\n' \
                 > /run/systemd/system/atomos-desktop@ada.service.d/99-atomos-test-panics.conf; \
             systemctl daemon-reload; since=$(date +%s.%6N); \
             systemctl restart atomos-desktop@ada.service; echo \"restart $?\"; \
             journalctl --sync; \
             journalctl --no-pager -b -o cat --since=@$since SYSLOG_IDENTIFIER={identifier} \
                 | sed 's/^/said /'; \
             echo \"ended $(journalctl --no-pager -b -o cat --since=@$since _PID=1 \
                 UNIT=atomos-desktop@ada.service | grep 'Main process exited' | tail -n 1)\"; \
             echo \"limit $(systemctl show -p LimitCORE --value atomos-desktop@ada.service)\""
        ),
    );
    println!("a panic under the compositor's unit:\n{said}");
    let lines: Vec<&str> = said
        .lines()
        .filter_map(|line| line.strip_prefix("said "))
        .collect();
    let place = format!(" panicked at {SOURCE}:2:5:");
    let at = lines
        .iter()
        .position(|line| line.starts_with("thread 'main' ") && line.ends_with(&place))
        .unwrap_or_else(|| panic!("no panic's line {place:?} in the journal:\n{said}"));
    assert_eq!(
        lines.get(at + 1).copied(),
        Some(PANICKED),
        "the panic's message is not after its place:\n{said}"
    );
    assert!(
        said.lines().any(|line| line.starts_with("ended ")
            && line.ends_with("Main process exited, code=exited, status=101/n/a")),
        "systemd did not say the program exited with a panic's status:\n{said}"
    );
    assert!(
        said.lines().any(|line| line == "limit 0"),
        "the unit's core limit is not 0:\n{said}"
    );
}
