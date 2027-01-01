// SPDX-License-Identifier: Apache-2.0

//! How a machine's systemd ordered the keyring (decision 0327 as amended
//! 2026-12-28): a unit the test image lays over the root
//! ([`order_asked_laid`]) says in the machine's journal, once it is up, what
//! systemd's verifier finds of the keyring's unit -- its unit and every
//! unit it names loaded, and its start's job made, which an ordering cycle
//! fails --, what `systemd-analyze critical-chain` answers of it -- a test
//! image's boot never finishes, which it refuses ([`super::boot_phases`])
//! --, the units
//! ordered after the keyring, the units `local-fs.target` is ordered after
//! and those it wants, and every unit's stamps. Read here ([`ordered`]), from
//! the journal the machine hands out as it writes it, by the unit's name --
//! never from the console, where the kernel writes into a line a unit is
//! saying (QA's row 61cbfd0326, 2026-12-31):
//! none of the units `local-fs.target` waits for waits for the keyring --
//! which, the keyring ordered after systemd's tmpfiles and so after
//! `local-fs.target`, would be a cycle --, a unit it only wants that waits
//! for the keyring is said, and the keyring's chain is worked out from the
//! stamps as the session's is ([`super::boot_phases::chain_from`]).

#![expect(
    clippy::print_stdout,
    reason = "a test's own lines, which cargo's test harness holds and shows with the test, are no tool's output (CONTRIBUTING.md §6b)"
)]

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::path::Path;
use std::sync::LazyLock;
use std::time::Duration;

use atomos_test_image::fitting::Laid;
use atomos_testkit::evidence::said_in_this_boot;
use atomos_testkit::timeout::Timeout;

use super::boot_phases::{Unit, blocks, chain_from, units_of};
use super::booted::tail;

/// The keyring's unit, by its path: the verifier reads a name
/// as a file of the working directory.
const KEYRING: &str = "/etc/systemd/system/atomos-keyring.service";

/// The unit that says it, as systemd knows it.
const KEYRING_UNIT: &str = "atomos-keyring.service";

/// The unit the test image's tmpfiles run is, which the keyring is ordered
/// after since decision 0327's amendment of 2026-12-28.
const TMPFILES: &str = "systemd-tmpfiles-setup.service";

/// The name each of the laid unit's lines is said under, its journal's
/// `SYSLOG_IDENTIFIER`.
const SAYS: &str = "keyring-order";

/// What the laid unit says before each of its answers, then the answer's
/// name.
const PART: &str = "== ";

/// The laid unit's last line, once it said everything.
const SAID: &str = "== said";

/// Where the unit laid over the root is.
const UNIT: &str = "/etc/systemd/system/atomos-test-keyring-order.service";

/// The unit laid over the root, at [`UNIT`]: each line it says under
/// [`SAYS`], on the console as in the journal, each answer after its name
/// -- systemd's tools told to log to their standard error
/// (`SYSTEMD_LOG_TARGET`), which otherwise log to the journal itself, never
/// to the console. Its units verified by the command line the testkit makes
/// for the machine itself ([`atomos_testkit::systemd::verify_on_the_machine`]),
/// held to succeed -- a unit that fails ends there, and [`SAID`] is never
/// said; `critical-chain`'s refusal is let be. In the test's slice, and
/// saying why it runs among the machine's processes, as the image's claims
/// pass over a unit of the test's (`hardening:exposure/every_unit_held`,
/// `hardening:root_in_its_own_pids`).
fn unit_text() -> String {
    let verifying: Vec<String> = atomos_testkit::systemd::verify_on_the_machine(&[KEYRING])
        .iter()
        .map(|word| word.to_string_lossy().into_owned())
        .collect();
    format!(
        "[Unit]\n\
         Description=Say how systemd ordered the keyring, for a test\n\
         After=atomos-keyring.service\n\
         \n\
         [Service]\n\
         Type=oneshot\n\
         Slice=atomos-test.slice\n\
         X-AtomosMachinePIDs=it asks systemd how it ordered the keyring, for a test\n\
         SyslogIdentifier=keyring-order\n\
         StandardOutput=journal+console\n\
         StandardError=journal+console\n\
         Environment=SYSTEMD_LOG_TARGET=console LC_ALL=C\n\
         ExecStart=/usr/bin/echo == verify\n\
         ExecStart={}\n\
         ExecStart=/usr/bin/echo == critical-chain\n\
         ExecStart=-/usr/bin/systemd-analyze critical-chain atomos-keyring.service\n\
         ExecStart=/usr/bin/echo == waits for the keyring\n\
         ExecStart=/usr/bin/systemctl list-dependencies --before --all --plain --no-pager \
         atomos-keyring.service\n\
         ExecStart=/usr/bin/echo == local-fs.target waits for\n\
         ExecStart=/usr/bin/systemctl list-dependencies --after --all --plain --no-pager \
         local-fs.target\n\
         ExecStart=/usr/bin/echo == local-fs.target wants\n\
         ExecStart=/usr/bin/systemctl list-dependencies --all --plain --no-pager local-fs.target\n\
         ExecStart=/usr/bin/echo == stamps\n\
         ExecStart=/usr/bin/systemctl show --property=Id --property=After \
         --property=InactiveExitTimestampMonotonic --property=ActiveEnterTimestampMonotonic \
         --property=InactiveEnterTimestampMonotonic *\n\
         ExecStart=/usr/bin/echo == said\n",
        verifying.join(" ")
    )
}

/// [`unit_text`], made once for the test's whole run, as `Fitted::laid_over`
/// takes what it lays for as long as the run lasts.
static UNIT_TEXT: LazyLock<String> = LazyLock::new(unit_text);

/// The drop-in that has `multi-user.target` want the unit at [`UNIT`].
const WANTED: (&str, &str) = (
    "/etc/systemd/system/multi-user.target.d/96-atomos-test-keyring-order.conf",
    "[Unit]\nWants=atomos-test-keyring-order.service\n",
);

/// What a test lays over the root of a machine whose keyring's order it
/// asks: the unit at [`UNIT`] and [`WANTED`], as `Fitted::laid_over` takes
/// them.
pub(crate) fn order_asked_over() -> [(&'static str, &'static str); 2] {
    [(UNIT, UNIT_TEXT.as_str()), WANTED]
}

/// [`order_asked_over`], as `building::laying` takes it.
pub(crate) fn order_asked_laid() -> Vec<Laid> {
    order_asked_over()
        .iter()
        .map(|(path, text)| {
            Laid::file(path, 0o644, text.as_bytes().to_vec())
                .unwrap_or_else(|why| panic!("{path}: {why}"))
        })
        .collect()
}

/// What the laid unit said in the start the machine whose workspace is `at`
/// runs now, each line with the process that said it, as its journal holds
/// it ([`atomos_testkit::evidence::said_in_this_boot`]).
fn said_now(at: &Path) -> Vec<(u32, String)> {
    let export = std::fs::read(at.join(atomos_testkit::qemu::JOURNAL)).unwrap_or_default();
    said_in_this_boot(&export, SAYS)
}

/// The lines in `said` ([`said_now`]), each part by its name. Each of the
/// unit's commands is a process of its own, and journald reads each one's
/// stream apart -- a part's last lines may come after the next part's name
/// -- so a line is the part's whose name was said by the latest process
/// started before its own: by the process numbers each line is said with.
fn said_parts(said: &[(u32, String)]) -> Vec<(String, Vec<String>)> {
    let mut names: Vec<(u32, String)> = Vec::new();
    let mut lines: Vec<(u32, String)> = Vec::new();
    for (pid, text) in said {
        match text.strip_prefix(PART) {
            Some(name) => names.push((*pid, name.to_owned())),
            None => lines.push((*pid, text.clone())),
        }
    }
    let mut parts: Vec<(String, Vec<String>)> = names
        .iter()
        .map(|(_, name)| (name.clone(), Vec::new()))
        .collect();
    for (pid, text) in lines {
        let of = names.iter().rposition(|(named_by, _)| *named_by < pid);
        if let Some((_, part)) = of.and_then(|index| parts.get_mut(index)) {
            part.push(text);
        }
    }
    parts
}

/// The lines in `said` ([`said_now`]) as the journal says them on a console:
/// each with the unit's name and the process that said it.
fn said_text(said: &[(u32, String)]) -> String {
    let mut text = String::new();
    for (pid, line) in said {
        let _ = writeln!(text, "{SAYS}[{pid}]: {line}");
    }
    text
}

/// How long [`TMPFILES`] held the keyring, which started at `starting`,
/// beyond the latest of its other orders to be ready by then, by the stamps
/// of `units`; none where the keyring is not ordered after it.
fn held_by_tmpfiles(
    keyring: &Unit,
    units: &BTreeMap<String, Unit>,
    starting: Duration,
) -> Option<Duration> {
    keyring
        .after
        .iter()
        .any(|after| after == TMPFILES)
        .then(|| {
            let others = keyring
                .after
                .iter()
                .filter(|after| *after != TMPFILES)
                .filter_map(|after| units.get(after)?.active)
                .filter(|active| *active <= starting)
                .max()
                .unwrap_or_default();
            starting.saturating_sub(others)
        })
}

/// The keyring's order as the machine whose workspace is `at` said it in its
/// journal ([`said_now`]): waits, within [`Timeout::Boot`] -- looked at each
/// time the journal grows --, until the laid unit said everything, says on
/// the test's output each of its answers, and holds that none of the units
/// `local-fs.target` waits for waits for the keyring, and that `verify`
/// found nothing. `form` names the machine in what is said.
///
/// # Panics
///
/// Where the laid unit did not say everything, `verify` found anything, a
/// unit `local-fs.target` waits for is ordered after the keyring, or the
/// keyring's stamps are not there.
pub(crate) fn ordered(at: &Path, form: &str) {
    let mut said_lines = Vec::new();
    let whole = atomos_testkit::watched::until(at, Timeout::Boot.duration(), || {
        said_lines = said_now(at);
        said_lines.iter().any(|(_, text)| text == SAID)
    });
    let said = said_text(&said_lines);
    assert!(
        whole,
        "{form}: the laid unit did not say everything in the machine's journal:\n{}",
        tail(&said)
    );
    let parts = said_parts(&said_lines);
    let part = |name: &str| -> &[String] {
        let Some((_, lines)) = parts.iter().find(|(named, _)| named == name) else {
            panic!("{form}: the part {name:?} was not said:\n{}", tail(&said))
        };
        lines
    };
    let verified = part("verify");
    let chain_said = part("critical-chain");
    // Each list says the unit it is of first.
    let waiting: BTreeSet<&str> = part("waits for the keyring")
        .iter()
        .map(|line| line.trim())
        .filter(|line| !line.is_empty() && *line != KEYRING_UNIT)
        .collect();
    let listed = |name: &str| -> BTreeSet<&str> {
        part(name)
            .iter()
            .map(|line| line.trim())
            .filter(|line| !line.is_empty())
            .collect()
    };
    let local = listed("local-fs.target waits for");
    let wanted = listed("local-fs.target wants");
    let units = units_of(&blocks(part("stamps")));
    let chain = chain_from(&units, KEYRING_UNIT);
    let keyring = units
        .get(KEYRING_UNIT)
        .unwrap_or_else(|| panic!("{form}: no stamps of {KEYRING_UNIT}:\n{}", tail(&said)));
    let (Some(starting), Some(ready)) = (keyring.starting, keyring.active) else {
        panic!("{form}: {KEYRING_UNIT} has no start or no readiness stamped: {keyring:?}");
    };
    let held_by_tmpfiles = held_by_tmpfiles(keyring, &units, starting);
    let seconds = |span: Duration| format!("{:.3} s", span.as_secs_f64());
    let mut links = String::new();
    for link in &chain {
        let took = link
            .took
            .map_or_else(String::new, |took| format!(" +{}", seconds(took)));
        let _ = writeln!(links, "    {} @{}{took}", link.unit, seconds(link.at));
    }
    let local_waiting: Vec<&&str> = local.intersection(&waiting).collect();
    let wanted_waiting: Vec<&&str> = wanted.intersection(&waiting).collect();
    println!(
        "{form}: {KEYRING_UNIT} started at {}, ready at {}{}\n  {KEYRING} and the units it \
         reaches, verified: {}\n  systemd-analyze critical-chain {KEYRING_UNIT}: {}\n  its \
         chain, by the stamps:\n{links}  units local-fs.target waits for: {}, wants: {}; units \
         ordered after the keyring: {}; of them, local-fs.target waits for {local_waiting:?}, \
         wants {wanted_waiting:?}",
        seconds(starting),
        seconds(ready),
        held_by_tmpfiles.map_or_else(String::new, |held| format!(
            ", held {} by {TMPFILES} beyond its other orders",
            seconds(held)
        )),
        if verified.is_empty() {
            "nothing found".to_owned()
        } else {
            verified.join(" | ")
        },
        chain_said.join(" | "),
        local.len(),
        wanted.len(),
        waiting.len(),
    );
    assert!(
        verified.is_empty(),
        "{form}: the verifier found something of {KEYRING}:\n{}",
        verified.join("\n")
    );
    assert!(
        local.contains("local-fs.target")
            && wanted.contains("local-fs.target")
            && !waiting.is_empty(),
        "{form}: the units of local-fs.target, or those after the keyring, were not said:\n{}",
        tail(&said)
    );
    assert!(
        local_waiting.is_empty(),
        "{form}: local-fs.target waits for units that wait for the keyring, which waits for \
         {TMPFILES}: {local_waiting:?}"
    );
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::time::Duration;

    use super::{TMPFILES, Unit, held_by_tmpfiles, said_parts, said_text};

    /// Verifies: M0.783 (the keyring's order read from the machine's
    /// journal). Technique: partition -- a part's line said after the next
    /// part's name by a process started before that name's, a part's line
    /// by a later process, a line said before any part was named. Oracle:
    /// journald's record of a unit whose commands are each a process of
    /// their own, whose streams it reads apart (systemd.exec(5),
    /// `StandardOutput=journal`).
    #[test]
    fn each_line_is_the_part_named_by_the_latest_process_started_before_its_own() {
        let said = |pid: u32, text: &str| (pid, text.to_owned());
        let lines = [
            said(10, "said before any part"),
            said(11, "== verify"),
            said(13, "== stamps"),
            said(12, "verify's last line, read after the next part's name"),
            said(14, "a stamp"),
            said(12, "verify's other line"),
        ];
        let part = |name: &str, lines: &[&str]| {
            (
                name.to_owned(),
                lines
                    .iter()
                    .map(|line| (*line).to_owned())
                    .collect::<Vec<_>>(),
            )
        };
        assert_eq!(
            said_parts(&lines),
            [
                part(
                    "verify",
                    &[
                        "verify's last line, read after the next part's name",
                        "verify's other line"
                    ]
                ),
                part("stamps", &["a stamp"]),
            ]
        );
        assert_eq!(said_parts(&[]), Vec::<(String, Vec<String>)>::new());
    }

    /// Verifies: M0.783. Technique: example. Oracle: journalctl's short
    /// output, `<identifier>[<pid>]: <message>`.
    #[test]
    fn the_lines_are_said_as_a_console_says_them() {
        assert_eq!(
            said_text(&[(7, "== said".to_owned()), (8, "a line".to_owned())]),
            "keyring-order[7]: == said\nkeyring-order[8]: a line\n"
        );
        assert_eq!(said_text(&[]), "");
    }

    /// Verifies: M0.783 (how long systemd-tmpfiles-setup held the keyring
    /// beyond its other orders). Technique: partition -- not ordered after
    /// it, ordered after it beside an order ready before its start, one
    /// ready only after its start, one not stamped, one not known. Oracle:
    /// systemd.unit(5), `After=`: a unit starts once every unit it is
    /// ordered after is ready.
    #[test]
    fn the_keyring_is_held_by_tmpfiles_beyond_its_other_orders_ready_before_it_starts() {
        let seconds = |count: u64| Duration::from_secs(count);
        let after = |units: &[&str]| Unit {
            after: units.iter().map(|unit| (*unit).to_owned()).collect(),
            ..Unit::default()
        };
        let ready_at = |count| Unit {
            active: Some(seconds(count)),
            ..Unit::default()
        };
        let units: BTreeMap<String, Unit> = [
            ("early.service".to_owned(), ready_at(2)),
            ("late.service".to_owned(), ready_at(7)),
            ("unstamped.service".to_owned(), Unit::default()),
        ]
        .into();
        let starting = seconds(5);
        assert_eq!(
            held_by_tmpfiles(&after(&["early.service"]), &units, starting),
            None
        );
        assert_eq!(
            held_by_tmpfiles(
                &after(&[
                    TMPFILES,
                    "early.service",
                    "late.service",
                    "unstamped.service"
                ]),
                &units,
                starting
            ),
            Some(seconds(3))
        );
        assert_eq!(
            held_by_tmpfiles(
                &after(&[TMPFILES, "late.service", "unknown.service"]),
                &units,
                starting
            ),
            Some(starting)
        );
    }
}
