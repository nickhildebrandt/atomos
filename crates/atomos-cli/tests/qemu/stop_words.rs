// SPDX-License-Identifier: Apache-2.0

//! A service's last words keep their unit (decision 0256 §1, amended by
//! the block stopwords; roadmap M0.206): every line a service of atomos
//! says as its service manager stops it is found under its unit --
//! `journalctl -u`'s `_SYSTEMD_UNIT`, `journalctl --user-unit`'s
//! `_SYSTEMD_USER_UNIT` for a person's service -- though the service ends
//! before journald reads it; on a desktop machine and on a router.
//!
//! Requirement: journald attributes a datagram by its sender's `/proc`,
//! read as it takes the datagram; a sender that has ended leaves it under
//! no unit, one stop word in ten on a loaded machine (M0.206: 19 of 200).
//! The process's journal says an entry without fields of its own by its
//! stream from when the process tells it stops -- an entry of the
//! catalogue by its message's name before its text -- and a stream's unit
//! is named as it is opened.
//! Technique: fault injection of the race -- journald held (`SIGSTOP`)
//! while the manager stops each running service of atomos's, and let go
//! once the service has ended: what a loaded machine does by chance, every
//! time -- over 200 stops, the services taken in turn, each started again
//! after. Oracle: journald's own fields, the unit beside `_PID`, as
//! `journalctl -o json` gives them. The breaker is the old way: a process
//! that says its last line by journald's socket under the same held
//! journald, `systemd-notify --no-block` told journald's socket as its
//! notification socket -- its line is found under no unit, and the judge
//! that reads the services' lines counts it lost.

use std::collections::BTreeMap;
use std::path::Path;

use atomos_provider_simulator::Proof;
use atomos_qemu::machine::{self, Card};
use atomos_testkit::qemu::{self, Machine, Machines, booted_from, described, plain, workspace};
use atomos_testkit::timeout::Timeout;

use crate::acceptance::building::{
    after_sealing, enrolled_firmware, its_raw_disk, on_what_it_needs, setup_credential,
    started_from,
};
use crate::acceptance::desktop::{DesktopMachine, a_desktop_machine};
use crate::acceptance::kept::{machine_vault, with_ssh_forwarded_to};
use crate::acceptance::pooled::as_root;
use crate::acceptance::vaulted::{
    ROOT_READS_THE_JOURNAL, its_provider, on_its_office, vaulted, vaulted_built, vaulted_card,
    vaulted_office_on, with_root_over_ssh,
};
use crate::acceptance::vm::root_logs_in;
use crate::common::administrator::acknowledging;

/// How many stops the services share, at the least.
const STOPS: usize = 200;

/// The breaker's unit and the identifier its line is said under.
const BREAKER: &str = "atomos-stopwords-breaker";

/// The unit a service's program runs in for a start that fails.
const FAILING_START: &str = "atomos-stopwords-start.service";

/// What `script` says when root runs it, failing where it fails ([`as_root`]);
/// printed under `what`, so that a run is read back, not only judged.
#[expect(
    clippy::print_stdout,
    reason = "a test's own lines, which cargo's test harness holds and shows with the test, are no tool's output (CONTRIBUTING.md §6b)"
)]
fn shown_as_root(port: u16, root: &Path, script: &str, what: &str) -> String {
    let said = as_root(port, root, script);
    println!("STOPWORDS {what}:\n{said}");
    said
}

/// A service manager whose services the test stops: the system's, or the
/// one a person's login runs, whose units journald names in
/// `_SYSTEMD_USER_UNIT` (`systemd.journal-fields(7)`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Manager {
    /// The system's, PID 1.
    System,
    /// The person's of that name.
    Person(&'static str),
}

impl Manager {
    /// The command that asks it, as root runs it.
    fn systemctl(self) -> String {
        match self {
            Self::System => "systemctl".to_owned(),
            Self::Person(name) => format!("systemctl --user -M {name}@"),
        }
    }

    /// The field journald names one of its units in.
    fn field(self) -> &'static str {
        match self {
            Self::System => "_SYSTEMD_UNIT",
            Self::Person(_) => "_SYSTEMD_USER_UNIT",
        }
    }

    /// Its `unit`, as the test names it: the system's by the unit alone, a
    /// person's after the person's name.
    fn named(self, unit: &str) -> String {
        match self {
            Self::System => unit.to_owned(),
            Self::Person(name) => format!("{name}'s {unit}"),
        }
    }
}

/// The units a stop of `$unit` takes with it -- those that require it,
/// are bound to it or are part of it -- that are active, as `$systemctl`
/// asks its manager: as a shell snippet that sets `dependents`.
const ACTIVE_DEPENDENTS: &str = "dependents=''\n\
     for dependent in $($systemctl show -p RequiredBy -p BoundBy -p ConsistsOf --value \"$unit\"); do \
     [ \"$($systemctl is-active \"$dependent\")\" = active ] && dependents=\"$dependents $dependent\"; \
     done\n";

/// The services of atomos's that run under `manager` and that it may stop
/// and start by request -- an instance for one connection, which ends of
/// itself and is started by its socket alone, aside, and a service whose
/// stop takes the test's own way in with it (`ssh.service`), spared and
/// said.
fn stoppable_services(port: u16, root: &Path, manager: Manager) -> Vec<String> {
    let listed = shown_as_root(
        port,
        root,
        &format!(
            "systemctl='{}'\n\
             $systemctl list-units --type=service --state=running --plain --no-legend \
             --no-pager 'atomos-*' | while read -r unit rest; do\n\
             [ \"$($systemctl show -p CanStop --value \"$unit\")\" = yes ] || continue\n\
             [ \"$($systemctl show -p CanStart --value \"$unit\")\" = yes ] || continue\n\
             {ACTIVE_DEPENDENTS}\
             case \" $dependents \" in *' ssh.service '*) echo \"SPARED $unit:$dependents\";; \
             *) echo \"STOPPABLE $unit\";; esac\n\
             done",
            manager.systemctl()
        ),
        &manager.named("services to stop"),
    );
    listed
        .lines()
        .filter_map(|line| line.strip_prefix("STOPPABLE "))
        .filter(|unit| !unit.contains('@'))
        .map(str::to_owned)
        .collect()
}

/// The lines that hold journald (`SIGSTOP`) until the script lets it go:
/// on every way out of the script, and in any case after 150 s, by a timer
/// of systemd's that outlives a script whose session is cut off -- and
/// that the script stops on its way out, so that no timer of one hold lets
/// journald go during a later one.
const HELD: &str = "journald=$(systemctl show -p MainPID --value systemd-journald.service)\n\
     cursor=$(journalctl -q -n 1 --show-cursor -o cat | sed -n 's/^-- cursor: //p')\n\
     systemd-run --quiet --collect --on-active=150 --unit=\"atomos-stopwords-release-$$\" \
     /bin/kill -CONT \"$journald\"\n\
     trap 'kill -CONT \"$journald\"; systemctl stop \"atomos-stopwords-release-$$.timer\" || true' EXIT\n\
     kill -STOP \"$journald\"\n";

/// The script that stops `unit` of `manager` once under a held journald
/// and starts it again -- its start limit reset first, so that a unit
/// stopped as often as the turn stops it (the desktop's session, which
/// refuses a sixth start within 385 s) starts every time -- with every
/// active unit its stop took along: the
/// entries its stopped process left, as `journalctl -o json` gives them,
/// after the line `STOPWORDS-PID <pid>`; and before them, after
/// `STOPWORDS-OWNER `, the unit whose group the process lived in -- the
/// service's own, or the scope of the login session a service with
/// `PAMName=` runs its program in, which journald names for a living
/// sender's lines.
fn stopped_once(manager: Manager, unit: &str) -> String {
    format!(
        "set -u\n\
         systemctl='{}'\n\
         unit='{unit}'\n\
         pid=$($systemctl show -p MainPID --value \"$unit\")\n\
         [ \"$pid\" -gt 0 ] || {{ echo 'STOPWORDS-NOT-RUNNING'; exit 0; }}\n\
         echo \"STOPWORDS-OWNER $(sed -n 's|^0::.*/||p' /proc/$pid/cgroup)\"\n\
         {ACTIVE_DEPENDENTS}\
         {HELD}\
         timeout 120 $systemctl stop \"$unit\"\n\
         kill -CONT \"$journald\"\n\
         journalctl --sync\n\
         echo \"STOPWORDS-PID $pid\"\n\
         journalctl -q --no-pager -o json --after-cursor=\"$cursor\" _PID=\"$pid\"\n\
         $systemctl reset-failed \"$unit\" 2> /dev/null\n\
         timeout 120 $systemctl start \"$unit\" || echo 'STOPWORDS-NOT-STARTED'\n\
         for dependent in $dependents; do \
         timeout 120 $systemctl start \"$dependent\" || echo \"STOPWORDS-NOT-STARTED $dependent\"; \
         done\n",
        manager.systemctl()
    )
}

/// What a judge found of a unit's stopped processes: the lines by its
/// stream journald gave the unit, those it gave the session scope the
/// process lived in, those it gave none or another, and the entries that
/// came by the native protocol -- with a `MESSAGE_ID`, said before the
/// stop, or with fields of atomos's own -- which may lose their unit as a
/// process ends (decision 0256 §1, stated openly).
#[derive(Debug, Default)]
struct Judged {
    /// Plain lines found under the unit.
    kept: usize,
    /// Plain lines found under the scope of the login session the
    /// process lived in (`PAMName=`): attributed, but not found by
    /// `journalctl -u` of the service.
    scoped: usize,
    /// Plain lines found under no unit or another, each its message and
    /// the unit it came under.
    lost: Vec<String>,
    /// Entries of the catalogue or with fields of their own.
    by_the_socket: usize,
}

/// `said`'s entries, `journalctl -o json`'s lines, judged as those of a
/// process of `unit`, which journald names in `field`, and that lived in
/// `scope` where that is another unit: a plain line found under the unit,
/// under the scope, or lost; an entry the native protocol alone carries,
/// counted apart.
fn sorted_by_unit(
    said: &str,
    (field, unit): (&str, &str),
    scope: Option<&str>,
    judged: &mut Judged,
) {
    for line in said.lines().filter(|line| line.starts_with('{')) {
        let entry: atomos_json::Value = atomos_json::from_str(line).unwrap_or_else(|error| {
            panic!("journalctl's line {line}: {}", atomos_error::said(&error))
        });
        let named = |name: &str| entry.get(name).and_then(atomos_json::Value::as_str);
        let native_alone = named("MESSAGE_ID").is_some()
            || entry
                .as_object()
                .is_some_and(|fields| fields.keys().any(|name| name.starts_with("ATOMOS_")));
        let found = named(field);
        if native_alone {
            judged.by_the_socket += 1;
        } else if found == Some(unit) {
            judged.kept += 1;
        } else if scope.is_some() && named("_SYSTEMD_UNIT") == scope {
            judged.scoped += 1;
        } else {
            judged.lost.push(format!(
                "{:?} under {:?}",
                named("MESSAGE").unwrap_or("-"),
                found
            ));
        }
    }
}

/// Every service of [`stoppable_services`] of each of `managers` stopped
/// in turn under a held journald, [`STOPS`] times at the least, and
/// started again: every line a stopped process left is under its unit, or
/// the session scope it lived in, and each service of `speaking` -- named
/// as [`Manager::named`] names it -- said at least one.
#[expect(
    clippy::print_stdout,
    reason = "a test's own lines, which cargo's test harness holds and shows with the test, are no tool's output (CONTRIBUTING.md §6b)"
)]
fn every_service_keeps_its_last_words(
    port: u16,
    root: &Path,
    managers: &[Manager],
    speaking: &[&str],
) {
    let mut turning: Vec<(Manager, String)> = managers
        .iter()
        .flat_map(|&manager| {
            stoppable_services(port, root, manager)
                .into_iter()
                .map(move |unit| (manager, unit))
        })
        .collect();
    assert!(!turning.is_empty(), "no service of atomos's runs");
    let mut found: BTreeMap<String, Judged> = BTreeMap::new();
    let (mut stops, mut left) = (0, Vec::new());
    while stops < STOPS && !turning.is_empty() {
        turning.retain(|(manager, unit)| {
            if stops >= STOPS {
                return true;
            }
            let name = manager.named(unit);
            let said = shown_as_root(port, root, &stopped_once(*manager, unit), &name);
            if said.contains("STOPWORDS-NOT-RUNNING") {
                left.push(format!("{name}: not running"));
                return false;
            }
            stops += 1;
            let owner = said
                .lines()
                .find_map(|line| line.strip_prefix("STOPWORDS-OWNER "))
                .filter(|owner| {
                    owner
                        .rsplit_once('.')
                        .is_some_and(|(_, kind)| kind == "scope")
                });
            sorted_by_unit(
                &said,
                (manager.field(), unit),
                owner,
                found.entry(name.clone()).or_default(),
            );
            if said.contains("STOPWORDS-NOT-STARTED") {
                left.push(format!("{name}: not started again"));
                return false;
            }
            true
        });
    }
    for (name, judged) in &found {
        println!(
            "STOPWORDS {name}: {} kept, {} in its session's scope, {} lost {:?}, {} by the socket",
            judged.kept,
            judged.scoped,
            judged.lost.len(),
            judged.lost,
            judged.by_the_socket
        );
    }
    println!("STOPWORDS {stops} stops; left out of the turn: {left:?}");
    assert!(stops >= STOPS, "{stops} stops of {STOPS}: {left:?}");
    let lost: Vec<String> = found
        .iter()
        .flat_map(|(name, judged)| {
            judged
                .lost
                .iter()
                .map(move |lost| format!("{name}: {lost}"))
        })
        .collect();
    assert_eq!(lost, Vec::<String>::new(), "lines lost to their unit");
    let silent: Vec<&&str> = speaking
        .iter()
        .filter(|name| {
            found
                .get(**name)
                .is_none_or(|judged| judged.kept + judged.scoped == 0)
        })
        .collect();
    assert_eq!(
        silent,
        Vec::<&&str>::new(),
        "services that speak as they stop said nothing found: {found:?}"
    );
}

/// What the name of a unit holds that the test does not start, and why:
/// a unit whose start changes the machine beyond the run, or waits for
/// somebody who is not there.
const NOT_STARTED: &[(&str, &str)] = &[
    (
        "update",
        "it changes the machine's version, or starts it anew",
    ),
    ("reboot", "it starts the machine anew"),
    ("poweroff", "it powers the machine off"),
    ("power-off", "it powers the machine off"),
    ("shutdown", "it shuts the machine down"),
    ("kexec", "it starts another kernel"),
    ("wipe", "it erases what the machine holds"),
    ("erase", "it erases what the machine holds"),
    ("halt", "it halts the machine"),
    ("suspend", "it suspends the machine"),
    ("hibernate", "it suspends the machine"),
    ("sleep", "it suspends the machine"),
    ("install", "it writes a disk"),
    ("rollback", "it starts another version"),
    ("ask-password", "it waits for a person at the console"),
    ("test", "the test daemon's own, which answers the run"),
    ("stopwords", "the test's own"),
];

/// The services of atomos's that the system's manager holds and that do
/// not run -- a oneshot, done or not yet started; a program a timer or
/// its socket starts, which ends of itself; one that failed -- and that
/// it may start by request, each but those whose name holds a word of
/// [`NOT_STARTED`], left out and said.
#[expect(
    clippy::print_stdout,
    reason = "a test's own lines, which cargo's test harness holds and shows with the test, are no tool's output (CONTRIBUTING.md §6b)"
)]
fn ending_services(port: u16, root: &Path) -> Vec<String> {
    let listed = shown_as_root(
        port,
        root,
        "for unit in $(systemctl list-units --all --type=service --plain --no-legend \
         --no-pager 'atomos-*' | grep -o 'atomos-[^ ]*[.]service'); do\n\
         [ \"$(systemctl show -p LoadState --value \"$unit\")\" = loaded ] || continue\n\
         [ \"$(systemctl show -p SubState --value \"$unit\")\" = running ] && continue\n\
         [ \"$(systemctl show -p CanStart --value \"$unit\")\" = yes ] || continue\n\
         echo \"ENDING $unit $(systemctl show -p Type --value \"$unit\")\"\n\
         done",
        "the services that end of themselves",
    );
    let mut ending = Vec::new();
    for unit in listed
        .lines()
        .filter_map(|line| line.strip_prefix("ENDING "))
        .filter_map(|line| line.split_whitespace().next())
        .filter(|unit| !unit.contains('@'))
    {
        match NOT_STARTED.iter().find(|(word, _)| unit.contains(word)) {
            Some((_, why)) => println!("STOPWORDS {unit} is not started: {why}"),
            None => ending.push(unit.to_owned()),
        }
    }
    ending
}

/// The script that starts `unit` once under a held journald -- again,
/// where it is done -- and waits for a oneshot's end: the entries its
/// process left, after the line `STOPWORDS-PID <pid>`.
fn ended_once(unit: &str) -> String {
    format!(
        "set -u\n\
         unit='{unit}'\n\
         systemctl reset-failed \"$unit\" 2> /dev/null\n\
         {HELD}\
         timeout 120 systemctl restart \"$unit\" || echo 'STOPWORDS-FAILED'\n\
         kill -CONT \"$journald\"\n\
         journalctl --sync\n\
         pid=$(systemctl show -p ExecMainPID --value \"$unit\")\n\
         echo \"STOPWORDS-PID $pid\"\n\
         [ \"$pid\" -gt 0 ] || exit 0\n\
         journalctl -q --no-pager -o json --after-cursor=\"$cursor\" _PID=\"$pid\"\n\
         echo 'STOPWORDS-READ'\n"
    )
}

/// Every service of [`ending_services`] started once under a held
/// journald: M0.206's own case, a program that ends right after its last
/// line -- by its work done, or by a start that fails -- which journald
/// reads after the end. Every line its process left is under its unit,
/// and each service of `speaking` said at least one.
#[expect(
    clippy::print_stdout,
    reason = "a test's own lines, which cargo's test harness holds and shows with the test, are no tool's output (CONTRIBUTING.md §6b)"
)]
fn every_ending_service_keeps_its_last_words(port: u16, root: &Path, speaking: &[&str]) {
    let mut found: BTreeMap<String, Judged> = BTreeMap::new();
    for unit in ending_services(port, root) {
        let said = shown_as_root(port, root, &ended_once(&unit), &unit);
        sorted_by_unit(
            &said,
            ("_SYSTEMD_UNIT", &unit),
            None,
            found.entry(unit.clone()).or_default(),
        );
    }
    for (name, judged) in &found {
        println!(
            "STOPWORDS {name} ended: {} kept, {} lost {:?}, {} by the socket",
            judged.kept,
            judged.lost.len(),
            judged.lost,
            judged.by_the_socket
        );
    }
    let lost: Vec<String> = found
        .iter()
        .flat_map(|(name, judged)| {
            judged
                .lost
                .iter()
                .map(move |lost| format!("{name}: {lost}"))
        })
        .collect();
    assert_eq!(
        lost,
        Vec::<String>::new(),
        "lines of programs that ended lost to their unit"
    );
    let silent: Vec<&&str> = speaking
        .iter()
        .filter(|name| found.get(**name).is_none_or(|judged| judged.kept == 0))
        .collect();
    assert_eq!(
        silent,
        Vec::<&&str>::new(),
        "programs that speak as they end said nothing found: {found:?}"
    );
}

/// The breaker, the old way: a process that says its last plain line by
/// journald's socket and ends, under a held journald, leaves it under no
/// unit, and [`sorted_by_unit`] counts it lost. `systemd-notify` sends as
/// its parent, here PID 1, unless told `--pid=self`; the last line of what
/// it sends has no line break, which journald leaves out (`END`
/// stands there).
fn the_old_way_loses_its_last_word(port: u16, root: &Path) {
    let said = shown_as_root(
        port,
        root,
        &format!(
            "set -u\n\
             {HELD}\
             timeout 120 systemd-run --quiet --wait --unit={BREAKER}.service \
             --setenv=NOTIFY_SOCKET=/run/systemd/journal/socket systemd-notify --no-block \
             --pid=self 'MESSAGE=said by a datagram as the breaker ends' \
             SYSLOG_IDENTIFIER={BREAKER} PRIORITY=6 END=1\n\
             kill -CONT \"$journald\"\n\
             journalctl --sync\n\
             journalctl -q --no-pager -o json --after-cursor=\"$cursor\" \
             SYSLOG_IDENTIFIER={BREAKER}\n"
        ),
        "the breaker",
    );
    let mut found = Judged::default();
    sorted_by_unit(
        &said,
        ("_SYSTEMD_UNIT", &format!("{BREAKER}.service")),
        None,
        &mut found,
    );
    assert_eq!(
        (found.kept, found.scoped, found.lost, found.by_the_socket),
        (
            0,
            0,
            vec!["\"said by a datagram as the breaker ends\" under None".to_owned()],
            0
        ),
        "the breaker's datagram is found under no unit:\n{said}"
    );
}

/// A start that fails, M0.206's own case: the session manager's program,
/// run in a unit of the test's own, outside a person's session -- no
/// session bus, no runtime directory -- says why and ends at once, under a
/// held journald: its line found under the unit.
fn a_start_that_fails_says_why_under_its_unit(port: u16, root: &Path) {
    let said = shown_as_root(
        port,
        root,
        &format!(
            "set -u\n\
             {HELD}\
             timeout 120 systemd-run --quiet --wait --unit={FAILING_START} {}\n\
             kill -CONT \"$journald\"\n\
             journalctl --sync\n\
             pid=$(systemctl show -p ExecMainPID --value {FAILING_START})\n\
             echo \"STOPWORDS-PID $pid\"\n\
             journalctl -q --no-pager -o json --after-cursor=\"$cursor\" _PID=\"$pid\"\n\
             systemctl reset-failed {FAILING_START}\n",
            atomos_programs::SESSION_MANAGER.path
        ),
        "a start that fails",
    );
    let mut found = Judged::default();
    sorted_by_unit(&said, ("_SYSTEMD_UNIT", FAILING_START), None, &mut found);
    assert!(
        found.kept >= 1 && found.lost.is_empty(),
        "the failed start's line is found under its unit: {found:?}\n{said}"
    );
}

/// The person of the desktop machine, whose own services are stopped too.
const PERSON: &str = "ada";

/// The services of a desktop machine that say a line as they stop, each
/// found to in the runs of 2026-12-27 and 2026-12-28: the console's init,
/// the compositor -- whose lines are under its login session's scope
/// (`PAMName=`) -- the power service, and the person's search.
const SPEAKING_ON_A_DESKTOP: &[&str] = &[
    "atomos-desktop-console.service",
    "atomos-desktop.service",
    "atomos-power.service",
    "ada's atomos-search.service",
];

/// The programs of a desktop machine that end of themselves and say a
/// line as they do, each found to in the run of 2026-12-28: the consoles'
/// hold, the drawing step, the ingress program's load and assessment, and
/// the time service's two steps.
const ENDING_ON_A_DESKTOP: &[&str] = &[
    "atomos-consoles.service",
    "atomos-drawing.service",
    "atomos-ingress-assessment.service",
    "atomos-ingress.service",
    "atomos-time-retain-journal.service",
    "atomos-time-wait.service",
];

/// Verifies: M0.206. Technique: fault injection, over every running
/// service of atomos's on a desktop machine, the system's and its
/// person's, every one that ends of itself, and a start that fails. Oracle: journald's fields.
#[test]
fn a_desktop_machine_s_services_keep_their_last_words_under_their_unit() {
    let _machines = qemu::declared(Machines::of(
        1,
        crate::acceptance::desktop::MEMORY,
        machine::Display::Vga,
    ));
    let at = workspace();
    let DesktopMachine {
        mut machine, port, ..
    } = a_desktop_machine(&at).session();
    let root = at.join("keys/ssh-root");
    the_old_way_loses_its_last_word(port, &root);
    a_start_that_fails_says_why_under_its_unit(port, &root);
    every_service_keeps_its_last_words(
        port,
        &root,
        &[Manager::System, Manager::Person(PERSON)],
        SPEAKING_ON_A_DESKTOP,
    );
    every_ending_service_keeps_its_last_words(port, &root, ENDING_ON_A_DESKTOP);
    machine
        .power_off(Timeout::Boot.duration())
        .unwrap_or_else(|why| panic!("{why}"));
}

/// The services of a router that say a line as they stop: none of those
/// that run on the vaulted fixture -- its dynamic DNS, keyring, sensors and
/// time services -- did in the run of 2026-12-28 (200 stops); what it says
/// as it ends is said by the programs that end of themselves
/// ([`every_ending_service_keeps_its_last_words`]).
const SPEAKING_ON_A_ROUTER: &[&str] = &[];

/// The programs of a router that end of themselves and say a line as they
/// do, each found to in the run of 2026-12-28: the connection table's
/// sizing, the feeds' load, the ingress program's load and assessment, and
/// the time service's two steps.
const ENDING_ON_A_ROUTER: &[&str] = &[
    "atomos-connection-table.service",
    "atomos-feeds-load.service",
    "atomos-ingress-assessment.service",
    "atomos-ingress.service",
    "atomos-time-retain-journal.service",
    "atomos-time-wait.service",
];

/// How much memory the router is given: a machine alone on its host,
/// beyond what any of its services takes, so that no stop waits on memory.
const ROUTER_MEMORY: u64 = 16 * 1024;

/// Verifies: M0.206. Technique: fault injection, over every running
/// service of atomos's on a router, and every one that ends of itself -- the vaulted fixture: its line to a
/// provider by PPPoE, three networks it provides, its vault, its resolver,
/// its time server and its ingress -- reached by root over SSH from its
/// office, as the vaulted machine's own test reads its journal. Oracle:
/// journald's fields.
#[test]
fn a_router_s_services_keep_their_last_words_under_their_unit() {
    let at = workspace();
    let configuration = vaulted(&at, |fixture| with_root_over_ssh(&fixture));
    acknowledging(&at, "vaulted.atomos.yaml", ROOT_READS_THE_JOURNAL);
    let own = vaulted_built(&at, &configuration);
    its_raw_disk(&at);
    // The router alone, on what its image needs beyond what it is given.
    let _machines = qemu::declared(Machines::like(
        1,
        &on_what_it_needs(
            &at,
            machine::Machine {
                memory: machine::mebibytes(ROUTER_MEMORY),
                ..described(&at)
            },
        ),
    ));
    let provider = its_provider(&at, Proof::Chap);
    let (mut router, port) = with_ssh_forwarded_to(Some(on_its_office()), |office| {
        Machine::start(
            &enrolled_firmware(&at.join("keys"), &at),
            &at,
            &on_what_it_needs(
                &at,
                machine::Machine {
                    memory: machine::mebibytes(ROUTER_MEMORY),
                    disks: vec![booted_from(&started_from(&at))],
                    cards: vec![
                        Card {
                            network: provider.card().clone(),
                            ..vaulted_card()
                        },
                        vaulted_office_on(office),
                    ],
                    // The image's key the stand-in for atomos Setup installs its
                    // vault with at the first start, sealed to the TPM, the
                    // machine then starting again (D-20261224-0120).
                    credentials: vec![setup_credential(&at, &machine_vault(&at, "vaulted"), &own)],
                    ..described(&at)
                },
            ),
        )
    });
    // Every service of it started, so that each is in the turn -- at the
    // start after the one the stand-in for atomos Setup seals in.
    let booted = plain(&router.until(
        &["TESTD summary", "Reached target multi-user.target"],
        Timeout::Boot.duration() * 2,
    ));
    let failed: Vec<&str> = after_sealing(&booted)
        .lines()
        .filter(|line| line.contains("Failed to start") && !line.contains("atomos-testd"))
        .collect();
    assert_eq!(failed, Vec::<&str>::new(), "a service failed to start");
    let root = at.join("keys/ssh-root");
    root_logs_in(&router, port, &root);
    the_old_way_loses_its_last_word(port, &root);
    every_service_keeps_its_last_words(port, &root, &[Manager::System], SPEAKING_ON_A_ROUTER);
    every_ending_service_keeps_its_last_words(port, &root, ENDING_ON_A_ROUTER);
    router
        .power_off(Timeout::Boot.duration())
        .unwrap_or_else(|why| panic!("{why}"));
    drop(provider);
}
