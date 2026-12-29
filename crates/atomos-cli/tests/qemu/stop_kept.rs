// SPDX-License-Identifier: Apache-2.0

//! A machine's stop keeps in the journal on its pool every record sent
//! before journald is asked to leave the pool, however far behind journald
//! is, and waits for that 90 s at most (REQ-OBSERVE-391,
//! `docs/modules/journal.md`, "What a stop keeps").
//!
//! journald serves a client's request before the records waiting on its
//! sockets: its Varlink server runs at systemd's normal priority, its
//! sockets five below it (systemd v263, `src/journal/journald-varlink.c`,
//! `src/journal/journald-native.c`). As the machine stops,
//! `systemd-journal-flush.service` asks journald to leave the pool before
//! the journal's dataset is unmounted; asked so while records wait, journald
//! leaves at once, and what it reads after goes to memory, which the stop
//! empties. The image has journald synchronise first (`journalctl --sync`),
//! then leave.
//!
//! journald behind, made so by a unit the test image lays over the root at
//! boot (`Fitting::Laid`), nothing put onto the running machine: its stop,
//! ordered right before the flush unit's, gives journald 2 % of a
//! processor, stops it (`SIGSTOP`), has [`LINES`] lines sent to it, each a
//! datagram of its own, and lets it go (`SIGCONT`) -- milliseconds before
//! the flush unit's stop asks it to leave, where the lines take it a
//! second. Three stops of one machine, each by its power button, each image
//! a refit of the one built:
//! - under the breaker, the package's stop laid back over the image's, the
//!   ask overtakes the lines: some are lost;
//! - as built, every line and systemd's record that the unit stopped are
//!   in the journal of the start before;
//! - journald never let go, the synchronisation never answers: the stop
//!   waits for it 90 s, systemd ends it, and the machine stops on.

use std::path::Path;
use std::time::Duration;

use atomos_config::accounts::MACHINE_PIDS;
use atomos_config::schema::journal::{FLUSH, RELINQUISH};
use atomos_qemu::machine::Display;
use atomos_test_image::fitting::Laid;
use atomos_test_world::TEST_SLICE;
use atomos_testkit::qemu::{self, Machine, Machines, plain, workspace};
use atomos_testkit::timeout::Timeout;

use crate::acceptance::atomos_test::image_at_most;
use crate::acceptance::booted::{every_claim_it_makes_about_itself, tail};
use crate::acceptance::building::refitted;
use crate::acceptance::pooled::{ORDINARY, as_root, pooled_built_laying, pooled_started_as};
use crate::acceptance::vm::root_logs_in;

/// The unit the test image lays, whose stop holds journald behind.
const HELD_UNIT: &str = "atomos-journald-behind.service";

/// The identifier the lines are sent under.
const HELD_IDENTIFIER: &str = "atomos-journald-behind";

/// The file of the lines, laid beside the unit: a line each.
const LINES_FILE: &str = "/etc/atomos-journald-behind.lines";

/// How many lines are sent while journald is held: each a datagram to its
/// syslog socket, which queues 512 (systemd's `net.unix.max_dgram_qlen`),
/// so that `logger` never waits on journald held. journald, at 2 % of a
/// processor, writes each to the pool and to the test image's console
/// (`Fitting::JournalOnTheConsole`) in 0.2 to 0.5 s -- 300 took it past
/// the 90 s the synchronisation is given (QEMU, 2026-12-30) -- so that 30
/// take it about 10 s: long past the moment the ask to leave comes, well
/// within the bound.
const LINES: usize = 30;

/// The claim the breaker fails, and the daemon is told so.
const SYNCHRONISED_CLAIM: &str = "journal:synchronised_at_stop";

/// systemd's message that a unit stopped (`SD_MESSAGE_UNIT_STOPPED`).
const UNIT_STOPPED: &str = "9d1aaa27d60140bd96365438aad20286";

/// What systemd shows on the console of a stop job of the flush unit
/// running long, before how long it has run.
const FLUSH_STOP_RUNNING: &str = "Job systemd-journal-flush.service/stop running (";

/// The flush unit's stop timeout as the package ships it (`TimeoutSec=`),
/// which bounds each command of its stop.
const BOUND: Duration = Duration::from_secs(90);

/// How far the console's count of the stop job's time may stand from
/// [`BOUND`]: systemd shows it in whole seconds, redrawn about twice a
/// second, and ends the command a moment after the bound.
const SLACK: Duration = Duration::from_secs(2);

/// A command of the held unit's stop that shows on the console how
/// journald stands -- stopped (`T`) or running, and its processor's share
/// -- the evidence of a run that fails, where journald, held, records
/// nothing of the stop.
const HOW_JOURNALD_STANDS: &str = "ExecStop=-/usr/bin/ps -o pid=,stat=,comm= -C systemd-journald\n\
     ExecStop=-/usr/bin/systemctl show --property=CPUQuotaPerSecUSec systemd-journald.service\n";

/// The line the `n`th of [`LINES`] says.
fn held_line(n: usize) -> String {
    format!("held behind {n}")
}

/// The unit the test image lays, and its link from `sysinit.target`, as
/// systemd's flush unit is linked: its start does nothing; its stop,
/// ordered after the flush unit's start and before what the flush unit
/// starts before, so that it runs just before the flush unit's stop --
/// and, like it, needing the journal's dataset, so that the dataset's stop
/// stops it -- holds journald behind, and lets it go where `let_go`.
fn held_behind(let_go: bool) -> Vec<Laid> {
    let journald = "systemd-journald.service";
    let signal = |name: &str| {
        format!("ExecStop=-/usr/bin/systemctl kill --kill-whom=main --signal={name} {journald}\n")
    };
    let mut unit = format!(
        "[Unit]\n\
         Description=journald held behind as the machine stops (a test's)\n\
         DefaultDependencies=no\n\
         RequiresMountsFor=/var/log/journal\n\
         After={FLUSH}\n\
         Before=systemd-tmpfiles-setup.service\n\
         [Service]\n\
         Type=oneshot\n\
         Slice={TEST_SLICE}\n\
         {MACHINE_PIDS}=it signals journald, a process of the machine's, for a test\n\
         RemainAfterExit=yes\n\
         StandardOutput=file:/dev/console\n\
         StandardError=file:/dev/console\n\
         ExecStart=/usr/bin/true\n\
         ExecStop=-/usr/bin/systemctl set-property --runtime {journald} CPUQuota=2%%\n\
         {}\
         ExecStop=-/usr/bin/logger --tag {HELD_IDENTIFIER} --file {LINES_FILE}\n\
         {}",
        signal("SIGSTOP"),
        HOW_JOURNALD_STANDS,
    );
    if let_go {
        unit.push_str(&signal("SIGCONT"));
        unit.push_str(HOW_JOURNALD_STANDS);
    }
    let mut lines = (1..=LINES).map(held_line).collect::<Vec<_>>().join("\n");
    lines.push('\n');
    let unit_path = format!("/etc/systemd/system/{HELD_UNIT}");
    vec![
        Laid::file(&unit_path, 0o644, unit.into_bytes()).expect("the unit's place"),
        Laid::link(
            &format!("/etc/systemd/system/sysinit.target.wants/{HELD_UNIT}"),
            &format!("../{HELD_UNIT}"),
        )
        .expect("the link's place"),
        Laid::file(LINES_FILE, 0o644, lines.into_bytes()).expect("the lines' place"),
    ]
}

/// The breaker: the flush unit's stop as the package ships it, laid over
/// the image's by a drop-in read after it.
fn as_shipped() -> Laid {
    Laid::file(
        &format!("/etc/systemd/system/{FLUSH}.d/90-atomos-test-as-shipped.conf"),
        0o644,
        format!("[Service]\nExecStop=\nExecStop=journalctl {RELINQUISH}\n").into_bytes(),
    )
    .expect("the drop-in's place")
}

/// The pooled machine built in `at`, started with its passphrase `own` as
/// the start `name`, the claims `failing` said to its daemon: come up, every
/// claim it makes about itself held but those, and root logged in. The
/// machine, its SSH port and root's key.
fn up_as(at: &Path, own: &str, name: &str, failing: &[&str]) -> (Machine, u16, std::path::PathBuf) {
    let workspace = at.join(name);
    std::fs::create_dir_all(&workspace).expect("a directory for the start");
    let told: Vec<_> = qemu::failing(failing).into_iter().collect();
    let (machine, port) = pooled_started_as(at, &workspace, own, (None, &told));
    let said = machine
        .until(&["TESTD summary"], Timeout::Boot.duration())
        .plain();
    let excused: Vec<(&str, &str)> = failing
        .iter()
        .map(|claim| (*claim, "the flush unit's stop as the package ships it"))
        .collect();
    every_claim_it_makes_about_itself(&said, &excused, 20);
    // The daemon's lines are its transcript's (M0.648), never the console's.
    for claim in failing {
        assert!(
            said.transcript()
                .contains(&format!("TESTD failed {claim} ")),
            "{claim} did not fail under the breaker:\n{}",
            tail(said.transcript())
        );
    }
    let root = at.join("keys/ssh-root");
    root_logs_in(&machine, port, &root);
    // What the held stop stands on: `logger`, and a syslog socket that
    // queues every line while journald is held.
    let stands = as_root(
        port,
        &root,
        "command -v logger; sysctl -n net.unix.max_dgram_qlen",
    );
    let queued = stands
        .lines()
        .nth(1)
        .and_then(|queued| queued.trim().parse::<usize>().ok());
    assert!(
        stands.starts_with("/usr/bin/logger\n") && queued.is_some_and(|queued| queued > LINES),
        "the held stop needs /usr/bin/logger and a syslog socket that queues more than {LINES} \
         lines: {stands:?}"
    );
    (machine, port, root)
}

/// The machine stopped by its power button, and gone: what systemd showed
/// on its console as it stopped.
fn stopped_by_its_button(machine: &mut Machine) -> String {
    let said = machine
        .power_off(Timeout::Boot.duration())
        .unwrap_or_else(|why| {
            panic!(
                "the machine did not power off: {why}\n{}",
                tail(&plain(&machine.said()))
            )
        });
    plain(&said)
}

/// What the start before kept of the held stop, read through `port` with
/// root's key `root`: the lines sent while journald was held, in the order
/// the journal holds them, and whether systemd's record that the unit
/// stopped is there.
fn kept_of_the_held_stop(port: u16, root: &Path) -> (Vec<String>, bool) {
    let mark = "=== the record of systemd";
    let read = as_root(
        port,
        root,
        &format!(
            "journalctl -b -1 -q -o cat --identifier={HELD_IDENTIFIER}; echo '{mark}'; \
             journalctl -b -1 -q -o cat MESSAGE_ID={UNIT_STOPPED} UNIT={HELD_UNIT}"
        ),
    );
    let (lines, record) = read
        .split_once(&format!("{mark}\n"))
        .unwrap_or_else(|| panic!("root's script read no record:\n{read}"));
    (
        lines.lines().map(str::to_owned).collect(),
        record
            .lines()
            .any(|said| said.starts_with(&format!("Stopped {HELD_UNIT}"))),
    )
}

/// The longest the flush unit's stop job ran, as systemd showed it on the
/// console in `said`: `(1min 30s / …)` or `(45s / …)`.
fn flush_stop_ran(said: &str) -> Option<Duration> {
    said.lines()
        .filter_map(|shown| {
            let (_, after) = shown.split_once(FLUSH_STOP_RUNNING)?;
            let (ran, _) = after.split_once(" /")?;
            let seconds =
                |part: &str, unit: &str| -> Option<u64> { part.strip_suffix(unit)?.parse().ok() };
            let total = match ran.split_once(' ') {
                Some((minutes, rest)) => seconds(minutes, "min")? * 60 + seconds(rest, "s")?,
                None => seconds(ran, "s")?,
            };
            Some(Duration::from_secs(total))
        })
        .max()
}

/// Verifies: REQ-OBSERVE-391. Technique: fault-injection, decision-table. Oracle: specification.
///
/// journald held behind through the machine's stop and let go just before
/// it is asked to leave the pool, under the package's stop (the breaker)
/// and as built; and never let go, as built. The specification is
/// journalctl(1)'s `--sync`, which returns once every record sent before it
/// is written, and systemd.service(5)'s `TimeoutStopSec=`, set anew for
/// each command of a stop.
#[test]
fn a_stop_keeps_every_record_sent_before_journald_leaves_the_pool_and_waits_for_it_ninety_seconds_at_most()
 {
    // The pooled machine, one start at a time: each is gone before the next.
    let _machines = qemu::declared(Machines::of(
        1,
        ORDINARY.memory.max(image_at_most()),
        Display::OF_A_MACHINE,
    ));
    let at = workspace();
    let mut breaker = held_behind(true);
    breaker.push(as_shipped());
    let own = pooled_built_laying(&at, &breaker);
    let sent: Vec<String> = (1..=LINES).map(held_line).collect();

    // Under the breaker: journald asked to leave while the lines wait,
    // and the lines it reads after written to memory, which the stop empties.
    let (mut machine, _, _) = up_as(&at, &own, "as-shipped", &[SYNCHRONISED_CLAIM]);
    stopped_by_its_button(&mut machine);
    drop(machine);

    refitted(&at, &at.join("pooled.atomos.yaml"), &held_behind(true));
    let (mut machine, port, root) = up_as(&at, &own, "as-built", &[]);
    let (lines, recorded) = kept_of_the_held_stop(port, &root);
    assert!(
        lines != sent || !recorded,
        "the stop as shipped kept every line and systemd's record, journald held as it was: \
         the test does not hold journald behind ({} lines kept)",
        lines.len()
    );

    // As built: journald synchronised before it leaves, every line kept,
    // and systemd's record that the unit stopped.
    stopped_by_its_button(&mut machine);
    drop(machine);
    refitted(&at, &at.join("pooled.atomos.yaml"), &held_behind(false));
    let (mut machine, port, root) = up_as(&at, &own, "never-let-go", &[]);
    let (lines, recorded) = kept_of_the_held_stop(port, &root);
    assert_eq!(
        lines, sent,
        "the journal on the pool lost lines sent before journald was asked to leave it"
    );
    assert!(
        recorded,
        "systemd's record that {HELD_UNIT} stopped is not in the journal of the start before"
    );

    // journald never let go: the synchronisation never answers, and the
    // stop waits for it as long as the flush unit's timeout, and goes on.
    let said = stopped_by_its_button(&mut machine);
    let ran = flush_stop_ran(&said).unwrap_or_else(|| {
        panic!(
            "systemd showed no stop job of {FLUSH} running long:\n{}",
            tail(&said)
        )
    });
    assert!(
        ran.abs_diff(BOUND) <= SLACK,
        "the flush unit's stop ran {ran:?}, where journald never answers and its bound is \
         {BOUND:?}:\n{}",
        tail(&said)
    );
}
