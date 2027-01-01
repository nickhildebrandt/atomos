// SPDX-License-Identifier: Apache-2.0

//! The machine's one switch for detail on a booted machine (decision 0352,
//! roadmap M7.73): the pooled machine, its image raising `everything`,
//! holds every claim it makes -- `diagnostics:record_listens` among them --,
//! its detail reaches every component, and its diagnostic record,
//! journald's namespace `atomos-record` on its own dataset of the pool,
//! keeps what it was told across a restart. And what measurement 0351 asks
//! of a booted machine: how much the kernel and systemd say at debug at its
//! start, which goes to the main journal, and what of the record a reset
//! loses -- the machine started again at once, nothing shut down, as a power
//! cut would.

use std::fmt::Write as _;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use atomos_qemu::machine::Display;
use atomos_testkit::qemu::{self, Machines, plain, workspace};
use atomos_testkit::timeout::Timeout;
use atomos_vault::administrator::Day;

use crate::acceptance::booted::{every_claim_it_makes_about_itself, tail};
use crate::acceptance::pooled::{ORDINARY, as_root, pooled_built_changed, pooled_started_as};
use crate::acceptance::vm::root_logs_in;

/// What every start of the machine says last of its first round, once.
const ROUND: &str = "TESTD summary";

/// The identifier the test's own lines go into the record under.
const IDENTIFIER: &str = "atomos-diagnosed";

/// The socket of the record's journald for a line in syslog's form, which
/// `logger` writes to.
const RECORD_LOG: &str = "/run/systemd/journal.atomos-record/dev-log";

/// The record's journald, which its socket starts at the first line it
/// takes: started first, so that the sync after a line finds it listening
/// rather than still starting.
const RECORD_SERVICE: &str = "systemd-journald@atomos-record.service";

/// The block that raises the detail of everything, until a month after
/// today: a day after the build's and within its 90 days.
fn raised(mut fixture: String) -> String {
    let _ = write!(
        fixture,
        "\ndiagnostics:\n  debug: [everything]\n  expires: {}\n",
        Day::of(SystemTime::now()).days_later(30)
    );
    fixture
}

/// Where the kernel says the identity of the boot it runs.
const BOOT_ID: &str = "/proc/sys/kernel/random/boot_id";

/// The boot's identity a script said last, as [`BOOT_ID`] holds it, in
/// the form journalctl takes: its 32 hexadecimal digits, no dashes.
fn boot_of(said: &str) -> String {
    said.lines()
        .last()
        .map(str::trim)
        .filter(|line| line.len() == 36)
        .unwrap_or_else(|| panic!("no boot's identity said last:\n{said}"))
        .replace('-', "")
}

/// A mark no other run of the test writes.
fn unique_mark() -> String {
    format!(
        "{:x}",
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("after the epoch")
            .as_nanos()
    )
}

/// What the machine's journal holds of this start, and of it at debug --
/// the kernel's and systemd's, which no namespace takes -- and what the
/// record holds: entries and bytes as journald exports them.
fn volume(port: u16, root: &Path) -> String {
    as_root(
        port,
        root,
        "echo \"journal $(journalctl --boot --no-pager | wc -l) entries $(journalctl --boot \
         --output=export --no-pager | wc -c) bytes\"; \
         echo \"journal at debug $(journalctl --boot --priority=7..7 --no-pager | wc -l) \
         entries $(journalctl --boot --priority=7..7 --output=export --no-pager | wc -c) \
         bytes\"; \
         echo \"kernel at debug $(journalctl --boot --dmesg --priority=7..7 --no-pager | wc -l) \
         entries\"; \
         echo \"manager at debug $(journalctl --boot --priority=7..7 _PID=1 --no-pager | wc -l) \
         entries\"; \
         echo \"record $(journalctl --quiet --namespace=atomos-record --boot --no-pager | wc \
         -l) entries\"; \
         echo \"since start $(cut -d' ' -f1 /proc/uptime) s at $(date +%s)\"; \
         journalctl --namespace=atomos-record --header --no-pager | grep -e 'File path' \
         -e 'Compatible flags' | head -n 4",
    )
}

/// The record on its own dataset, journald's, bounded by its quota and
/// its reservation, its directory beside the journal's a link to it.
fn kept_apart(port: u16, root: &Path) {
    let said = as_root(
        port,
        root,
        "findmnt --noheadings --output=SOURCE /var/log/atomos-record; stat -c '%U:%G %a' \
         /var/log/atomos-record; zfs get -Hp -o value quota,reservation data/atomos-record; \
         readlink /var/log/journal/$(cat /etc/machine-id).atomos-record",
    );
    let bound = atomos_config::schema::journal::RECORD_ROOM.to_string();
    assert_eq!(
        said.lines().map(str::trim).collect::<Vec<_>>(),
        [
            "data/atomos-record",
            "root:systemd-journal 2755",
            &bound,
            &bound,
            "/var/log/atomos-record"
        ],
        "{said}"
    );
}

/// What the machine says of its services raised and of the detail they
/// said this boot: a line `raised <unit> <atomos|other> <active state>
/// <environment>` for each service whose drop-ins hold the build's, a line
/// `record <unit>` for each unit whose `detail-raised` entry is in the
/// record, and `manager <entries>` of the service manager's debug.
fn raised_and_said(port: u16, root: &Path) -> String {
    let drop_in = atomos_modules::diagnostics::DROP_IN;
    let detail_raised =
        atomos_journal::message::id(&atomos_journal::message::journal::DETAIL_RAISED);
    as_root(
        port,
        root,
        &format!(
            "for unit in $(systemctl list-units --type=service --all --plain --no-legend \
             | cut -d' ' -f1); do case \"$(systemctl show --property=DropInPaths --value \
             \"$unit\")\" in *{drop_in}.conf*) if systemctl show --property=ExecStart \
             --value \"$unit\" | grep -q /atomos-; then own=atomos; else own=other; fi; \
             echo \"raised $unit $own $(systemctl is-active \"$unit\") $(systemctl show \
             --property=Environment --value \"$unit\")\";; esac; done; \
             journalctl --namespace=atomos-record --boot --quiet --output=export \
             MESSAGE_ID={detail_raised} | sed -n 's/^_SYSTEMD_UNIT=/record /p'; \
             echo \"manager $(journalctl --boot --quiet --priority=7..7 _PID=1 --no-pager \
             | wc -l)\""
        ),
    )
}

/// Detail reaches every component of a machine raised to `everything`
/// (decision 0352, as amended 2027-01-01; the typed claim is roadmap
/// M7.133's): systemd gives each raised service the signal, a raised
/// program of atomos's that runs has said `detail-raised` into the record
/// from inside its unit -- one at least, where any runs -- and, `system`
/// raised, the service manager's debug is in the journal.
fn detail_reaches_every_component(port: u16, root: &Path) {
    let said = raised_and_said(port, root);
    let signal = format!("{}=1", atomos_journal::detail::SIGNAL);
    let raised = said
        .lines()
        .filter_map(|line| line.trim().strip_prefix("raised "))
        .map(|line| line.split_whitespace().collect::<Vec<_>>())
        .collect::<Vec<_>>();
    assert!(!raised.is_empty(), "no service raised:\n{said}");
    for service in &raised {
        assert!(
            service[3..].contains(&signal.as_str()),
            "{} lacks {signal}:\n{said}",
            service[0]
        );
    }
    let recorded = said
        .lines()
        .filter_map(|line| line.trim().strip_prefix("record "))
        .collect::<Vec<_>>();
    let running = raised
        .iter()
        .filter(|service| service[1] == "atomos" && service[2] == "active")
        .map(|service| service[0])
        .collect::<Vec<_>>();
    assert!(
        running.is_empty() || running.iter().any(|unit| recorded.contains(unit)),
        "no raised program of atomos's that runs said detail-raised:\n{said}"
    );
    let manager = said
        .lines()
        .find_map(|line| line.trim().strip_prefix("manager "))
        .and_then(|count| count.trim().parse::<u64>().ok())
        .unwrap_or_else(|| panic!("no count of the manager's debug:\n{said}"));
    assert!(manager > 0, "the service manager said no debug:\n{said}");
}

/// What the start `told_in` said once it was up: from its first login to
/// its last entry, the restart asked, with the test's logins between.
fn once_up(port: u16, root: &Path, told_in: &str) -> String {
    as_root(
        port,
        root,
        &format!(
            "since=$(journalctl --boot={told_in} --identifier=sshd --output=short-unix \
             --no-pager | head -n 1 | cut -d' ' -f1 | cut -d. -f1); until=$(journalctl \
             --boot={told_in} --output=short-unix --no-pager | tail -n 1 | cut -d' ' -f1 \
             | cut -d. -f1); echo \"from $since to $until: journal $(journalctl \
             --boot={told_in} --since=@$since --until=@$until --no-pager | wc -l) entries \
             $(journalctl --boot={told_in} --since=@$since --until=@$until --output=export \
             --no-pager | wc -c) bytes, at debug $(journalctl --boot={told_in} \
             --since=@$since --until=@$until --priority=7..7 --no-pager | wc -l), the \
             manager's $(journalctl --boot={told_in} --since=@$since --until=@$until \
             --priority=7..7 _PID=1 --no-pager | wc -l)\""
        ),
    )
}

#[test]
#[expect(
    clippy::disallowed_macros,
    reason = "test code writes its own standard error, granted by place as clippy.toml's allow-print-in-tests grants the print lints (ci/owners.tsv)"
)]
fn a_machine_raised_to_debug_keeps_its_record_on_its_pool_across_a_restart() {
    // The pooled machine, restarted in place: one at a time, raised to
    // what its build's record says it needs.
    let _machines = qemu::declared(Machines::of(
        1,
        ORDINARY.memory.max(crate::image_at_most()),
        Display::OF_A_MACHINE,
    ));
    let at = workspace();
    let own = pooled_built_changed(&at, raised, &[]);
    let (machine, port) = pooled_started_as(&at, &at, &own, (None, &[]));
    let said = machine.until(&[ROUND], Timeout::Boot.duration()).plain();
    let root = at.join("keys/ssh-root");
    root_logs_in(&machine, port, &root);
    // The record's place first: claims of the machine are about it.
    kept_apart(port, &root);
    every_claim_it_makes_about_itself(&said, &[], 20);
    assert!(
        said.transcript()
            .contains("TESTD ok diagnostics:record_listens "),
        "diagnostics:record_listens was not held:\n{}",
        tail(said.transcript())
    );
    detail_reaches_every_component(port, &root);
    eprintln!("MEASURED at the first start:\n{}", volume(port, &root));

    // A line told to the record, synced to its file on the pool, and the
    // machine restarted as a person asks: the record holds it at the start
    // after, under the boot it was told in -- named by its identity, since
    // the record lists only the boots it holds entries of.
    let kept = unique_mark();
    let restarted_at = as_root(
        port,
        &root,
        &format!(
            "systemctl start {RECORD_SERVICE} && logger --socket={RECORD_LOG} \
             --tag={IDENTIFIER} 'kept {kept}' && journalctl --namespace=atomos-record --sync \
             && date +%s && cat {BOOT_ID}"
        ),
    );
    let told_in = boot_of(&restarted_at);
    as_root(port, &root, RESTART);
    let again = machine.waiting_for(
        &format!("{ROUND:?} twice"),
        Timeout::Boot.duration() * 2,
        |said| said.transcript().matches(ROUND).count() >= 2,
    );
    root_logs_in(&machine, port, &root);
    let before = as_root(
        port,
        &root,
        &format!(
            "journalctl --namespace=atomos-record --boot={told_in} --identifier={IDENTIFIER} \
             --output=cat --no-pager; journalctl --namespace=atomos-record --list-boots \
             --no-pager"
        ),
    );
    assert!(
        before.contains(&format!("kept {kept}")),
        "the record did not keep its line across the restart:\n{before}\n{}",
        tail(&plain(&again))
    );
    eprintln!("MEASURED at the second start:\n{}", volume(port, &root));
    eprintln!(
        "MEASURED the first start once up, its restart asked at {}: {}",
        restarted_at.lines().next().unwrap_or_default(),
        once_up(port, &root, &told_in)
    );

    // Measured, not held: what of the record a reset loses at its sync
    // interval of 15 s. Lines told one after the other for 20 s, each with
    // its moment by the machine's clock, the reset pressed as the last is
    // told; the start after reads how many, and the newest, its file kept.
    let window = as_root(
        port,
        &root,
        &format!(
            "systemctl start {RECORD_SERVICE}; end=$(( $(date +%s) + 20 )); line=0; while [ \
             \"$(date +%s)\" -lt \"$end\" ]; do line=$((line + 1)); logger \
             --socket={RECORD_LOG} --tag={IDENTIFIER} \"window $line at $(date +%s.%N)\"; \
             done; echo \"told $line lines\"; date +%s.%N; cat {BOOT_ID}"
        ),
    );
    let reset_in = boot_of(&window);
    machine
        .reset()
        .unwrap_or_else(|why| panic!("the reset: {why}"));
    let reset = machine.waiting_for(
        &format!("{ROUND:?} three times"),
        Timeout::Boot.duration() * 2,
        |said| said.transcript().matches(ROUND).count() >= 3,
    );
    root_logs_in(&machine, port, &root);
    let survived = as_root(
        port,
        &root,
        &format!(
            "journalctl --namespace=atomos-record --boot={reset_in} --identifier={IDENTIFIER} \
             --output=short-unix --no-pager | grep -c window; journalctl \
             --namespace=atomos-record --boot={reset_in} --identifier={IDENTIFIER} \
             --output=short-unix --no-pager | tail -n 1"
        ),
    );
    eprintln!(
        "MEASURED a reset: told up to\n{window}\nthe start after read\n{survived}\n{}",
        tail(&plain(&reset))
    );
    drop(machine);
}
/// The state pool's reserve unit, which lays the record's place: the
/// pooled machine's pool is `data`.
const LAYING: &str = "atomos-pool-reserve-data.service";

/// The drop-in a run writes over [`LAYING`] to have it act as an image
/// without the block would: its word `no-record` in place of `record`. It
/// is the running system's alone, below `/run`: the machine's next start
/// is the image's as built, which raises detail.
const UNRECORDED: &str =
    "/run/systemd/system/atomos-pool-reserve-data.service.d/90-unrecorded.conf";

/// The record's journald's sockets, which an image without the block
/// does not listen on.
const RECORD_SOCKETS: &str =
    "systemd-journald@atomos-record.socket systemd-journald-varlink@atomos-record.socket";

/// The record's place in the journal's directory, as a script names it.
const PLACE: &str = "/var/log/journal/$(cat /etc/machine-id).atomos-record";

/// The script that lays the place again as an image without the block
/// would: [`UNRECORDED`] written -- the unit's own command, its word
/// `record` said `no-record`, and nothing else changed -- and [`LAYING`]
/// started again.
fn unrecorded_by() -> String {
    format!(
        "mkdir -p \"$(dirname {UNRECORDED})\" && {{ echo '[Service]'; echo 'ExecStart='; sed -n \
         's/^\\(ExecStart=.* reserve data [0-9]* \\)record /\\1no-record /p' \
         /etc/systemd/system/{LAYING}; }} > {UNRECORDED} && grep -c ' no-record ' {UNRECORDED} \
         && systemctl daemon-reload && systemctl restart {LAYING}"
    )
}

/// What this start said of the record's place: what is there, and what
/// [`LAYING`] said of it at this start.
fn place_said(port: u16, root: &Path) -> String {
    as_root(
        port,
        root,
        &format!(
            "if [ -L {PLACE} ]; then echo \"link $(readlink {PLACE})\"; elif [ -d {PLACE} ]; \
             then echo directory; elif [ -e {PLACE} ]; then echo other; else echo absent; fi; \
             journalctl --boot --unit={LAYING} --output=cat --no-pager | grep -e \
             \"record's place\" -e \"machine's ID\" || true"
        ),
    )
}

/// How a test restarts the machine: as root, the restart queued two
/// seconds on so that the asking shell returns first -- no key ends a
/// machine's run (D-20261229-2358-3).
const RESTART: &str = "systemd-run -q --no-block --on-active=2 systemctl reboot";

/// The machine restarted as root asks it ([`RESTART`]), and logged into
/// again: `starts` rounds said by then; what it said.
fn rebooted_and_logged_in(
    machine: &atomos_testkit::qemu::Machine,
    port: u16,
    root: &Path,
    starts: usize,
) -> atomos_testkit::qemu::Said {
    as_root(port, root, RESTART);
    let said = machine.waiting_for(
        &format!("{ROUND:?} {starts} times"),
        Timeout::Boot.duration() * 2,
        |said| said.transcript().matches(ROUND).count() >= starts,
    );
    root_logs_in(machine, port, root);
    said
}

/// Verifies: decision 0352 section 6 as amended 2027-01-01 (the record's
/// link laid by the state pool's reserve unit, both ways, the same at
/// every start; a non-link never removed). Technique: state transitions
/// on one pool -- raised, lowered, raised again by a restart -- and a
/// breaker. Oracle: specification (the coordinator's ruling of 2027-01-01
/// on diagnosticdetail, (b)), and `kept_apart` as it stands.
///
/// The image raises detail. Lowered, the record's journald is stopped and
/// its sockets masked, as an image without the block has none, and the
/// reserve unit acts again as such an image's does (its word `no-record`,
/// by a drop-in below `/run`, which the machine's next start no longer
/// holds): the link is taken away. The restart that follows is the
/// image's as built, raised again: the link is laid again before the
/// record's journald starts. The breaker keeps the word `no-record` with
/// the record's journald running: the link is left out, and `kept_apart`
/// is red. A directory at the place, as journald makes it where it keeps
/// its files without the link, is refused at the next laying and kept,
/// until an administrator removes it.
#[test]
fn the_record_s_link_is_laid_raised_taken_away_lowered_and_laid_again_across_restarts() {
    // The pooled machine, restarted in place: one at a time, raised to
    // what its build's record says it needs.
    let _machines = qemu::declared(Machines::of(
        1,
        ORDINARY.memory.max(crate::image_at_most()),
        Display::OF_A_MACHINE,
    ));
    let at = workspace();
    let own = pooled_built_changed(&at, raised, &[]);
    let (machine, port) = pooled_started_as(&at, &at, &own, (None, &[]));
    let started = machine.until(&[ROUND], Timeout::Boot.duration());
    let root = at.join("keys/ssh-root");
    root_logs_in(&machine, port, &root);
    kept_apart(port, &root);
    let first = place_said(port, &root);
    assert!(
        first.lines().next() == Some("link /var/log/atomos-record"),
        "{first}\n{}",
        tail(started.transcript())
    );
    // The claim that every process is confined asked the record's journald
    // while it ran -- it starts a namespace's journald whose socket listens
    // before it asks -- and let it through as its debt row (Q-746) at its
    // first asking, never held only once the instance had ended.
    let judged = started
        .transcript()
        .lines()
        .find(|line| line.contains("hardening:apparmor/every_process_profiled"))
        .unwrap_or_default();
    assert!(
        judged.contains("TESTD ok") && !judged.contains("held after failing"),
        "{judged}"
    );

    // Lowered: the link taken away, nothing left at the place.
    as_root(
        port,
        &root,
        &format!(
            "systemctl mask --runtime --now {RECORD_SOCKETS} && systemctl stop \
             {RECORD_SERVICE} && {}",
            unrecorded_by()
        ),
    );
    let lowered = place_said(port, &root);
    assert!(lowered.lines().next() == Some("absent"), "{lowered}");
    assert!(lowered.contains("taken away"), "{lowered}");

    // Raised again by the next start, the image's as built: laid again,
    // the record kept apart as before.
    drop(rebooted_and_logged_in(&machine, port, &root, 2));
    let again = place_said(port, &root);
    assert!(
        again.lines().next() == Some("link /var/log/atomos-record"),
        "{again}"
    );
    assert!(
        again.contains("linked to /var/log/atomos-record"),
        "{again}"
    );
    kept_apart(port, &root);

    // The breaker: the link left out where the record's journald runs.
    as_root(port, &root, &unrecorded_by());
    as_root(
        port,
        &root,
        &format!(
            "systemctl restart {RECORD_SERVICE} && logger --socket={RECORD_LOG} \
             --tag={IDENTIFIER} 'without its link' && journalctl --namespace=atomos-record \
             --sync"
        ),
    );
    let broken = std::panic::catch_unwind(|| kept_apart(port, &root));
    assert!(
        broken.is_err(),
        "kept_apart held without the link: the breaker proved nothing"
    );

    // A directory at the place, as journald makes it once it keeps its
    // files there -- made by hand where it has made none yet -- is refused
    // and kept, then removed by hand, and the link laid again by the unit's
    // next start.
    let made = place_said(port, &root);
    assert!(
        matches!(made.lines().next(), Some("directory" | "absent")),
        "{made}"
    );
    let refused = as_root(
        port,
        &root,
        &format!(
            "mkdir -p {PLACE} && rm {UNRECORDED} && systemctl daemon-reload; systemctl restart \
             {LAYING}; systemctl show --property=Result {LAYING}; test -d {PLACE} && ! test -L \
             {PLACE} && echo kept"
        ),
    );
    assert!(
        refused.contains("Result=exit-code") && refused.contains("kept"),
        "{refused}\n{}",
        place_said(port, &root)
    );
    let said = place_said(port, &root);
    assert!(said.contains("is a directory, not a link"), "{said}");
    as_root(
        port,
        &root,
        &format!("systemctl stop {RECORD_SERVICE} && rm -r {PLACE} && systemctl restart {LAYING}"),
    );
    let mended = place_said(port, &root);
    assert!(
        mended.lines().next() == Some("link /var/log/atomos-record"),
        "{made}\n{mended}"
    );
    drop(machine);
}
