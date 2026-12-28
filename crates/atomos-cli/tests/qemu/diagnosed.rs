// SPDX-License-Identifier: Apache-2.0

//! The machine's one switch for detail on a booted machine (decision 0352,
//! roadmap M7.73): the pooled machine, its image raising `everything`,
//! holds every claim it makes -- `diagnostics:detail_reaches_every_component`
//! and `diagnostics:record_listens` among them -- and its diagnostic record,
//! journald's namespace `atomos-record` on its own dataset of the pool,
//! keeps what it was told across a restart. And what measurement 0351 asks
//! of a booted machine: how much the kernel and systemd say at debug at its
//! start, which goes to the main journal, and what of the record a reset
//! loses -- the machine started again at once, nothing shut down, as a power
//! cut would.

use std::fmt::Write as _;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use atomos_testkit::qemu::{plain, workspace};
use atomos_testkit::timeout::Timeout;
use atomos_vault::administrator::Day;

use crate::acceptance::booted::{every_claim_it_makes_about_itself, tail};
use crate::acceptance::pooled::{as_root, pooled_built_changed, pooled_started_as};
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
    let at = workspace();
    let own = pooled_built_changed(&at, raised, &[]);
    let (machine, port) = pooled_started_as(&at, &at, &own, (None, &[]));
    let said = machine.until(&[ROUND], Timeout::Boot.duration()).plain();
    let root = at.join("keys/ssh-root");
    root_logs_in(&machine, port, &root);
    // The record's place first: claims of the machine are about it.
    kept_apart(port, &root);
    every_claim_it_makes_about_itself(&said, &[], 20);
    for claim in [
        "diagnostics:detail_reaches_every_component",
        "diagnostics:record_listens",
    ] {
        assert!(
            said.transcript().contains(&format!("TESTD ok {claim} ")),
            "{claim} was not held:\n{}",
            tail(said.transcript())
        );
    }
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
    machine
        .press_together(&["ctrl", "alt", "delete"])
        .unwrap_or_else(|why| panic!("Ctrl-Alt-Del: {why}"));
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
