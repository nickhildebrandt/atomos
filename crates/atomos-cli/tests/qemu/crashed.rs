// SPDX-License-Identifier: Apache-2.0

//! A kernel that panics leaves its record, stage 3 (roadmap M7.49, decision
//! 0250): a machine on its pool, made to panic as a kernel bug would
//! (`sysrq`'s crash, by the keyboard), restarts by itself ten seconds after
//! (`kernel.panic`), and at that start `systemd-pstore` reads the end of the
//! panicked kernel's log out of the firmware's store into the journal --
//! the line the test wrote to the kernel's log before it, and the panic's own
//! -- while the journal kept on the pool still holds what the boot before
//! had synced; every claim holds again, nothing is left
//! unread in the store. And the breaker: the store taken from the kernel
//! (`rmmod efi_pstore`), a second panic leaves no record, and the read-back
//! that held fails.

use std::path::Path;

use atomos_qemu::machine::Display;
use atomos_testkit::qemu::{self, Machine, Machines, plain, workspace};
use atomos_testkit::timeout::Timeout;

use crate::acceptance::atomos_test::image_at_most;
use crate::acceptance::booted::{every_claim_it_makes_about_itself, reported, tail};
use crate::acceptance::login::handed_as;
use crate::acceptance::pooled::{ORDINARY, as_root, booted_on_its_pool};

/// What the kernel says as `sysrq` makes it panic, on the console and in
/// the record it leaves.
const PANICKED: &str = "Kernel panic - not syncing: sysrq triggered crash";

/// What every start of the machine says last of its first round, once.
const ROUND: &str = "TESTD summary";

/// The identifier the test's own lines go into the journal under.
const IDENTIFIER: &str = "atomos-crash";

/// What the kernel's `sysrq` is set to for the panic alone: its debugging
/// dumps, which the crash is one of (`SYSRQ_ENABLE_DUMP`, the crash's
/// `enable_mask` in the kernel's drivers/tty/sysrq.c). Every start sets it
/// back to 0 (`hardening:sysrq`), which the round after the panic holds.
const SYSRQ_CRASH: u8 = 8;

#[test]
#[expect(
    clippy::disallowed_macros,
    reason = "test code writes its own standard error, granted by place as clippy.toml's allow-print-in-tests grants the print lints (ci/owners.tsv)"
)]
fn a_kernel_that_panics_is_read_back_after_it_starts_again_and_not_once_pstore_is_off() {
    // The pooled machine, its image held to no floor, raised to what its
    // build's record says it needs: no more than an image whose UKI is half
    // the ESP needs.
    let _machines = qemu::declared(Machines::of(
        1,
        ORDINARY.memory.max(image_at_most()),
        Display::OF_A_MACHINE,
    ));
    let at = workspace();
    let (machine, port, root, said) = booted_on_its_pool(&at);
    for claim in [
        "health:crash_store",
        "health:crash_room",
        "health:crash_records_read",
        "health:crash_records_journalled",
    ] {
        assert!(
            reported(&said)
                .iter()
                .any(|line| line.starts_with(&format!("TESTD ok {claim} "))),
            "{claim} was not held at the first start:\n{}",
            tail(&said)
        );
    }
    // What the machine is before anything is done to it, kept in the test's
    // output as evidence: the store, its room, and the boots its journal
    // holds.
    eprintln!(
        "before:\n{}",
        as_root(
            port,
            &root,
            "cat /sys/module/pstore/parameters/backend; stat -f -c 'efivarfs %a blocks of %S, \
             %b in all' /sys/firmware/efi/efivars; ls -A /sys/fs/pstore; journalctl \
             --list-boots --no-pager"
        )
    );

    // Read back: the mark in the record, the panic's line beside it, and the
    // lines the boot before synced, in the journal on the pool.
    let (mark, from) = panicked(&machine, port, &root, 2);
    let after = as_root(port, &root, &read_back(&mark));
    eprintln!("read back:\n{after}");
    assert!(
        after.contains(&format!("recorded {mark}")) && after.contains(&format!("{PANICKED}\n")),
        "the panic's record was not read into the journal:\n{after}\n{}",
        tail(&plain(&machine.said()))
    );
    assert!(
        after.contains(&format!("kept before {mark}\n"))
            && after.contains(&format!("informed before {mark}\n")),
        "the boot before's lines, synced before the panic, are not in the journal on the pool:\n{after}"
    );
    // And out of the firmware's store: the backend loaded again finds no
    // record there, whatever efivarfs still lists from its mount.
    assert!(
        after.contains("in the store 0\n"),
        "the record was left in the firmware's store:\n{after}"
    );
    let round = machine.transcript().since(from);
    every_claim_it_makes_about_itself(&round, &[], 20);
    assert!(
        reported(&round)
            .iter()
            .any(|line| line.starts_with("TESTD ok health:crash_records_read ")),
        "a record was left unread in the store:\n{}",
        tail(&round)
    );

    // Broken: the store taken from the kernel, pstore writes nowhere, and
    // the panic after leaves nothing to read back.
    let unregistered = as_root(
        port,
        &root,
        "rmmod efi_pstore && echo \"backend $(cat /sys/module/pstore/parameters/backend)\"",
    );
    assert!(
        unregistered.contains("backend (null)"),
        "efi_pstore did not let pstore go:\n{unregistered}"
    );
    let (broken, _) = panicked(&machine, port, &root, 3);
    let after = as_root(port, &root, &read_back(&broken));
    eprintln!("read back with pstore off:\n{after}");
    assert!(
        !after.contains(&format!("recorded {broken}")) && after.contains("records 0"),
        "a record was read back though pstore wrote nowhere:\n{after}"
    );
    drop(machine);
}

#[test]
#[ignore = "a measurement: run it with --ignored when journald's or OpenZFS's release moves, or what keeps a critical line through a panic is asked again (measurement 0460)"]
fn what_keeps_a_critical_line_through_a_panic_is_measured() {
    // The pooled machine, declared as the test above declares it.
    let _machines = qemu::declared(Machines::of(
        1,
        ORDINARY.memory.max(image_at_most()),
        Display::OF_A_MACHINE,
    ));
    critical_lines_measured(&workspace());
}

/// The machine made to panic once what it said is kept, and waited for
/// until its next start's round, the `boots`th: the mark its lines before
/// carry, and how long its daemon's transcript was just before the panic
/// was set off -- where the next start's lines begin. Written to the kernel's log, which the record holds; and said to
/// the journal at the critical level and at the informational one, which
/// journald has written to the pool once `journalctl --sync` returns
/// (journalctl(1): every line said before it is on the disk). journald's
/// own sync at a critical line is no such promise: it hands the sync to a
/// thread, which the next line written cancels if it comes before the
/// thread's `fsync` (measurement 0460). The panic is then asked from
/// outside, by the keyboard's `SysRq` and `c` (the kernel's `sysrq` allowed
/// its crash for this start alone, [`SYSRQ_CRASH`]), so that it comes after
/// root's session has answered, and at no time the test guesses.
fn panicked(machine: &Machine, port: u16, root: &Path, boots: usize) -> (String, usize) {
    let mark = format!(
        "{:x}",
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("after the epoch")
            .as_nanos()
    );
    let from = machine.transcript().len();
    as_root(
        port,
        root,
        &format!(
            "echo '<2>atomos-crash recorded {mark}' > /dev/kmsg && \
             echo 'kept before {mark}' | systemd-cat -t {IDENTIFIER} -p crit && \
             echo 'informed before {mark}' | systemd-cat -t {IDENTIFIER} -p info && \
             journalctl --sync && sysctl --quiet --write kernel.sysrq={SYSRQ_CRASH}"
        ),
    );
    machine
        .press_together(&["alt", "sysrq", "c"])
        .unwrap_or_else(|why| panic!("QEMU did not press SysRq and c: {why}"));
    let said = machine.waiting_for(
        &format!("{ROUND:?} {boots} times"),
        Timeout::Boot.duration(),
        |said| said.transcript().matches(ROUND).count() >= boots,
    );
    // A panic for each start after the first: the machine started again
    // because it panicked, not for another reason.
    assert!(
        said.transcript().matches(ROUND).count() >= boots
            && said.matches(PANICKED).count() >= boots - 1,
        "the machine did not panic and start again:\n{}",
        tail(&plain(&said))
    );
    (mark, from)
}

/// What a script asks of this start's journal and the one before: how many
/// records `systemd-pstore` read in, each record's lines that carry `mark`
/// or the panic, and the boot before's lines of the test's; and of the
/// firmware's store, its room, how many parts efivarfs lists -- the names
/// it found as it was mounted -- and how many records the backend, loaded
/// again, finds there. `systemd-pstore`'s lines are found by its name and
/// root's account (`_UID`, which journald takes from the socket), never by
/// its unit: journald learns a datagram's unit from its sender's `/proc`,
/// and `systemd-pstore`, a oneshot early in the start, may have ended
/// before journald reads its lines (decision 0256 §1).
fn read_back(mark: &str) -> String {
    format!(
        "exported() {{ journalctl --boot --no-pager --output=export \
         SYSLOG_IDENTIFIER=systemd-pstore _UID=0; }}; \
         echo \"records $(exported | grep -ac '^MESSAGE=PStore ')\"; \
         exported | grep -a -e {mark} -e '{PANICKED}' | sed 's/^.*\\] //'; \
         journalctl --boot=-1 --no-pager --output=cat --identifier={IDENTIFIER}; \
         echo \"pstore shows: $(ls -A /sys/fs/pstore)\"; \
         stat -f -c 'efivarfs %a blocks of %S free' /sys/firmware/efi/efivars; \
         echo \"listed $(ls -A /sys/firmware/efi/efivars | grep -c '^dump-type0-')\"; \
         rmmod efi_pstore && modprobe efi_pstore && \
         echo \"in the store $(ls -A /sys/fs/pstore | wc -l)\""
    )
}

/// How many rounds the measurement asks of each way a critical line is
/// followed (measurement 0460).
const ROUNDS: usize = 100;

/// The ways a critical line is followed, and how long after: none behind
/// it; another in the same stream at once, a millisecond, ten and a hundred
/// after; another at once while journald's main thread runs at
/// `SCHED_FIFO` (`chrt -f`, priority 10), so that on the machine's one
/// processor the thread it starts to sync waits until journald sleeps;
/// another from a second `systemd-cat`, as [`panicked`] said them before
/// it asked journald to sync; and another at once with journald asked to
/// sync after both.
const FOLLOWED: [(&str, &str); 8] = [
    ("alone", "0"),
    ("stream", "0"),
    ("stream", "0.001"),
    ("stream", "0.01"),
    ("stream", "0.1"),
    ("held", "0"),
    ("separate", "0"),
    ("synced", "0"),
];

/// The panics the measurement makes: how the critical line is followed,
/// and whether journald hands lines at the critical level and above to the
/// kernel's log as well, which the panic's record holds.
const CRASHES: [(&str, &str, bool); 10] = [
    ("stream", "0", true),
    ("stream", "0", true),
    ("synced", "0", false),
    ("synced", "0", false),
    ("held", "0", false),
    ("held", "0", false),
    ("held", "0", false),
    ("separate", "0", false),
    ("separate", "0", false),
    ("separate", "0", false),
];

/// The sync intervals whose writes the measurement counts.
const INTERVALS: [&str; 3] = ["5min", "10s", "1s"];

/// The probe the measurement hands the machine: the kernel's trace of
/// every `fsync` of journald's system journal, a critical line said and
/// followed as asked, the panic, and what the start after reads back.
const PROBE: &str = r#"set -eu
T=/sys/kernel/tracing
journald() { systemctl show -p MainPID --value systemd-journald; }
traced() {
  [ -e "$T/trace" ] || mount -t tracefs tracefs "$T"
  pid=$(journald); fd=
  for link in /proc/"$pid"/fd/*; do
    case $(readlink "$link") in */system.journal) fd=${link##*/} ;; esac
  done
  [ -n "$fd" ] || { echo "PROBE journald $pid holds no system.journal"; exit 4; }
  echo 0 > "$T/tracing_on"; echo 0 > "$T/events/enable"; echo 4096 > "$T/buffer_size_kb"
  echo "fd == $fd" > "$T/events/syscalls/sys_enter_fsync/filter"
  echo 1 > "$T/events/syscalls/sys_enter_fsync/enable"
  echo 'comm == "systemd-journal"' > "$T/events/task/task_newtask/filter"
  echo 1 > "$T/events/task/task_newtask/enable"
}
said() {
  case $1 in
    alone) echo "<2>kept $3" | systemd-cat -t atomos-probe ;;
    stream|held) { echo "<2>kept $3"; if [ "$2" != 0 ]; then sleep "$2"; fi; echo "<6>informed $3"; } | systemd-cat -t atomos-probe ;;
    separate) echo "kept $3" | systemd-cat -t atomos-probe -p crit && echo "informed $3" | systemd-cat -t atomos-probe -p info ;;
    synced) { echo "<2>kept $3"; echo "<6>informed $3"; } | systemd-cat -t atomos-probe && journalctl --sync ;;
  esac
}
stamp() { journalctl -q -o export MESSAGE="$1" | sed -n 's/^__MONOTONIC_TIMESTAMP=//p' | head -n 1; }
round() {
  tag=$1-$2-$3-$(date +%s%N)
  traced; echo > "$T/trace"; echo 1 > "$T/tracing_on"
  if [ "$1" = held ]; then chrt -f -p 10 "$(journald)"; fi
  said "$1" "$2" "$tag"
  sleep 0.5
  if [ "$1" = held ]; then chrt -o -p 0 "$(journald)"; fi
  echo 0 > "$T/tracing_on"
  pid=$(journald); main=0; offline=0
  other=0
  for task in $(sed -n 's/^ *\(.*\)-\([0-9][0-9]*\) *\[[0-9]*\].* sys_fsync(.*/\1:\2/p' "$T/trace"); do
    case $task in
      *:"$pid") main=$((main + 1)) ;;
      journal-offline:*) offline=$((offline + 1)) ;;
      *) other=$((other + 1)) ;;
    esac
  done
  threads=$(grep -c 'task_newtask:' "$T/trace" || true)
  kept=$(stamp "kept $tag"); informed=$(stamp "informed $tag")
  echo "PROBE mode $1 delay $2 tag $tag threads $threads offline $offline main $main other $other gap $(( ${informed:-0} - ${kept:-0} ))"
}
from_kmsg() {
  tag=kmsg-$1-$(date +%s%N)
  echo "<14>atomos-probe-kmsg: $tag" > /dev/kmsg
  sleep 1
  echo "PROBE a user's line in the kernel's log, forwarding $1: in the journal $(journalctl -q -o cat -t atomos-probe-kmsg MESSAGE="$tag" | wc -l)"
}
case $1 in
  setup)
    traced; from_kmsg off
    echo "PROBE this boot's lines from the kernel's log of a facility not the kernel's: $(journalctl -b -q -o export _TRANSPORT=kernel | grep -ac '^SYSLOG_FACILITY=[1-9]' || true), by identifier:"
    journalctl -b -q -o export _TRANSPORT=kernel | sed -n 's/^SYSLOG_IDENTIFIER=//p' | sort | uniq -c
    echo "PROBE processors $(nproc) $(systemctl --version | head -n 1) zfs $(cat /sys/module/zfs/version) files $(ls /var/log/journal/*/ | tr '\n' ' ')" ;;
  rounds) for i in $(seq "$4"); do round "$2" "$3" "$i"; done ;;
  wear)
    mkdir -p /run/systemd/journald.conf.d
    printf '[Journal]\nSyncIntervalSec=%s\n' "$2" > /run/systemd/journald.conf.d/zz-atomos-probe.conf
    systemctl restart systemd-journald; traced; sleep 6
    dev=$(zpool list -vHP data | grep -o '/dev/[^[:space:]]*' | head -n 1); name=$(basename "$(readlink -f "$dev")")
    written() { read -r _ _ _ _ _ _ w _ < "/sys/class/block/$name/stat"; echo "$w"; }
    before=$(written); cp /proc/spl/kstat/zfs/zil /run/atomos-probe-zil
    echo > "$T/trace"; echo 1 > "$T/tracing_on"
    for i in $(seq "$3"); do echo "<6>load $i"; sleep 1; done | systemd-cat -t atomos-probe-load
    sleep 6
    echo 0 > "$T/tracing_on"; after=$(written)
    echo "PROBE wear interval $2 seconds $3 device $name sectors $((after - before)) fsyncs $(grep -c ' sys_fsync(' "$T/trace" || true)"
    tail -n +3 /proc/spl/kstat/zfs/zil | while read -r key _ value; do
      was=$(sed -n "s/^$key  *[0-9]*  *//p" /run/atomos-probe-zil)
      [ "$value" = "$was" ] || echo "PROBE wear interval $2 zil $key $((value - was))"
    done
    rm /run/systemd/journald.conf.d/zz-atomos-probe.conf /run/atomos-probe-zil; systemctl restart systemd-journald ;;
  crash)
    if [ "$4" = true ]; then
      mkdir -p /run/systemd/journald.conf.d
      printf '[Journal]\nForwardToKMsg=yes\nMaxLevelKMsg=crit\n' > /run/systemd/journald.conf.d/zz-atomos-probe.conf
      systemctl restart systemd-journald; from_kmsg on
    fi
    round "$2" "$3" crash
    sysctl --quiet --write kernel.sysrq="$5"
    echo "PROBE panicked by the keyboard after $(cut -d' ' -f1 /proc/uptime)" ;;
  after)
    echo "PROBE after tag $2 kept $(journalctl -b -1 -q -o cat MESSAGE="kept $2" | wc -l) informed $(journalctl -b -1 -q -o cat MESSAGE="informed $2" | wc -l) kernel $(journalctl -b -1 -q -o cat _TRANSPORT=kernel MESSAGE="kept $2" | wc -l) recorded $(journalctl -b -q -o export SYSLOG_IDENTIFIER=systemd-pstore _UID=0 | grep -ac "kept $2")"
    echo "PROBE the boot before holds $(journalctl -b -1 -q -o cat | wc -l) entries, its last:"
    journalctl -b -1 -q -o short-monotonic -n 6 --no-pager
    ls -l /var/log/journal/*/ ;;
esac
"#;

/// Measurement 0460: what keeps a line said at the critical level through
/// a kernel panic. On the pooled machine, each way of [`FOLLOWED`] asked
/// [`ROUNDS`] times with the kernel tracing every `fsync` of journald's
/// system journal; the disk's writes under a line a second at each of
/// [`INTERVALS`]; and each panic of [`CRASHES`], its round traced before
/// it and the boot before read back after it, the panic asked by the
/// keyboard once the probe has answered. Each round is counted within half
/// a second of its lines -- a sync not begun by then waits for journald's
/// timer, five minutes --, a line written to the kernel's log is looked for
/// a second after, and the writes are counted until six seconds after the
/// last line, one of OpenZFS's transaction groups (`zfs_txg_timeout`, 5 s):
/// the windows of the measurement, not waits for an outcome. Printed as
/// `PROBE` lines, and each way's count of rounds no `fsync` followed as
/// `MEASURED`.
///
/// # Panics
///
/// Where the machine does not boot or start again, or a script fails.
#[expect(
    clippy::print_stdout,
    reason = "a test's own lines, which cargo's test harness holds and shows with the test, are no tool's output (CONTRIBUTING.md §6b)"
)]
fn critical_lines_measured(at: &Path) {
    let (machine, port, root, _) = booted_on_its_pool(at);
    let probe = |arguments: &str| {
        let (handed, said) = handed_as(
            "root",
            port,
            &root,
            "cat > /run/atomos-probe",
            PROBE.as_bytes(),
        );
        assert!(handed, "the probe was not handed over: {said}");
        as_root(port, &root, &format!("bash /run/atomos-probe {arguments}"))
    };
    println!("{}", probe("setup"));
    for (mode, delay) in FOLLOWED {
        let said = probe(&format!("rounds {mode} {delay} {ROUNDS}"));
        println!("{said}\n{}", unsynced(&said));
    }
    for interval in INTERVALS {
        println!("{}", probe(&format!("wear {interval} 180")));
    }
    for (boots, (mode, delay, forwarded)) in (2..).zip(CRASHES) {
        let crashed = probe(&format!("crash {mode} {delay} {forwarded} {SYSRQ_CRASH}"));
        println!("forwarded to the kernel's log: {forwarded}\n{crashed}");
        machine
            .press_together(&["alt", "sysrq", "c"])
            .unwrap_or_else(|why| panic!("QEMU did not press SysRq and c: {why}"));
        let tag = crashed
            .split_whitespace()
            .skip_while(|word| *word != "tag")
            .nth(1)
            .expect("the round names its tag")
            .to_owned();
        let started = machine.waiting_for(
            &format!("{ROUND:?} {boots} times"),
            Timeout::Boot.duration(),
            |said| said.transcript().matches(ROUND).count() >= boots,
        );
        println!(
            "panics {} starts {}\n{}",
            started.matches(PANICKED).count(),
            started.transcript().matches(ROUND).count(),
            probe(&format!("after {tag}"))
        );
    }
    drop(machine);
}

/// The `MEASURED` line of a way's rounds: how many there were, and in how
/// many no `fsync` of the system journal followed the critical line.
fn unsynced(said: &str) -> String {
    let rounds: Vec<Vec<&str>> = said
        .lines()
        .filter(|line| line.starts_with("PROBE mode "))
        .map(|line| line.split_whitespace().collect())
        .collect();
    let field = |words: &[&str], name: &str| -> u64 {
        words
            .iter()
            .position(|word| *word == name)
            .and_then(|at| words.get(at + 1))
            .and_then(|value| value.parse().ok())
            .unwrap_or_else(|| panic!("a round without its count of {name}: {words:?}"))
    };
    let none = rounds
        .iter()
        .filter(|words| field(words, "offline") + field(words, "main") == 0)
        .count();
    let way = rounds
        .first()
        .and_then(|words| words.get(1..5))
        .map_or_else(String::new, |way| way.join(" "));
    format!(
        "MEASURED critical {way} rounds {} unsynced {none}",
        rounds.len()
    )
}
