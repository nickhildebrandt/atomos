// SPDX-License-Identifier: Apache-2.0

//! A kernel that panics leaves its record, stage 3 (roadmap M7.49, decision
//! 0250): a machine on its pool, made to panic as a kernel bug would
//! (`echo c > /proc/sysrq-trigger`), restarts by itself ten seconds after
//! (`kernel.panic`), and at that start `systemd-pstore` reads the end of the
//! panicked kernel's log out of the firmware's store into the journal --
//! the line the test wrote to the kernel's log before it, and the panic's own
//! -- while the journal kept on the pool still holds what the boot before
//! said at the critical level; every claim holds again, nothing is left
//! unread in the store. And the breaker: the store taken from the kernel
//! (`rmmod efi_pstore`), a second panic leaves no record, and the read-back
//! that held fails.
//!
//! And a program that crashes, which leaves no copy of its memory anywhere
//! and is said once in the journal (§12d; makeshift B3-30): the kernel hands
//! it to systemd's handler, which keeps no core. And the breaker: the
//! handler told to keep the memory on the disk, and a crash after leaves its
//! file, which the same look finds.

use std::path::Path;

use atomos_config::expectations::reading::TESTD;
use atomos_testkit::qemu::{Machine, plain, workspace};
use atomos_testkit::timeout::Timeout;

use crate::acceptance::booted::{every_claim_it_makes_about_itself, reported_at, tail};
use crate::acceptance::pooled::{as_root, booted_on_its_pool};

/// What the kernel says as `sysrq` makes it panic, on the console and in
/// the record it leaves.
const PANICKED: &str = "Kernel panic - not syncing: sysrq triggered crash";

/// What the daemon of every start of the machine says last of its first
/// round, once, on its own line.
const ROUND: &str = "TESTD summary";

/// The identifier the test's own lines go into the journal under.
const IDENTIFIER: &str = "atomos-crash";

#[test]
fn a_kernel_that_panics_is_read_back_after_it_starts_again_and_not_once_pstore_is_off() {
    let at = workspace();
    let (machine, port, root, _, answered) = booted_on_its_pool(&at);
    for claim in [
        "health:crash_store",
        "health:crash_room",
        "health:crash_records_read",
        "health:crash_records_journalled",
    ] {
        assert!(
            answered.contains(&format!("TESTD ok {claim} ")),
            "{claim} was not held at the first start:\n{}",
            tail(&answered)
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
    // critical line of the boot before in the journal on the pool.
    let mark = panicked(&machine, port, &root, 2);
    let after = as_root(port, &root, &read_back(&mark));
    eprintln!("read back:\n{after}");
    assert!(
        after.contains(&format!("recorded {mark}")) && after.contains(&format!("{PANICKED}\n")),
        "the panic's record was not read into the journal:\n{after}\n{}",
        tail(&plain(&machine.said()))
    );
    assert!(
        after.contains(&format!("kept before {mark}")),
        "the boot before's critical line is not in the journal on the pool:\n{after}"
    );
    // And out of the firmware's store: the backend loaded again finds no
    // record there, whatever efivarfs still lists from its mount.
    assert!(
        after.contains("in the store 0\n"),
        "the record was left in the firmware's store:\n{after}"
    );
    // Its second start, after the panic: every answer its summary counts read.
    let round = reported_at(&machine, 1, Timeout::Boot);
    every_claim_it_makes_about_itself(&round, &[], 20);
    assert!(
        round.contains("TESTD ok health:crash_records_read "),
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
    let broken = panicked(&machine, port, &root, 3);
    let after = as_root(port, &root, &read_back(&broken));
    eprintln!("read back with pstore off:\n{after}");
    assert!(
        !after.contains(&format!("recorded {broken}")) && after.contains("records 0"),
        "a record was read back though pstore wrote nowhere:\n{after}"
    );
    drop(machine);
}

/// `systemd-coredump`'s message of a crash it handled, by its identifier
/// (`sd-messages.h`, `SD_MESSAGE_COREDUMP`).
const CRASH_HANDLED: &str = "fc2e22bc6ee647b6b90729ab34a250b1";

/// Where `systemd-coredump` keeps a crash's memory, told to keep it on the
/// disk (`Storage=external`).
const KEPT_CRASHES: &str = "/var/lib/systemd/coredump";

/// A drop-in that tells `systemd-coredump` to keep a crash's memory on the
/// disk, read after the hardening module's, for the breaker.
const KEEPING: &str = "/run/systemd/coredump.conf.d/zz-atomos-broken.conf";

/// A drop-in that lifts what of the hardening module's ceiling keeps the
/// handler from naming a copy -- `ProcSubset=pid`, which hides the boot's
/// identifier under `/proc/sys` -- read after the module's, for the breaker.
const UNHIDDEN: &str = "/run/systemd/system/systemd-coredump@.service.d/zz-atomos-broken.conf";

#[test]
fn a_program_that_crashes_leaves_no_copy_of_its_memory_and_is_said_once_in_the_journal() {
    // Requirement (§12d, makeshift B3-30): a program that crashes leaves no
    // copy of its memory on any file system the machine writes, and the
    // crash is said in the journal, once, naming the program. Technique: a
    // shell that crashes itself on purpose (`SIGSEGV`, whose action is a
    // core) in a directory it may write, as root and as an account of its
    // own (`nobody`), the handler's service under the module's ceiling --
    // what it keeps of root's power measured by the crash it says; then the
    // breaker -- the handler told to keep it, which under the ceiling it
    // still cannot, and with the ceiling's `ProcSubset=pid` lifted too
    // does -- and a crash each time, the second of which the same look
    // must find. Oracle: the journal's entries of systemd-coredump's
    // message for the process -- none holding its memory --, and every file
    // a crash could have left on every file system mounted writable.
    let at = workspace();
    let (machine, port, root, _, answered) = booted_on_its_pool(&at);
    for claim in [
        "hardening:core_dumps",
        "hardening:core_dumps/kept",
        "hardening:core_dumps/read",
        "hardening:core_dumps/setuid",
    ] {
        assert!(
            answered.contains(&format!("TESTD ok {claim} ")),
            "{claim} was not held:\n{}",
            tail(&answered)
        );
    }
    // The handler's service under the ceiling: of root's power, what
    // dropping to the crashed program's user takes, and nothing else.
    let bounded = as_root(
        port,
        &root,
        "systemctl show -P CapabilityBoundingSet systemd-coredump@ceiling.service",
    );
    assert_eq!(
        bounded.trim(),
        "cap_setgid cap_setuid cap_setpcap",
        "systemd-coredump@.service is not under the module's ceiling"
    );
    let kept = crashed(port, &root, "");
    eprintln!("crashed, kept nothing:\n{kept}");
    assert!(
        kept.contains("said 1\n")
            && kept.contains("Process ")
            && kept.contains(" (sh) of user 0 ")
            && kept.contains("memory 0\n"),
        "the crash was not said once in the journal, naming the program and holding none of its memory:\n{kept}"
    );
    assert!(
        kept.contains("left:\nend\n"),
        "the crash left a file behind:\n{kept}"
    );
    // A program of an account's: said as the account's, the service having
    // dropped to it under the ceiling.
    let theirs = crashed(
        port,
        &root,
        "setpriv --reuid=65534 --regid=65534 --clear-groups ",
    );
    eprintln!("crashed as nobody, kept nothing:\n{theirs}");
    assert!(
        theirs.contains("said 1\n")
            && theirs.contains(" (sh) of user 65534 ")
            && theirs.contains("memory 0\n")
            && theirs.contains("left:\nend\n"),
        "an account's crash was not said once in the journal, naming it, or left a copy:\n{theirs}"
    );

    // Broken: the handler told to keep the memory on the disk. Under the
    // ceiling it still keeps none: it cannot name the copy, the boot's
    // identifier hidden from it (measured 2026-12-25: "Failed to determine
    // coredump file name").
    as_root(
        port,
        &root,
        &format!(
            "mkdir -p {dir} && printf '[Coredump]\\nStorage=external\\nProcessSizeMax=1G\\n' > {KEEPING}",
            dir = Path::new(KEEPING).parent().expect("a directory").display()
        ),
    );
    let told = crashed(port, &root, "");
    eprintln!("crashed, told to keep, under the ceiling:\n{told}");
    assert!(
        told.contains("said 1\n") && told.contains("left:\nend\n"),
        "a crash the handler was told to keep was kept under the ceiling, or not said:\n{told}"
    );
    // And the ceiling's hiding lifted too: the copy is kept, and the same
    // look finds what the crash left.
    as_root(
        port,
        &root,
        &format!(
            "mkdir -p {dir} && printf '[Service]\\nProcSubset=all\\n' > {UNHIDDEN} && \
            systemctl daemon-reload",
            dir = Path::new(UNHIDDEN).parent().expect("a directory").display()
        ),
    );
    let broken = crashed(port, &root, "");
    eprintln!("crashed, kept:\n{broken}");
    assert!(
        broken.contains(&format!("left:\n{KEPT_CRASHES}/core.sh.")),
        "a crash the handler was told to keep left no file the look finds:\n{broken}"
    );
    as_root(
        port,
        &root,
        &format!(
            "rm {KEEPING} {UNHIDDEN} && systemctl daemon-reload && rm -f {KEPT_CRASHES}/core.sh.*"
        ),
    );
    drop(machine);
}

/// What a crash of a shell that sends itself `SIGSEGV` left -- crashed as
/// root, or as whom `as_whom` -- a command's words before the shell's --
/// makes it, in a directory it may write, its limit for a core as high as it goes,
/// and by its own hand, so the process that crashes is the shell `sh` once
/// it runs, never the copy of the test's shell before its `execve`: how many
/// of systemd-coredump's messages name its process this boot, once the test
/// daemon saw the first within a minute (`journal-says`), then that message,
/// then how many of those entries hold the crash's memory (`COREDUMP=`),
/// then every regular file named as a core is, made since the crash, on
/// each file system mounted writable, and `end`; and, for a crash not
/// said, the handler's own last lines.
fn crashed(port: u16, root: &Path, as_whom: &str) -> String {
    as_root(
        port,
        root,
        &format!(
            "set -e; touch /run/atomos-crash-mark; cd /var/tmp; ulimit -c unlimited; \
            {as_whom}sh -c 'kill -SEGV $$' & pid=$!; wait $pid || true; \
            {TESTD} journal-says --within 60 --contains \"Process $pid \" -- --boot \
            MESSAGE_ID={CRASH_HANDLED} COREDUMP_PID=$pid || true; \
            echo \"said $(journalctl --boot --no-pager --output=cat MESSAGE_ID={CRASH_HANDLED} \
            COREDUMP_PID=$pid | grep -c \"^Process $pid \" || true)\"; \
            journalctl --boot --no-pager --output=cat MESSAGE_ID={CRASH_HANDLED} COREDUMP_PID=$pid; \
            echo \"memory $(journalctl --boot --no-pager --output=verbose MESSAGE_ID={CRASH_HANDLED} \
            COREDUMP_PID=$pid | grep -c '^ *COREDUMP=' || true)\"; \
            echo left:; \
            findmnt -rn -O rw -o TARGET | while read -r mounted; do \
            case $mounted in /proc*|/sys*|/dev*) continue ;; esac; \
            find \"$mounted\" -xdev -type f -newer /run/atomos-crash-mark \\( -name 'core' -o \
            -name 'core.*' \\) -print 2>/dev/null; done | sort -u; \
            echo end; echo handler:; journalctl --boot --no-pager --output=cat \
            SYSLOG_IDENTIFIER=systemd-coredump | tail -n 4; rm /run/atomos-crash-mark"
        ),
    )
}

/// The machine made to panic once it has said what it is about to, and
/// waited for until its next start's round, the `boots`th: the mark its
/// lines before carry. Written to the kernel's log, which the record holds;
/// and said to the journal at the critical level, which journald writes
/// to the pool at once, and at the informational one, which it writes when
/// it next syncs -- what became of that one said, not held. The reset the
/// panic ends in is declared to the daemon's line before it is caused: a
/// record it cut is the test's doing, not a defect.
fn panicked(machine: &Machine, port: u16, root: &Path, boots: usize) -> String {
    let mark = format!(
        "{:x}",
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("after the epoch")
            .as_nanos()
    );
    machine.declare_reset();
    as_root(
        port,
        root,
        &format!(
            "echo '<2>atomos-crash recorded {mark}' > /dev/kmsg && \
            echo 'kept before {mark}' | systemd-cat -t {IDENTIFIER} -p crit && \
            echo 'informed before {mark}' | systemd-cat -t {IDENTIFIER} -p info && \
            setsid nohup sh -c 'sleep 2; echo c > /proc/sysrq-trigger' \
            </dev/null >/dev/null 2>&1 &"
        ),
    );
    // Its `boots`th start reported, counted from 1 as its daemon began each.
    let answered =
        machine.waiting_for_answers(Timeout::Boot, |answered| reported_in(answered, boots));
    let said = machine.said();
    // A panic for each start after the first: the machine started again
    // because it panicked, not for another reason.
    assert!(
        reported_in(&answered, boots) && said.matches(PANICKED).count() >= boots - 1,
        "the machine did not panic and start again:\n{}\nits daemon answered:\n{}",
        tail(&plain(&said)),
        tail(&answered)
    );
    mark
}

/// Whether the daemon's start `boots`, counted from 1, said its summary in
/// what it `answered` on its line.
fn reported_in(answered: &str, boots: usize) -> bool {
    atomos_test_world::answer::boots(answered)
        .get(boots - 1)
        .is_some_and(|said| said.lines().any(|line| line.starts_with(ROUND)))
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
