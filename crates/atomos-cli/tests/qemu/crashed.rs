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

use std::path::Path;

use atomos_qemu::machine::Display;
use atomos_testkit::qemu::{self, Machine, Machines, plain, workspace};
use atomos_testkit::timeout::Timeout;

use crate::acceptance::atomos_test::image_at_most;
use crate::acceptance::booted::{every_claim_it_makes_about_itself, tail};
use crate::acceptance::pooled::{ORDINARY, as_root, booted_on_its_pool};

/// What the kernel says as `sysrq` makes it panic, on the console and in
/// the record it leaves.
const PANICKED: &str = "Kernel panic - not syncing: sysrq triggered crash";

/// What every start of the machine says last of its first round, once.
const ROUND: &str = "TESTD summary";

/// The identifier the test's own lines go into the journal under.
const IDENTIFIER: &str = "atomos-crash";

#[test]
fn a_kernel_that_panics_is_read_back_after_it_starts_again_and_not_once_pstore_is_off() {
    // The pooled machine, its image held to no floor, raised to what its
    // build's record says it needs: no more than an image whose UKI is half
    // the ESP needs.
    let _machines = qemu::declared(Machines::of(
        1,
        ORDINARY.memory.max(image_at_most()),
        Display::None,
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
            said.contains(&format!("TESTD ok {claim} ")),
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
    let round = second_round(&machine.said(), 2);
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

/// The machine made to panic once it has said what it is about to, and
/// waited for until its next start's round, the `boots`th: the mark its
/// lines before carry. Written to the kernel's log, which the record holds;
/// and said to the journal at the critical level, which journald writes
/// to the pool at once, and at the informational one, which it writes when
/// it next syncs -- what became of that one said, not held.
fn panicked(machine: &Machine, port: u16, root: &Path, boots: usize) -> String {
    let mark = format!(
        "{:x}",
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("after the epoch")
            .as_nanos()
    );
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
    let said = machine.waiting_for(
        &format!("{ROUND:?} {boots} times"),
        Timeout::Boot.duration(),
        |said| said.matches(ROUND).count() >= boots,
    );
    // A panic for each start after the first: the machine started again
    // because it panicked, not for another reason.
    assert!(
        said.matches(ROUND).count() >= boots && said.matches(PANICKED).count() >= boots - 1,
        "the machine did not panic and start again:\n{}",
        tail(&plain(&said))
    );
    mark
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

/// What the machine said from its `boots`th start on.
fn second_round(said: &str, boots: usize) -> String {
    let plain = plain(said);
    let starts: Vec<usize> = plain
        .match_indices("Linux version ")
        .map(|(at, _)| at)
        .collect();
    let from = *starts
        .get(boots - 1)
        .unwrap_or_else(|| panic!("the machine's start {boots} is not in what it said"));
    plain[from..].to_owned()
}
