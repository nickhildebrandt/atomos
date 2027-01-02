// SPDX-License-Identifier: Apache-2.0

//! A line of the kernel's log as atomos-test-world's one reader of the
//! audit record reads it -- the test daemon in a machine's journal, from
//! the kernel's transport and from the audit transport, whose message a
//! program's own text may fill; the harness on its serial line, a console
//! anything in the guest may write to (roadmap M4.97; CONTRIBUTING.md 7:
//! every parser boundary). The records of every enforcer the kernel records
//! -- `AppArmor`'s, `SELinux`'s, a system-call filter's, Landlock's
//! (D-20261227-1526-6, roadmap M4.283, M4.327). A line of tab-separated
//! fields is read as the audit transport's entry too -- its type, serial,
//! time and message. What is checked: it reads, says it is no record, or
//! refuses, never panics; a record read keeps its stamp in its refusal's
//! words; a refusal of a filter's is the record's call and answer; a
//! declared refusal of a refusal's own enforcer, wall and object is that
//! refusal; a filter's call named as the test daemon and the harness name
//! it (`atomos_syscall::seccomp::name_of`), by its name where the table has
//! one; every refusal is said under its enforcer and wall, read alone or
//! among the rest; a line of the test daemon's transcript that names the
//! records it passed over (`TESTD excused`) reads back as it is written;
//! and the runs of serials missing from those read hold none of them, in
//! order.
//!
//! `SELinux`'s records among them (roadmap M4.327): a denial the kernel
//! enforced is a refusal under the refused process's context; one of a
//! permissive domain, an `auditallow`'s grant and the policy's load
//! refuse nothing; a record of no verdict `SELinux` says, or without its
//! `permissive=`, is refused. Its seeds hold `SELinux`'s denial enforced,
//! one let through by a permissive domain and an `auditallow`'s grant
//! (`selinux-avc`).
//!
//! Checksums: none.

use std::collections::BTreeSet;

use atomos_test_world::console::without_escapes;
use atomos_test_world::refusal::{
    AUDIT_SECCOMP, Console, Excused, Fields, Filtered, Named, Provoked, Record, Seen, grouped,
    kernel_s_text, looks_like_a_refusal, lost, missing, refusals,
};

/// One run.
fn exercise(data: &[u8]) {
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    let mut serials = BTreeSet::new();
    let mut records = BTreeSet::new();
    let mut alone = Vec::new();
    // The calls named by the x86-64 table, as every reader names them.
    let named: Named<'_> = &atomos_syscall::seccomp::name_of;
    // The whole input as a serial line: its lines the kernel's or not, what
    // fails it said; and no escape left once taken out.
    let console = Console::read(text);
    let _ = console.failures(named, &[]);
    // The whole input as the daemon's transcript beside it too.
    let _ = Console::read(text).excusing(text).failures(named, &[]);
    assert!(!without_escapes(text).contains('\u{1b}'), "an escape left");
    for line in text.lines() {
        if let Some(kernel_s) = kernel_s_text(line) {
            assert!(console.kernel, "a kernel's line read and not counted");
            let _ = Record::printed(&kernel_s).map(|record| record.map(|record| record.refusal()));
        }
        // The audit transport's entry: type, serial, time and message.
        let mut fields = line.splitn(4, '\t');
        if let (Some(kind), Some(serial), Some(time), Some(message)) =
            (fields.next(), fields.next(), fields.next(), fields.next())
            && let Ok(record) = Record::journalled(kind, serial, time, message)
        {
            assert_eq!(
                serial.parse::<u64>().ok(),
                Some(record.stamp.serial),
                "the serial read back"
            );
            let _ = record.refusal();
        }
        let _ = lost(line);
        let _ = looks_like_a_refusal(line);
        let _ = Fields::read(line);
        let _ = Filtered::read(line);
        if let Some(excused) = Excused::read(line) {
            assert_eq!(
                Excused::read(&excused.to_string()).as_ref(),
                Some(&excused),
                "a daemon's line of what it passed over not read back"
            );
        }
        let Some(Ok(record)) = Record::printed(line) else {
            continue;
        };
        serials.insert(record.stamp.serial);
        records.insert(record.clone());
        let Ok(Some(refusal)) = record.refusal() else {
            continue;
        };
        assert!(
            looks_like_a_refusal(line),
            "a refusal that does not look like one"
        );
        assert_eq!(refusal.seen, Seen::Audit(record.stamp));
        assert!(refusal.said(None).ends_with(&record.stamp.to_string()));
        if record.kind == AUDIT_SECCOMP {
            let filtered = Filtered::read(&record.body).expect("read as the refusal was");
            assert!(filtered.answer.refuses() && filtered.by_design().is_none());
            assert_eq!(refusal.wall, filtered.answer.word());
            assert_eq!(refusal.pid, Some(filtered.pid));
            let by_name = filtered
                .refusal(record.stamp, named)
                .expect("a refusal read unnamed is one named");
            assert_eq!(by_name.wall, refusal.wall);
            if let Some(call) = named(filtered.architecture, filtered.call) {
                assert_eq!(by_name.object, call, "the call not named by the table");
            }
        }
        let own = Provoked {
            enforcer: refusal.enforcer,
            wall: refusal.wall.clone(),
            object: refusal.object.clone(),
        };
        assert!(refusal.is(&own), "a refusal is not its own declaration");
        let read_back = Provoked::of(own.fields()[0], own.fields()[1], own.fields()[2]);
        assert_eq!(
            read_back.as_ref(),
            Some(&own),
            "a declaration not read back"
        );
        alone.push(refusal);
    }
    let said = grouped(&alone, |_| None);
    for refusal in &alone {
        assert!(said.contains(&refusal.said(None)), "a refusal is not said");
    }
    // Among the rest -- a refusal of Landlock's named by its domain's
    // program -- every record read alone as a refusal is one still.
    let (among, _) = refusals(&records, named);
    for refusal in &alone {
        assert!(
            among
                .iter()
                .any(|other| other.seen == refusal.seen && other.enforcer == refusal.enforcer),
            "a refusal lost among the rest"
        );
    }
    let runs = missing(&serials);
    let mut before = 0;
    for run in &runs {
        assert!(*run.start() > before && run.start() <= run.end());
        assert!(serials.range(run.clone()).next().is_none());
        before = *run.end();
    }
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
