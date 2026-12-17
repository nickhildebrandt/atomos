// SPDX-License-Identifier: Apache-2.0

//! The unit writer's closed list of exceptions to its baseline (§12, §5a):
//! each case lifts what it names and nothing else, and says why in the
//! unit.

mod common;

use atomos_modules::systemd::Exception;

use common::units::{directives, plain, unit_of};

#[test]
fn a_browser_is_a_case_with_three_differences_and_one_call_more() {
    // Q-109, each measured: it compiles the pages' scripts, reads the
    // processor and the memory from /proc, builds its sandbox from exactly
    // these three namespaces, and shuts each page out with chroot.
    let unit = unit_of(&plain().excepted(Exception::Browser));
    let rendered = directives(&unit);
    assert!(!rendered.contains_key("MemoryDenyWriteExecute"), "{unit}");
    assert!(!rendered.contains_key("ProcSubset"), "{unit}");
    assert!(rendered.contains_key("X-AtomosWholeProc"), "{unit}");
    assert_eq!(rendered["RestrictNamespaces"], "user pid net");
    assert!(
        unit.contains("SystemCallFilter=@system-service\nSystemCallFilter=chroot\n"),
        "the baseline's set and one call more, in that order: {unit}"
    );
    assert!(unit.contains("Excepted from the baseline"), "{unit}");
    let baseline = directives(&unit_of(&plain()));
    for (directive, value) in &baseline {
        if matches!(
            directive.as_str(),
            "MemoryDenyWriteExecute" | "ProcSubset" | "RestrictNamespaces" | "SystemCallFilter"
        ) {
            continue;
        }
        assert_eq!(rendered.get(directive), Some(value), "{directive} moved");
    }
}

#[test]
fn the_journal_s_sealing_is_a_case_with_one_difference_and_no_call_more() {
    // Q-439, measured: journalctl --setup-keys reads the boot ID from
    // /proc/sys, which ProcSubset=pid hides. That alone is lifted; every
    // other directive of the baseline stays as it is, and the unit says why.
    let unit = unit_of(&plain().excepted(Exception::JournalSealing));
    let rendered = directives(&unit);
    assert!(!rendered.contains_key("ProcSubset"), "{unit}");
    assert!(
        unit.contains("SystemCallFilter=@system-service\nSystemCallErrorNumber"),
        "no call beyond the baseline's set: {unit}"
    );
    assert!(
        unit.contains("has ProcSubset lifted, because journalctl --setup-keys reads the boot"),
        "{unit}"
    );
    // Said where the build's audit reads it (decision 0099): the one way a
    // unit sees the whole of /proc.
    let mut rendered = rendered;
    assert_eq!(
        rendered.remove("X-AtomosWholeProc").as_deref(),
        Some("a granted exception of CONTRIBUTING §15")
    );
    let mut baseline = directives(&unit_of(&plain()));
    baseline.remove("ProcSubset");
    assert!(!baseline.contains_key("X-AtomosWholeProc"));
    assert_eq!(rendered, baseline);
}

#[test]
fn a_packet_filter_is_a_case_with_one_call_more_and_nothing_lifted() {
    // Decision 0086: bpf loads the program, makes its maps and attaches it,
    // and @system-service leaves it out; nothing else of the baseline moves.
    let unit = unit_of(&plain().excepted(Exception::PacketFilter));
    assert!(
        unit.contains("SystemCallFilter=@system-service\nSystemCallFilter=bpf\n"),
        "the baseline's set and one call more, in that order: {unit}"
    );
    assert!(unit.contains("makes the bpf system call"), "{unit}");
    let rendered = directives(&unit);
    for (directive, value) in &directives(&unit_of(&plain())) {
        if directive != "SystemCallFilter" {
            assert_eq!(rendered.get(directive), Some(value), "{directive} moved");
        }
    }
}

#[test]
fn a_packet_filter_s_table_is_a_case_with_the_same_call_and_its_own_reason() {
    // Decision 0086: the unprivileged writer of the clients' table opens a
    // pinned map and writes it, both commands of bpf; nothing else moves.
    let unit = unit_of(&plain().excepted(Exception::PacketFilterTable));
    assert!(
        unit.contains("SystemCallFilter=@system-service\nSystemCallFilter=bpf\n"),
        "{unit}"
    );
    assert!(
        unit.contains("tells the XDP program the clients that hold a lease"),
        "{unit}"
    );
    let rendered = directives(&unit);
    for (directive, value) in &directives(&unit_of(&plain())) {
        if directive != "SystemCallFilter" {
            assert_eq!(rendered.get(directive), Some(value), "{directive} moved");
        }
    }
}
