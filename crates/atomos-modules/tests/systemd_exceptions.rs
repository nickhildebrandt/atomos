// SPDX-License-Identifier: Apache-2.0

//! The unit writer's closed list of exceptions to its baseline (§12, §5a):
//! each case lifts what it names and nothing else, and says why in the
//! unit.

mod common;

use atomos_modulekit::rootfs::Rootfs;
use atomos_modules::systemd::{self, Service};
use atomos_program_manifest::{Exception, Kind, ProgramManifest, Root, User};

use common::units::{directives, plain, unit_of};

#[test]
fn a_browser_is_a_case_with_three_differences_and_one_call_more() {
    // Q-109, each measured: it compiles the pages' scripts, reads the
    // processor and the memory from /proc, builds its sandbox from exactly
    // these three namespaces, and shuts each page out with chroot.
    let unit = unit_of(&Service::declared(plain().excepted(Exception::Browser)));
    let rendered = directives(&unit);
    assert!(!rendered.contains_key("MemoryDenyWriteExecute"), "{unit}");
    assert!(!rendered.contains_key("ProcSubset"), "{unit}");
    assert!(rendered.contains_key("X-AtomosWholeProc"), "{unit}");
    assert_eq!(rendered["RestrictNamespaces"], "net pid user");
    assert!(
        unit.contains("SystemCallFilter=@system-service memfd_secret\nSystemCallFilter=chroot\n"),
        "the baseline's set and one call more, in that order: {unit}"
    );
    assert!(unit.contains("Excepted from the baseline"), "{unit}");
    let baseline = directives(&unit_of(&Service::declared(plain())));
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

/// Verifies: REQ-SEC-235. Technique: exhaustive. Oracle: specification.
#[test]
fn a_plain_unit_carries_the_one_baseline_and_a_browser_s_departs_from_it_by_its_table() {
    // Requirement (§12; archreview-r5 R5-6): the unit module writes every
    // service unit from the one baseline table the claims read back with
    // `systemctl show`, and a browser's unit departs from it in exactly the
    // directives of the table the kiosk's claim reads. Technique: exhaustive
    // over both tables. Oracle: the tables, `BASELINE` and `A_BROWSER`.
    use atomos_program_manifest::{A_BROWSER, BASELINE, Departure};

    let written = directives(&unit_of(&Service::declared(plain())));
    for &(directive, value) in BASELINE {
        assert_eq!(
            written.get(directive).map(String::as_str),
            Some(value),
            "{directive}"
        );
    }
    let browser = directives(&unit_of(&Service::declared(
        plain().excepted(Exception::Browser),
    )));
    for departure in A_BROWSER {
        match *departure {
            Departure::Lifted { directive, .. } => {
                assert!(!browser.contains_key(directive), "{directive} is lifted");
            }
            Departure::Narrowed { directive, value } => {
                assert_eq!(browser.get(directive).map(String::as_str), Some(value));
            }
        }
    }
}

#[test]
fn a_packet_filter_is_a_case_with_one_call_more_and_nothing_lifted() {
    // Decision 0086: bpf loads the program, makes its maps and attaches it,
    // and @system-service leaves it out; nothing else of the baseline moves.
    let unit = unit_of(&Service::declared(
        plain().excepted(Exception::PacketFilter),
    ));
    assert!(
        unit.contains("SystemCallFilter=@system-service memfd_secret\nSystemCallFilter=bpf\n"),
        "the baseline's set and one call more, in that order: {unit}"
    );
    assert!(unit.contains("makes the bpf system call"), "{unit}");
    let rendered = directives(&unit);
    for (directive, value) in &directives(&unit_of(&Service::declared(plain()))) {
        if directive != "SystemCallFilter" {
            assert_eq!(rendered.get(directive), Some(value), "{directive} moved");
        }
    }
}

#[test]
fn a_packet_filter_s_table_is_a_case_with_the_same_call_and_its_own_reason() {
    // Decision 0086: the unprivileged writer of the clients' table opens a
    // pinned map and writes it, both commands of bpf; nothing else moves.
    let unit = unit_of(&Service::declared(
        plain().excepted(Exception::PacketFilterTable),
    ));
    assert!(
        unit.contains("SystemCallFilter=@system-service memfd_secret\nSystemCallFilter=bpf\n"),
        "{unit}"
    );
    assert!(
        unit.contains("tells the XDP program the clients that hold a lease"),
        "{unit}"
    );
    let rendered = directives(&unit);
    for (directive, value) in &directives(&unit_of(&Service::declared(plain()))) {
        if directive != "SystemCallFilter" {
            assert_eq!(rendered.get(directive), Some(value), "{directive} moved");
        }
    }
}

#[test]
fn the_grant_of_realtime_scheduling_is_a_case_with_two_differences_and_no_call_more() {
    // Decision 0253: it sets another user's thread's realtime policy, which
    // RestrictRealtime refuses whoever's thread it names, and it reads the
    // caller's /proc/<pid>/limits and task list, which ProtectProc=invisible
    // hides. Those two are lifted; ProcSubset=pid and every other directive
    // stay, and no call is added.
    let unit = unit_of(&Service::declared(
        plain().excepted(Exception::RealtimeGrant),
    ));
    let rendered = directives(&unit);
    assert!(!rendered.contains_key("RestrictRealtime"), "{unit}");
    assert!(!rendered.contains_key("ProtectProc"), "{unit}");
    assert_eq!(rendered["ProcSubset"], "pid");
    assert!(!rendered.contains_key("X-AtomosWholeProc"), "{unit}");
    assert!(
        unit.contains("SystemCallFilter=@system-service memfd_secret\nSystemCallErrorNumber"),
        "no call beyond the baseline's set: {unit}"
    );
    assert!(
        unit.contains("has RestrictRealtime lifted, because setting another user's thread's"),
        "{unit}"
    );
    let mut baseline = directives(&unit_of(&Service::declared(plain())));
    baseline.remove("RestrictRealtime");
    baseline.remove("ProtectProc");
    assert_eq!(rendered, baseline);
}

/// Requirement: a unit that makes the places of its account's home as that
/// account (D-20261226-1659) sees and writes that home alone of `/home` --
/// every other hidden under an empty file system, its own bound in over it
/// -- holds no right more, says why in the unit, and is said only of a
/// named account. Technique: equivalence partitioning of the accounts it
/// could run as. Oracle: systemd.exec(5)'s `ProtectHome=tmpfs`, "combined
/// with `BindPaths=`", and the refusal's words.
#[test]
fn a_unit_that_writes_in_its_account_s_home_sees_that_home_alone() {
    let own = Service::declared(of_ada().excepted(Exception::OwnHome));
    let unit = unit_of(&own);
    let rendered = directives(&unit);
    assert_eq!(rendered["ProtectHome"], "tmpfs", "{unit}");
    assert_eq!(rendered["BindPaths"], "/home/ada", "{unit}");
    assert_eq!(rendered["CapabilityBoundingSet"], "", "{unit}");
    assert!(!rendered.contains_key("ReadWritePaths"), "{unit}");
    assert!(
        unit.contains(
            "ProtectHome narrowed to tmpfs, every home hidden, and that one home bound in"
        ),
        "{unit}"
    );
    let baseline = directives(&unit_of(&Service::declared(of_ada())));
    assert_eq!(baseline["ProtectHome"], "yes");
    assert!(!baseline.contains_key("BindPaths"));
    for (directive, value) in &baseline {
        if directive != "ProtectHome" {
            assert_eq!(rendered.get(directive), Some(value), "{directive} moved");
        }
    }
    for user in [User::Dynamic, User::Root(Root::Storage)] {
        let mut program = plain().excepted(Exception::OwnHome);
        program.user = user;
        program.kind = Kind::Oneshot;
        let unnamed = Service::declared(program);
        let error = systemd::install(&mut Rootfs::new(), atomos_modules::systemd::ID, &unnamed)
            .expect_err("refused");
        assert!(
            atomos_error::said(&error).contains(
                "writes in the home of the account it runs as, and runs as no named account: it \
                 runs as the account whose home it is"
            ),
            "{}",
            atomos_error::said(&error)
        );
    }
}

/// The plain program, run as ada.
fn of_ada() -> ProgramManifest {
    let mut program = plain();
    program.user = User::Fixed("ada".to_owned());
    program
}

/// Requirement: the feed of a home's changes makes fanotify's two calls,
/// opens the homes' mount points, and opens them by `openat2(2)`, and
/// nothing else of the baseline moves (decision 0205 point 6). Technique:
/// the case's unit compared with the plain one, directive by directive.
/// Oracle: systemd's own groups -- `systemd-analyze syscall-filter` of
/// systemd 257 puts `fanotify_init` and `fanotify_mark` in `@privileged`,
/// never in `@system-service` -- systemd.exec(5)'s `ProtectHome=read-only`,
/// and its `RestrictSUIDSGID=`, whose filter answers `openat2` `ENOSYS`.
#[test]
fn a_change_feed_is_a_case_with_fanotify_s_calls_the_homes_read_only_and_openat2() {
    let unit = unit_of(&Service::declared(plain().excepted(Exception::ChangeFeed)));
    assert!(
        unit.contains(
            "SystemCallFilter=@system-service memfd_secret\nSystemCallFilter=fanotify_init fanotify_mark\n"
        ),
        "the baseline's set and two calls more, in that order: {unit}"
    );
    assert!(
        unit.contains("makes the fanotify_init and fanotify_mark system calls"),
        "{unit}"
    );
    assert!(
        unit.contains(
            "has RestrictSUIDSGID lifted, because its seccomp rule answers openat2(2), which it \
             opens them with beneath a directory and following no link, ENOSYS as a whole; \
             harmless, as it writes nowhere -- ProtectSystem=strict, no writable path -- and \
             NoNewPrivileges=yes"
        ),
        "{unit}"
    );
    let rendered = directives(&unit);
    assert_eq!(rendered["ProtectHome"], "read-only");
    assert!(!rendered.contains_key("RestrictSUIDSGID"), "{unit}");
    for (directive, value) in &directives(&unit_of(&Service::declared(plain()))) {
        if !matches!(
            directive.as_str(),
            "SystemCallFilter" | "ProtectHome" | "RestrictSUIDSGID"
        ) {
            assert_eq!(rendered.get(directive), Some(value), "{directive} moved");
        }
    }
}
