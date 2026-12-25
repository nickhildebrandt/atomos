// SPDX-License-Identifier: Apache-2.0

//! The ptrace scope, from what the image contains (Q-577): a desktop
//! session's tracer and every other image's none, apart from the standing
//! hardening's claims.

use atomos_config::expectations::{Breaker, Check, PTRACE_SCOPE, PtraceScope, kernel_command_line};
use proptest::prelude::*;

use super::common::claims::{claim, claims};
use super::common::projects::alone;

/// A part a configuration may contain, as the lines it writes and the
/// account it needs: what [`a_configuration_of`] puts together, which the
/// command line's claim in the standing hardening's tests builds a desktop
/// with too.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Part {
    /// A desktop session for `ada`, a person.
    DesktopSession,
    /// A kiosk's one page, shown as the service account `kiosk`.
    Kiosk,
    /// Debian packages of a developer's, installed into the image.
    DeveloperPackages,
    /// A person's account with a login shell and no desktop session.
    Login,
}

/// The configuration of `parts`, each account it needs declared once: the
/// standing hardening's tests build a desktop by it too.
pub(super) fn a_configuration_of(parts: &[Part]) -> String {
    let mut users = String::new();
    let mut rest = String::new();
    for part in parts {
        match part {
            Part::DesktopSession => {
                users.push_str("  - name: ada\n    service: false\n    shell: /bin/bash\n");
                rest.push_str("desktop:\n  users: [ada]\n");
            }
            Part::Kiosk => {
                users.push_str("  - name: kiosk\n    service: true\n");
                rest.push_str("kiosk:\n  user: kiosk\n  url: \"https://example.com/lobby\"\n");
            }
            Part::DeveloperPackages => rest.push_str("packages: [gdb, strace]\n"),
            Part::Login => {
                users.push_str("  - name: bob\n    service: false\n    shell: /bin/bash\n");
            }
        }
    }
    if users.is_empty() {
        rest
    } else {
        format!("users:\n{users}{rest}")
    }
}

/// The ptrace claim of the configuration `source`: the value it asks
/// `sysctl` for, and its breaker.
fn ptrace_claim(source: &str) -> (String, Breaker) {
    let claims = claims(source);
    let ptrace = claim(&claims, "hardening:ptrace");
    let Check::KernelSetting {
        name,
        value,
        held: true,
    } = &ptrace.check
    else {
        panic!("a kernel setting's claim: {:?}", ptrace.check);
    };
    assert_eq!(name, PTRACE_SCOPE);
    (value.clone(), ptrace.breaker.clone())
}

/// Verifies: REQ-SEC-131, REQ-SEC-132. Technique: partition. Oracle:
/// specification (Q-577 as amended on 2026-12-23).
#[test]
fn a_desktop_session_traces_what_it_starts_and_every_other_image_nothing() {
    // Partition over the image's contents: with a desktop session, scope
    // 1, where a debugger started from its terminal traces what it starts;
    // a kiosk's one page, which has no person and no terminal, scope 2; a
    // developer's packages without a session, scope 2; a person's login
    // without a session, scope 2 (Q-577 names the desktop session, not a
    // person at the console); nothing at all, scope 2.
    for (parts, scope, value) in [
        (&[Part::DesktopSession][..], PtraceScope::Descendants, "1"),
        (
            &[Part::DesktopSession, Part::DeveloperPackages][..],
            PtraceScope::Descendants,
            "1",
        ),
        (&[Part::Kiosk][..], PtraceScope::Administrators, "2"),
        (
            &[Part::DeveloperPackages][..],
            PtraceScope::Administrators,
            "2",
        ),
        (&[Part::Login][..], PtraceScope::Administrators, "2"),
        (&[][..], PtraceScope::Administrators, "2"),
    ] {
        let source = a_configuration_of(parts);
        let config =
            alone(&source).unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        assert_eq!(PtraceScope::of(&config), scope, "{parts:?}");
        assert_eq!(ptrace_claim(&source).0, value, "{parts:?}");
        // Claimed once: the one row of the one table.
        assert_eq!(
            claims(&source)
                .iter()
                .filter(|claim| claim.id == "hardening:ptrace")
                .count(),
            1,
            "{parts:?}"
        );
    }
}

/// Verifies: REQ-SEC-131. Technique: partition. Oracle: specification
/// (CONTRIBUTING §6, a claim names the line that decided it).
#[test]
fn the_ptrace_claims_name_the_desktop_block_that_decided_them_and_break_by_another_value() {
    // Where a desktop session decides the scope, a failed claim points at
    // the block that asked for it -- a block is placed where its first
    // entry begins, line 6 below `desktop:` -- and so does the claim of the
    // forced writes, whose word the scope chose; elsewhere both are the
    // default nobody wrote. Either way the scope is broken as its kind is
    // (Q-230): the test daemon writes another value -- one less -- and the
    // one it held back; Yama lets root lower and raise a scope below 3.
    let source = a_configuration_of(&[Part::DesktopSession]);
    let desktop = claims(&source);
    for id in ["hardening:ptrace", "hardening:kernel/proc_mem"] {
        let origin = &claim(&desktop, id).origin;
        assert_eq!(
            (origin.field(), origin.line()),
            ("desktop", Some(6)),
            "{id}: {source}"
        );
    }
    assert_eq!(ptrace_claim(&source).1, Breaker::OfItsKind);

    let nothing = claims("");
    for id in ["hardening:ptrace", "hardening:kernel/proc_mem"] {
        let origin = &claim(&nothing, id).origin;
        assert_eq!((origin.field(), origin.line()), ("hardening", None), "{id}");
    }
    assert_eq!(ptrace_claim("").1, Breaker::OfItsKind);
}

/// Verifies: REQ-SEC-131, REQ-SEC-227. Technique: partition. Oracle: the
/// kernel's `proc_mem.force_override` in
/// `Documentation/admin-guide/kernel-parameters.txt`.
#[test]
fn a_desktop_session_s_tracer_writes_its_breakpoints_and_nobody_else_anywhere() {
    // Partition over the image's contents (Q-575, Q-577; measurement
    // 0063's amendment of 2026-12-30): with a desktop session the kernel
    // lets a process's own tracer write through /proc/<pid>/mem to what
    // it mapped read-only -- a debugger's breakpoints -- and nobody else
    // (`ptrace`); without one, nobody at all (`never`). Every other word
    // is every image's, in the same order, and the scope's word is the
    // last. Either way the claim asks what both words refuse alike: a
    // write forced by a process that traces nothing.
    let every_image = kernel_command_line(PtraceScope::Administrators);
    let every_image = &every_image[..every_image.len() - 1];
    for (parts, word) in [
        (
            &[Part::DesktopSession][..],
            "proc_mem.force_override=ptrace",
        ),
        (&[Part::Kiosk][..], "proc_mem.force_override=never"),
        (&[Part::Login][..], "proc_mem.force_override=never"),
        (&[][..], "proc_mem.force_override=never"),
    ] {
        let config = alone(&a_configuration_of(parts))
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        let words = kernel_command_line(PtraceScope::of(&config));
        assert_eq!(words.last(), Some(&word), "{parts:?}");
        assert_eq!(words[..words.len() - 1], *every_image, "{parts:?}");
        let expectations = claims(&a_configuration_of(parts));
        let Check::CommandOutputContains { needle, .. } =
            &claim(&expectations, "hardening:kernel/proc_mem").check
        else {
            panic!("an output claim");
        };
        assert_eq!(needle, "Input/output error");
    }
    // No word of every image's names the parameter the scope decides: the
    // scope's word is the only one of its name, and so the last of it.
    assert!(
        every_image
            .iter()
            .all(|word| !word.starts_with("proc_mem.force_override")),
        "{every_image:?}"
    );
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]

    /// Verifies: REQ-SEC-131, REQ-SEC-132. Technique: property,
    /// combinatorial. Oracle: invariant (Q-577; measurement 0063's
    /// amendment of 2026-12-30).
    ///
    /// Over every combination of the parts a configuration may contain:
    /// an image without a desktop session never runs below scope 2, one
    /// with a session runs at 1, whatever else it carries beside it -- and
    /// the word of the command line the claims hold the kernel to is
    /// always the one of the scope the claims hold Yama to.
    #[test]
    fn no_image_without_a_desktop_session_runs_below_scope_2(
        parts in proptest::sample::subsequence(
            vec![Part::DesktopSession, Part::Kiosk, Part::DeveloperPackages, Part::Login],
            0..=4,
        ),
    ) {
        let source = a_configuration_of(&parts);
        // A combination the schema refuses (a kiosk beside a session) is
        // no image at all.
        let Ok(config) = alone(&source) else {
            prop_assert!(parts.contains(&Part::DesktopSession) && parts.contains(&Part::Kiosk));
            return Ok(());
        };
        let value: u8 = ptrace_claim(&source).0.parse().expect("a number");
        if parts.contains(&Part::DesktopSession) {
            prop_assert_eq!(value, 1);
        } else {
            prop_assert!(value >= 2, "{source}");
        }
        let scope = PtraceScope::of_value(&value.to_string()).expect("a scope atomos sets");
        prop_assert_eq!(scope, PtraceScope::of(&config));
        let expectations = claims(&source);
        let Check::CommandSucceeds { argv } =
            &claim(&expectations, "hardening:kernel/command_line").check
        else {
            panic!("a command's answer");
        };
        prop_assert!(argv.iter().any(|word| word == scope.forced_writes()), "{argv:?}");
        prop_assert_eq!(
            argv.iter()
                .filter(|word| word.starts_with("proc_mem.force_override="))
                .count(),
            1
        );
    }
}
