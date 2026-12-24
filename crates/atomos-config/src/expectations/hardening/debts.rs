// SPDX-License-Identifier: Apache-2.0

//! The units no exposure ceiling holds yet, each a debt row with what ends
//! it (decision 0279 §5, proposed; CONTRIBUTING §7's temporary exceptions'
//! form): the running machine lets each through and says so, and this
//! crate's tests hold every row's roadmap row and its last day.

/// A unit that a standard of the image's hardening does not hold yet: debt
/// (decision 0279 §5, proposed; CONTRIBUTING §7's temporary exceptions'
/// form), named with what ends it. The running machine lets it through and
/// says so (`hardening:exposure/every_unit_held`,
/// `hardening:apparmor/every_process_profiled`); every field is held by
/// this crate's tests: the roadmap row exists and is not built,
/// and `until` is no more than 92 days ahead and has not passed, so that
/// the row cannot be forgotten -- once the day has passed, that test fails,
/// in every run of this crate's tests, until the unit is held or the owner
/// extends the day.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Debt {
    /// The unit, or a `case` pattern of units: `atomos-update-*.service`.
    pub unit: &'static str,
    /// Why the standard does not hold it yet.
    pub reason: &'static str,
    /// The decision, question or review finding that settles it.
    pub decision: &'static str,
    /// The roadmap row whose work ends the debt: `M4.9`.
    pub row: &'static str,
    /// Its last day, `YYYY-MM-DD`.
    pub until: &'static str,
}

/// The units held by no exposure ceiling yet, each a debt row ([`Debt`]).
///
/// What ends them all is one piece of work: the unit builder derives each
/// unit's ceiling from its typed grants and writes it into the unit
/// (`X-AtomosExposure=`; the architecture review's round 4, F-B4, briefed as
/// `unitexposure`), and `hardening:exposure/every_unit_held` reads it there. Until then a
/// ceiling is a constant of this file, and a unit without one is a row
/// here, never a silent pass.
pub const UNHELD: &[Debt] = &[
    Debt {
        unit: "atomos-pool-*.service",
        reason: "the storage module's units that make, import, reserve room on and open a pool: \
             root with the ZFS device, under the baseline, never measured",
        decision: UNMEASURED,
        row: "M4.116",
        until: "2027-01-15",
    },
    Debt {
        unit: "atomos-scrub-*.service",
        reason: "the storage module's monthly scrub of a pool: under the baseline, never measured",
        decision: UNMEASURED,
        row: "M4.116",
        until: "2027-01-15",
    },
    Debt {
        unit: "atomos-trim-*.service",
        reason: "the storage module's trim of a pool: under the baseline, never measured",
        decision: UNMEASURED,
        row: "M4.116",
        until: "2027-01-15",
    },
    Debt {
        unit: "atomos-device-errors-*.service",
        reason: "the storage module's watcher of a pool's device errors: under the baseline, never \
             measured",
        decision: UNMEASURED,
        row: "M4.116",
        until: "2027-01-15",
    },
    Debt {
        unit: "atomos-early-key.service",
        reason: "the storage module's unit that loads a pool's early key into its early \
             datasets, or makes them with it: root, under the baseline, never measured",
        decision: UNMEASURED,
        row: "M4.116",
        until: "2027-01-15",
    },
    Debt {
        unit: "atomos-ssh-host-key-*.service",
        reason: "the ssh module's host key agent and the units that open, seal and lay out its key \
             (measured 0.8 for the agent by the review, never written)",
        decision: UNMEASURED,
        row: "M4.116",
        until: "2027-01-15",
    },
    Debt {
        unit: "atomos-backup-*.service",
        reason: "the backup module's endpoint, delegation and thinning units: under the baseline, \
             never measured",
        decision: UNMEASURED,
        row: "M4.116",
        until: "2027-03-22",
    },
    Debt {
        unit: "atomos-restore-*.service",
        reason: "the backup module's units that fetch a dataset back from its hub, check it and release \
             it: under the baseline, never measured",
        decision: UNMEASURED,
        row: "M4.116",
        until: "2027-03-22",
    },
    Debt {
        unit: "atomos-ingress-assessment.service",
        reason: "the ingress module's assessment of the XDP program (measured 1.4 by the review, \
             never written)",
        decision: UNMEASURED,
        row: "M4.116",
        until: "2027-03-22",
    },
    Debt {
        unit: "atomos-node-health.service",
        reason: "the health module's watch of the sensors and the memory's errors: under the \
             baseline, never measured",
        decision: UNMEASURED,
        row: "M4.116",
        until: "2027-01-15",
    },
    Debt {
        unit: "atomos-ptp-kvm.service",
        reason: "the time module's hypervisor clock: under the baseline, never measured",
        decision: UNMEASURED,
        row: "M4.116",
        until: "2027-01-15",
    },
    Debt {
        unit: "atomos-desktop.service",
        reason: "the desktop module's session of a desktop: its person's session, under the \
             baseline, never measured",
        decision: UNMEASURED,
        row: "M4.116",
        until: "2027-03-22",
    },
    Debt {
        unit: atomos_programs::SHELL_UNITS,
        reason: "the desktop module's parts of the desktop shell, one unit each in a person's \
             session (D-20261222-2030): under the baseline, never measured",
        decision: UNMEASURED,
        row: "M4.116",
        until: "2027-03-22",
    },
    Debt {
        unit: "atomos-wake.service",
        reason: "the desktop module's alarm service, which holds CAP_WAKE_ALARM (measured 1.1 by \
             the review, never written)",
        decision: UNMEASURED,
        row: "M4.116",
        until: "2027-03-22",
    },
    Debt {
        unit: "atomos-*-console.service",
        reason: "the holder of a compositor's session's console, a desktop's or a kiosk's \
             (decision 0293, rule 2): root with no capability and no socket, under the baseline; \
             measured 1.1 offline by the block consolekept, never written",
        decision: UNMEASURED,
        row: "M4.116",
        until: "2027-03-22",
    },
    Debt {
        unit: "atomos-kiosk.service",
        reason: "the kiosk module's session: under the baseline, never measured",
        decision: UNMEASURED,
        row: "M4.116",
        until: "2027-03-22",
    },
    Debt {
        unit: "atomos-kiosk-program.service",
        reason: "the kiosk module's program, started in the kiosk's session: under the baseline, never \
             measured",
        decision: UNMEASURED,
        row: "M4.116",
        until: "2027-03-22",
    },
    Debt {
        unit: "atomos-early-unlock.service",
        reason: "written by the engine as raw text, with a copy of the baseline of its own (the \
             review's F-B5), never measured",
        decision: UNMEASURED,
        row: "M4.116",
        until: "2027-01-15",
    },
    Debt {
        unit: "atomos-vault-*.service",
        reason: "the vault's units at boot that lay out its directory, mark it, open it with the TPM and \
             seal it again: root, under the baseline, never measured",
        decision: UNMEASURED,
        row: "M4.116",
        until: "2027-01-15",
    },
    Debt {
        unit: "atomos-ask-password-serial.service",
        reason: "the vault's passphrase asked on the serial console at boot: under the baseline, never \
             measured",
        decision: UNMEASURED,
        row: "M4.116",
        until: "2027-03-22",
    },
    Debt {
        unit: "atomos-consoles.service",
        reason: "the desktop module's consoles on the screen, as root, where emergency or rescue mode \
             starts or the desktop's session failed for good: under the baseline, never measured",
        decision: UNMEASURED,
        row: "M4.116",
        until: "2027-03-22",
    },
    Debt {
        unit: "atomos-update-*.service",
        reason: "the updater's units, written by the engine as raw text with a copy of the \
             baseline of their own (the review's F-B5; measured 0.8 for the receiver and 1.1 for a \
             writer), never written",
        decision: UNMEASURED,
        row: "M4.116",
        until: "2027-01-15",
    },
    Debt {
        unit: "atomos-setup*.service",
        reason: "atomos Setup's install program and the start after it (roadmap M8.29): written \
             through the unit module under its baseline, root's with no capability and no socket, \
             run in atomos Setup alone, never measured",
        decision: UNMEASURED,
        row: "M4.116",
        until: "2027-01-15",
    },
];

/// What settles every row of [`UNHELD`]: each ceiling derived by the unit
/// builder from the unit's own grants, never kept by hand.
const UNMEASURED: &str = "the architecture review's round 4, finding F-B4 (2026-12-22): each \
     unit's ceiling derived by the unit builder from its grants and written into the unit";
