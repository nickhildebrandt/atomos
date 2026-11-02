// SPDX-License-Identifier: Apache-2.0

//! The claims about the machine's hardware every image makes (V5): on real
//! hardware `smartd` runs and watches every disk that answers SMART, and none
//! of them says it is failing; on a virtual machine `smartd` is left out, as
//! the owner decided (round 15), whose disks are the host's to watch. That it
//! runs under its ceiling is the hardening's claim, as for every daemon of
//! Debian's atomos confines.

use super::{Breaker, Check, Expectation, Level, Origin, Section, dropped_in_sections};

/// `smartd`'s unit, as Debian names it.
pub(super) const UNIT: &str = "smartmontools.service";

/// `smartd` left out where it was meant to be: on a virtual machine, skipped
/// by its unit's own condition, and not running. A shell condition.
const SKIPPED: &str = "{ systemd-detect-virt --quiet && \
                       [ \"$(systemctl show --property=ConditionResult --value smartmontools.service)\" = no ] && \
                       [ \"$(systemctl show --property=ActiveState --value smartmontools.service)\" = inactive ]; }";

/// What every image claims about its disks' health.
pub(super) fn derive() -> Vec<Expectation> {
    vec![
        Expectation {
            breaker: failed_to_start(),
            id: "health:disks_watched".to_owned(),
            level: Level::Three,
            origin: Origin::defaulted("health"),
            // Skipped where it is meant to be; anywhere else running, and
            // every disk smartctl finds said by its run as one it took into
            // its list -- its own lines, by the run's id, so that a run before
            // it does not answer. A disk it could not open under its
            // confinement it says it could not.
            check: Check::CommandSucceeds {
                argv: vec![
                    "sh".to_owned(),
                    "-c".to_owned(),
                    format!(
                        "{SKIPPED} && exit 0; \
                         [ \"$(systemctl show --property=ActiveState --value {UNIT})\" = active ] || \
                         {{ echo 'smartd does not run'; exit 1; }}; \
                         run=$(systemctl show --property=InvocationID --value {UNIT}) && \
                         said=$(journalctl -q -o cat _SYSTEMD_INVOCATION_ID=\"$run\") && \
                         smartctl --scan | while read -r disk _; do \
                         printf '%s\\n' \"$said\" | grep -F -e \"Device: $disk,\" -e \"Device: $disk [\" \
                         | grep -qF 'Adding to \"monitor\" list' \
                         || {{ echo \"smartd does not watch $disk\"; exit 1; }}; done"
                    ),
                ],
            },
        },
        Expectation {
            breaker: Breaker::Unbreakable(
                "each disk's own verdict on itself, which nothing on the machine changes short \
                 of the disk failing",
            ),
            id: "health:disks_healthy".to_owned(),
            level: Level::Three,
            origin: Origin::defaulted("health"),
            // Each disk asked for its health as smartctl finds it: failing
            // (8) or a figure past the point the maker says it fails at (16)
            // is a disk to replace. The rest of what smartctl's status says
            // -- a log with an old error in it -- is not.
            check: Check::CommandSucceeds {
                argv: vec![
                    "sh".to_owned(),
                    "-c".to_owned(),
                    "smartctl --scan | while read -r disk _ kind _; do \
                     smartctl -q silent -H -d \"$kind\" \"$disk\"; said=$?; \
                     [ $((said & 24)) -eq 0 ] || { echo \"$disk says it is failing\"; exit 1; }; done"
                        .to_owned(),
                ],
            },
        },
    ]
}

/// `smartd` started where it would not have been, and failing as it starts:
/// on a virtual machine and on hardware alike its claim no longer holds. A
/// drop-in where systemd reads it and nothing writes, taken away again, and
/// `smartd` started as it was.
fn failed_to_start() -> Breaker {
    dropped_in_sections(
        UNIT,
        &[
            (Section::Unit, "ConditionVirtualization=\n"),
            (Section::Service, "ExecStart=\nExecStart=/bin/false\n"),
        ],
        Some((
            &format!("{{ systemctl restart {UNIT} || true; }}"),
            &format!("systemctl reset-failed {UNIT} && systemctl restart {UNIT}"),
        )),
    )
}
