// SPDX-License-Identifier: Apache-2.0

//! `AppArmor` on every image (the owner, 2026-12-06): that every process of a
//! server image runs under an enforcing profile but a unit whose profile is
//! a debt row of [`UNPROFILED`], ended by roadmap M4.9's profiles, and that
//! `AppArmor` refused nothing in a boot.

use super::{
    CLIPBOARD_HISTORY_UNIT, DRAWING_UNIT, Debt, GREETER_SESSION_UNIT, GREETER_UNIT, POWER_UNIT,
    REALTIME_UNIT, SESSION_MANAGER_UNIT,
};
use crate::expectations::{Breaker, Check, Expectation, Level, Origin, Why};
use crate::printing::PRINTD_UNIT;
use crate::schema::Config;
use crate::schema::desktop::SCAND_UNIT;

/// Why a unit of [`UNPROFILED`] runs without a profile, and what ends it.
const NO_PROFILE_YET: &str = "atomos generates no AppArmor profile yet, and Debian's profiles \
                             name programs an atomos server image does not run";

/// The roadmap row whose profiles end every row of [`UNPROFILED`].
pub(super) const PROFILES_ROW: &str = "M4.9";

/// The decision that every service runs under a profile.
const PROFILES_DECIDED: &str = "the owner, 2026-12-06 (AppArmor on every image) and 2026-12-20 \
                               (classes S and T, Q-576 to Q-579)";

/// A debt row of [`UNPROFILED`]: `unit`, ended by roadmap M4.9's profiles.
pub(super) const fn unprofiled(unit: &'static str) -> Debt {
    Debt {
        unit,
        reason: NO_PROFILE_YET,
        decision: PROFILES_DECIDED,
        row: PROFILES_ROW,
        until: "2027-03-22",
    }
}

/// The debt rows of `hardening:apparmor/every_process_profiled`, one for
/// each unit a server image runs whose processes `AppArmor` does not
/// confine yet: every unit seen running on the flagship (2026-12-22),
/// every daemon under a ceiling of any configuration but a person's
/// login's -- the sound stack's units, which run while the person is
/// logged in, as `user@<uid>.service`, which ran them before, is no row
/// either --, the units of [`super::UNHELD`] but the desktop's and the
/// kiosk's, systemd's that the claims' own questions start over the bus,
/// and systemd's password agents,
/// its `.path` units start wherever a passphrase is asked (the wall's and
/// the console's; the serial line's is [`super::UNHELD`]'s
/// `atomos-ask-password-serial.service`), and a daemon added to every image
/// since, whose profile waits for M4.9 as every other's does:
/// `systemd-userdbd.service`, systemd's user database (decision 0317 point
/// 6). A unit that is none of them fails the claim, named; this crate's
/// tests hold every unit [`super::holding`] knows to a row here.
pub const UNPROFILED: &[Debt] = &[
    unprofiled(crate::schema::vault::KEYRING_UNIT),
    unprofiled("atomos-feeds.service"),
    unprofiled("atomos-feeds-load.service"),
    unprofiled("atomos-feeds-sets.service"),
    unprofiled("atomos-ingress.service"),
    unprofiled("atomos-ingress@*.service"),
    unprofiled("atomos-ingress-card@*.service"),
    unprofiled("atomos-ingress-clients.service"),
    unprofiled(crate::schema::dyndns::UNIT),
    unprofiled(crate::schema::telemetry::UNIT),
    unprofiled("atomos-node-metrics.service"),
    unprofiled("atomos-brake-metrics@*.service"),
    unprofiled("atomos-feeds-metrics@*.service"),
    unprofiled("atomos-node-security.service"),
    unprofiled("atomos-lease-names.service"),
    unprofiled("atomos-kea@*.service"),
    unprofiled("atomos-reflect@*.service"),
    unprofiled(crate::schema::time::SYNCHRONISER_UNIT),
    unprofiled(crate::schema::time::STEERER_UNIT),
    unprofiled(crate::schema::time::WAITER_UNIT),
    unprofiled("atomos-time-synchronised.service"),
    unprofiled("atomos-time-retain-journal.service"),
    unprofiled(REALTIME_UNIT),
    unprofiled(SCAND_UNIT),
    unprofiled(DRAWING_UNIT),
    unprofiled(SESSION_MANAGER_UNIT),
    unprofiled(GREETER_SESSION_UNIT),
    unprofiled(GREETER_UNIT),
    unprofiled(CLIPBOARD_HISTORY_UNIT),
    unprofiled(POWER_UNIT),
    unprofiled("atomos-hotplug.service"),
    unprofiled("atomos-hotplug-open.service"),
    unprofiled("atomos-hotplug-relay.service"),
    unprofiled("atomos-hotplug-sleep.service"),
    unprofiled(PRINTD_UNIT),
    unprofiled(crate::schema::time::SERVER_UNIT),
    unprofiled(crate::project::K3S_UNIT),
    unprofiled(crate::project::AUTHORITIES_UNIT),
    unprofiled("smartmontools.service"),
    unprofiled(crate::schema::networks::BACKEND_UNIT),
    unprofiled(crate::machine::NETWORK_MANAGER_UNIT),
    unprofiled("nm-priv-helper.service"),
    unprofiled(crate::schema::hardware::SUPPLICANT_UNIT),
    unprofiled(crate::schema::dns::RESOLVER_UNIT),
    unprofiled("zfs-zed.service"),
    unprofiled(crate::schema::storage::ARC_UNIT),
    unprofiled(crate::schema::storage::HOSTID_UNIT),
    unprofiled(crate::schema::firewall::TABLE_UNIT),
    unprofiled(crate::schema::SSH_UNIT),
    unprofiled(crate::expectations::bus::BUS),
    unprofiled("systemd-journald.service"),
    unprofiled("systemd-logind.service"),
    unprofiled("systemd-udevd.service"),
    unprofiled("systemd-hostnamed.service"),
    unprofiled("systemd-localed.service"),
    unprofiled("systemd-timedated.service"),
    unprofiled("systemd-userdbd.service"),
    unprofiled("systemd-ask-password-wall.service"),
    unprofiled("systemd-ask-password-console.service"),
    unprofiled("atomos-pool-*.service"),
    unprofiled("atomos-scrub-*.service"),
    unprofiled("atomos-trim-*.service"),
    unprofiled("atomos-device-errors-*.service"),
    unprofiled("atomos-early-key.service"),
    unprofiled("atomos-ssh-host-key-*.service"),
    unprofiled("atomos-backup-*.service"),
    unprofiled("atomos-restore-*.service"),
    unprofiled("atomos-ingress-assessment.service"),
    unprofiled("atomos-node-health.service"),
    unprofiled("atomos-disk-self-test-*.service"),
    unprofiled("atomos-ptp-kvm.service"),
    unprofiled("atomos-early-unlock.service"),
    unprofiled("atomos-vault-*.service"),
    unprofiled("atomos-ask-password-serial.service"),
    unprofiled("atomos-update-*.service"),
    unprofiled("atomos-setup*.service"),
];

/// The debt row of the configuration's own services, each by its name: the
/// profiles M4.9 generates are generated for them as for every unit.
pub const UNPROFILED_SERVICES: Debt = unprofiled("<name>.service");

/// Every unit whose processes run without a profile on a machine of
/// `config` as debt, as `case` patterns, each with its row: [`UNPROFILED`],
/// and each of the configuration's services.
#[must_use]
pub fn unprofiled_on(config: &Config) -> Vec<(String, &'static Debt)> {
    UNPROFILED
        .iter()
        .map(|row| (row.unit.to_owned(), row))
        .chain(
            config
                .services
                .iter()
                .map(|service| (service.unit(), &UNPROFILED_SERVICES)),
        )
        .collect()
}

/// That no process of a server image runs outside an enforcing `AppArmor`
/// profile -- but a unit's whose profile is debt ([`UNPROFILED`]): every
/// process of every running service, by its control group, its label as
/// the kernel reports it (`/proc/<pid>/attr/apparmor/current`), which ends
/// ` (enforce)` for a process an enforcing profile confines; a kernel
/// without `AppArmor` reports none, and its processes are as unconfined. A
/// process that ended while it was asked is not asked, nor a unit that
/// stopped; a running unit without a control group, a process whose
/// program cannot be read, and a machine whose units cannot be listed fail
/// it -- what could not be asked was not seen to be confined. Each process
/// let through is said, with its program; any other fails the claim, said
/// with its label. A unit of the test's own, in the test's slice, is passed
/// over, as [`super::every_unit_held`] passes it over. Services are asked, not a
/// login's session scope or PID 1's own: a person's processes are the
/// desktop's half. A desktop's or a kiosk's image is not asked: a kiosk
/// runs a person's session too -- a browser under a compositor -- and its
/// half, the trusted session services' profiles and the apps' backstop,
/// waits for the desktop's confinement question (open since 2026-12-20).
///
/// Verifies: STD-SEC-38 (the server half). Class P: what confines each
/// process, read from the kernel.
pub(super) fn every_process_profiled(config: &Config) -> Expectation {
    // One arm for each debt row's unit.
    let debt = unprofiled_on(config)
        .into_iter()
        .fold(String::new(), |mut arms, (unit, _)| {
            arms.push_str("\x20   ");
            arms.push_str(&unit);
            arms.push_str(") debt=\"$debt $unit:$program\"; continue ;;\n");
            arms
        });
    let script = format!(
        "listed=$(systemctl list-units --type=service --state=running --no-legend --plain) \
        || exit 2\n\
         unprofiled=''; debt=''\n\
         for unit in $(printf '%s\\n' \"$listed\" | cut -d' ' -f1); do\n\
         \x20 group=$(systemctl show --property=ControlGroup --value \"$unit\")\n\
         \x20 case \"$group\" in */{test_slice}/*) continue ;; esac\n\
         \x20 if [ -z \"$group\" ] || [ ! -d \"$0$group\" ]; then\n\
         \x20   systemctl is-active --quiet \"$unit\" \
        && unprofiled=\"$unprofiled $unit(no control group)\"\n\
         \x20   continue\n\
         \x20 fi\n\
         \x20 for pid in $(find \"$0$group\" -name cgroup.procs -exec cat {{}} +); do\n\
         \x20   program=$(readlink /proc/$pid/exe 2>/dev/null) \
        || {{ [ -e /proc/$pid ] || continue; program='(unreadable)'; }}\n\
         \x20   label=$(cat /proc/$pid/attr/apparmor/current 2>/dev/null) \
        || label='no AppArmor label'\n\
         \x20   case \"$label\" in *' (enforce)') continue ;; esac\n\
         \x20   case \"$unit\" in\n\
         {debt}\
         \x20   esac\n\
         \x20   unprofiled=\"$unprofiled $unit:$program($label)\"\n\
         \x20 done\n\
         done\n\
         test -z \"$unprofiled\" || echo \"confined by no AppArmor profile and named \
        nowhere:$unprofiled\"\n\
         test -z \"$debt\" || echo \"confined by no AppArmor profile yet, each a debt row of \
        UNPROFILED ({row}):$debt\"\n\
         test -z \"$unprofiled\"\n",
        row = PROFILES_ROW,
        test_slice = atomos_test_world::TEST_SLICE,
    );
    Expectation {
        // A daemon of nobody's: a transient unit, which no profile confines
        // and nothing names.
        breaker: Breaker::Commands {
            breaks: "systemd-run --quiet --unit=atomos-broken-profile sleep 600".to_owned(),
            mends: "systemctl stop atomos-broken-profile.service".to_owned(),
        },
        id: "hardening:apparmor/every_process_profiled".to_owned(),
        level: Level::Three,
        origin: Origin::defaulted("hardening"),
        check: Check::CommandSucceeds {
            argv: vec![
                "sh".to_owned(),
                "-c".to_owned(),
                script,
                CONTROL_GROUPS.to_owned(),
            ],
        },
    }
}

/// Where the kernel's control groups are, which [`every_process_profiled`]
/// reads each unit's processes from, as `$0`.
const CONTROL_GROUPS: &str = "/sys/fs/cgroup";

/// That `AppArmor` refused nothing in this boot, and that the kernel lost
/// none of its audit records ([`Check::NothingDenied`], roadmap M4.97): read
/// by the test daemon from the kernel's own records in the journal -- a
/// line a process wrote that only looks like one is named as forged and
/// counts for nothing -- each refusal named by its profile, operation and
/// object, and the refusals a breaker declared excused while it was broken.
/// A refusal is a profile that blocks what a program needs -- which the
/// owner rules out, "no over-blocking" -- or an attack it stopped, and
/// either is something a test must not pass over. Asked on every image,
/// desktop or not: whatever profile refused, the test that saw it fails.
///
/// Verifies: STD-SEC-38 (any denial in a VM test fails it). Class S: the
/// absence of a refusal is the property -- a machine whose profiles refuse
/// nothing it runs, which no positive reading of the profiles can show.
pub(super) fn nothing_denied() -> Expectation {
    Expectation {
        breaker: Breaker::Unbreakable(
            Why::Said,
            "a refusal is said in this boot's journal, which keeps it until the machine starts \
            again",
        ),
        id: NOTHING_DENIED.to_owned(),
        level: Level::Three,
        origin: Origin::defaulted("hardening"),
        check: Check::NothingDenied,
    }
}

/// The claim that `AppArmor` refused nothing in this boot, which a test
/// harness asks once more at the end of its run.
pub const NOTHING_DENIED: &str = "hardening:apparmor/nothing_denied";
