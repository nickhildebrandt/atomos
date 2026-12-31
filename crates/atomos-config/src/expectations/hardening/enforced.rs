// SPDX-License-Identifier: Apache-2.0

//! The claims of a system service whose `AppArmor` profile is enforced
//! (roadmap M4.9; decision 0323 as amended 2026-12-29; the coordinator's
//! ruling of 2026-12-29 on block apparmorenforced): its profile loaded and
//! enforcing, its unit ordered after the profile's loader, and the parser
//! run by the loaders and k3s's containerd alone -- each with the breaker
//! that names what it takes away.

use atomos_program_manifest::facts::{PARSER, PARSER_NAME, POLICY_REMOVE, profile_loader};

use super::{enforced_on, enforced_profile, parser_on, profile_loader_unit};
use crate::expectations::{AddedUnit, Breaker, Check, Expectation, Level, Origin, Section};
use crate::schema::Config;

/// Where a breaker lays a unit in the place of the image's, above
/// `/etc/systemd/system` in systemd's search path (`systemd.unit(5)`), gone
/// with the machine's next start.
const CONTROL: &str = "/run/systemd/system.control";

/// The instance of an enforced template its order is asked of: one systemd
/// loads from the template for `systemctl show`, and never starts.
const ASKED: &str = "asked";

/// The claims of each unit whose profile is enforced on a machine of
/// `config` ([`super::ENFORCED`], roadmap M4.9; the coordinator's ruling of
/// 2026-12-29 09:55): its profile loaded and enforcing, and the unit
/// ordered after what loads it.
///
/// - `hardening:apparmor/enforced/<profile>`: the kernel's policy holds the
///   profile in enforce mode ([`Check::ProfileEnforced`]); broken by taking
///   the profile away and stopping the unit -- the claim's answer naming
///   the profile -- and mended by its loader and the unit started again.
///   Not started while broken: systemd refuses that start
///   (`status=231/APPARMOR`), and the kernel's record of it, which it does
///   not make every time, would be a refusal no breaker can declare.
///   Its failed state is reset before that start, so that a unit started
///   once a boot (`StartLimitBurst=1`, the device vault's two) starts again.
/// - `hardening:apparmor/loaded_before/<unit>`: the unit starts after its
///   profile's loader (STD-SEC-77's confinement half: a service starts
///   only once what confines it is loaded), as systemd holds it; broken by
///   a copy of the unit without that order laid above the image's.
///
/// A template's (`<name>@.service`) instances, each started by a connection
/// its socket accepts and ending with it, run under the one profile of its
/// name: the profile is taken away with no unit stopped, and mended by its
/// loader alone -- the next connection starts the next instance under it;
/// the order is asked of an instance systemd loads for the question
/// ([`ASKED`]), and broken by a copy of the template.
///
/// Verifies: STD-SEC-38, STD-SEC-77, M4.9. Class P.
pub(super) fn enforced_profiles(config: &Config) -> Vec<Expectation> {
    let mut out = Vec::new();
    if parser_on(config) {
        out.push(parser_run_by_loaders_alone());
    }
    for unit in enforced_on(config) {
        let profile = enforced_profile(&unit).to_owned();
        let loader = profile_loader_unit(&unit);
        let template = unit.ends_with("@.service");
        let (breaks, mends) = if template {
            (
                format!("printf %s {profile} > {POLICY_REMOVE}"),
                format!("systemctl restart {loader}"),
            )
        } else {
            (
                format!("printf %s {profile} > {POLICY_REMOVE} && systemctl stop {unit}"),
                format!(
                    "systemctl restart {loader} && systemctl reset-failed {unit} && systemctl \
                     restart {unit}"
                ),
            )
        };
        let asked = if template {
            format!("{profile}@{ASKED}.service")
        } else {
            unit.clone()
        };
        out.push(Expectation {
            breaker: Breaker::Commands { breaks, mends },
            id: format!("hardening:apparmor/enforced/{profile}"),
            level: Level::Two,
            origin: Origin::defaulted("hardening"),
            check: Check::ProfileEnforced {
                profile: profile.clone(),
            },
        });
        out.push(Expectation {
            breaker: Breaker::Commands {
                breaks: format!(
                    "mkdir -p {CONTROL} && grep -vx 'After={loader}' \
                     /etc/systemd/system/{unit} > {CONTROL}/{unit} && systemctl daemon-reload"
                ),
                mends: format!("rm {CONTROL}/{unit} && systemctl daemon-reload"),
            },
            id: format!("hardening:apparmor/loaded_before/{unit}"),
            level: Level::Two,
            origin: Origin::defaulted("hardening"),
            check: Check::CommandOutputContains {
                argv: vec![
                    "systemctl".to_owned(),
                    "show".to_owned(),
                    "--property=After".to_owned(),
                    asked,
                ],
                needle: loader,
            },
        });
    }
    out
}

/// Where systemd reads the units of the running machine from, of the
/// image's, of an administrator's, of a generator's, of `systemd-run`'s, of
/// a portable service's and of a breaker's (`systemd.unit(5)`, the system
/// manager's unit search path): where a unit that runs the parser would be.
const UNIT_DIRECTORIES: [&str; 12] = [
    "/etc/systemd/system.control",
    "/run/systemd/system.control",
    "/run/systemd/transient",
    "/run/systemd/generator.early",
    "/etc/systemd/system",
    "/etc/systemd/system.attached",
    "/run/systemd/system",
    "/run/systemd/system.attached",
    "/run/systemd/generator",
    "/usr/local/lib/systemd/system",
    "/usr/lib/systemd/system",
    "/run/systemd/generator.late",
];

/// A unit of root's a breaker adds that runs the parser itself.
const PARSING: AddedUnit<'static> = AddedUnit::new("atomos-broken-parser.service");

/// The parser no way into the kernel's policy (the coordinator's ruling of
/// 2026-12-29, its third condition, and of 2026-12-30, the review's
/// decision 1): two programs run it -- a profile's loader, whose one
/// command it is, and, on a cluster's member, k3s's containerd, which runs
/// it by the `PATH` from inside k3s for the one profile it gives every
/// container, `cri-containerd.apparmor.d` (measurement 0400) -- and nothing
/// else. No unit of the running machine names it -- by its path or by its
/// name -- but a profile's loader under `/etc/systemd/system`: the build
/// refuses any other unit that names it, and a loader that runs anything
/// else; containerd names it in no unit, its program being k3s's own. Read
/// from every directory of systemd's unit search path that is there,
/// drop-ins with them; every file that names it otherwise named, and a
/// directory that cannot be read failing it. Made wherever the parser is
/// in the image ([`parser_on`]). Broken by a unit of root's that runs it.
///
/// Verifies: STD-SEC-38, M4.9. Class P.
fn parser_run_by_loaders_alone() -> Expectation {
    let loader = profile_loader("");
    let script = format!(
        "set --\n\
         for directory in {directories}; do\n\
         \x20 [ -d \"$directory\" ] && set -- \"$@\" \"$directory\"\n\
         done\n\
         found=$(grep -rlF -D skip -- {name} \"$@\")\n\
         [ $? -le 1 ] || {{ echo 'the unit directories could not be read'; exit 1; }}\n\
         named=''\n\
         for file in $found; do\n\
         \x20 [ \"${{file%/*}}\" = /etc/systemd/system ] && \
         case \"${{file##*/}}\" in {loader}*.service) continue ;; esac\n\
         \x20 named=\"$named $file\"\n\
         done\n\
         test -z \"$named\" || {{ echo \"the parser named outside a profile's loader:$named\"; \
         exit 1; }}\n",
        name = PARSER_NAME,
        directories = UNIT_DIRECTORIES.join(" "),
    );
    Expectation {
        breaker: Breaker::Commands {
            breaks: PARSING.laid(&[(
                Section::Service,
                &format!("Type=oneshot\nExecStart={PARSER} --version"),
            )]),
            mends: format!("rm -f {}", PARSING.file()),
        },
        id: PARSER_RUN_BY_LOADERS_ALONE.to_owned(),
        level: Level::Two,
        origin: Origin::defaulted("hardening"),
        check: Check::CommandSucceeds {
            argv: vec!["sh".to_owned(), "-c".to_owned(), script],
        },
    }
}

/// The claim that `AppArmor`'s parser is run by the profiles' loaders and,
/// on a cluster's member, k3s's containerd alone.
pub const PARSER_RUN_BY_LOADERS_ALONE: &str = "hardening:apparmor/parser_run_by_loaders_alone";
