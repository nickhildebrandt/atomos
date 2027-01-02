// SPDX-License-Identifier: Apache-2.0

//! The claims of a system service whose `AppArmor` profile is enforced
//! (roadmap M4.9; decision 0323 as amended 2026-12-29; the coordinator's
//! ruling of 2026-12-29 on block apparmorenforced, and of 2026-12-30 on
//! simpler-r31 E2): its profile loaded and enforcing, its unit ordered
//! after the one loader of every enforced profile, and the parser run by
//! that loader and k3s's containerd alone -- each with the breaker that
//! names what it takes away. A unit started on demand alone pulls the
//! loader in by its own start, and its claims start the loader, never
//! the unit (the coordinator's ruling of 2027-01-01).

use atomos_program_manifest::facts::{
    PARSER, PARSER_NAME, POLICY_PROFILES, POLICY_REMOVE, PROFILES,
};

use super::{enforced_on, parser_on, profiles_loader_unit};
use crate::expectations::{
    AddedUnit, Argv, Breaker, Check, Expectation, Level, Origin, Scripted, Section,
};
use crate::schema::Config;
use crate::schema::desktop::CONSOLES_HALTED_UNIT;
use crate::schema::storage::Upkeep;

/// The system services whose `AppArmor` profile is enforced (roadmap M4.9;
/// decision 0323 as amended 2026-12-29) -- the ARC's sizing and the host
/// ID's writer, the device vault's two units (D-20261225-0413-3), the
/// observer of overlaps, the barrier before the pools (decision 0065 as
/// amended 2026-12-29), the shipper of the security events (decision 0356),
/// atomos's own authority, the waiter that reaches the target of the clock
/// synchronised, the login daemon (coretech-r116 B116-1), units that came
/// after the rule that a new unit brings its own profile (D-20261230-0038-3),
/// the status agent every machine runs (decision 0302; the coordinator's
/// ruling of 2026-12-30: no debt row, a profile of its own), the atomos
/// Network Manager, which holds
/// `CAP_NET_ADMIN` and reads what strangers send, where it owns the links
/// (decision 0338; the coordinator's ruling of 2026-12-30 that it gets no
/// debt row), the watch
/// of a cluster member's pods' tasks (decision 0152 as amended 2026-12-28;
/// the coordinator's note of 2026-12-30 05:32), the updater's wait for the
/// moment a machine starts again (M9.63), which reads logind on the system
/// bus, wherever an administrator signs versions (the coordinator's ruling
/// of 2027-01-01 that it gets its own profile and no debt row), the holder
/// of the way to sleep and back, a new unit too (decision 0400), the unit
/// of the founding's answers on a cluster's member, which came after the
/// same rule, the unit that puts a desktop's consoles back on its screen as
/// a failure halts it (decision 0269 point 3), with which a shutdown waits
/// for the loader (decision 0152 point 2 as amended 2026-12-30), the
/// resolver's front of DNS over TLS, which reads what strangers send on
/// port 853, where the machine serves it (Q-634; its profile built before
/// D-20270101-0213, which keeps it), and each pool's five units of its
/// upkeep, as root with `/dev/zfs` (attack-r35-1, roadmap M19.76; the block
/// enforcedonly), named by their kind ([`Enforced::EachPool`]), never by a
/// pool's name: each runs under its profile, loaded into the kernel before
/// it starts by the one loader of every enforced profile of the machine
/// ([`profiles_loader_unit`]) and attached by `AppArmorProfile=` without
/// `-`, so that it never runs unconfined. Since the one loader stands, a
/// name that joins the list is gated by its counts -- one loader unit, one
/// parser run, every name of the list loaded exactly once -- and the whole
/// list is measured again by one paired boot of the pooled fixture at each
/// cut, one pair not separating one profile from noise (D-20261230-1133 as
/// amended; measurement 0558, whose reproduction is `atomos-cli`'s QEMU test
/// `what_loading_the_enforced_profiles_costs_the_start_is_measured_in_pairs`)
/// -- each from its manifest's `Enforcement`, which the unit builder writes,
/// and which atomos-modules' tests hold to this list on every example. No row
/// of [`UNPROFILED`](super::UNPROFILED) names one: its processes are
/// profiled, and `hardening:apparmor/every_process_profiled` finds them
/// enforced, asking an enforced unit before any debt row. A profile is laid
/// only where its unit is enforced (the block enforcedonly): a profile no
/// loader loads confines nothing.
pub const ENFORCED: &[Enforced] = &[
    Enforced::Unit(crate::schema::storage::ARC_UNIT),
    Enforced::Unit(crate::schema::storage::HOSTID_UNIT),
    Enforced::Unit(crate::schema::vault::RECORD_UNIT),
    Enforced::Unit(crate::schema::vault::KEPT_UNIT),
    Enforced::Unit(crate::schema::networks::OVERLAP_UNIT),
    Enforced::Unit(crate::schema::vault::BARRIER_UNIT),
    Enforced::Unit(crate::schema::time::SYNCHRONISED_WAITER_UNIT),
    Enforced::Unit(crate::machine::NETWORK_MANAGER_UNIT),
    Enforced::Unit(crate::project::POD_TASKS_UNIT),
    Enforced::Unit(crate::schema::update::RESTARTER),
    Enforced::Unit(crate::expectations::SLEEP_RESIDENT_UNIT),
    Enforced::Unit(crate::project::FOUNDING_UNIT),
    Enforced::Unit(CONSOLES_HALTED_UNIT),
    Enforced::Unit(crate::schema::telemetry::SECURITY_UNIT),
    Enforced::Unit(crate::schema::dns::SERVED_UNIT),
    Enforced::Unit(crate::schema::telemetry::STATUS_UNIT),
    Enforced::Unit(super::AUTHORITY_UNIT),
    Enforced::Unit(super::LOGIN_UNIT),
    Enforced::EachPool(Upkeep::Reserve),
    Enforced::EachPool(Upkeep::Scrub),
    Enforced::EachPool(Upkeep::Trim),
    Enforced::EachPool(Upkeep::DeviceErrors),
    Enforced::EachPool(Upkeep::Room),
];

/// What [`ENFORCED`] names: one unit, or one kind of unit of every pool.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Enforced {
    /// The unit of this name.
    Unit(&'static str),
    /// Each pool's unit of this kind of its upkeep, whatever the pool's
    /// name ([`Upkeep::unit`]).
    EachPool(Upkeep),
}

impl Enforced {
    /// Whether `unit` is one this names.
    #[must_use]
    pub fn names(self, unit: &str) -> bool {
        match self {
            Self::Unit(name) => name == unit,
            Self::EachPool(kind) => Upkeep::of_unit(unit) == Some(kind),
        }
    }

    /// A unit this names, as the pool `pool`'s where it names a kind: what
    /// a test lays or plants in its place.
    #[must_use]
    pub fn unit(self, pool: &str) -> String {
        match self {
            Self::Unit(name) => name.to_owned(),
            Self::EachPool(kind) => kind.unit(pool),
        }
    }
}

/// Whether `unit`'s profile is enforced: whether [`ENFORCED`] names it.
#[must_use]
pub fn is_enforced(unit: &str) -> bool {
    ENFORCED.iter().any(|enforced| enforced.names(unit))
}

/// Where a breaker lays a unit in the place of the image's, above
/// `/etc/systemd/system` in systemd's search path (`systemd.unit(5)`), gone
/// with the machine's next start.
const CONTROL: &str = "/run/systemd/system.control";

/// The enforced units whose run is never repeated by a breaker: what they
/// do happens once a boot and is not undone -- the barrier before the pools
/// extends PCR 11 by its phase word.
const ONCE_A_BOOT: [&str; 1] = [crate::schema::vault::BARRIER_UNIT];

/// The enforced units nothing starts until the machine asks for them: the
/// updater's wait for the moment it starts again, which a write's success
/// starts (M9.63). Its own start pulls the one loader in, just before its
/// first run, and no boot runs the parser for it (the coordinator's ruling
/// of 2027-01-01): its claims start the loader themselves, never the unit
/// ([`on_demand`]).
const ON_DEMAND: [&str; 1] = [crate::schema::update::RESTARTER];

/// The units a connection starts, which answer it and end: the founding's
/// answers on a cluster's member. A start of its own would answer nobody.
const STARTED_BY_A_CONNECTION: [&str; 1] = [crate::project::FOUNDING_UNIT];

/// The claims of each unit whose profile is enforced on a machine of
/// `config` ([`super::ENFORCED`], roadmap M4.9; the coordinator's ruling of
/// 2026-12-29 09:55): its profile loaded and enforcing, and the unit
/// ordered after the one loader of the machine's enforced profiles
/// ([`profiles_loader_unit`]).
///
/// - `hardening:apparmor/enforced/<profile>`: the kernel's policy holds the
///   profile in enforce mode ([`Check::ProfileEnforced`]); broken by taking
///   the profile away and stopping the unit -- the claim's answer naming
///   the profile -- and mended by the loader, which loads every enforced
///   profile again and starts none of their units, and the unit started
///   again; a unit its timer starts ([`Upkeep::timed`]) waits for its
///   time instead, its profile loaded since the machine's start.
///   Not started while broken: systemd refuses that start
///   (`status=231/APPARMOR`), and the kernel's record of it, which it does
///   not make every time, would be a refusal no breaker can declare.
///   Its failed state is reset before that start, so that a unit started
///   once a boot (`StartLimitBurst=1`, the device vault's two) starts again.
///   A unit of [`ONCE_A_BOOT`] is neither stopped nor started again: its
///   profile alone is taken away and loaded again.
///   None of the unit that puts a desktop's consoles back on its screen as
///   a failure halts it (decision 0269 point 3): it runs only as the
///   machine halts, where no running machine's claim is asked, and the one
///   loader loads its profile at the start, beside the others, or as the
///   halt starts the unit where no other enforced unit started the loader
///   before -- its profile enforced is the halting desktop's QEMU claim's,
///   as its confinement is (`hardening:confined/` alone), and started on a
///   running machine to be broken, it would put the consoles on a person's
///   screen.
/// - `hardening:apparmor/loaded_before/<unit>`: the unit starts after the
///   loader (STD-SEC-77's confinement half: a service starts only once
///   what confines it is loaded), as systemd holds it; broken by a copy of
///   the unit without that order laid above the image's.
///
/// A unit of [`ON_DEMAND`] is claimed as [`on_demand`] says instead.
///
/// A unit a connection starts ([`STARTED_BY_A_CONNECTION`]) has its
/// profile taken away with no unit stopped, and mended by the one loader
/// alone: the next connection starts it under the profile again.
///
/// Verifies: STD-SEC-38, STD-SEC-77, M4.9. Class P.
pub(super) fn enforced_profiles(config: &Config) -> Vec<Expectation> {
    let mut out = Vec::new();
    if parser_on(config) {
        out.push(parser_run_by_the_loader_alone());
    }
    let loader = profiles_loader_unit();
    for unit in enforced_on(config) {
        if ON_DEMAND.contains(&unit.as_str()) {
            out.extend(on_demand(&unit, &loader));
            continue;
        }
        let profile = unit.strip_suffix(".service").unwrap_or(&unit).to_owned();
        // A unit whose run is not to be repeated keeps its state: the
        // barrier before the pools measures its phase word into PCR 11, and
        // a second measurement would move the PCR past every phase signed
        // after it (decision 0065 as amended 2026-12-29). Its profile is
        // taken away and loaded again alone, as the profile of a unit a
        // connection starts is, which nothing else starts or stops. A unit
        // its timer starts waits for its time, its profile loaded since the
        // machine's start.
        let (breaks, mends) = if ONCE_A_BOOT.contains(&unit.as_str())
            || STARTED_BY_A_CONNECTION.contains(&unit.as_str())
        {
            (
                format!("printf %s {profile} > {POLICY_REMOVE}"),
                format!("systemctl restart {loader}"),
            )
        } else {
            let started = if Upkeep::of_unit(&unit).is_some_and(Upkeep::timed) {
                String::new()
            } else {
                format!(" && systemctl restart {unit}")
            };
            (
                format!("printf %s {profile} > {POLICY_REMOVE} && systemctl stop {unit}"),
                format!("systemctl restart {loader} && systemctl reset-failed {unit}{started}"),
            )
        };
        if unit != CONSOLES_HALTED_UNIT {
            out.push(Expectation {
                breaker: Breaker::Commands {
                    breaks,
                    mends,
                    outcome: atomos_test_world::answer::Outcome::Otherwise,
                },
                id: format!("hardening:apparmor/enforced/{profile}"),
                level: Level::Two,
                origin: Origin::defaulted("hardening"),
                check: Check::ProfileEnforced {
                    profile: profile.clone(),
                },
            });
        }
        out.push(Expectation {
            breaker: Breaker::Commands {
                breaks: format!(
                    "mkdir -p {CONTROL} && grep -vx 'After={loader}' \
                     /etc/systemd/system/{unit} > {CONTROL}/{unit} && systemctl daemon-reload"
                ),
                mends: format!("rm {CONTROL}/{unit} && systemctl daemon-reload"),
                outcome: atomos_test_world::answer::Outcome::Otherwise,
            },
            id: format!("hardening:apparmor/loaded_before/{unit}"),
            level: Level::Two,
            origin: Origin::defaulted("hardening"),
            check: Check::CommandOutputContains {
                argv: Argv::new(vec![
                    "systemctl".to_owned(),
                    "show".to_owned(),
                    "--property=After".to_owned(),
                    unit.clone(),
                ]),
                needle: loader.clone(),
            },
        });
    }
    out
}

/// The claims of an enforced unit of [`ON_DEMAND`] (the coordinator's
/// ruling of 2027-01-01), each asked at every look and each broken by what
/// its answer names: two of the unit as its laid files say it -- it names
/// its profile without `-` ([`attached`]), and it wants or requires the one
/// loader and starts after it ([`pulls_the_loader`]) -- and one of the
/// kernel's policy, read once the claim started the loader
/// ([`loaded_enforcing`]). None starts, stops or restarts the unit, which
/// would wait for the machine's next start where a reason is left.
///
/// Verifies: STD-SEC-38, STD-SEC-77, M4.9, M9.63. Class P.
fn on_demand(unit: &str, loader: &str) -> [Expectation; 3] {
    let profile = unit.strip_suffix(".service").unwrap_or(unit);
    [
        attached(unit, profile),
        pulls_the_loader(unit, loader),
        loaded_enforcing(profile, loader),
    ]
}

/// `hardening:apparmor/attached/<unit>`: the last `AppArmorProfile=` of
/// the unit's files as systemd reads them (`systemctl cat`) names `profile`
/// without `-`, so that systemd refuses the unit's start where the profile
/// is not loaded (`status=231/APPARMOR`) rather than run it unconfined.
/// Broken by a drop-in that adds the `-`, laid above the image's; the
/// answer says the line it found.
fn attached(unit: &str, profile: &str) -> Expectation {
    let drop_in = format!("{CONTROL}/{unit}.d/50-atomos-unenforced.conf");
    let script = format!(
        "said=$(systemctl cat -- {unit} | sed -n 's/^AppArmorProfile=//p' | tail -n 1)\n\
         [ \"$said\" = {profile} ] || {{ echo \"{unit} says AppArmorProfile=$said, not {profile} \
         without -\"; exit 1; }}\n"
    );
    let (id, argv) = Scripted::HardeningApparmorAttached.sh(unit, script);
    Expectation {
        breaker: Breaker::Commands {
            breaks: format!(
                "mkdir -p {CONTROL}/{unit}.d && printf '[Service]\\nAppArmorProfile=-{profile}\\n' \
                 > {drop_in} && systemctl daemon-reload"
            ),
            mends: format!("rm {drop_in} && systemctl daemon-reload"),
            outcome: atomos_test_world::answer::Outcome::Otherwise,
        },
        id,
        level: Level::Two,
        origin: Origin::defaulted("hardening"),
        check: Check::CommandSucceeds { argv },
    }
}

/// `hardening:apparmor/loaded_before/<unit>`: the unit wants or requires
/// `loader` and starts after it, as systemd holds the unit's files
/// (`systemctl show`), so that its own start pulls the loader in first.
/// Broken by a copy of the unit without its `Wants=` of the loader, laid
/// above the image's; the answer says which of the two it lacks.
fn pulls_the_loader(unit: &str, loader: &str) -> Expectation {
    let script = format!(
        "pulled=\" $(systemctl show --property=Wants --value -- {unit}) \
         $(systemctl show --property=Requires --value -- {unit}) \"\n\
         case \"$pulled\" in *\" {loader} \"*) ;; *) echo '{unit} neither wants nor requires \
         {loader}'; exit 1 ;; esac\n\
         after=\" $(systemctl show --property=After --value -- {unit}) \"\n\
         case \"$after\" in *\" {loader} \"*) ;; *) echo '{unit} starts after no {loader}'; \
         exit 1 ;; esac\n"
    );
    let (id, argv) = Scripted::HardeningApparmorLoadedBefore.sh(unit, script);
    Expectation {
        breaker: Breaker::Commands {
            breaks: format!(
                "mkdir -p {CONTROL} && grep -vx 'Wants={loader}' /etc/systemd/system/{unit} > \
                 {CONTROL}/{unit} && systemctl daemon-reload"
            ),
            mends: format!("rm {CONTROL}/{unit} && systemctl daemon-reload"),
            outcome: atomos_test_world::answer::Outcome::Otherwise,
        },
        id,
        level: Level::Two,
        origin: Origin::defaulted("hardening"),
        check: Check::CommandSucceeds { argv },
    }
}

/// `hardening:apparmor/enforced/<profile>`: the claim starts `loader` --
/// at once where it ran already, as a oneshot that remains after its run
/// -- and then reads the kernel's list of profiles ([`POLICY_PROFILES`]):
/// `profile` loaded, in enforce mode. Broken by the profile loaded again in
/// complain mode; mended by the loader, which loads every enforced profile
/// again, enforced, and restarts none of the units it loads for. The
/// answer says the mode the kernel holds it in, or that it holds none of
/// the name.
fn loaded_enforcing(profile: &str, loader: &str) -> Expectation {
    let script = format!(
        "systemctl start {loader} || {{ echo '{loader} did not start'; exit 1; }}\n\
         mode=$(sed -n 's/^{profile} (\\(.*\\))$/\\1/p' {POLICY_PROFILES})\n\
         case \"$mode\" in\n\
         \x20 enforce) echo '{profile} (enforce)' ;;\n\
         \x20 '') echo \"the kernel's policy holds no profile named {profile}\"; exit 1 ;;\n\
         \x20 *) echo \"the kernel's policy holds {profile} in $mode mode, not enforcing\"; \
         exit 1 ;;\n\
         esac\n"
    );
    let (id, argv) = Scripted::HardeningApparmorEnforced.sh(profile, script);
    Expectation {
        breaker: Breaker::Commands {
            breaks: format!("{PARSER} --replace --complain --skip-cache -- {PROFILES}/{profile}"),
            mends: format!("systemctl restart {loader}"),
            outcome: atomos_test_world::answer::Outcome::Otherwise,
        },
        id,
        level: Level::Two,
        origin: Origin::defaulted("hardening"),
        check: Check::CommandSucceeds { argv },
    }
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
/// decision 1, and simpler-r31 E2): two programs run it -- the profiles'
/// one loader, whose one command it is, and, on a cluster's member, k3s's
/// containerd, which runs
/// it by the `PATH` from inside k3s for the one profile it gives every
/// container, `cri-containerd.apparmor.d` (measurement 0400) -- and nothing
/// else. No unit of the running machine names it -- by its path or by its
/// name -- but the loader's own file under `/etc/systemd/system`: the build
/// refuses any other unit that names it, a second loader, and a loader that
/// runs anything else; containerd names it in no unit, its program being
/// k3s's own. Read
/// from every directory of systemd's unit search path that is there,
/// drop-ins with them; every file that names it otherwise named, and a
/// directory that cannot be read failing it. Made wherever the parser is
/// in the image ([`parser_on`]). Broken by a unit of root's that runs it.
///
/// Verifies: STD-SEC-38, M4.9. Class P.
fn parser_run_by_the_loader_alone() -> Expectation {
    let script = format!(
        "set --\n\
         for directory in {directories}; do\n\
         \x20 [ -d \"$directory\" ] && set -- \"$@\" \"$directory\"\n\
         done\n\
         found=$(grep -rlF -D skip -- {name} \"$@\")\n\
         [ $? -le 1 ] || {{ echo 'the unit directories could not be read'; exit 1; }}\n\
         named=''\n\
         for file in $found; do\n\
         \x20 [ \"$file\" = /etc/systemd/system/{loader} ] && continue\n\
         \x20 named=\"$named $file\"\n\
         done\n\
         test -z \"$named\" || {{ echo \"the parser named outside the profiles' loader:$named\"; \
         exit 1; }}\n",
        name = PARSER_NAME,
        directories = UNIT_DIRECTORIES.join(" "),
        loader = profiles_loader_unit(),
    );
    let (id, argv) =
        Scripted::HardeningApparmorParserRunByLoadersAlone.claim("", ["sh", "-c", script.as_str()]);
    Expectation {
        breaker: Breaker::Commands {
            breaks: PARSING.laid(&[(
                Section::Service,
                &format!("Type=oneshot\nExecStart={PARSER} --version"),
            )]),
            mends: format!("rm -f {}", PARSING.file()),
            outcome: atomos_test_world::answer::Outcome::Otherwise,
        },
        id,
        level: Level::Two,
        origin: Origin::defaulted("hardening"),
        check: Check::CommandSucceeds { argv },
    }
}

/// The claim that `AppArmor`'s parser is run by the profiles' one loader
/// and, on a cluster's member, k3s's containerd alone.
pub const PARSER_RUN_BY_THE_LOADER_ALONE: &str =
    "hardening:apparmor/parser_run_by_the_loader_alone";
