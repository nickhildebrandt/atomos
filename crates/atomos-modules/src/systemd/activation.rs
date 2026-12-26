// SPDX-License-Identifier: Apache-2.0

//! How a service of atomos's own comes to run ([`Activation`];
//! STD-PERF-13: nothing resident without need).
//!
//! A unit that nothing starts costs nothing; one a target of the boot
//! wants runs on every machine its image is built for, from every start,
//! whether anybody needs it or not. So the second is a statement the
//! builder makes only with its reason: [`AtBoot`] carries it, the unit
//! says it beside the target that wants it (`X-AtomosStartedBecause=`,
//! [`STARTED_BECAUSE`]), and no way to write `WantedBy=` for a service
//! without a reason is left -- a service is on demand ([`Activation::default`]) unless it
//! says otherwise.
//!
//! A oneshot may run before every sleep of the machine ([`BeforeSleep`]),
//! again with its reason: `sleep.target` wants it and waits for it
//! (`WantedBy=` and `Before=`, said together and never apart), the one
//! target of systemd's that a unit is started with outside the boot. A
//! oneshot alone: one that remains after its exit (`RemainAfterExit=`)
//! would stay active after the first sleep, and the second's `WantedBy=`
//! would start nothing; a plain oneshot ends inactive and is started again
//! at each sleep.
//!
//! A service may also start with units of atomos's own ([`Activation::with`]),
//! each again with its reason ([`With`]): with a service, as a part of it,
//! or with a target of atomos's own that its units reach when something has
//! happened -- the clock known (`atomos-time-synchronised.target`) -- never
//! with a target of the boot, which only [`AtBoot`] names. Started with a
//! service the boot starts is started at every boot too, so no way of
//! wanting a service is without its reason. Both at once is a service the
//! boot starts, and that the other unit's start starts as well if it is not
//! running then (`WantedBy=` of a running unit starts nothing).
//!
//! What starts a service on demand is said by the unit beside it, and so
//! needs no word here: its socket ([`super::Service::listening`],
//! [`super::Service::accepting`], [`super::Service::serving`]), its timer
//! ([`super::timer`], [`super::deadline`]), its path unit
//! ([`super::watch`]), or another unit that requires, wants, upholds or
//! follows it.
//!
//! The table of today's services and how each starts is in
//! `docs/modules/systemd-unit.md`, generated from what the modules write
//! (`tests/activation.rs`).
//!
//! Verifies: STD-PERF-13 (class C: the type admits no service started at
//! every boot, or with another unit, without its reason).

use super::sayable::is_unit_name;

/// The key a unit says why each unit that wants it does in, in its
/// `[Install]` section beside `WantedBy=`, one line for each of them in
/// `WantedBy=`'s order: an extension systemd reads past (`systemd.unit(5)`,
/// "X-" keys), and the build's table reads.
pub const STARTED_BECAUSE: &str = "X-AtomosStartedBecause";

/// How a service comes to run ([`super::Service::activation`]): what wants
/// it (`WantedBy=`), each with its reason. The default is on
/// demand: when something asks for it, and never otherwise -- its socket's
/// first connection, its timer, its path unit, another unit that requires,
/// wants, upholds or follows it (`OnSuccess=`, `OnFailure=`), or a program
/// through the manager -- with no `[Install]` section.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Activation {
    /// At every start of the machine, with its reason; none where the boot
    /// does not start it.
    pub at_boot: Option<AtBoot>,
    /// Before every sleep of the machine, with its reason; none where no
    /// sleep starts it.
    pub before_sleep: Option<BeforeSleep>,
    /// The units of atomos's own it starts with, as a part of each
    /// (`WantedBy=`), each with its reason.
    pub with: Vec<With>,
}

/// A unit a service starts with, as a part of it, and why.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct With {
    /// A service's unit name (`nftables.service`), or a target of atomos's
    /// own (`atomos-time-synchronised.target`) -- what starts it is that
    /// unit's to say, never the boot's.
    pub unit: String,
    /// Why it has to run whenever `unit` starts: one line, in the unit as
    /// [`STARTED_BECAUSE`].
    pub because: &'static str,
}

/// A service started at every start of the machine: as `stage` is reached
/// (`WantedBy=`), for the reason `because`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AtBoot {
    /// The target of the boot that wants it.
    pub stage: Stage,
    /// Why it has to run on every start of every machine it is built for,
    /// rather than when it is asked: one line, in the unit as
    /// [`STARTED_BECAUSE`].
    pub because: &'static str,
}

/// A oneshot run before every sleep of the machine, for the reason
/// `because`: `sleep.target` wants it and waits for its end (`WantedBy=`
/// and `Before=`, [`SLEEP`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BeforeSleep {
    /// Why it has to run before every sleep: one line, in the unit as
    /// [`STARTED_BECAUSE`].
    pub because: &'static str,
}

/// The target every sleep of the machine passes through
/// (`systemd.special(7)`), which a [`BeforeSleep`] unit is wanted by and
/// ordered before.
pub const SLEEP: &str = "sleep.target";

/// The point of the boot an [`AtBoot`] service is started at: a target of
/// systemd's start (`systemd.special(7)`, `bootup(7)`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Stage {
    /// `sysinit.target`: early, before the sockets, the timers and the
    /// basic system.
    SystemInitialisation,
    /// `local-fs.target`: with the local file systems.
    LocalFileSystems,
    /// `timers.target`: with the timers, once the clock is known
    /// ([`super::First::WithTheTimers`]).
    Timers,
    /// `multi-user.target`: the machine up, with its networks.
    MultiUser,
}

impl Stage {
    /// Its target's name.
    #[must_use]
    pub const fn target(self) -> &'static str {
        match self {
            Self::SystemInitialisation => "sysinit.target",
            Self::LocalFileSystems => "local-fs.target",
            Self::Timers => "timers.target",
            Self::MultiUser => "multi-user.target",
        }
    }
}

/// How a target of atomos's own begins: the one kind of target a service
/// starts with ([`Activation::with`]).
const OWN_TARGET: &str = "atomos-";

impl Activation {
    /// Whether nothing but its asking starts it: no boot, no unit it starts
    /// with.
    #[must_use]
    pub fn is_on_demand(&self) -> bool {
        self.at_boot.is_none() && self.before_sleep.is_none() && self.with.is_empty()
    }

    /// The target it is ordered before (`Before=`), said with `WantedBy=`
    /// and never apart from it: [`SLEEP`] for a [`BeforeSleep`] unit.
    #[must_use]
    pub fn ordered_before(&self) -> Option<&'static str> {
        self.before_sleep.map(|_| SLEEP)
    }

    /// The units that want it (`WantedBy=`), in the order the unit says
    /// them: the target of the boot first, then the sleep's, then the units
    /// it starts with.
    #[must_use]
    pub fn wanted_by(&self) -> Vec<&str> {
        self.at_boot
            .iter()
            .map(|boot| boot.stage.target())
            .chain(self.before_sleep.iter().map(|_| SLEEP))
            .chain(self.with.iter().map(|with| with.unit.as_str()))
            .collect()
    }

    /// The reasons of the units that want it, in [`Self::wanted_by`]'s
    /// order.
    #[must_use]
    pub fn reasons(&self) -> Vec<&'static str> {
        self.at_boot
            .iter()
            .map(|boot| boot.because)
            .chain(self.before_sleep.iter().map(|sleep| sleep.because))
            .chain(self.with.iter().map(|with| with.because))
            .collect()
    }

    /// The `[Install]` section it says, empty on demand: the units that
    /// want it, and the reason of each.
    #[must_use]
    pub fn install_section(&self) -> String {
        if self.is_on_demand() {
            return String::new();
        }
        let reasons: String = self
            .reasons()
            .into_iter()
            .flat_map(|because| [STARTED_BECAUSE, "=", because, "\n"])
            .collect();
        format!(
            "\n[Install]\nWantedBy={}\n{reasons}",
            self.wanted_by().join(" ")
        )
    }

    /// What a unit file cannot say of it as it was given, if anything: a
    /// reason that is not one line systemd reads as it stands, or a unit it
    /// starts with that is neither a service's unit name nor a target of
    /// atomos's own.
    #[must_use]
    pub fn unsayable(&self) -> Option<String> {
        let unreasoned = self
            .wanted_by()
            .into_iter()
            .zip(self.reasons())
            .find(|(_, because)| !is_reason(because))
            .map(|(wanted, because)| {
                format!(
                    "it is started with {wanted} for {because:?}, which is no reason one line \
                     of a unit says as it stands (STD-PERF-13)"
                )
            });
        unreasoned.or_else(|| {
            self.with
                .iter()
                .map(|with| &with.unit)
                .find(|unit| {
                    let service = unit.strip_suffix(".service").is_some_and(is_unit_name);
                    let own = unit
                        .strip_suffix(".target")
                        .and_then(|name| name.strip_prefix(OWN_TARGET))
                        .is_some_and(|rest| !rest.is_empty() && is_unit_name(rest));
                    !(service || own)
                })
                .map(|unit| {
                    format!(
                        "it is started with {unit:?}, which is neither a service's unit name \
                         nor a target of atomos's own: a service started at the boot says so, \
                         with its reason (AtBoot)"
                    )
                })
        })
    }
}

/// Whether `because` is a reason one line of a unit says as it stands:
/// something, untrimmed by nothing, with no line break, no specifier's `%`
/// and no escape (`systemd.unit(5)`).
#[must_use]
pub fn is_reason(because: &str) -> bool {
    !because.trim().is_empty()
        && because.trim() == because
        && !because.contains(|c: char| c.is_control() || c == '%' || c == '\\')
}

#[cfg(test)]
mod tests {
    //! How a service starts, as its unit says it.

    use super::{Activation, AtBoot, BeforeSleep, SLEEP, STARTED_BECAUSE, Stage, With};

    /// Started with each of `units`, for the reason `because`.
    fn with(units: &[&str], because: &'static str) -> Vec<With> {
        units
            .iter()
            .map(|unit| With {
                unit: (*unit).to_owned(),
                because,
            })
            .collect()
    }

    /// One started at every boot as `stage` is reached, for `because`, and
    /// with `units`, for "a part".
    fn at_boot(stage: Stage, because: &'static str, units: &[&str]) -> Activation {
        Activation {
            before_sleep: None,
            at_boot: Some(AtBoot { stage, because }),
            with: with(units, "a part"),
        }
    }

    /// Requirement: STD-PERF-13 -- a service started at every boot says
    /// why, beside the target that wants it; one started with other units
    /// names them, and why for each; one started on demand says nothing.
    /// Technique:
    /// equivalence partitioning over on demand, with a unit, at the boot
    /// at every stage, and at the boot and with a unit at once. Oracle:
    /// `systemd.unit(5)`'s `[Install]` (`WantedBy=` takes a list) and
    /// `systemd.special(7)`'s names of the boot's targets.
    #[test]
    fn each_way_says_its_install_section_and_a_boot_s_its_reason() {
        let on_demand = Activation::default();
        assert!(on_demand.is_on_demand());
        assert_eq!(on_demand.install_section(), "");
        assert_eq!(on_demand.wanted_by(), Vec::<&str>::new());
        let started_with = Activation {
            before_sleep: None,
            at_boot: None,
            with: with(&["nftables.service", "unbound.service"], "a part"),
        };
        assert!(!started_with.is_on_demand());
        assert_eq!(
            started_with.install_section(),
            format!(
                "\n[Install]\nWantedBy=nftables.service unbound.service\n\
                 {STARTED_BECAUSE}=a part\n{STARTED_BECAUSE}=a part\n"
            )
        );
        assert_eq!(
            started_with.wanted_by(),
            ["nftables.service", "unbound.service"]
        );
        assert_eq!(started_with.reasons(), ["a part", "a part"]);
        assert_eq!(started_with.unsayable(), None);
        for (stage, target) in [
            (Stage::SystemInitialisation, "sysinit.target"),
            (Stage::LocalFileSystems, "local-fs.target"),
            (Stage::Timers, "timers.target"),
            (Stage::MultiUser, "multi-user.target"),
        ] {
            let started = at_boot(stage, "a reason", &[]);
            assert!(!started.is_on_demand());
            assert_eq!(stage.target(), target);
            assert_eq!(started.wanted_by(), [target]);
            assert_eq!(
                started.install_section(),
                format!("\n[Install]\nWantedBy={target}\n{STARTED_BECAUSE}=a reason\n")
            );
            assert_eq!(started.unsayable(), None);
        }
        let both = at_boot(
            Stage::MultiUser,
            "a reason",
            &["atomos-time-synchronised.target"],
        );
        assert_eq!(
            both.wanted_by(),
            ["multi-user.target", "atomos-time-synchronised.target"]
        );
        assert_eq!(
            both.install_section(),
            format!(
                "\n[Install]\nWantedBy=multi-user.target atomos-time-synchronised.target\n\
                 {STARTED_BECAUSE}=a reason\n{STARTED_BECAUSE}=a part\n"
            )
        );
        assert_eq!(both.unsayable(), None);
        let before_sleep = Activation {
            at_boot: None,
            before_sleep: Some(BeforeSleep {
                because: "a reason",
            }),
            with: Vec::new(),
        };
        assert!(!before_sleep.is_on_demand());
        assert_eq!(before_sleep.wanted_by(), [SLEEP]);
        assert_eq!(before_sleep.ordered_before(), Some("sleep.target"));
        assert_eq!(
            before_sleep.install_section(),
            format!("\n[Install]\nWantedBy=sleep.target\n{STARTED_BECAUSE}=a reason\n")
        );
        assert_eq!(before_sleep.unsayable(), None);
        assert_eq!(Activation::default().ordered_before(), None);
    }

    /// Requirement: STD-PERF-13 -- no service is started at every boot, or
    /// with another unit, without a reason a unit says, and none is started
    /// with a target of the boot, or of anybody's but atomos's, in the place
    /// of its reason. Technique: equivalence partitioning and boundary
    /// values -- at the boot and with a unit, an empty reason, one of
    /// blanks, one with blanks around it, a line break, a specifier's `%`,
    /// a backslash; a target of the boot, a target of
    /// systemd's reached at every boot, `atomos-.target` with no name, a
    /// name with no suffix, an empty name, a name with a space; and a
    /// service's, a template instance's and a target of atomos's own unit
    /// names, alone and beside a refused one. Oracle: the unit grammar of
    /// `systemd.unit(5)` and the definition of the ways.
    #[test]
    fn a_boot_s_reason_is_one_line_and_a_unit_started_with_is_a_service_or_atomos_s_target() {
        for because in ["", "  ", " padded", "two\nlines", "50%", "a\\b"] {
            for (refused, wanted) in [
                (at_boot(Stage::MultiUser, because, &[]), "multi-user.target"),
                (
                    Activation {
                        at_boot: None,
                        before_sleep: Some(BeforeSleep { because }),
                        with: Vec::new(),
                    },
                    "sleep.target",
                ),
                (
                    Activation {
                        before_sleep: None,
                        at_boot: None,
                        with: with(&["nftables.service"], because),
                    },
                    "nftables.service",
                ),
                (
                    Activation {
                        before_sleep: None,
                        at_boot: Some(AtBoot {
                            stage: Stage::MultiUser,
                            because: "a reason",
                        }),
                        with: with(&["nftables.service"], because),
                    },
                    "nftables.service",
                ),
            ] {
                let said = refused.unsayable().expect("refused");
                assert!(
                    said.contains(&format!("started with {wanted} for "))
                        && said.contains("which is no reason one line"),
                    "{said}"
                );
            }
        }
        for unit in [
            "multi-user.target",
            "network-online.target",
            "atomos-.target",
            "nftables",
            ".service",
            "",
            "two words.service",
        ] {
            for units in [vec![unit], vec!["nftables.service", unit]] {
                let said = Activation {
                    before_sleep: None,
                    at_boot: None,
                    with: with(&units, "a part"),
                }
                .unsayable()
                .expect("refused");
                assert!(
                    said.contains(
                        "which is neither a service's unit name nor a target of atomos's own"
                    ),
                    "{said}"
                );
            }
        }
        let fine = [
            "nftables.service",
            "atomos-ingress@lan.service",
            "atomos-time-synchronised.target",
        ];
        assert_eq!(
            Activation {
                before_sleep: None,
                at_boot: None,
                with: with(&fine, "a part"),
            }
            .unsayable(),
            None
        );
        assert_eq!(Activation::default().unsayable(), None);
    }
}
