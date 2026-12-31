// SPDX-License-Identifier: Apache-2.0

//! The exploration's generator `projects` (roadmap M0.25; `docs/ci.md`,
//! "Exploration"): a machine's project drawn at random
//! ([`atomos_testkit::variants::drawn`]) -- its seed of levels from the
//! pairwise variants' table, every factor at a level drawn and no two
//! levels the schema refuses together, and what the table writes at one
//! value drawn across what `validate` states of it (assurance-r8) --, made
//! ready as `atomos test` is handed one and validated with its plan
//! (`atomos validate --plan`): valid by construction, so that a refusal is
//! a find, of the drawer's conditions or of `validate`. Only the plan is
//! checked: no drawn project is booted and no claim of it held here
//! (04-explorejobs2 boots one). Beside it, the same levels with a
//! protective rule of `validate` broken in a part of its domain drawn
//! ([`atomos_testkit::variants::Drawn::breached`]), which `validate` must
//! refuse by that rule at the line that breaks it (assurance-r2's F4: the
//! rule weakened for routes that name ports passed every other process).
//!
//! In the gate it draws [`GATE_DRAWS`] projects from the seed of the commit;
//! `cargo xtask exploration run projects` runs it from a seed of its own for
//! its budget ([`atomos_testkit::exploration`]). Its network is one of its own,
//! as the variants' reading is (`tests/variants.rs`): the resolvers a drawn
//! project names are stand-ins there.

use std::cell::Cell;
use std::path::Path;
use std::process::ExitCode;

use atomos_testkit::exploration::{Find, Generator, Rare, Reached};
use atomos_testkit::namespaces::Test;
use atomos_testkit::simulation::Draws;
use atomos_testkit::variants::{Breach, Drawn, Variant};

#[expect(
    dead_code,
    reason = "the shared administrator, the variants' preparation and the program alone: this \
              target boots nothing"
)]
mod common;

/// How many projects the gate draws: each read twice, the drawn one and
/// its breach.
const GATE_DRAWS: u64 = 4;

/// The passphrase of this target's administrator key and of the drawn
/// projects' vaults.
const PASSPHRASE: &str = "a passphrase for the drawn projects";

/// This target's administrator key, made by the first draw that admits
/// one and opened by every one after it.
const KEY: &str = concat!(
    env!("CARGO_TARGET_TMPDIR"),
    "/explore-administrator/id_atomos"
);

/// The rare states the generator must reach: the corners of the drawn
/// part of a protective rule's domain, and of the table, that a run of
/// few draws reaches only sometimes -- each reached where validate
/// answered in it, a breach refused or a project held with its plan.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Corner {
    /// A breaking route that names ports: the part of the domain the drill
    /// weakened.
    BreachWithPorts,
    /// The internet's network reached over PPPoE.
    BreachOverPppoe,
    /// A breaking route into a WireGuard network.
    BreachIntoATunnel,
    /// A breach on a machine installed on its own hardware.
    BreachOnAnInstallation,
    /// A service's account granted SSH from a network somebody else runs,
    /// where IPv6 may be on.
    AServiceGrantedFromAForeignNetwork,
    /// A pool named at the longest `validate` takes.
    APoolNamedAtItsLongest,
    /// Two pools, the first holding the state.
    TwoPools,
    /// An encrypted pool, its key the vault's.
    AnEncryptedPool,
    /// A service's account granted SSH reached from the internet's
    /// network.
    AServiceGrantedFromTheInternet,
    /// Two served networks behind a PPPoE uplink.
    TwoServedBehindPppoe,
    /// A kiosk beside a service.
    KioskBesideAService,
    /// A service on a machine with no way out.
    AServiceWithNoWayOut,
}

impl Rare for Corner {
    const ALL: &'static [Self] = &[
        Self::BreachWithPorts,
        Self::BreachOverPppoe,
        Self::BreachIntoATunnel,
        Self::BreachOnAnInstallation,
        Self::AServiceGrantedFromAForeignNetwork,
        Self::APoolNamedAtItsLongest,
        Self::TwoPools,
        Self::AnEncryptedPool,
        Self::AServiceGrantedFromTheInternet,
        Self::TwoServedBehindPppoe,
        Self::KioskBesideAService,
        Self::AServiceWithNoWayOut,
    ];

    fn word(self) -> &'static str {
        match self {
            Self::BreachWithPorts => "breach-with-ports",
            Self::BreachOverPppoe => "breach-over-pppoe",
            Self::BreachIntoATunnel => "breach-into-a-tunnel",
            Self::BreachOnAnInstallation => "breach-on-an-installation",
            Self::AServiceGrantedFromAForeignNetwork => "a-service-granted-from-a-foreign-network",
            Self::APoolNamedAtItsLongest => "a-pool-named-at-its-longest",
            Self::TwoPools => "two-pools",
            Self::AnEncryptedPool => "an-encrypted-pool",
            Self::AServiceGrantedFromTheInternet => "a-service-granted-from-the-internet",
            Self::TwoServedBehindPppoe => "two-served-behind-pppoe",
            Self::KioskBesideAService => "kiosk-beside-a-service",
            Self::AServiceWithNoWayOut => "a-service-with-no-way-out",
        }
    }
}

/// The generator: its directory, and how many draws it has written there.
struct Projects {
    at: common::Workspace,
    made: Cell<u64>,
}

/// What a run of a draw did: the drawn project's validation and its
/// breach's.
struct Validations {
    drawn: Validation,
    breached: Validation,
}

/// A project made ready and validated: its machine's file as validate read
/// it -- its choices written in, where it got that far -- and what validate
/// said where it held, or what refused it.
struct Validation {
    machine: String,
    verdict: Result<String, String>,
}

impl Generator for Projects {
    const NAME: &'static str = "projects";
    type Rare = Corner;
    type Draw = (Drawn, Breach);
    type Ran = Validations;

    fn draw(&self, draws: &mut Draws) -> (Drawn, Breach) {
        let row = atomos_testkit::variants::drawn(draws, "drawn");
        let breach = row.breached(draws, "breached");
        (row, breach)
    }

    fn run(&self, (drawn, breach): &(Drawn, Breach), reached: &Reached<Corner>) -> Validations {
        let made = self.made.get();
        self.made.set(made + 1);
        let directory = self.at.join(made.to_string());
        let read = Validations {
            drawn: validation_of(&directory.join("drawn"), drawn.variant()),
            breached: validation_of(&directory.join("breached"), &breach.variant),
        };
        // A corner is reached where validate answered in it: a project of
        // the corner's levels held, with its plan; a breach in the
        // corner's part of the domain refused.
        let held = read.drawn.verdict.is_ok();
        let refused = read.breached.verdict.is_err();
        let uplink = drawn.level("networks:uplink");
        let drew = |dimension: &str, value: &str| {
            breach
                .part
                .iter()
                .any(|(named, was)| *named == dimension && was == value)
        };
        let ports = breach
            .part
            .iter()
            .any(|(dimension, value)| *dimension == "ports" && value != "every");
        reached.sometimes(Corner::BreachWithPorts, refused && ports);
        reached.sometimes(Corner::BreachOverPppoe, refused && uplink == "pppoe");
        reached.sometimes(Corner::BreachIntoATunnel, refused && drew("to", "vpn"));
        reached.sometimes(
            Corner::BreachOnAnInstallation,
            refused && drawn.level("target") == "installation",
        );
        reached.sometimes(
            Corner::AServiceGrantedFromTheInternet,
            refused && drew("granted", "wan"),
        );
        reached.sometimes(
            Corner::AServiceGrantedFromAForeignNetwork,
            refused && drew("granted", "shop"),
        );
        reached.sometimes(
            Corner::APoolNamedAtItsLongest,
            held && drawn.stated("longest-pool-name") == Some("32"),
        );
        reached.sometimes(Corner::TwoPools, held && drawn.stated("pools") == Some("2"));
        reached.sometimes(
            Corner::AnEncryptedPool,
            held && drawn.stated("encrypted") == Some("true"),
        );
        reached.sometimes(
            Corner::TwoServedBehindPppoe,
            held && uplink == "pppoe" && drawn.level("networks:served") == "two",
        );
        let service = drawn.level("services") != "none";
        reached.sometimes(
            Corner::KioskBesideAService,
            held && service && drawn.level("kiosk") != "none",
        );
        reached.sometimes(
            Corner::AServiceWithNoWayOut,
            held && service && uplink == "none",
        );
        read
    }

    fn judge(&self, (drawn, breach): &(Drawn, Breach), read: &Validations) -> Result<(), Find> {
        if let Err(why) = &read.drawn.verdict {
            let kept: Vec<&str> = atomos_testkit::variants::conditions()
                .into_iter()
                .map(|(_, says)| says)
                .collect();
            return Err(Find {
                said: format!(
                    "a project drawn valid was refused, by the table's levels, by the drawer's \
                     conditions or by validate: {why}\nthe drawer keeps: {}",
                    kept.join("; ")
                ),
            });
        }
        let part: Vec<String> = breach
            .part
            .iter()
            .map(|(dimension, value)| format!("{dimension}={value}"))
            .collect();
        let named = format!(
            "{} broken ({}, target={}, uplink={})",
            breach.rule,
            part.join(", "),
            drawn.level("target"),
            drawn.level("networks:uplink")
        );
        let Some(line) = breach.line_in(&read.breached.machine) else {
            return Err(Find {
                said: format!(
                    "the lines that break {} are not in the machine's file validate read: {:?}",
                    breach.rule, breach.at
                ),
            });
        };
        let at = format!("{}:{line}:", breach.variant.file());
        match &read.breached.verdict {
            Ok(said) => Err(Find {
                said: format!("validate held a project with {named} valid:\n{said}"),
            }),
            Err(why) if why.contains(breach.says) && why.contains(&at) => Ok(()),
            Err(why) => Err(Find {
                said: format!(
                    "a project with {named} was refused, but not by the rule at {at}, its \
                     line: {why}"
                ),
            }),
        }
    }
}

/// `variant` made ready in `directory` as `atomos test` is handed it and
/// validated with its plan.
fn validation_of(directory: &Path, variant: &Variant) -> Validation {
    match common::variants::prepared(directory, variant, Path::new(KEY), PASSPHRASE) {
        // Refused before its choices were written: as the variant wrote it.
        Err(why) => Validation {
            machine: variant.machine.clone(),
            verdict: Err(why),
        },
        Ok(configuration) => Validation {
            machine: std::fs::read_to_string(&configuration).expect("the machine's file"),
            verdict: plan_said(&configuration, variant),
        },
    }
}

/// What `atomos validate --plan` said of the machine's file at
/// `configuration`, of `variant`, where it held, or what refused it.
fn plan_said(configuration: &Path, variant: &Variant) -> Result<String, String> {
    let said = common::atomos()
        .env("ATOMOS_ADMIN_KEY", KEY)
        .args([
            "validate".as_ref(),
            "--plan".as_ref(),
            configuration.as_os_str(),
        ])
        .timeout(atomos_testkit::timeout::Timeout::Start)
        .output()
        .map_err(|error| {
            format!(
                "atomos validate did not run to its end: {}",
                atomos_error::said(&error)
            )
        })?;
    let text = format!(
        "{}{}",
        String::from_utf8_lossy(&said.stdout),
        String::from_utf8_lossy(&said.stderr)
    );
    if said.status.success() {
        Ok(text)
    } else {
        Err(format!("{} ({}): {text}", variant.name, said.status))
    }
}

fn drawn_projects_validate_and_each_breach_is_refused_at_its_line() {
    let projects = Projects {
        at: common::Workspace::new("explore-projects"),
        made: Cell::new(0),
    };
    if let Err(red) = atomos_testkit::exploration::run(&projects, GATE_DRAWS) {
        panic!("{}", atomos_error::said(&red));
    }
}

fn main() -> ExitCode {
    atomos_testkit::network_namespace::run(&common::RESOLVERS, TESTS)
}

/// This target's tests, each named as its function is.
const TESTS: &[Test] = &[Test {
    name: "drawn_projects_validate_and_each_breach_is_refused_at_its_line",
    body: drawn_projects_validate_and_each_breach_is_refused_at_its_line,
}];
