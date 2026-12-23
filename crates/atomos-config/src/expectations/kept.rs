// SPDX-License-Identifier: Apache-2.0

//! What each unit that holds a protection claims ([`crate::protection::held`];
//! D-20261224-1421, decision 0086 as amended 2026-12-24): that nobody
//! switches it off while the machine runs. A unit is named in an id as
//! [`Held::claim`] names it: a mount by the path it mounts.
//!
//! - `<area>:kept_on/<unit>`: systemd says it refuses an administrator's
//!   stop of the unit (`CanStop=no`), as it does for a unit that refuses a
//!   stop by hand (`RefuseManualStop=yes`). Read, never tried: atomos never
//!   takes a protection away to see whether it may -- a machine whose
//!   refusal is gone would lose the protection to the asking. The real stop
//!   and systemd's refusal of it are asked by the QEMU test of the gateway
//!   alone, which then asks every claim of the layer the unit holds.
//!   Broken by the refusal lifted in a drop-in under `/run`.
//! - `<area>:kept_through_isolation/<unit>`: systemd leaves the unit running
//!   when it isolates another -- `systemctl rescue`, `systemctl emergency` --
//!   as it says of the unit (`IgnoreOnIsolate=yes`). Read, not done: an
//!   isolation would take the machine's own tests down with it. Broken by a
//!   drop-in that says otherwise.
//!
//! A restart is a stop and a start, and systemd refuses it by hand too. A
//! breaker that starts such a unit again -- to attach the program anew --
//! lifts the refusal for that moment alone (`restarted` of the claims'
//! module); nothing on the machine does.

use atomos_test_world::claim::Argv;

use super::{Check, Expectation, Level, Origin, Section};
use crate::protection::{Held, Taken};
use crate::schema::Config;

/// What systemd says, in every refusal of a stop of a unit that refuses
/// one by hand (systemd 257, `bus_unit_queue_job`): "Operation refused,
/// unit `<unit>` may be requested by dependency only (it is configured to
/// refuse manual start/stop)." What the QEMU test of the gateway holds the
/// real stop's answer to.
pub const REFUSED: &str = "may be requested by dependency only";

/// What systemd says of a unit it refuses a stop by hand
/// (`systemctl show --property=CanStop`).
pub const STOP_REFUSED: &str = "CanStop=no";

/// Every claim of the units that hold a protection on `config`'s machine.
#[must_use]
pub(super) fn derive(config: &Config) -> Vec<Expectation> {
    crate::protection::held(config)
        .iter()
        .filter_map(|held| Some((held, origin(config, held)?)))
        .flat_map(|(held, origin)| [refused(held, origin.clone()), isolated(held, origin)])
        .collect()
}

/// Where the claims of `held` come from: the firewall, which no field
/// asks for; a network's unit of the ingress program, from the network's
/// name; the program's own, from the first network's role, as every other
/// claim of the program's -- a machine the program is attached on has one.
fn origin(config: &Config, held: &Held) -> Option<Origin> {
    if held.taken == Taken::Ruleset {
        return Some(Origin::defaulted("firewall"));
    }
    config
        .networks
        .iter()
        .find(|network| {
            atomos_ingress_definition::units::instance(&network.name.value) == held.unit
        })
        .map(|network| Origin::placed("networks.name", &network.name))
        .or_else(|| {
            let first = config.networks.first()?;
            Some(Origin::placed("networks.role", &first.role))
        })
}

/// The id of `held`'s claim `facet`, in the area of the module that runs
/// the unit: `firewall` for the ruleset's unit, `ingress` for the XDP
/// program's loader, the file system it is pinned in and each network's
/// unit; `named` a mount's path without its first `/`. Each area written
/// out, as the matrix's rule reads the ids the derivation makes
/// (C-PROTECTION-1).
#[must_use]
pub fn id(held: &Held, facet: &str) -> String {
    let named = held.named.trim_start_matches('/');
    match held.taken {
        Taken::Ruleset => format!("firewall:{facet}/{named}"),
        Taken::Ingress => format!("ingress:{facet}/{named}"),
    }
}

/// The claim that systemd refuses an administrator's stop of `held`.
fn refused(held: &Held, origin: Origin) -> Expectation {
    Expectation {
        breaker: super::dropped_in(&held.unit, Section::Unit, "RefuseManualStop=no\n"),
        id: id(held, "kept_on"),
        level: Level::Two,
        origin,
        check: Check::CommandOutputContains {
            argv: Argv::new(
                "systemctl".to_owned(),
                vec![
                    "show".to_owned(),
                    "--property=CanStop".to_owned(),
                    held.unit.clone(),
                ],
            ),
            needle: STOP_REFUSED.to_owned(),
        },
    }
}

/// The claim that an isolation leaves `held` running.
fn isolated(held: &Held, origin: Origin) -> Expectation {
    Expectation {
        breaker: super::dropped_in(&held.unit, Section::Unit, "IgnoreOnIsolate=no\n"),
        id: id(held, "kept_through_isolation"),
        level: Level::Two,
        origin,
        check: Check::CommandOutputContains {
            argv: Argv::new(
                "systemctl".to_owned(),
                vec![
                    "show".to_owned(),
                    "--property=IgnoreOnIsolate".to_owned(),
                    held.unit.clone(),
                ],
            ),
            needle: "IgnoreOnIsolate=yes".to_owned(),
        },
    }
}
