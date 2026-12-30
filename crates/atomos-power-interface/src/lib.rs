// SPDX-License-Identifier: Apache-2.0

//! The interface between atomos's power service and the programs that read
//! it (decision 0202): what both sides of `de.ts13.atomos.Power` speak,
//! held once, so that the service's writer and every reader are one
//! definition and no reader links the service's program (CONTRIBUTING §5d
//! rule 4).
//!
//! The protocol is Varlink (decision 0136), interface `de.ts13.atomos.Power`
//! (`data/de.ts13.atomos.Power.varlink`), served at [`SOCKET`]:
//!
//! - [`profile`]: the three profiles, by their words;
//! - [`call`]: every call read into a closed, typed request before the
//!   service acts on it, and the subscription a reader asks for;
//! - [`state`]: the machine's power, written as the interface carries it
//!   and read back.
//!
//! This crate is a leaf of the protocol and holds no program: the service
//! (`atomos-power`) writes by it and the portal's Power Profile Monitor
//! (`atomos-portal`) reads by it.
//!
//! ```
//! use atomos_power_interface::profile::Profile;
//! use atomos_power_interface::state::State;
//!
//! // The service writes its state; a reader reads it back.
//! let state = State {
//!     profile: Profile::PowerSaver,
//!     chosen: Profile::PowerSaver,
//!     profiles: Profile::ALL.to_vec(),
//!     ..State::default()
//! };
//! assert_eq!(State::read(&state.reply()), Ok(state));
//! ```

#![forbid(unsafe_code)]

use atomos_json::{Map, json};
use atomos_varlink::message::Reply;
use atomos_varlink::service::Interface;

use crate::profile::Profile;

pub mod call;
pub mod profile;
pub mod state;

/// The interface: its name, atomos's own (decision 0319), and its
/// description, which declares it.
pub const DEFINITION: Interface = Interface::new(
    atomos_namespace::name!("Power"),
    include_str!(concat!(
        "../data/",
        atomos_namespace::reverse_domain!("Power"),
        ".varlink"
    )),
);

/// The interface's name.
pub const INTERFACE: &str = DEFINITION.name().word();

/// Its description.
pub const DESCRIPTION: &str = DEFINITION.description();

/// Where the service listens: its socket unit's `ListenStream=`, which
/// anyone may connect to.
pub const SOCKET: &str = atomos_namespace::varlink_socket!("atomos-power", "Power");

/// The longest message the service reads, NUL not counted.
pub const LONGEST: usize = 4096;

/// The error a choice or a hold of a profile the hardware does not offer
/// is answered with.
pub const NOT_OFFERED: &str = atomos_namespace::reverse_domain!("Power", "ProfileNotOffered");

/// The error a hold of `balanced` is answered with.
pub const NOT_HELD: &str = atomos_namespace::reverse_domain!("Power", "ProfileNotHeld");

/// Why the service refuses a choice or a hold: the interface's two errors.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum Refusal {
    /// The hardware offers no such profile ([`NOT_OFFERED`]).
    #[error("this machine offers no {0} profile")]
    NotOffered(Profile),
    /// `balanced` held: it is what no hold means; only `power-saver` and
    /// `performance` are held ([`NOT_HELD`]).
    #[error("{0} cannot be held, only power-saver and performance")]
    NotHeld(Profile),
}

impl Refusal {
    /// The refusal as the interface's error, its profile named.
    #[must_use]
    pub fn reply(self) -> Reply {
        let (error, profile) = match self {
            Self::NotOffered(profile) => (NOT_OFFERED, profile),
            Self::NotHeld(profile) => (NOT_HELD, profile),
        };
        let mut parameters = Map::new();
        parameters.insert("profile".to_owned(), json!(profile.word()));
        Reply::failed(error, parameters)
    }
}

#[cfg(test)]
mod tests {
    use super::{DEFINITION, DESCRIPTION, INTERFACE, NOT_HELD, NOT_OFFERED, Refusal, SOCKET};
    use crate::profile::Profile;

    /// Verifies: REQ-NAMESPACE-6. Technique: partition, the interface's
    /// name, its errors and its socket. Oracle: specification, decision
    /// 0319's names.
    #[test]
    fn every_interface_atomos_serves_is_named_within_its_namespace_at_its_socket() {
        assert_eq!(DEFINITION.name(), "de.ts13.atomos.Power");
        assert_eq!(INTERFACE, "de.ts13.atomos.Power");
        assert_eq!(SOCKET, "/run/atomos-power/de.ts13.atomos.Power");
        assert_eq!(NOT_OFFERED, "de.ts13.atomos.Power.ProfileNotOffered");
        assert_eq!(NOT_HELD, "de.ts13.atomos.Power.ProfileNotHeld");
    }

    /// Technique: example. Oracle: specification, the description's own
    /// methods and errors.
    #[test]
    fn the_description_names_the_interface_and_every_method_it_answers() {
        assert!(DESCRIPTION.contains(&format!("interface {INTERFACE}\n")));
        for method in ["GetState", "Subscribe", "SetProfile", "HoldProfile"] {
            assert!(
                DESCRIPTION.contains(&format!("method {method}(")),
                "{method}"
            );
        }
        for name in ["ProfileNotOffered", "ProfileNotHeld"] {
            assert!(DESCRIPTION.contains(&format!("error {name} (")), "{name}");
        }
    }

    /// Verifies: REQ-POWER-14. Technique: partition, each error. Oracle:
    /// specification, the description's `error ProfileNotOffered (profile:
    /// string)` and `error ProfileNotHeld (profile: string)`.
    #[test]
    fn a_refusal_is_the_interface_s_error_with_its_profile() {
        let offered = Refusal::NotOffered(Profile::Performance);
        let reply = offered.reply();
        assert_eq!(reply.error.as_deref(), Some(NOT_OFFERED));
        assert_eq!(reply.parameters["profile"], "performance");
        assert_eq!(
            atomos_error::said(&offered),
            "this machine offers no performance profile"
        );
        let held = Refusal::NotHeld(Profile::Balanced);
        let reply = held.reply();
        assert_eq!(reply.error.as_deref(), Some(NOT_HELD));
        assert_eq!(reply.parameters["profile"], "balanced");
        assert_eq!(
            atomos_error::said(&held),
            "balanced cannot be held, only power-saver and performance"
        );
    }
}
