// SPDX-License-Identifier: Apache-2.0

//! The interface between the forecast service and the Weather (decision
//! 0206): what both sides of `de.ts13.atomos.Forecasts` speak, held once,
//! so that the service's writer and the Weather's reader are one
//! definition and neither links the other's program (CONTRIBUTING §5d
//! rule 4).
//!
//! The protocol is Varlink (decision 0136), interface
//! `de.ts13.atomos.Forecasts` (`data/de.ts13.atomos.Forecasts.varlink`):
//! two calls of a position, `Forecast` and `Held` ([`call`]), answered with
//! a cell's forecast or one of three errors ([`reply`]).
//!
//! - [`call`]: a call written and its method and position read.
//! - [`ceilings`]: the connections the service answers at once, and the
//!   memory and tasks its unit lets it have.
//! - [`forecast`]: a forecast, bounded and checked, written as the
//!   interface's JSON and read from it.
//! - [`reply`]: a reply written -- the forecast or a refusal -- and read.
//! - [`symbol`]: the form of MET Norway's symbols, and no list of them.
//!
//! This crate is a leaf of the protocol and holds no program: the service
//! (`atomos-forecasts`, the one process with the network for forecasts)
//! and the Weather's engine (`atomos-weather-model`, GPL, which may link
//! this Apache crate and not the other way) each depend on it.
//!
//! ```
//! use atomos_forecasts_interface::forecast::{Forecast, Period, Step};
//! use atomos_forecasts_interface::reply;
//!
//! // The service writes a forecast's reply; the Weather reads it back.
//! let held = Forecast {
//!     latitude: 59.92,
//!     longitude: 10.76,
//!     steps: vec![Step {
//!         time: 1_797_814_800,
//!         temperature: 3.4,
//!         periods: vec![Period {
//!             hours: 1,
//!             symbol: "cloudy".to_owned(),
//!             ..Period::default()
//!         }],
//!         ..Step::default()
//!     }],
//!     ..Forecast::default()
//! };
//! let written = reply::forecast(&held);
//! let parameters = atomos_json::Value::Object(written.parameters);
//! assert_eq!(reply::read(&parameters).expect("a forecast"), held);
//! ```

#![forbid(unsafe_code)]

use atomos_varlink::service::Interface;

pub mod call;
pub mod ceilings;
pub mod forecast;
pub mod reply;
pub mod symbol;

/// The interface: its name, atomos's own (decision 0319), and its
/// description, which declares it.
pub const DEFINITION: Interface = Interface::new(
    atomos_namespace::name!("Forecasts"),
    include_str!(concat!(
        "../data/",
        atomos_namespace::reverse_domain!("Forecasts"),
        ".varlink"
    )),
);

/// The interface's name.
pub const INTERFACE: &str = DEFINITION.name().word();

/// Its description.
pub const DESCRIPTION: &str = DEFINITION.description();

/// Where the service listens: its socket unit's `ListenStream=`, which
/// every person's apps may connect to.
pub const SOCKET: &str = atomos_namespace::varlink_socket!("atomos-forecasts", "Forecasts");

/// The error a call for a cell with nothing held is answered with.
pub const NOT_HELD: &str = atomos_namespace::reverse_domain!("Forecasts", "NotHeld");

/// The error a call is answered with where nothing is held and nothing
/// could be fetched.
pub const UNAVAILABLE: &str = atomos_namespace::reverse_domain!("Forecasts", "Unavailable");

/// The error a caller over the service's bounds is answered with.
pub const TOO_MANY: &str = atomos_namespace::reverse_domain!("Forecasts", "TooMany");

#[cfg(test)]
mod tests {
    use super::{DEFINITION, DESCRIPTION, INTERFACE, NOT_HELD, SOCKET, TOO_MANY, UNAVAILABLE};

    /// Technique: example, every member the description declares.
    /// Oracle: specification, decision 0206's interface.
    #[test]
    fn the_description_is_the_interface_s() {
        assert!(DESCRIPTION.contains(&format!("interface {INTERFACE}\n")));
        for member in [
            "type CellForecast (",
            "method Forecast(latitude: float, longitude: float) -> (forecast: CellForecast)",
            "method Held(latitude: float, longitude: float) -> (forecast: CellForecast)",
            "error NotHeld ()",
            "error Unavailable (cause: Cause)",
            "error TooMany ()",
            "type Cause (network, throttled, refused, malformed, state)",
        ] {
            assert!(DESCRIPTION.contains(member), "{member}");
        }
    }

    /// Verifies: REQ-NAMESPACE-6. Technique: partition, the interface's
    /// name, its errors and its socket. Oracle: specification, decision
    /// 0319's names.
    #[test]
    fn every_interface_atomos_serves_is_named_within_its_namespace_at_its_socket() {
        assert_eq!(DEFINITION.name(), "de.ts13.atomos.Forecasts");
        assert_eq!(INTERFACE, "de.ts13.atomos.Forecasts");
        assert_eq!(SOCKET, "/run/atomos-forecasts/de.ts13.atomos.Forecasts");
        assert_eq!(NOT_HELD, "de.ts13.atomos.Forecasts.NotHeld");
        assert_eq!(UNAVAILABLE, "de.ts13.atomos.Forecasts.Unavailable");
        assert_eq!(TOO_MANY, "de.ts13.atomos.Forecasts.TooMany");
    }
}
