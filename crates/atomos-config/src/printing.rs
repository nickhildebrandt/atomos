// SPDX-License-Identifier: Apache-2.0

//! Where a machine prints (roadmap M12.72;
//! [decision 0249](../../../docs/decisions/0249-ipp-one-codec-for-the-print-service-and-its-client-printers-by-a-confirmed-key.md)):
//! decided here, for the module that lays the print service and the claims
//! that hold the running machine to it, and nowhere else.
//!
//! A machine runs atomos's print service where a person's programs print:
//! a desktop session. Nothing of it is written yet: that a desktop's person
//! can print is atomos's standard, never written but to depart from it
//! (decision 0282 section 1), and the printers, which the configuration is
//! to name (the owner, D-20261224-1340-2: "The configuration says where
//! each is"), are not named there until the study 00-printserver writes
//! their schema -- until then a file written by hand stands in for it. The
//! block comes with that schema: the printers each by its address and key,
//! and the project's print service.

use atomos_yaml::Spanned;

use crate::schema::Config;
use crate::schema::desktop::Desktop;

/// The print service's unit, which its socket starts.
pub const PRINTD_UNIT: &str = "atomos-printd.service";

/// The print service's account, which owns its state directory: its
/// spool, and the directory root hands it.
pub const PRINTD_ACCOUNT: &str = "atomos-printd";

/// Where the print service's socket listens, the one place a program of the
/// machine prints through: the program's own `serving::SOCKET`, written
/// here again because the configuration depends on no program of the
/// machine's, and held equal to it by the printing module's test, which
/// comes back with the module (see [`prints`]).
pub const PRINTD_SOCKET: &str = "/run/atomos-printd/ipp";

/// What brings the print service to the machine, with its place in the
/// file, if anything does: the desktop session, once an image carries the
/// service (`atomos_programs::PRINTD`), as the scan service follows its own
/// carrying ([`crate::schema::desktop::scans`]). It does not yet: the module
/// that lays it, `printing`, plans legacy steps, and its row on
/// `ci/legacy-modules.tsv` waits for the owner's answer lgm-1 (roadmap
/// M3.215). Until then no image holds the service, and no claim is planned
/// of it either -- neither its ceiling nor its socket.
#[must_use]
pub fn prints(config: &Config) -> Option<&Spanned<Desktop>> {
    config
        .desktop
        .as_ref()
        .filter(|_| atomos_programs::PRINTD.carried())
}
