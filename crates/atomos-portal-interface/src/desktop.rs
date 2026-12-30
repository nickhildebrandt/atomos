// SPDX-License-Identifier: Apache-2.0

//! The portal's one object on the person's bus (the XDG Desktop Portal
//! specification): the name it is reached by, the path every portal's
//! interface is served at, and the errors the specification names for a
//! call a portal refuses -- what the front end serves under and every
//! client calls, named once.

use atomos_namespace::{ReverseDomainName, Standard};

/// The portal's name on the bus.
pub const NAME: ReverseDomainName =
    ReverseDomainName::standard(Standard::FreeDesktop, "org.freedesktop.portal.Desktop");

/// The portal's one object: every portal's interface is served there, and
/// every portal's signal but a request's and a session's own is sent from
/// it.
pub const PATH: &str = "/org/freedesktop/portal/desktop";

/// `org.freedesktop.portal.Error.Exists`: the specification's error for
/// what is there already -- a token whose path is live.
pub const EXISTS: ReverseDomainName =
    ReverseDomainName::standard(Standard::FreeDesktop, "org.freedesktop.portal.Error.Exists");

/// `org.freedesktop.portal.Error.Failed`: the specification's error for a
/// call that could not be carried out.
pub const FAILED: ReverseDomainName =
    ReverseDomainName::standard(Standard::FreeDesktop, "org.freedesktop.portal.Error.Failed");

/// `org.freedesktop.portal.Error.InvalidArgument`: the specification's
/// error for an argument the call cannot take.
pub const INVALID_ARGUMENT: ReverseDomainName = ReverseDomainName::standard(
    Standard::FreeDesktop,
    "org.freedesktop.portal.Error.InvalidArgument",
);
