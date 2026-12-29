// SPDX-License-Identifier: Apache-2.0

//! The Network Manager's messages it says from more than one place, each
//! named here once (C-WARNINGS-2, CONTRIBUTING §6a): every line that says
//! one asks for it here.

use atomos_catalogue::Entry;
use atomos_journal::message::network_manager::{
    NETWORK_MANAGER_CONGESTION, NETWORK_MANAGER_CONNECTION_REFUSED, NETWORK_MANAGER_LINE_NOT_KEPT,
    NETWORK_MANAGER_LINEAGE, NETWORK_MANAGER_MODEL_REFUSED, NETWORK_MANAGER_PLAN_UNREAD,
    NETWORK_MANAGER_PROFILE_REFUSED, NETWORK_MANAGER_RESOLVER_REFUSED,
    NETWORK_MANAGER_START_REFUSED, NETWORK_MANAGER_WIFI,
};

/// The message that a way out keeps the kernel's congestion control.
#[must_use]
pub fn congestion() -> &'static Entry {
    &NETWORK_MANAGER_CONGESTION
}

/// The message that a connection to the Network Manager was refused.
#[must_use]
pub fn connection_refused() -> &'static Entry {
    &NETWORK_MANAGER_CONNECTION_REFUSED
}

/// The message that what a line keeps across a restart could not be kept,
/// or taken out of systemd's store.
#[must_use]
pub fn line_not_kept() -> &'static Entry {
    &NETWORK_MANAGER_LINE_NOT_KEPT
}

/// The message that the Network Manager cannot draw a new lineage.
#[must_use]
pub fn lineage() -> &'static Entry {
    &NETWORK_MANAGER_LINEAGE
}

/// The message that a model kept across a restart was refused.
#[must_use]
pub fn model_refused() -> &'static Entry {
    &NETWORK_MANAGER_MODEL_REFUSED
}

/// The message that the network plan cannot be read.
#[must_use]
pub fn plan_unread() -> &'static Entry {
    &NETWORK_MANAGER_PLAN_UNREAD
}

/// The message that a person's network profile is not taken.
#[must_use]
pub fn profile_refused() -> &'static Entry {
    &NETWORK_MANAGER_PROFILE_REFUSED
}

/// The message that the Network Manager was started wrongly or cannot start.
#[must_use]
pub fn start_refused() -> &'static Entry {
    &NETWORK_MANAGER_START_REFUSED
}

/// The message that the resolver refused a line it was told, or could not
/// be told it.
#[must_use]
pub fn resolver_refused() -> &'static Entry {
    &NETWORK_MANAGER_RESOLVER_REFUSED
}

/// The message that the Wi-Fi driver could not do what it was asked.
#[must_use]
pub fn wifi() -> &'static Entry {
    &NETWORK_MANAGER_WIFI
}
