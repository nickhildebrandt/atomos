// SPDX-License-Identifier: GPL-3.0-or-later

//! The test's two buses, atomos's own broker hosted by atomos-testkit
//! (CONTRIBUTING.md §7): the machine's system bus, where the test plays
//! logind and systemd and their names alone may be owned, as a machine's
//! policy lets their users; and a person's session bus, where it plays the
//! notification server and calls the daemon.

use atomos_dbus::connection::QUEUED_BYTES;
use atomos_testkit::bus::Configuration;

pub(crate) use atomos_testkit::bus::Bus;

/// The system bus, logind's and systemd's names its only owned ones, with
/// room for logind's flood of more than the daemon's connection keeps
/// while a call waits: eight times [`QUEUED_BYTES`], a lone sender's quarter
/// of it twice what the daemon keeps, where the images' budget lets one
/// sender fill no more than a quarter of 8 MiB and passes over
/// the rest -- for the tests of what the daemon does with messages let go.
pub(crate) fn logind_and_systemd_s_bus() -> Bus {
    Bus::configured(
        "settingsd-system",
        Configuration::system()
            .owning("org.freedesktop.login1")
            .owning("org.freedesktop.systemd1")
            .outbox_budget(8 * QUEUED_BYTES),
    )
}

/// The person's session bus, where every connection may own every name,
/// with the same room as the system bus's for the compositor's flood:
/// eight times [`QUEUED_BYTES`], for the test of a lock let go behind it.
pub(crate) fn the_person_s_session_bus() -> Bus {
    Bus::configured(
        "settingsd-session",
        Configuration::session().outbox_budget(8 * QUEUED_BYTES),
    )
}
