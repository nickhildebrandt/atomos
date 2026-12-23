// SPDX-License-Identifier: Apache-2.0

//! The power-off's call held to systemd's own manager (roadmap M22.73,
//! §7, an oracle): `atomos_power::poweroff` speaks to the manager of the
//! user the test runs as, on its private socket, as the service speaks to
//! the system's on `/run/systemd/private` -- authenticated, and answered
//! by the manager's `StartUnit` itself. A user's manager has no
//! `poweroff.target`, so it answers `NoSuchUnit`, and nothing is powered
//! off. The call's shape is held to the played manager of
//! `tests/service.rs`; this is the proof that systemd reads it so.

use atomos_dbus::connection;
use atomos_power::poweroff::{Error, power_off};
use atomos_testkit::timeout::Timeout;

#[test]
#[ignore = "an oracle: needs systemd's own manager, and the mechanism stage runs it"]
fn systemd_s_own_manager_takes_the_call_and_names_the_target_it_lacks() {
    // Never the system's manager: a user's runtime directory alone, under
    // /run/user, where the system's socket never is.
    let runtime = std::env::var("XDG_RUNTIME_DIR").unwrap_or_default();
    assert!(
        runtime.starts_with("/run/user/") && !runtime.contains(".."),
        "a user's runtime directory, not {runtime:?}"
    );
    let address = format!("unix:path={runtime}/systemd/private");
    match power_off(&address, Timeout::Answer.duration()) {
        Err(Error::Refused(connection::Error::Refused { name, .. })) => {
            assert_eq!(name, "org.freedesktop.systemd1.NoSuchUnit");
        }
        other => panic!("{other:?}"),
    }
}
