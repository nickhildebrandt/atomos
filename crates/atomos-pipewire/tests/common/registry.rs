// SPDX-License-Identifier: Apache-2.0

//! What a connection's registry holds of the tests' daemon
//! (`atomos_testkit_oracles::pipewire::daemon`): a client by its application's
//! name, waited for as it comes, and the node standing in for a camera.

use std::time::Instant;

use atomos_pipewire::connection::Connection;
use atomos_pipewire::protocol::Interface;
use atomos_pipewire::registry::Global;
use atomos_testkit::timeout::Timeout;
use atomos_testkit_oracles::pipewire::daemon::{CAMERA, text};

/// The global of the client whose application is `application`, as
/// `connection` sees it, waited for: the events that bring it read.
pub(crate) fn client_named(connection: &mut Connection, application: &str) -> Global {
    let deadline = Instant::now() + Timeout::Answer.duration();
    loop {
        if let Some(global) = connection
            .registry()
            .of(Interface::Client)
            .find(|global| global.properties.get("application.name") == Some(&text(application)))
        {
            return global.clone();
        }
        assert!(
            Instant::now() < deadline,
            "no client of {application} came in time"
        );
        connection
            .receive(Timeout::Answer.duration())
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    }
}

/// The global of the camera's node, as `connection` sees it.
pub(crate) fn camera(connection: &Connection) -> Global {
    connection
        .registry()
        .of(Interface::Node)
        .find(|global| global.properties.get("node.name") == Some(&text(CAMERA)))
        .cloned()
        .unwrap_or_else(|| {
            panic!(
                "the camera's node, which the daemon's configuration makes, among {:?}",
                connection.registry().iter().collect::<Vec<_>>()
            )
        })
}
