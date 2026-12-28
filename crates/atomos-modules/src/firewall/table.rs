// SPDX-License-Identifier: Apache-2.0

//! The connection table, as the image sizes it (Q-156, Q-196,
//! measurements 0051 and 0097): the least, the fixed size every client's
//! ceiling is a sixteenth of, in the image's settings with what the
//! tracker is told beside it; and, on a machine that carries other
//! machines' connections, a unit of its own that sizes it at every start
//! for the share of its memory the image carries.

use atomos_composition::{Resource, ResourceKind};
use atomos_config::layers::Layer;
use atomos_config::schema::firewall::{CONNECTION_TABLE, TABLE_PROGRAM, TABLE_UNIT};
use atomos_hardware::memory::{CONNECTION_SHARE, Share};
use atomos_modulekit::build::Build;
use atomos_modulekit::module::Error;
use atomos_program_manifest::{Kind, ProgramManifest, Restart, Root, User};

use super::{ID, UNIT};
use crate::systemd::{self, Stage};
use crate::systemfile::{self, SystemFile};

/// The file of `sysctl.d` the image sizes the connection table in and
/// says how long it keeps what (measurements 0051 and 0097).
const TABLE_SETTINGS: &str = "80-atomos-connections";

/// And the file of `modules-load.d` it has the table's module loaded by
/// before the settings are applied: a setting of a module not loaded yet is
/// no setting, and the ruleset would load it only later.
const TABLE_MODULE: &str = "atomos-conntrack";

/// How long sizing the table may take: two files written.
const TABLE_LIMIT: &str = "30s";

/// What a step says of a table whose size is fixed: a machine that carries
/// no other machine's connections.
pub(super) const FIXED: &str = "fixed";

/// The connection table, sized by the image: the fixed size every client's
/// ceiling is a sixteenth of (Q-156, Q-196, measurements 0051 and 0097) --
/// on a machine that carries other machines' connections the least, which
/// a share of its memory [`TABLE_UNIT`] works out at every start follows
/// ([`table_sized`]) -- and what the tracker is told beside it, `tracking`
/// ([`tracking`](super::tracking)), each parameter and its value.
pub(super) fn sized(
    build: &mut Build<'_>,
    connections: &str,
    tracking: &[(&str, &str)],
) -> Result<(), Error> {
    systemfile::install_kernel(
        build.image,
        ID,
        (ResourceKind::KernelModule, TABLE_MODULE),
        "the connection table is the image's to size, before anything is connected",
        &[systemfile::loaded(ID, "nf_conntrack")?],
    )?;
    let mut settings = Vec::from(least_table()?);
    if connections != FIXED {
        let share = connections
            .parse::<u8>()
            .ok()
            .and_then(|share| Share::try_from(share).ok())
            .ok_or_else(|| Error::Unsupported {
                module: ID,
                problem: format!(
                    "a step whose connection table is {connections:?}: neither fixed nor a share \
                     of the memory in per cent"
                ),
            })?;
        systemfile::install(
            build.image,
            &SystemFile {
                path: CONNECTION_SHARE.to_owned(),
                contents: share.written(
                    "The share of the memory, in per cent, the connection table may take,\n\
                     which atomos-connection-table sizes it by at every start (measurement\n\
                     0097).",
                ),
                because: "this machine carries other machines' connections, and how much \
                          memory it has only the machine knows"
                    .to_owned(),
            },
        )?;
    }
    for &(key, value) in tracking {
        settings.push(systemfile::parameter(ID, key, value)?);
    }
    systemfile::install_kernel(
        build.image,
        ID,
        (ResourceKind::Sysctl, TABLE_SETTINGS),
        "the connection table's size, which every client's ceiling is a share of (the least \
         where the machine sizes it for its memory), how the SYN proxy has it track \
         (measurements 0051 and 0097), and what it counts of each connection for a PPPoE \
         session's renewal (roadmap M21.33)",
        &settings,
    )?;
    // The unit that sizes the table after the least size, laid once what
    // it follows is.
    if connections != FIXED {
        table_sized(build)?;
    }
    Ok(())
}

/// The least connection table: the fixed size every client's ceiling is a
/// sixteenth of, in entries and in buckets.
fn least_table() -> Result<[Resource; 2], Error> {
    let size = CONNECTION_TABLE.to_string();
    Ok([
        systemfile::parameter(ID, "net.netfilter.nf_conntrack_buckets", &size)?,
        systemfile::parameter(ID, "net.netfilter.nf_conntrack_max", &size)?,
    ])
}

/// A machine's table sized at every start by a unit of its own,
/// [`TABLE_UNIT`], of the share the image carries and the memory the
/// kernel counts: written to [`atomos_connection_table::SETTINGS`] before
/// `systemd-sysctl` applies it, after the least size the image's settings
/// hold, and the SYN proxy's thresholds of the table in force to the file
/// the ruleset includes ([`atomos_connection_table::HANDSHAKES`]) before the
/// ruleset loads -- each under `/run`, in a directory systemd makes it
/// ([`atomos_program_manifest::Root::KernelParameters`]): nothing of the image's, and
/// nothing else. It asks no capability and no network. The kernel's tables
/// are `systemd-sysctl`'s to set, as every other of the image's settings
/// are, and never a program's that sees
/// `/proc/sys`: `ProcSubset=pid` shows the unit none of it.
fn table_sized(build: &mut Build<'_>) -> Result<(), Error> {
    let mut program = ProgramManifest::new(
        TABLE_UNIT.trim_end_matches(".service"),
        "Size the connection table for the machine's memory",
    )
    .running(&[TABLE_PROGRAM]);
    program.kind = Kind::Standing;
    program.restart = Restart::Never;
    program.user = User::Root(Root::KernelParameters);
    // The directories under `/run` it writes its two files in, which
    // systemd makes as it starts it and keeps once it has ended: the one
    // `systemd-sysctl` reads, and its own, which the ruleset includes from.
    program.directories.runtime = [
        atomos_connection_table::SETTINGS,
        atomos_connection_table::HANDSHAKES,
    ]
    .into_iter()
    .map(systemd::beneath_run)
    .collect();
    program.directories.runtime_preserved = atomos_program_manifest::Preserved::Yes;
    program.limits.time = Some(TABLE_LIMIT.to_owned());
    let mut service = systemd::Service::declared(program)
        .in_layer(Layer::Network)
        .at_boot(
            Stage::SystemInitialisation,
            "the connection table is sized for this machine's memory before the kernel's settings \
             and the ruleset load",
        );
    service.ordering = systemd::Ordering::Early;
    service.before = vec!["systemd-sysctl.service".to_owned(), UNIT.to_owned()];
    systemd::install(build.image, ID, &service)
}
