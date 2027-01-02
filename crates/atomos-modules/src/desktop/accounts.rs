// SPDX-License-Identifier: Apache-2.0

//! The accounts the services of a desktop person's session run as
//! (roadmap M3.207): which the module declares, on the conditions its
//! steps are planned on -- a desktop laid for a person ([`seated`]) and the
//! programs the Desktop root takes ([`taken`]).

use atomos_config::schema::Config;
use atomos_modulekit::declare::Accounts;
use atomos_modulekit::module::Error;
use atomos_yaml::Spanned;

use crate::account;

/// The accounts the services of the person's session run as, where a
/// desktop is laid for a person ([`seated`]): the drawing unit's always,
/// and the grant of realtime scheduling's, the scan service's, the login
/// screen's, the login daemon's and the search feed's each where the Desktop root takes its program ([`taken`]) -- the
/// conditions their steps are planned on.
///
/// # Errors
///
/// [`Error::Unsupported`] where the vocabulary refuses an account's name.
pub(super) fn declared(config: &Config, out: &mut Accounts<'_, '_>) -> Result<(), Error> {
    let Some((_, programs)) = seated(config) else {
        return Ok(());
    };
    account::service(out, &atomos_config::accounts::DRAWING)?;
    for (program, own) in [
        (
            &atomos_programs::REALTIME,
            &atomos_config::accounts::REALTIME,
        ),
        (&atomos_programs::SCAND, &atomos_config::accounts::SCANNER),
        (&atomos_programs::GREETER, &atomos_config::accounts::GREETER),
        (
            &atomos_programs::SEARCH,
            &atomos_config::accounts::SEARCH_FEED,
        ),
        // The login daemon's (decision 0270).
        (&atomos_programs::LOGIN, &atomos_config::accounts::LOGIN),
    ] {
        if taken(&programs, program) {
            account::service(out, own)?;
        }
    }
    Ok(())
}

/// The person the desktop of `config` opens its session for at boot
/// (`opened_at_boot`, whom the finding `session-opens-unasked` names too),
/// and the programs the Desktop root takes: nothing without a desktop, or
/// for one that names nobody. The check step refuses a second person until
/// the walls between persons stand (REQ-LOGIN-175). The one condition of
/// the person's steps and of the accounts the module declares for them
/// (roadmap M3.207).
pub(super) fn seated(
    config: &Config,
) -> Option<(&Spanned<String>, Vec<&'static atomos_programs::Program>)> {
    let person = config.desktop.as_ref()?.value.opened_at_boot()?;
    let programs = atomos_config::schema::desktop::carried(config)
        .map_or_default(|carried| carried.programs());
    Some((person, programs))
}

/// Whether the Desktop root, taking `programs`, takes `program`: the
/// condition of the step of each service a program needs, and of the
/// account the service runs as.
pub(super) fn taken(
    programs: &[&'static atomos_programs::Program],
    program: &'static atomos_programs::Program,
) -> bool {
    programs.contains(&program)
}
