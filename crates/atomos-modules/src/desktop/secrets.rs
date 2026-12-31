// SPDX-License-Identifier: Apache-2.0

//! The desktop's Secret Service (decision 0242): the packages it needs,
//! its unit of the person's service manager and the session bus's file
//! that starts it for its name, laid by a step of their own.

use atomos_config::error::Location;
use atomos_modulekit::build::Build;
use atomos_modulekit::effects::Place;
use atomos_modulekit::module::Error;
use atomos_modulekit::step::Step;

use super::{ID, PART, SECRETS_PART};
use crate::apt;
use crate::systemd::person::{self, Unit};
use crate::systemfile::{self, SystemFile};

/// The packages the Secret Service needs: OpenSSL, which it links (the
/// store's seal, the transfer's exchange and cipher), the session's bus,
/// which it owns `org.freedesktop.secrets` on, and libsecret's
/// `secret-tool`, the person's own client of the secrets -- the libsecret
/// every app of the person's keeps its secrets through.
pub const SECRETS_PACKAGES: [&str; 3] = ["libssl3t64", "dbus-user-session", "libsecret-tools"];

/// The Secret Service's unit's name, without `.service`.
pub const SECRETS_UNIT_NAME: &str = "atomos-secret-service";

/// The name the Secret Service owns on the session bus: the
/// specification's.
pub const SECRETS_BUS_NAME: &str = "org.freedesktop.secrets";

/// The session bus's file that starts the Secret Service for its name,
/// through systemd.
pub const SECRETS_BUS_FILE: &str = "/usr/share/dbus-1/services/org.freedesktop.secrets.service";

/// The step that installs the Secret Service for `person`, declared by the
/// block at `declared`.
pub(super) fn secrets_step(person: &str, declared: Location) -> Step {
    person::written_by(&secrets_unit())
        .into_iter()
        .fold(
            apt::installing(
                Step::new(
                    ID,
                    format!("Install {person}'s Secret Service"),
                    crate::limits::INSTALLS,
                ),
                SECRETS_PACKAGES.iter().copied(),
            ),
            Step::writes,
        )
        .writes(Place::path(SECRETS_BUS_FILE))
        .declared("desktop", declared)
        .with("person", person.to_owned())
        .with(PART, SECRETS_PART)
        .with("packages", SECRETS_PACKAGES.join(" "))
}

/// The Secret Service's unit, of the person's service manager: a D-Bus
/// service of the session's infrastructure, started with the graphical
/// session or by its name.
#[must_use]
pub fn secrets_unit() -> Unit {
    Unit::Infrastructure {
        name: SECRETS_UNIT_NAME.to_owned(),
        description: "The person's secrets, atomos's own Secret Service".to_owned(),
        bus_name: SECRETS_BUS_NAME.to_owned(),
        program: &atomos_programs::SECRET_SERVICE,
        arguments: Vec::new(),
        local_sockets_only: false,
        // Its secrets are in secret memory, which is never swapped; what
        // passes through its other memory on the way -- a message on the
        // bus, a secret being sealed -- stays there too.
        unswapped: true,
        because: vec![
            "The session's infrastructure, beside the Secret portal's front end".to_owned(),
            "it answers (decision 0242).".to_owned(),
        ],
    }
}

/// The session bus's file that starts the Secret Service for its name: by
/// systemd, never by the bus itself.
#[must_use]
pub fn secrets_bus_file() -> String {
    format!(
        "[D-BUS Service]\n\
         Name={SECRETS_BUS_NAME}\n\
         Exec=/bin/false\n\
         SystemdService={SECRETS_UNIT_NAME}.service\n"
    )
}

/// The Secret Service's unit and its bus file laid into the image: a unit
/// of `person`'s service manager.
pub(super) fn secrets_laid(build: &mut Build<'_>, person: &str) -> Result<(), Error> {
    person::install(build.image, person, &secrets_unit())?;
    systemfile::install(
        build.image,
        &SystemFile {
            path: SECRETS_BUS_FILE.to_owned(),
            contents: secrets_bus_file(),
            because: "the Secret Service started for its name on the session bus (desktop)"
                .to_owned(),
        },
    )
}
