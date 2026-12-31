// SPDX-License-Identifier: Apache-2.0

//! The desktop session against the rest of the file (Q-465): whom it is for,
//! and what it cannot share the screen with.

use atomos_yaml::Spanned;

use super::Anchor;
use crate::error::{Contradiction, Error};
use crate::schema::desktop::Desktop;
use crate::schema::{Config, at as location};

/// Every check about the desktop session.
pub(super) fn validate(path: &str, config: &Config) -> Result<(), Error> {
    let Some(desktop) = &config.desktop else {
        return Ok(());
    };
    it_shares_no_screen_with_a_kiosk(path, config, desktop)?;
    for named in &desktop.value.users {
        it_is_for_a_person(path, config, named)?;
    }
    it_is_for_one_person_until_the_walls_between_persons_stand(path, desktop)
}

/// A desktop session is for one person while any wall between two persons
/// at one seat is not built (REQ-LOGIN-175): the lock that refuses logind's
/// `Unlock` (REQ-LOGIN-73) and locks before a switch asked by a key
/// (REQ-LOGIN-181), no device held or opened by a person whose session is
/// at the back (REQ-LOGIN-171), the person's bus admitting that person and
/// their own services alone (REQ-LOGIN-172), a person's network profiles
/// changed on their own requests alone (REQ-LOGIN-173), and the lock before
/// the seat is switched away otherwise (REQ-LOGIN-174). A login screen
/// (roadmap M22.17) lifts nothing by itself: with a second person every
/// missing wall would open at once.
fn it_is_for_one_person_until_the_walls_between_persons_stand(
    path: &str,
    desktop: &Spanned<Desktop>,
) -> Result<(), Error> {
    let [_, second, ..] = desktop.value.users.as_slice() else {
        return Ok(());
    };
    Err(Contradiction {
        path: path.to_owned(),
        problem: "a desktop session for more than one person, before the walls between persons \
                  stand"
            .to_owned(),
        primary: Anchor {
            file: None,
            location: location(second),
            field: "desktop.users".to_owned(),
            note: "a second person: the session opens at boot, for one".to_owned(),
        },
        related: Vec::new(),
        remedy: "name the one person the machine's screen is for; a second person is admitted \
                 once the walls between persons stand -- the lock, no device kept by a session \
                 at the back, the person's bus and network profiles their own, the lock before \
                 a switch (REQ-LOGIN-175)"
            .to_owned(),
    }
    .at())
}

/// A kiosk shows one thing and nothing else (Q-109), on the screen a desktop
/// session would be on: the two are two answers to what the screen shows.
fn it_shares_no_screen_with_a_kiosk(
    path: &str,
    config: &Config,
    desktop: &Spanned<Desktop>,
) -> Result<(), Error> {
    let Some(kiosk) = &config.kiosk else {
        return Ok(());
    };
    Err(Contradiction {
        path: path.to_owned(),
        problem: "a desktop session beside a kiosk".to_owned(),
        primary: Anchor {
            file: None,
            location: location(desktop),
            field: "desktop".to_owned(),
            note: "people sit at the machine and use it".to_owned(),
        },
        related: vec![Anchor {
            file: None,
            location: location(kiosk),
            field: "kiosk".to_owned(),
            note: "and the screen shows one thing, to whoever walks past".to_owned(),
        }],
        remedy: "a machine's screen is a kiosk's or a desktop's: keep `kiosk` for a machine \
                 that shows one thing, or `desktop` for one people work at"
            .to_owned(),
    }
    .at())
}

/// Each account the session is for is one `users` declares, and a person's:
/// a service account has no password, no shell and no home, and nobody sits
/// at a screen as one.
fn it_is_for_a_person(path: &str, config: &Config, named: &Spanned<String>) -> Result<(), Error> {
    let people = || {
        config
            .users
            .iter()
            .filter(|user| !user.is_a_service())
            .map(|user| user.name.value.as_str())
            .collect::<Vec<_>>()
            .join(", ")
    };
    let Some(account) = config
        .users
        .iter()
        .find(|user| user.name.value == named.value)
    else {
        let declared = people();
        return Err(Contradiction {
            path: path.to_owned(),
            problem: format!(
                "the desktop session is for {:?}, which no account declares",
                named.value
            ),
            primary: Anchor {
                file: None,
                location: location(named),
                field: "desktop.users".to_owned(),
                note: "this is a reference, never a declaration (§11c)".to_owned(),
            },
            related: Vec::new(),
            remedy: if declared.is_empty() {
                "declare the person under `users`, with `service: false` and a `shell`, which \
                 is where accounts come into being"
                    .to_owned()
            } else {
                format!(
                    "the people declared are: {declared}. Or declare this one under `users`, \
                     with `service: false` and a `shell`"
                )
            },
        }
        .at());
    };
    if !account.is_a_service() {
        return Ok(());
    }
    Err(Contradiction {
        path: path.to_owned(),
        problem: format!(
            "the desktop session is for {:?}, which is a service's account",
            named.value
        ),
        primary: Anchor {
            file: None,
            location: location(named),
            field: "desktop.users".to_owned(),
            note: "a desktop session is a person's".to_owned(),
        },
        related: vec![Anchor {
            file: None,
            location: location(&account.name),
            field: "users.name".to_owned(),
            note: "and this account has no password, shell or home: nobody logs in as it"
                .to_owned(),
        }],
        remedy: "name the people who sit at the machine, each an account with \
                 `service: false`"
            .to_owned(),
    }
    .at())
}
