// SPDX-License-Identifier: Apache-2.0

//! The kiosk against itself and the rest of the file (Q-109, Q-113): which of
//! its fields go together, whom it runs as, and what it waits for.

use super::Anchor;
use crate::error::{ConfigError, Contradiction, Location};
use crate::schema::kiosk::{Display, Kiosk, Rules};
use crate::schema::{Config, Spanned, at as location};

/// Every check about the kiosk.
pub(super) fn validate(path: &str, config: &Config) -> Result<(), ConfigError> {
    let Some(kiosk) = &config.kiosk else {
        return Ok(());
    };
    let block = location(kiosk);
    let kiosk = &kiosk.value;
    it_shows_one_thing(path, kiosk, block)?;
    what_it_shows_goes_with_what_it_is_shown_on(path, kiosk)?;
    its_own_page_is_allowed(path, kiosk)?;
    it_runs_as_one_account(path, kiosk, block)?;
    if let Some(user) = &kiosk.user {
        it_runs_as_a_service_user(path, config, user)?;
    }
    what_it_waits_for_is_declared(path, config, kiosk)?;
    Ok(())
}

/// The page a kiosk shows is one it may go to: a `deny` that covers it
/// leaves a kiosk that shows nothing but the browser's refusal.
fn its_own_page_is_allowed(path: &str, kiosk: &Kiosk) -> Result<(), ConfigError> {
    let (Some(url), Some(rules)) = (&kiosk.url, Rules::of(kiosk)) else {
        return Ok(());
    };
    if rules.allows(&url.value) {
        return Ok(());
    }
    Err(refused(
        path,
        "the page the kiosk shows is one `deny` keeps it from",
        (location(url), "kiosk.url", "the page it shows"),
        "the entry of `deny` that says the most about an address decides it, and here one \
         says more about the page than its own origin does; narrow it, or allow the page's \
         path in `allow`",
    ))
}

/// One contradiction about the kiosk, at one place.
fn refused(
    path: &str,
    problem: &str,
    (at, field, note): (Location, &str, &str),
    remedy: &str,
) -> ConfigError {
    Contradiction {
        path: path.to_owned(),
        problem: problem.to_owned(),
        primary: Anchor {
            location: at,
            field: field.to_owned(),
            note: note.to_owned(),
        },
        related: Vec::new(),
        remedy: remedy.to_owned(),
    }
    .at()
}

/// A page or an application: one, never both, never neither.
fn it_shows_one_thing(path: &str, kiosk: &Kiosk, block: Location) -> Result<(), ConfigError> {
    match (&kiosk.url, &kiosk.command) {
        (Some(_), None) | (None, Some(_)) => Ok(()),
        (Some(_), Some(command)) => Err(refused(
            path,
            "the kiosk shows a page and an application",
            (location(command), "kiosk.command", "beside `url`"),
            "a kiosk shows one thing: keep `url` for a web page, or `command` for an \
             application",
        )),
        (None, None) => Err(refused(
            path,
            "the kiosk shows nothing",
            (block, "kiosk", "neither `url` nor `command`"),
            "say what it shows: `url` for a web page, `command` for an application",
        )),
    }
}

/// Where a page may go, and what it is shown on, are about a page; a console
/// shows text, which a browser is not.
fn what_it_shows_goes_with_what_it_is_shown_on(
    path: &str,
    kiosk: &Kiosk,
) -> Result<(), ConfigError> {
    for (entries, field) in [(&kiosk.allow, "kiosk.allow"), (&kiosk.deny, "kiosk.deny")] {
        if kiosk.url.is_none()
            && let Some(listed) = entries.first()
        {
            return Err(refused(
                path,
                "where a page may go, for a kiosk that shows no page",
                (location(listed), field, "where a page may go"),
                "`allow` and `deny` say where a page may go besides its own origin; an \
                 application goes where it goes. Leave them out, or show a page with `url`",
            ));
        }
    }
    if kiosk.url.is_some()
        && let Some(display) = &kiosk.display
        && display.value == Display::Console
    {
        return Err(refused(
            path,
            "a web page on a console with no display server",
            (location(display), "kiosk.display", "text only"),
            "a browser needs Weston: leave `display` out, or show an application that draws in \
             text with `command`",
        ));
    }
    Ok(())
}

/// A declared account, and never root (Q-226): what a kiosk shows, and
/// whoever gets at it through the screen, would have the whole machine.
fn it_runs_as_one_account(path: &str, kiosk: &Kiosk, block: Location) -> Result<(), ConfigError> {
    match &kiosk.user {
        Some(_) => Ok(()),
        None => Err(refused(
            path,
            "the kiosk runs as nobody in particular",
            (block, "kiosk", "no `user`"),
            "name the service account it runs as with `user`: a kiosk never runs as root \
             (Q-226), and the devices it needs are given to its account by name",
        )),
    }
}

/// The kiosk runs as an account `users` declares, and one nobody logs in as.
///
/// A requirement, never filled in (§11c): the account is named, not made up.
/// And a service account, as a service's is: the kiosk is shown to whoever
/// walks past, so the account it runs as is not one with a password, a shell
/// or a key that would let somebody in as it.
fn it_runs_as_a_service_user(
    path: &str,
    config: &Config,
    named: &Spanned<String>,
) -> Result<(), ConfigError> {
    let Some(account) = config
        .users
        .iter()
        .find(|user| user.name.value == named.value)
    else {
        let declared: Vec<&str> = config
            .users
            .iter()
            .filter(|user| user.is_a_service())
            .map(|user| user.name.value.as_str())
            .collect();
        return Err(refused(
            path,
            &format!(
                "the kiosk runs as {:?}, which no account declares",
                named.value
            ),
            (
                location(named),
                "kiosk.user",
                "this is a reference, never a declaration (§11c)",
            ),
            &if declared.is_empty() {
                "declare it under `users` with `service: true`, which is where accounts come \
                 into being"
                    .to_owned()
            } else {
                format!(
                    "the service users declared are: {}. Or declare this one under `users` \
                     with `service: true`",
                    declared.join(", ")
                )
            },
        ));
    };
    if account.is_a_service() {
        return Ok(());
    }
    Err(Contradiction {
        path: path.to_owned(),
        problem: format!(
            "the kiosk runs as {:?}, which is a person's account",
            named.value
        ),
        primary: Anchor {
            location: location(named),
            field: "kiosk.user".to_owned(),
            note: "the kiosk is shown to whoever walks past".to_owned(),
        },
        related: vec![Anchor {
            location: location(&account.name),
            field: "users.name".to_owned(),
            note: "and this account is one somebody could log in as".to_owned(),
        }],
        remedy: "mark the account `service: true`, which takes its password, shell, home and \
                 keys away, or give the kiosk an account of its own"
            .to_owned(),
    }
    .at())
}

/// The service it waits for is one `services` declares: a requirement.
fn what_it_waits_for_is_declared(
    path: &str,
    config: &Config,
    kiosk: &Kiosk,
) -> Result<(), ConfigError> {
    let Some(named) = &kiosk.service else {
        return Ok(());
    };
    if config
        .services
        .iter()
        .any(|service| service.name.value == named.value)
    {
        return Ok(());
    }
    let declared: Vec<&str> = config
        .services
        .iter()
        .map(|service| service.name.value.as_str())
        .collect();
    Err(refused(
        path,
        &format!(
            "the kiosk waits for {:?}, which no service declares",
            named.value
        ),
        (
            location(named),
            "kiosk.service",
            "this is a reference, never a declaration (§11c)",
        ),
        &if declared.is_empty() {
            "declare the service that serves the page under `services`".to_owned()
        } else {
            format!("the services declared are: {}", declared.join(", "))
        },
    ))
}
