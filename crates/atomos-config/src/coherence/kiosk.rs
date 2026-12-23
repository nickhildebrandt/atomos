// SPDX-License-Identifier: Apache-2.0

//! The kiosk against itself and the rest of the file (Q-109, Q-113): which of
//! its fields go together, and whom it runs as.

use atomos_yaml::Spanned;

use super::Anchor;
use crate::error::{Contradiction, Error, Location};
use crate::schema::kiosk::{Display, Kiosk, Rules};
use crate::schema::{Config, at as location};

/// The source package of the browser a kiosk shows its page in: the
/// `kiosk` module's, which installs it by the same name.
const BROWSER: &str = "chromium";

/// The source package of the codecs Weston's library is linked with,
/// through its VNC backend.
const LINKED: &str = "ffmpeg";

/// Every check about the kiosk.
pub(super) fn validate(path: &str, config: &Config) -> Result<(), Error> {
    let Some(kiosk) = &config.kiosk else {
        return Ok(());
    };
    let block = location(kiosk);
    let kiosk = &kiosk.value;
    it_shows_one_thing(path, kiosk, block)?;
    what_it_shows_goes_with_what_it_is_shown_on(path, kiosk)?;
    its_own_page_is_allowed(path, kiosk)?;
    it_is_drawn_with_what_the_project_takes(path, config, (kiosk, block))?;
    it_runs_as_a_service_user(path, config, &kiosk.user)?;
    Ok(())
}

/// A graphical kiosk is drawn by Weston, whose library Debian links with
/// `ffmpeg`'s through its VNC backend (`libneatvnc0`), and a page is shown in
/// Chromium, which Debian builds with `proprietary_codecs`: each carries
/// codecs under patent pools, so a project that takes nothing proprietary
/// shows an application on the console alone (Q-521) -- said here, at the
/// kiosk, rather than by the build once it has resolved what it installs.
#[expect(
    clippy::disallowed_methods,
    reason = "where a refusal points, the block's line where neither field is written: no field of the schema"
)]
fn it_is_drawn_with_what_the_project_takes(
    path: &str,
    config: &Config,
    (kiosk, block): (&Kiosk, Location),
) -> Result<(), Error> {
    if crate::proprietary::taken(config) || kiosk.shown_on() == Display::Text {
        return Ok(());
    }
    let carries = |source| crate::proprietary::patent_pool(source, source).unwrap_or_default();
    let page = kiosk.url.as_ref().map_or_else(String::new, |_| {
        format!(
            "; and its page is shown in Chromium -- {}",
            carries(BROWSER)
        )
    });
    let drawn = format!(
        "a graphical kiosk is drawn by Weston, whose library Debian links with FFmpeg through its \
         VNC backend -- {}{page}",
        carries(LINKED)
    );
    let (at, field) = kiosk
        .url
        .as_ref()
        .map(|url| (location(url), "kiosk.url"))
        .or_else(|| {
            kiosk
                .display
                .as_ref()
                .map(|display| (location(display), "kiosk.display"))
        })
        .unwrap_or((block, "kiosk"));
    Err(refused(
        path,
        &format!(
            "{drawn} -- and the project takes nothing proprietary (proprietary: false, line {} of \
             its file)",
            config.proprietary.defined.line()
        ),
        (at, field, "shown on a graphical display"),
        "show an application on `display: text`, or let the project consent with \
         `proprietary: true`",
    ))
}

/// The page a kiosk shows is one it may go to: a `deny` that covers it
/// leaves a kiosk that shows nothing but the browser's refusal.
fn its_own_page_is_allowed(path: &str, kiosk: &Kiosk) -> Result<(), Error> {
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
) -> Error {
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
fn it_shows_one_thing(path: &str, kiosk: &Kiosk, block: Location) -> Result<(), Error> {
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
fn what_it_shows_goes_with_what_it_is_shown_on(path: &str, kiosk: &Kiosk) -> Result<(), Error> {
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
    match (&kiosk.url, &kiosk.command, &kiosk.display) {
        (Some(_), _, Some(display)) if display.value == Display::Text => Err(refused(
            path,
            "a web page on a console with no display server",
            (location(display), "kiosk.display", "text only"),
            "a browser needs Weston: leave `display` out, or show an application that draws in \
             text with `command`",
        )),
        (Some(_), _, Some(display)) => Err(refused(
            path,
            "what a web page is shown on, written",
            (location(display), "kiosk.display", "graphical"),
            "a page is shown by a browser, on Weston: that follows from `url`, and a line that \
             says it states nothing (decision 0100). Leave `display` out",
        )),
        (None, Some(command), None) => Err(refused(
            path,
            "an application whose kiosk does not say what it draws on",
            (location(command), "kiosk.command", "the application"),
            "whether a program draws on a screen or in text is a fact of the program, which \
             atomos does not guess (decision 0100): write `display: graphical` for one that \
             needs Wayland, or `display: text` for one that draws on the first console",
        )),
        _ => Ok(()),
    }
}

/// The kiosk runs as an account `users` declares, and one nobody logs in as:
/// never root (Q-226), as what it shows, and whoever gets at it through the
/// screen, would have the whole machine.
///
/// A requirement, never filled in (§11c): the account is named, not made up.
/// And a service account, as a service's is: the kiosk is shown to whoever
/// walks past, so the account it runs as is not one with a password, a shell
/// or a key that would let somebody in as it.
fn it_runs_as_a_service_user(
    path: &str,
    config: &Config,
    named: &Spanned<String>,
) -> Result<(), Error> {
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
