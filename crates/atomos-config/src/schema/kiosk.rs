// SPDX-License-Identifier: Apache-2.0

//! A machine that shows one page and nothing else (Q-109).
//!
//! Absent means the machine puts nothing on a screen of its own accord. Present,
//! the block says *who* the kiosk runs as and *what* it shows; how it is shown
//! is not a field. Weston, in its kiosk shell, runs as that user on the console
//! from a unit of atomos's, and in it Chromium in kiosk mode -- on Wayland,
//! because nothing atomos ships brings an X server (§12c). Both are confined as
//! far as they go, and neither can be configured out of it.
//!
//! Two things are taken from where they already live rather than written here
//! again: the language the page is shown in is the machine's locale, and the
//! keyboard is the machine's keyboard. Which graphics stack draws it is the
//! machine's `drivers`.

use serde::Deserialize;
use serde_saphyr::Spanned;

use super::at;
use crate::error::ConfigError;

/// The unit the kiosk runs in, without `.service`: named once, for the module
/// that writes it and the claims that ask the machine about it.
pub const UNIT: &str = "atomos-kiosk";

/// The kiosk.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Kiosk {
    /// The account it runs as, which must be declared under `users`: a
    /// requirement, never filled in with an account nobody declared.
    pub user: Spanned<String>,

    /// The page it shows: an absolute `http` or `https` address.
    pub url: Spanned<String>,
}

/// The characters an address may hold as it is written (RFC 3986): letters,
/// digits and these. Anything else -- a space, a quote, a character beyond
/// ASCII -- is written percent-encoded, and a browser given it raw would guess.
const URL_CHARACTERS: &str = "-._~:/?#[]@!$&'()*+,;=%";

/// Check the block on its own terms. Whether the account exists is coherence.
///
/// # Errors
///
/// [`ConfigError::Invalid`] for an address that is not an absolute `http` or
/// `https` one, written as RFC 3986 writes it.
pub(super) fn validate(path: &str, kiosk: &Kiosk) -> Result<(), ConfigError> {
    let url = &kiosk.url.value;
    let invalid = |problem: &str, remedy: &str| {
        crate::error::Invalid {
            path: path.to_owned(),
            location: at(&kiosk.url),
            field: "kiosk.url".to_owned(),
            problem: problem.to_owned(),
            expected: "an absolute http or https address, such as \
                       https://intranet.example.com/lobby"
                .to_owned(),
            found: format!("{url:?}"),
            remedy: remedy.to_owned(),
        }
        .at()
    };

    let Some(rest) = url
        .strip_prefix("https://")
        .or_else(|| url.strip_prefix("http://"))
    else {
        return Err(invalid(
            "not an http or https address",
            "a kiosk shows a web page; write the address with its scheme",
        ));
    };
    if rest.split(['/', '?', '#']).next().is_none_or(str::is_empty) {
        return Err(invalid(
            "no host",
            "write the host the page is on after the scheme",
        ));
    }
    if let Some(character) = url
        .chars()
        .find(|c| !c.is_ascii_alphanumeric() && !URL_CHARACTERS.contains(*c))
    {
        return Err(invalid(
            &format!("{character:?} is not a character an address holds as it is"),
            "percent-encode it, as a browser's address bar would: a space is %20",
        ));
    }
    Ok(())
}
