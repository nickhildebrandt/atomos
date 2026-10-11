// SPDX-License-Identifier: Apache-2.0

//! A machine that shows one thing and nothing else (Q-109, Q-113).
//!
//! Absent means the machine puts nothing on a screen of its own accord.
//! Present, the block says *what* the kiosk shows and *who* it runs as, in
//! three dimensions that combine freely:
//!
//! - **What.** A web page, `url` -- on the network, or served on the machine
//!   itself by a service it names with `service` -- shown by Chromium in kiosk
//!   mode, which goes nowhere but the page's own origin and the ones `allow`
//!   lists. Or **any application**, `command`, installed as `packages` and
//!   `files` put it there.
//! - **On what.** `display: weston`, the default: Weston's kiosk shell, on
//!   Wayland -- nothing atomos ships brings an X server (§12c). Or `display:
//!   console`, no display server at all: a command that draws in text, on the
//!   first console.
//! - **As whom.** A declared service account, `user`; or root, with
//!   `needs_root: true` -- a kiosk that drives hardware, say -- which the build
//!   warns about every time.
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
    /// requirement, never filled in with an account nobody declared. Absent
    /// only when the kiosk runs as root.
    #[serde(default)]
    pub user: Option<Spanned<String>>,

    /// Whether it runs as root instead, which the build warns about.
    #[serde(default)]
    pub needs_root: Option<Spanned<bool>>,

    /// The page it shows: an absolute `http` or `https` address. This or
    /// `command`.
    #[serde(default)]
    pub url: Option<Spanned<String>>,

    /// The application it shows instead of a page: an absolute path and its
    /// arguments, run as they are written.
    #[serde(default)]
    pub command: Option<Spanned<Vec<String>>>,

    /// The origins a page may go to besides its own: absolute `http` or
    /// `https` addresses, without a path.
    #[serde(default)]
    pub allow: Vec<Spanned<String>>,

    /// What it is shown on.
    #[serde(default)]
    pub display: Option<Spanned<Display>>,

    /// The service on this machine that serves what it shows, which it waits
    /// for: a reference to `services`.
    #[serde(default)]
    pub service: Option<Spanned<String>>,
}

/// What a kiosk is shown on.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Display {
    /// Weston's kiosk shell, on Wayland. The default.
    Weston,
    /// No display server: the first console, in text.
    Console,
}

impl Kiosk {
    /// Whether it runs as root.
    #[must_use]
    pub fn as_root(&self) -> bool {
        self.needs_root.as_ref().is_some_and(|root| root.value)
    }

    /// What it is shown on, written or defaulted.
    #[must_use]
    pub fn display_or_default(&self) -> Display {
        self.display
            .as_ref()
            .map_or(Display::Weston, |display| display.value)
    }

    /// The account it runs as: the one it names, or root.
    #[must_use]
    pub fn account(&self) -> &str {
        self.user
            .as_ref()
            .map_or("root", |user| user.value.as_str())
    }

    /// The origin of its page, as a browser compares origins: the scheme, the
    /// host, and the port when the address says one.
    #[must_use]
    pub fn origin(&self) -> Option<String> {
        self.url.as_ref().map(|url| origin_of(&url.value))
    }
}

/// The origin of an address the check step has let through: everything before
/// its path, query or fragment.
#[must_use]
pub fn origin_of(url: &str) -> String {
    let (scheme, rest) = url.split_once("://").unwrap_or(("", url));
    let authority = rest.split(['/', '?', '#']).next().unwrap_or_default();
    // Who the browser logs in as is not where it goes.
    let host = authority
        .rsplit_once('@')
        .map_or(authority, |(_, host)| host);
    format!("{scheme}://{}", host.to_ascii_lowercase())
}

/// The characters an address may hold as it is written (RFC 3986): letters,
/// digits and these. Anything else -- a space, a quote, a character beyond
/// ASCII -- is written percent-encoded, and a browser given it raw would guess.
const URL_CHARACTERS: &str = "-._~:/?#[]@!$&'()*+,;=%";

/// Check the block on its own terms. Whether the account exists, and which
/// fields go together, is coherence.
///
/// # Errors
///
/// [`ConfigError::Invalid`] for an address that is not an absolute `http` or
/// `https` one written as RFC 3986 writes it, an origin to allow that has a
/// path, or a command that is not an absolute path and its arguments, each
/// one line.
pub(super) fn validate(path: &str, kiosk: &Kiosk) -> Result<(), ConfigError> {
    if let Some(url) = &kiosk.url {
        address(path, url, "kiosk.url")?;
    }
    for allowed in &kiosk.allow {
        address(path, allowed, "kiosk.allow")?;
        let rest = allowed.value.split_once("://").map_or("", |(_, rest)| rest);
        let after = rest.find(['/', '?', '#']).map_or("", |at| &rest[at..]);
        if !after.is_empty() && after != "/" {
            return Err(crate::error::Invalid {
                path: path.to_owned(),
                location: at(allowed),
                field: "kiosk.allow".to_owned(),
                problem: "an address with a path, where an origin is allowed".to_owned(),
                expected: "a scheme, a host and a port if not the scheme's: \
                           https://cdn.example.com"
                    .to_owned(),
                found: format!("{:?}", allowed.value),
                remedy: "a kiosk is allowed whole sites, not parts of them; write the origin"
                    .to_owned(),
            }
            .at());
        }
    }
    if let Some(command) = &kiosk.command {
        let first = command.value.first();
        let unusable = if first.is_none_or(|program| !program.starts_with('/')) {
            Some("a command whose program is not an absolute path")
        } else if command
            .value
            .iter()
            .any(|word| word.chars().any(char::is_control))
        {
            Some("a word with a line break or another control character in it")
        } else if first.is_some_and(|program| program.ends_with('\\')) {
            // The program names the kiosk's unit in its description, where a
            // backslash at the end of the line joins the next line to it.
            Some("a program whose path ends in a backslash")
        } else {
            None
        };
        if let Some(problem) = unusable {
            return Err(crate::error::Invalid {
                path: path.to_owned(),
                location: at(command),
                field: "kiosk.command".to_owned(),
                problem: problem.to_owned(),
                expected: "the program by its absolute path, then its arguments: \
                           [/usr/bin/foot, --fullscreen]"
                    .to_owned(),
                found: format!("{:?}", command.value),
                remedy: "a command is run as written, with no shell and no PATH lookup".to_owned(),
            }
            .at());
        }
    }
    Ok(())
}

/// An absolute `http` or `https` address, as RFC 3986 writes it.
fn address(path: &str, value: &Spanned<String>, field: &str) -> Result<(), ConfigError> {
    let url = &value.value;
    let invalid = |problem: &str, remedy: &str| {
        crate::error::Invalid {
            path: path.to_owned(),
            location: at(value),
            field: field.to_owned(),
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
    // The host, without who logs in and without the port.
    let authority = rest.split(['/', '?', '#']).next().unwrap_or_default();
    let host = authority
        .rsplit_once('@')
        .map_or(authority, |(_, host)| host);
    let (host, port) = match host.rsplit_once(':') {
        Some((name, port)) if !port.contains(']') => (name, Some(port)),
        _ => (host, None),
    };
    // A port is a number a socket can have: what the browser is allowed to
    // reach is this origin at this port, and an origin whose port the policy
    // cannot write leaves the page refused with everything else.
    // And one port: a colon left in the host is a second one, unless the host
    // is an IPv6 address, which is written in brackets.
    if let Some(port) = port
        && (port.is_empty()
            || !port.bytes().all(|byte| byte.is_ascii_digit())
            || !port.parse::<u16>().is_ok_and(|port| port > 0)
            || (host.contains(':') && !host.starts_with('[')))
    {
        return Err(invalid(
            "not a port",
            "a port is a number from 1 to 65535 after the host's colon; with none, the \
             scheme's own is meant, and the colon is left out too",
        ));
    }
    if host.is_empty() {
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

#[cfg(test)]
mod tests {
    use super::origin_of;

    #[test]
    fn an_origin_is_the_scheme_the_host_and_its_port() {
        assert_eq!(
            origin_of("https://Intranet.example.com/lobby?x=1#top"),
            "https://intranet.example.com"
        );
        assert_eq!(
            origin_of("http://10.0.2.2:8080/kiosk.html"),
            "http://10.0.2.2:8080"
        );
        assert_eq!(origin_of("https://user@example.com"), "https://example.com");
    }
}
