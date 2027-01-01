// SPDX-License-Identifier: Apache-2.0

//! System identity: `hostname`, `timezone`, `keyboard`, `locale`, `country`
//! and `sleep`.
//!
//! `keyboard`, `locale` and `sleep` are a machine's choices, written in its
//! file where they apply (Q-518, decision 0100); the timezone and the
//! country are its site's, in the project's file; the host name follows from
//! the machine's name. What each recommends is [`crate::choices`]'.

use std::fmt::Write as _;

use atomos_yaml::Spanned;
use serde::Deserialize;

use super::at;
use crate::error::Error;
use crate::schema::registry::{Shape, Shaped, Value, Word};

/// Whether the machine may sleep: suspend or hibernate, by its lid, its keys
/// or idling. A choice where the machine provides nothing; one that
/// provides anything never sleeps, which follows and is not written.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Sleep {
    /// As the system it is built from does: a lid closed or a sleep key
    /// suspends a machine that has them.
    Allowed,
    /// Never: the lid, the sleep keys and idling are ignored, and asked to
    /// sleep anyway the machine says it cannot -- a machine that works through
    /// the night, a laptop with its lid shut among them.
    Never,
}

impl Shaped for Sleep {
    const SHAPE: Shape = {
        let (Some(Self::Allowed | Self::Never) | None) = None::<Self>;
        Shape::Value(Value::Word(&[
            Word {
                word: Self::Allowed.word(),
                help: "As the system it is built from does: a lid closed or a sleep key suspends a \
                    machine that has them.",
            },
            Word {
                word: Self::Never.word(),
                help: "Never: the lid, the sleep keys and idling are ignored, and asked to sleep \
                    anyway the machine says it cannot -- a machine that works through the night, a \
                    laptop with its lid shut among them.",
            },
        ]))
    };
}

impl Sleep {
    /// The word a file writes it as.
    #[must_use]
    pub const fn word(self) -> &'static str {
        match self {
            Self::Allowed => "allowed",
            Self::Never => "never",
        }
    }
}

/// `pam_env`'s file of the command line's locale (decision 0413 point 6): what
/// the last line of sshd's and `run0`'s session stacks
/// ([`command_line_session`]) gives a command-line session, written by the
/// `locale` module from [`command_line_locale`] on every image, and where a
/// claim's breaker puts back a variable the file takes away.
pub const COMMAND_LINE_LOCALE: &str = "/etc/security/command-line-locale.conf";

/// [`COMMAND_LINE_LOCALE`]'s rules, `pam_env.conf(5)`'s: `LANG` the command
/// line's locale ([`atomos_gettext::locale::COMMAND_LINE`]) whatever a module
/// before it set -- `pam_systemd` from a person's record, Debian's
/// `/etc/default/locale` --, and every other variable that chooses a locale
/// ([`atomos_gettext::locale::BESIDE_LANG`]) taken away. `pam_env` takes a variable
/// away only where the session holds it, and fails the session where it
/// does not (`PAM_ABORT`, Linux-PAM 1.7.0, measured on Debian 13): so each
/// is set first and then taken away, which holds whether a module before
/// set it or not.
#[must_use]
pub fn command_line_locale() -> String {
    let locale = atomos_gettext::locale::COMMAND_LINE;
    let mut rules = format!(
        "# A command-line session -- an SSH login, run0's -- speaks English, its\n\
         # messages and its formats, in UTF-8, whatever the machine's or a person's\n\
         # language (decision 0413 point 6): LANG {locale} and no other variable\n\
         # that chooses a locale. pam_env takes a variable away only where the\n\
         # session holds it, so each is set first and then taken away.\n\
         LANG OVERRIDE={locale}\n"
    );
    for variable in atomos_gettext::locale::BESIDE_LANG {
        let _ = writeln!(rules, "{variable} OVERRIDE={locale}\n{variable}");
    }
    rules
}

/// The PAM session line that gives a session the command line's locale: the
/// last of sshd's and `run0`'s stacks to write the session's environment,
/// `pam_env` reading [`COMMAND_LINE_LOCALE`] alone -- neither
/// `/etc/environment` nor a file of the account's.
#[must_use]
pub fn command_line_session() -> String {
    format!("session\trequired\tpam_env.so readenv=0 user_readenv=0 conffile={COMMAND_LINE_LOCALE}")
}

impl super::Config {
    /// Check the declared identity.
    ///
    /// # Errors
    ///
    /// Returns the first [`Error::Invalid`] found.
    pub(super) fn validate_identity(&self, path: &str) -> Result<(), Error> {
        validate_timezone(path, &self.timezone)?;
        validate_keyboard(path, &self.keyboard)?;
        validate_locale(path, &self.locale)?;
        if let Some(country) = &self.country {
            validate_country(path, country)?;
        }
        Ok(())
    }

    /// Whether this machine may sleep: as its file says, where it provides
    /// nothing; never where it provides anything -- a network, a service of
    /// its own, a link's end, a site's backups, SSH it serves to a person it
    /// holds no desktop session for -- which follows, as a
    /// provider asleep would contradict the file, and where its `sleep` is
    /// refused as it is read ([`crate::choices`]).
    #[must_use]
    pub fn may_sleep(&self) -> bool {
        self.sleep
            .as_ref()
            .is_some_and(|sleep| sleep.value == Sleep::Allowed)
    }

    /// Whether the way to sleep and back is held in memory (decision 0400):
    /// where the machine may sleep and is hardware, an installation. A
    /// virtual machine has no lid, and its disk is its hypervisor's, which
    /// never sleeps inside itself: holding the way there would lock its
    /// memory for nothing.
    #[must_use]
    pub fn holds_the_way_to_sleep(&self) -> bool {
        self.may_sleep() && self.target.value == super::Target::Installation
    }
}

/// A relative path under the zoneinfo database, e.g. `Europe/Berlin`. Whether it
/// exists is decided at build time against the real database; here we only
/// reject shapes that cannot be a zone name.
pub(crate) fn validate_timezone(path: &str, timezone: &Spanned<String>) -> Result<(), Error> {
    let value = &timezone.value;
    let ok = !value.is_empty()
        && !value.starts_with('/')
        && value
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '/' | '_' | '-' | '+'));
    if ok {
        return Ok(());
    }
    Err(crate::error::Invalid {
        path: path.to_owned(),
        location: at(timezone),
        field: "timezone".to_owned(),
        problem: "not a usable timezone name".to_owned(),
        expected: "an IANA zone such as Europe/Berlin or UTC".to_owned(),
        found: format!("{value:?}"),
        remedy: "give the zone name, not a path: no leading slash and no `..`".to_owned(),
    }
    .at())
}

/// A country tzdata knows, in the case ISO writes it.
///
/// Refused rather than lower-cased: `de` is also a language, and a field that
/// silently read a language as a country would be the ambiguity this field
/// exists to settle.
pub(crate) fn validate_country(path: &str, country: &Spanned<String>) -> Result<(), Error> {
    let value = &country.value;
    if value.len() == 2 && crate::country::is_known(value) {
        return Ok(());
    }
    Err(crate::error::Invalid {
        path: path.to_owned(),
        location: at(country),
        field: "country".to_owned(),
        problem: "not a country code".to_owned(),
        expected: "an ISO 3166 alpha-2 code in capitals, such as DE, AT or CH".to_owned(),
        found: format!("{value:?}"),
        remedy: "write the country the site's radios are in, as ISO writes it: it is derived \
                 from the timezone where the zone is one country's, and written where it is \
                 several's"
            .to_owned(),
    }
    .at())
}

/// One X keyboard layout code, in lowercase letters.
///
/// One, not a list (Q-088): switching between layouts is an XKB option, and
/// there is no field for options, so a second layout would be unreachable on
/// the console and reachable in a graphical session only through a desktop's
/// own switch -- a field that accepted what it could not deliver.
fn validate_keyboard(path: &str, keyboard: &Spanned<String>) -> Result<(), Error> {
    let value = &keyboard.value;
    if value.contains(',') {
        return Err(crate::error::Invalid {
            path: path.to_owned(),
            location: at(keyboard),
            field: "keyboard".to_owned(),
            problem: "a list of keyboard layouts".to_owned(),
            expected: "one layout code, such as de".to_owned(),
            found: format!("{value:?}"),
            remedy: "write the one layout the machine is typed on: nothing here switches \
                     between layouts, so a second one could never be reached"
                .to_owned(),
        }
        .at());
    }
    if !value.is_empty() && value.chars().all(|c| c.is_ascii_lowercase()) {
        return Ok(());
    }
    Err(crate::error::Invalid {
        path: path.to_owned(),
        location: at(keyboard),
        field: "keyboard".to_owned(),
        problem: "not a keyboard layout code".to_owned(),
        expected: "a lowercase layout code such as de".to_owned(),
        found: format!("{value:?}"),
        remedy: "write the layout code alone: there is no field for a variant or an option, \
                 and the layout is written with none"
            .to_owned(),
    }
    .at())
}

/// `language_TERRITORY.CODESET`, and the codeset must be UTF-8: a system that
/// is not UTF-8 in 2026 is a bug waiting to be filed. The name is read by the
/// one reader of a locale's name, `atomos_gettext::locale` (coretech-r49).
fn validate_locale(path: &str, locale: &Spanned<String>) -> Result<(), Error> {
    use atomos_gettext::locale::{self, Part};
    let read = match locale::read(&locale.value) {
        Ok(read) => read,
        // glibc's order: language_TERRITORY, then the codeset, then a
        // modifier -- sr_RS.UTF-8@latin. The other order reads as a locale
        // nobody has, and glibc falls back to C without a word.
        Err(locale::Error::Malformed {
            part: Part::Modifier,
            ..
        }) => {
            let (value, modifier) = locale.value.split_once('@').unwrap_or_default();
            return Err(match modifier.split_once('.') {
                Some((modifier, codeset)) => invalid_locale(
                    path,
                    locale,
                    "the modifier is before the codeset",
                    &format!(
                        "glibc writes the modifier last: {value}.{codeset}@{modifier}. In this \
                         order it names a locale that does not exist, and the system would \
                         quietly fall back to C"
                    ),
                ),
                None => invalid_locale(
                    path,
                    locale,
                    "not a modifier",
                    "a modifier is a word such as latin or valencia, after an @",
                ),
            });
        }
        Err(locale::Error::Malformed {
            part: Part::Codeset,
            ..
        }) => {
            return Err(invalid_locale(
                path,
                locale,
                "codeset is not UTF-8",
                "only UTF-8 is supported; a non-UTF-8 system is a defect report waiting to happen",
            ));
        }
        Err(_) => {
            return Err(invalid_locale(
                path,
                locale,
                "not a language and territory",
                "write it as language_TERRITORY, such as de_DE",
            ));
        }
    };
    // A locale's name may hold a hyphen and a letter beyond ASCII in any
    // part (a desktop entry's `Name[x-test]`); a machine's locale is one
    // the C library's list of locales names, of ASCII's letters and digits.
    let ascii = |part: &str| {
        part.chars()
            .all(|character| character.is_ascii_alphanumeric())
    };
    if !read.modifier().is_none_or(ascii) {
        return Err(invalid_locale(
            path,
            locale,
            "not a modifier",
            "a modifier is a word such as latin or valencia, after an @",
        ));
    }
    let Some(codeset) = read.codeset() else {
        return Err(invalid_locale(
            path,
            locale,
            "missing the codeset",
            "a codeset is required, and it must be UTF-8",
        ));
    };
    if !ascii(read.language()) || !read.territory().is_none_or(ascii) {
        return Err(invalid_locale(
            path,
            locale,
            "not a language and territory",
            "write it as language_TERRITORY, such as de_DE",
        ));
    }
    // One spelling, the one /etc/locale.gen and the C library's list of the
    // locales it can build use. The C library reads the others as the same
    // codeset, but `C.utf8` is not the `C.UTF-8` every image carries
    // compiled, and would be a package installed to compile it again.
    if codeset != "UTF-8" {
        let utf8 = codeset
            .chars()
            .filter(char::is_ascii_alphanumeric)
            .collect::<String>()
            .eq_ignore_ascii_case("utf8");
        return Err(invalid_locale(
            path,
            locale,
            if utf8 {
                "the codeset is UTF-8, spelt another way"
            } else {
                "codeset is not UTF-8"
            },
            if utf8 {
                "write it UTF-8, as /etc/locale.gen spells it; `locale -a` lists utf8, which is \
                 the C library's own short form of the same name"
            } else {
                "only UTF-8 is supported; a non-UTF-8 system is a defect report waiting to happen"
            },
        ));
    }
    Ok(())
}

fn invalid_locale(path: &str, locale: &Spanned<String>, problem: &str, remedy: &str) -> Error {
    crate::error::Invalid {
        path: path.to_owned(),
        location: at(locale),
        field: "locale".to_owned(),
        problem: problem.to_owned(),
        expected: "language_TERRITORY.UTF-8, such as de_DE.UTF-8, with an optional @modifier \
                   last, such as sr_RS.UTF-8@latin; or C.UTF-8"
            .to_owned(),
        found: format!("{:?}", locale.value),
        remedy: remedy.to_owned(),
    }
    .at()
}
