// SPDX-License-Identifier: Apache-2.0

//! System identity: hostname, timezone, keyboard and locale.
//!
//! Every field here has a default, because every system needs all four and
//! almost every system wants the same ones. What is written in the file is what
//! differs from that.

use serde::Deserialize;
use serde_saphyr::Spanned;

use super::at;
use crate::error::ConfigError;

/// Hostname, timezone, keyboard layout and locale.
///
/// `Default` is every field absent, which is a real configuration: a file with
/// no `system` block gets the defaults documented on the constants below.
#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct System {
    /// The hostname. Defaults to the build `name`.
    #[serde(default)]
    pub hostname: Option<Spanned<String>>,

    /// IANA timezone, e.g. `Europe/Berlin`. Defaults to `UTC`.
    #[serde(default)]
    pub timezone: Option<Spanned<String>>,

    /// Console and X keyboard layout, e.g. `de`. Defaults to `us`.
    #[serde(default)]
    pub keyboard: Option<Spanned<String>>,

    /// Locale, e.g. `de_DE.UTF-8`. Defaults to `C.UTF-8`.
    #[serde(default)]
    pub locale: Option<Spanned<String>>,

    /// The country this machine is in, as an ISO 3166 code: `DE`.
    ///
    /// **Optional, and normally absent**: it is derived from the timezone and
    /// the locale ([`crate::country`]). It exists for the rare case the
    /// derivation cannot settle — a zone that spans a border, a machine whose
    /// clock is kept for somewhere else (Q-067). Today it decides one thing,
    /// the wireless regulatory domain.
    #[serde(default)]
    pub country: Option<Spanned<String>>,

    /// Whether the machine may sleep: `allowed`, the default, or `never`.
    #[serde(default)]
    pub sleep: Option<Spanned<Sleep>>,
}

/// Whether the machine may sleep: suspend or hibernate, by its lid, its keys
/// or idling.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Sleep {
    /// As the system it is built from does: a lid closed or a sleep key
    /// suspends a machine that has them.
    #[default]
    Allowed,
    /// Never: the lid, the sleep keys and idling are ignored, and asked to
    /// sleep anyway the machine says it cannot -- a machine that works through
    /// the night, a laptop with its lid shut among them.
    Never,
}

/// The timezone used when none is declared.
pub const DEFAULT_TIMEZONE: &str = "UTC";
/// The keyboard layout used when none is declared.
pub const DEFAULT_KEYBOARD: &str = "us";
/// The locale used when none is declared.
pub const DEFAULT_LOCALE: &str = "C.UTF-8";

impl System {
    /// Check the declared values.
    ///
    /// # Errors
    ///
    /// Returns the first [`ConfigError::Invalid`] found.
    pub fn validate(&self, path: &str) -> Result<(), ConfigError> {
        if let Some(hostname) = &self.hostname {
            validate_hostname(path, hostname)?;
        }
        if let Some(timezone) = &self.timezone {
            validate_timezone(path, timezone)?;
        }
        if let Some(keyboard) = &self.keyboard {
            validate_keyboard(path, keyboard)?;
        }
        if let Some(locale) = &self.locale {
            validate_locale(path, locale)?;
        }
        if let Some(country) = &self.country {
            validate_country(path, country)?;
        }
        Ok(())
    }

    /// The timezone this system will have, declared or defaulted.
    #[must_use]
    pub fn timezone_or_default(&self) -> &str {
        self.timezone
            .as_ref()
            .map_or(DEFAULT_TIMEZONE, |t| &t.value)
    }

    /// The keyboard layout this system will have, declared or defaulted.
    #[must_use]
    pub fn keyboard_or_default(&self) -> &str {
        self.keyboard
            .as_ref()
            .map_or(DEFAULT_KEYBOARD, |k| &k.value)
    }

    /// The locale this system will have, declared or defaulted.
    #[must_use]
    pub fn locale_or_default(&self) -> &str {
        self.locale.as_ref().map_or(DEFAULT_LOCALE, |l| &l.value)
    }

    /// Whether this system may sleep, declared or defaulted.
    #[must_use]
    pub fn sleep_or_default(&self) -> Sleep {
        self.sleep.as_ref().map_or(Sleep::default(), |s| s.value)
    }
}

/// The longest name the kernel holds for a machine.
const HOST_NAME_MAX: usize = 64;

/// RFC 1123: labels of letters, digits and hyphens, not starting or ending with
/// a hyphen, at most 63 characters each -- and 64 in all, which is what the
/// kernel holds as a name: a longer one is cut or ignored, and the machine
/// answers to something else.
fn validate_hostname(path: &str, hostname: &Spanned<String>) -> Result<(), ConfigError> {
    let value = &hostname.value;
    let label_ok = |l: &str| {
        !l.is_empty()
            && l.len() <= 63
            && !l.starts_with('-')
            && !l.ends_with('-')
            && l.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
    };
    if !value.is_empty() && value.len() <= HOST_NAME_MAX && value.split('.').all(label_ok) {
        return Ok(());
    }
    Err(crate::error::Invalid {
        path: path.to_owned(),
        location: at(hostname),
        field: "system.hostname".to_owned(),
        problem: "not a valid hostname".to_owned(),
        expected: "dot-separated labels of letters, digits and hyphens (RFC 1123)".to_owned(),
        found: format!("{value:?}"),
        remedy: "a label may not be empty, start or end with a hyphen, or exceed 63 characters, \
                 and the whole name is 64 characters at most"
            .to_owned(),
    }
    .at())
}

/// A relative path under the zoneinfo database, e.g. `Europe/Berlin`. Whether it
/// exists is decided at build time against the real database; here we only
/// reject shapes that cannot be a zone name.
pub(crate) fn validate_timezone(path: &str, timezone: &Spanned<String>) -> Result<(), ConfigError> {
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
        field: "system.timezone".to_owned(),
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
pub(crate) fn validate_country(path: &str, country: &Spanned<String>) -> Result<(), ConfigError> {
    let value = &country.value;
    if value.len() == 2 && crate::country::is_known(value) {
        return Ok(());
    }
    Err(crate::error::Invalid {
        path: path.to_owned(),
        location: at(country),
        field: "system.country".to_owned(),
        problem: "not a country code".to_owned(),
        expected: "an ISO 3166 alpha-2 code in capitals, such as DE, AT or CH".to_owned(),
        found: format!("{value:?}"),
        remedy: "leave it out to have it derived from the timezone and the locale; write it \
                 only where that derivation is wrong for this machine"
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
fn validate_keyboard(path: &str, keyboard: &Spanned<String>) -> Result<(), ConfigError> {
    let value = &keyboard.value;
    if value.contains(',') {
        return Err(crate::error::Invalid {
            path: path.to_owned(),
            location: at(keyboard),
            field: "system.keyboard".to_owned(),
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
        field: "system.keyboard".to_owned(),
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
/// is not UTF-8 in 2026 is a bug waiting to be filed.
fn validate_locale(path: &str, locale: &Spanned<String>) -> Result<(), ConfigError> {
    // glibc's order: language_TERRITORY, then the codeset, then a modifier --
    // sr_RS.UTF-8@latin. The other order reads as a locale nobody has, and
    // glibc falls back to C without a word.
    let (value, modifier) = match locale.value.split_once('@') {
        Some((value, modifier)) => (value, Some(modifier)),
        None => (locale.value.as_str(), None),
    };
    if let Some(modifier) = modifier {
        if let Some((modifier, codeset)) = modifier.split_once('.') {
            return Err(invalid_locale(
                path,
                locale,
                "the modifier is before the codeset",
                &format!(
                    "glibc writes the modifier last: {value}.{codeset}@{modifier}. In this \
                     order it names a locale that does not exist, and the system would \
                     quietly fall back to C"
                ),
            ));
        }
        if modifier.is_empty() || !modifier.chars().all(|c| c.is_ascii_alphanumeric()) {
            return Err(invalid_locale(
                path,
                locale,
                "not a modifier",
                "a modifier is a word such as latin or valencia, after an @",
            ));
        }
    }
    let Some((lang, codeset)) = value.split_once('.') else {
        return Err(invalid_locale(
            path,
            locale,
            "missing the codeset",
            "a codeset is required, and it must be UTF-8",
        ));
    };
    // One spelling, the one /etc/locale.gen and the C library's list of the
    // locales it can build use. The C library reads the others as the same
    // codeset, but `C.utf8` is not the `C.UTF-8` it carries built in, and
    // would be a package installed to compile what was already there.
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
    let lang_ok = !lang.is_empty() && lang.chars().all(|c| c.is_ascii_alphanumeric() || c == '_');
    if !lang_ok {
        return Err(invalid_locale(
            path,
            locale,
            "not a language and territory",
            "write it as language_TERRITORY, such as de_DE",
        ));
    }
    Ok(())
}

fn invalid_locale(
    path: &str,
    locale: &Spanned<String>,
    problem: &str,
    remedy: &str,
) -> ConfigError {
    crate::error::Invalid {
        path: path.to_owned(),
        location: at(locale),
        field: "system.locale".to_owned(),
        problem: problem.to_owned(),
        expected: "language_TERRITORY.UTF-8, such as de_DE.UTF-8, with an optional @modifier \
                   last, such as sr_RS.UTF-8@latin; or C.UTF-8"
            .to_owned(),
        found: format!("{:?}", locale.value),
        remedy: remedy.to_owned(),
    }
    .at()
}
