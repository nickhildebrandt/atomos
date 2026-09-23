// SPDX-License-Identifier: Apache-2.0

//! Expectations derived from the `system` block.
//!
//! Each of the four settings produces at least two checks: one that the file
//! carrying it says what it should, and one that the running system actually
//! behaves that way. The second is the one that matters — reading back a file
//! the builder just wrote proves only that the builder can write files (§7).

use serde_saphyr::Spanned;

use super::{Check, Expectation, Level, Origin};
use crate::schema::{Config, System};

/// The `system` block, declared or entirely defaulted.
pub(super) fn derive(config: &Config) -> Vec<Expectation> {
    let default = System::default();
    let system = config.system.as_ref().unwrap_or(&default);

    let mut out = hostname(config, system);
    out.extend(fully_qualified_name(config, system));
    out.extend(timezone(system));
    out.extend(keyboard(system));
    out.extend(locale(system));
    out
}

/// The hostname defaults to the build name, so there is always one to check.
fn hostname(config: &Config, system: &System) -> Vec<Expectation> {
    let (value, origin) = match &system.hostname {
        Some(h) => (
            h.value.clone(),
            Origin::declared("system.hostname", h.defined.line()),
        ),
        None => (
            config.name.value.clone(),
            Origin::defaulted("system.hostname"),
        ),
    };
    vec![
        Expectation {
            id: "system:hostname/file".to_owned(),
            level: Level::One,
            origin: origin.clone(),
            check: Check::FileEquals {
                path: "/etc/hostname".to_owned(),
                content: value.clone(),
            },
        },
        Expectation {
            id: "system:hostname/live".to_owned(),
            level: Level::Three,
            origin,
            check: Check::CommandOutputContains {
                argv: vec!["hostname".to_owned()],
                needle: value,
            },
        },
    ]
}

/// With a domain, the machine has a fully qualified name, and it is one name.
///
/// Coherence has already refused a hostname that carries a domain of its own
/// beside `domain`, so the two compose without ambiguity. The claim is worth
/// making separately from the hostname because it is the one that fails when
/// `/etc/hosts` is wrong: `hostname` reads a file, `hostname -f` resolves.
fn fully_qualified_name(config: &Config, system: &System) -> Vec<Expectation> {
    let Some(domain) = &config.domain else {
        return Vec::new();
    };
    let short = system
        .hostname
        .as_ref()
        .map_or(config.name.value.as_str(), |h| h.value.as_str());
    vec![Expectation {
        id: "system:fqdn".to_owned(),
        level: Level::Three,
        origin: Origin::declared("domain", domain.defined.line()),
        check: Check::CommandOutputContains {
            argv: vec!["hostname".to_owned(), "-f".to_owned()],
            needle: format!("{short}.{}", domain.value),
        },
    }]
}

fn timezone(system: &System) -> Vec<Expectation> {
    let value = system.timezone_or_default().to_owned();
    let origin = origin_of(system.timezone.as_ref(), "system.timezone");
    vec![
        Expectation {
            id: "system:timezone/link".to_owned(),
            level: Level::One,
            origin: origin.clone(),
            check: Check::SymlinkTargetEndsWith {
                path: "/etc/localtime".to_owned(),
                suffix: value.clone(),
            },
        },
        Expectation {
            id: "system:timezone/live".to_owned(),
            level: Level::Three,
            origin,
            check: Check::CommandOutputContains {
                argv: argv(&["timedatectl", "show", "-p", "Timezone", "--value"]),
                needle: value,
            },
        },
    ]
}

fn keyboard(system: &System) -> Vec<Expectation> {
    let value = system.keyboard_or_default().to_owned();
    let origin = origin_of(system.keyboard.as_ref(), "system.keyboard");
    vec![
        Expectation {
            id: "system:keyboard/file".to_owned(),
            level: Level::One,
            origin: origin.clone(),
            check: Check::FileContains {
                path: "/etc/default/keyboard".to_owned(),
                needle: format!("XKBLAYOUT=\"{value}\""),
            },
        },
        Expectation {
            id: "system:keyboard/live".to_owned(),
            level: Level::Three,
            origin,
            check: Check::CommandOutputContains {
                argv: argv(&["localectl", "status"]),
                needle: format!("X11 Layout: {value}"),
            },
        },
    ]
}

fn locale(system: &System) -> Vec<Expectation> {
    let value = system.locale_or_default().to_owned();
    let origin = origin_of(system.locale.as_ref(), "system.locale");
    vec![
        Expectation {
            id: "system:locale/file".to_owned(),
            level: Level::One,
            origin: origin.clone(),
            check: Check::FileContains {
                path: "/etc/locale.conf".to_owned(),
                needle: format!("LANG={value}"),
            },
        },
        Expectation {
            id: "system:locale/live".to_owned(),
            level: Level::Three,
            origin: origin.clone(),
            check: Check::CommandOutputContains {
                argv: argv(&["sh", "-c", "echo $LANG"]),
                needle: value,
            },
        },
        // The negative half: a system that also carries a LANG in localectl's
        // own state has been configured twice, and the second one wins
        // somewhere nobody looked.
        Expectation {
            id: "system:locale/single".to_owned(),
            level: Level::Three,
            origin,
            check: Check::CommandOutputExcludes {
                argv: argv(&["localectl", "status"]),
                needle: "LANG=".to_owned(),
            },
        },
    ]
}

fn origin_of<T>(field: Option<&Spanned<T>>, name: &str) -> Origin {
    field.map_or_else(
        || Origin::defaulted(name),
        |v| Origin::declared(name, v.defined.line()),
    )
}

fn argv(parts: &[&str]) -> Vec<String> {
    parts.iter().map(|p| (*p).to_owned()).collect()
}
