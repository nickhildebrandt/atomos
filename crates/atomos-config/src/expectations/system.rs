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
    out.extend(fully_qualified_name(config));
    out.extend(timezone(system));
    out.extend(keyboard(system));
    out.extend(locale(system));
    out.push(root_cannot_be_logged_into());
    out
}

/// Nobody logs in as `root` with a password, on any image, ever.
///
/// Derived from no declaration at all, which is the point: it is true of every
/// image this project builds (master prompt section 20), and a claim that is
/// only made when somebody remembers to ask for it is the one that is missing
/// on the machine where it mattered. `passwd -S` prints `P` for an account
/// with a usable password, `NP` for one with an empty password field — which
/// a login with no password at all gets through — and `L` for a locked one.
/// So the claim is the positive one: locked.
///
/// Level two, and that is a stop-short: the account database says it, and
/// asking the running system whether a password is refused would need a
/// password to try.
fn root_cannot_be_logged_into() -> Expectation {
    Expectation {
        id: "system:root/no_password".to_owned(),
        level: Level::Two,
        origin: Origin::defaulted("(always)"),
        check: Check::CommandOutputContains {
            argv: argv(&["passwd", "-S", "root"]),
            needle: "root L ".to_owned(),
        },
    }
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
        // The whole name, not a part of it: `host` is in `localhost`, which
        // is what a machine whose name was never applied answers.
        Expectation {
            id: "system:hostname/live".to_owned(),
            level: Level::Three,
            origin,
            check: Check::CommandSucceeds {
                argv: argv(&["sh", "-c", &format!("test \"$(hostname)\" = '{value}'")]),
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
fn fully_qualified_name(config: &Config) -> Vec<Expectation> {
    let Some(domain) = &config.domain else {
        return Vec::new();
    };
    let short = config.hostname_or_default();
    vec![Expectation {
        id: "system:fqdn".to_owned(),
        level: Level::Three,
        origin: Origin::declared("domain", domain.defined.line()),
        check: Check::CommandSucceeds {
            argv: argv(&[
                "sh",
                "-c",
                &format!("test \"$(hostname -f)\" = '{short}.{}'", domain.value),
            ]),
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
            check: Check::TimeZoneIs { zone: value },
        },
    ]
}

fn keyboard(system: &System) -> Vec<Expectation> {
    let value = system.keyboard_or_default().to_owned();
    let console = system.console_keymap().to_owned();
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
        // systemd's spelling of the same fact, in the same file: Debian points
        // /etc/vconsole.conf at it, and systemd reads KEYMAP from there.
        Expectation {
            id: "system:keyboard/console".to_owned(),
            level: Level::One,
            origin: origin.clone(),
            check: Check::FileContains {
                path: "/etc/default/keyboard".to_owned(),
                needle: format!("KEYMAP={console}\n"),
            },
        },
        // The live half, asked of the console rather than of whatever set it:
        // what the kernel is holding, against what the named layout compiles
        // to. True whichever service applied it, and false when nothing did.
        Expectation {
            id: "system:keyboard/live".to_owned(),
            level: Level::Three,
            origin: origin_of(system.keyboard.as_ref(), "system.keyboard"),
            // The console holds one layout, the first of a list.
            check: Check::ConsoleKeymapIs { layout: console },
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
        // The one that says the machine can speak it: a locale that was written
        // down and never compiled is one the C library quietly falls back from,
        // and `echo $LANG` says the name either way. `locale -a` lists what is
        // compiled, under the C library's spelling of the name.
        Expectation {
            id: "system:locale/compiled".to_owned(),
            level: Level::Two,
            origin: origin.clone(),
            check: Check::CommandOutputContains {
                argv: argv(&["locale", "-a"]),
                needle: as_compiled(system.locale_or_default()),
            },
        },
        // The other half: there is one file, under two names. systemd reads
        // /etc/locale.conf and PAM reads /etc/default/locale, and a system
        // with both as files has a locale for its services and another for its
        // people -- one to change and one to forget (§11c). The claim is that
        // the second is a link to the first.
        Expectation {
            id: "system:locale/single".to_owned(),
            level: Level::One,
            origin,
            check: Check::SymlinkTargetEndsWith {
                path: "/etc/default/locale".to_owned(),
                suffix: "locale.conf".to_owned(),
            },
        },
    ]
}

/// A locale as `locale -a` spells it: the codeset in lower case and without
/// its hyphen, and a modifier after it. The check step has made sure the
/// codeset is UTF-8, so `de_DE.UTF-8` is listed as `de_DE.utf8` and
/// `sr_RS.UTF-8@latin` as `sr_RS.utf8@latin`.
fn as_compiled(locale: &str) -> String {
    let language = locale
        .split_once('.')
        .map_or(locale, |(language, _)| language);
    let modifier = locale
        .split_once('@')
        .map_or(String::new(), |(_, modifier)| format!("@{modifier}"));
    format!("{language}.utf8{modifier}")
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
