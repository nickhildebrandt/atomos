// SPDX-License-Identifier: Apache-2.0

//! The desktop's settings, declared once beside the desktop shell's entry
//! (roadmap M22.617; decisions 0340 and 0410): what the Settings offer a
//! person of the desktop as a whole -- light or dark and the backgrounds
//! (D-20261224-1421-2), the clock's format (0340 point 4), Do Not Disturb
//! and the notifications on the screen lock (0340 point 2's Notifications
//! page) -- and the six settings the idle, lock and suspend policy reads
//! (0340 point 6; roadmap M22.71). The search's sources, on the Search
//! page, are settingssearch's to declare.
//!
//! **Named by rulebook words**, as the YAML, the command and the manual
//! spell them (S-PRINCIPLE-4): GNOME's schemas and keys are named only as
//! the setting each matches ([`Admission::Gnome`]), the bound the desktop
//! stays within (R1.8); the portal keeps its own table from word to wire
//! name (roadmap M22.618). Each initial value is GNOME 48's, as
//! gsettings-desktop-schemas 48.0 and gnome-settings-daemon 48.1 declare
//! it -- the packages the oracles pin, whose schemas an oracle test reads
//! -- but the backgrounds': they start with no picture, the desktop's flat
//! colour, as the images carry no pictures (decision 0340, its amendment
//! of 2026-12-26).
//!
//! The screen lock's delay starts at GNOME's five minutes, and is bounded
//! by the norms that bound it: one to fifteen minutes, fifteen the most
//! inactivity PCI DSS 4.0's 8.2.8, the DISA STIGs for GNOME and the CIS
//! benchmarks allow before a session locks (0340 point 6; its source is
//! GNOME's, the value's, and the norm is the bound's, which the bound's
//! test holds). No value past fifteen minutes is taken; nought, GNOME's
//! "never", is, and is read as fifteen minutes, and a value under a minute
//! as a minute, by the one reader of a stored delay,
//! `atomos_settingsd::idle::LockDelay::nearest`: no value says "never", and
//! the lock cannot be switched off (D-20261224-0550-3). No setting turns
//! the lock on or off, and none delays it past this one.
//!
//! ```
//! use atomos_preferences_model::{Constant, DecidedBy};
//! use atomos_programs::settings::desktop::{SCREEN_LOCK_DELAY, SETTINGS};
//!
//! let delay = SCREEN_LOCK_DELAY.definition();
//! assert_eq!(delay.name, "screen_lock_delay");
//! let DecidedBy::Person(person) = delay.decided_by else {
//!     unreachable!("the screen lock's delay is the person's");
//! };
//! assert_eq!(person.initial, Constant::Unsigned(300));
//! assert!(SETTINGS.iter().all(|setting| setting.faults().is_empty()));
//! ```

use atomos_gettext::Message;
use atomos_preferences_model::{
    Admission, Applies, Constant, DecidedBy, Definition, Evidence, Kind, Person, Picture,
    Preference, Serves, Stays, Travels, Way, Word,
};

/// The GNOME release whose values the initial values are: the image's
/// gsettings-desktop-schemas 48.0, and gnome-settings-daemon 48.1, whose
/// power plugin's schema the idle settings match; both pinned in
/// `ci/oracles/packages.lock`.
const GNOME: Evidence = Evidence::gnome("48");

/// The record that allows the Settings' own choices: decision 0340.
const SETTINGS_RECORD: Serves = Serves::Record("0340");

/// Why the power settings stay on their device.
const POWER_STAYS: Travels = Travels::No(Stays::DeviceFact(
    "How long a machine may idle, dim and sleep is its own power's: carried from a desktop on \
     mains to a laptop on battery, it would drain the laptop.",
));

/// A person's setting the Settings offer, live, not private, not
/// executed.
const fn offered(
    initial: Constant,
    source: Evidence,
    travels: Travels,
    serves: Serves,
    admitted_by: Admission,
) -> DecidedBy {
    DecidedBy::Person(Person {
        initial,
        source,
        travels,
        serves,
        admitted_by,
        private: false,
        executes: false,
        command_only: None,
        offer: None,
    })
}

/// Light or dark: the style every app draws in (D-20261224-1421-2).
const APPEARANCE_DEFINITION: Definition = Definition {
    name: "appearance",
    kind: Kind::Choice {
        choices: &["default", "dark"],
    },
    summary: Message::new("The style every app draws in, default or dark"),
    decided_by: offered(
        Constant::Choice("default"),
        GNOME,
        Travels::Yes,
        SETTINGS_RECORD,
        Admission::Gnome {
            schema: "org.gnome.desktop.interface",
            key: "color-scheme",
        },
    ),
    applies: Applies::Live,
};

/// The background of the default style.
const BACKGROUND_DEFINITION: Definition = Definition {
    name: "background",
    kind: Kind::Picture,
    summary: Message::new("The picture beneath the desktop in the default style"),
    decided_by: offered(
        Constant::NoPicture,
        Evidence::decision(340),
        Travels::Yes,
        SETTINGS_RECORD,
        Admission::Gnome {
            schema: "org.gnome.desktop.background",
            key: "picture-uri",
        },
    ),
    applies: Applies::Live,
};

/// The background of the dark style.
const BACKGROUND_DARK_DEFINITION: Definition = Definition {
    name: "background_dark",
    kind: Kind::Picture,
    summary: Message::new("The picture beneath the desktop in the dark style"),
    decided_by: offered(
        Constant::NoPicture,
        Evidence::decision(340),
        Travels::Yes,
        SETTINGS_RECORD,
        Admission::Gnome {
            schema: "org.gnome.desktop.background",
            key: "picture-uri-dark",
        },
    ),
    applies: Applies::Live,
};

/// The clock's format, a matter of reading (0340 point 4).
const CLOCK_HOURS_DEFINITION: Definition = Definition {
    name: "clock_hours",
    kind: Kind::Choice {
        choices: &["twenty_four", "twelve"],
    },
    summary: Message::new("Whether the clock counts twenty-four hours or twelve"),
    decided_by: offered(
        Constant::Choice("twenty_four"),
        GNOME,
        Travels::Yes,
        SETTINGS_RECORD,
        Admission::Gnome {
            schema: "org.gnome.desktop.interface",
            key: "clock-format",
        },
    ),
    applies: Applies::Live,
};

/// Do Not Disturb: banners held back but for a critical one. GNOME's
/// setting says the other way round, whether banners show.
const DO_NOT_DISTURB_DEFINITION: Definition = Definition {
    name: "do_not_disturb",
    kind: Kind::Boolean,
    summary: Message::new("Whether banners are held back, all but the critical"),
    decided_by: offered(
        Constant::Boolean(DO_NOT_DISTURB_INITIAL),
        GNOME,
        Travels::Yes,
        SETTINGS_RECORD,
        Admission::Gnome {
            schema: "org.gnome.desktop.notifications",
            key: "show-banners",
        },
    ),
    applies: Applies::Live,
};

/// Whether notifications show on the screen lock -- while it is locked,
/// only each app's name and their count, never a notification's text, as
/// GNOME shows them with `details-in-lock-screen` off (0340 point 2; the
/// coordinator's ruling of 2027-01-01 17:30). A project may preset and
/// lock it. It is what the lock screen will read; nothing reads it yet,
/// since the lock screen shows notifications only once the notification
/// daemon is on `develop` (`docs/desktop/ports/lock-screen.md` D1; roadmap
/// M22.11).
const NOTIFICATIONS_ON_SCREEN_LOCK_DEFINITION: Definition = Definition {
    name: "notifications_on_screen_lock",
    kind: Kind::Boolean,
    summary: Message::new("Whether the screen lock shows notifications, by app and count alone"),
    decided_by: offered(
        Constant::Boolean(true),
        GNOME,
        Travels::Yes,
        Serves::Way(Way::Privacy),
        Admission::Gnome {
            schema: "org.gnome.desktop.notifications",
            key: "show-in-lock-screen",
        },
    ),
    applies: Applies::Live,
};

/// The screen lock's delay, in seconds (0340 point 6): GNOME's five
/// minutes at first, bounded to fifteen by PCI DSS 4.0's 8.2.8.
const SCREEN_LOCK_DELAY_DEFINITION: Definition = Definition {
    name: "screen_lock_delay",
    kind: Kind::Unsigned {
        minimum: 0,
        maximum: 900,
    },
    summary: Message::new(
        "How many seconds without input the screen locks after, nought read as fifteen minutes",
    ),
    decided_by: offered(
        Constant::Unsigned(300),
        GNOME,
        Travels::Yes,
        Serves::Way(Way::Hardware),
        Admission::Gnome {
            schema: "org.gnome.desktop.session",
            key: "idle-delay",
        },
    ),
    applies: Applies::Live,
};

/// Whether the screen dims before it locks.
const SCREEN_DIM_DEFINITION: Definition = Definition {
    name: "screen_dim",
    kind: Kind::Boolean,
    summary: Message::new("Whether the screen dims before it locks"),
    decided_by: offered(
        Constant::Boolean(true),
        GNOME,
        POWER_STAYS,
        Serves::Way(Way::Hardware),
        Admission::Gnome {
            schema: "org.gnome.settings-daemon.plugins.power",
            key: "idle-dim",
        },
    ),
    applies: Applies::Live,
};

/// What an idle machine on mains does: suspend, or nothing.
const SUSPEND_ON_MAINS_DEFINITION: Definition = Definition {
    name: "suspend_on_mains",
    kind: Kind::Choice {
        choices: &["suspend", "nothing"],
    },
    summary: Message::new("Whether an idle machine on mains suspends"),
    decided_by: offered(
        Constant::Choice("suspend"),
        GNOME,
        POWER_STAYS,
        Serves::Way(Way::Hardware),
        Admission::Gnome {
            schema: "org.gnome.settings-daemon.plugins.power",
            key: "sleep-inactive-ac-type",
        },
    ),
    applies: Applies::Live,
};

/// How long a machine on mains is idle before it suspends, in seconds.
const SUSPEND_DELAY_ON_MAINS_DEFINITION: Definition = Definition {
    name: "suspend_delay_on_mains",
    kind: SUSPEND_DELAY,
    summary: Message::new("How many seconds an idle machine on mains suspends after"),
    decided_by: offered(
        Constant::Integer(900),
        GNOME,
        POWER_STAYS,
        Serves::Way(Way::Hardware),
        Admission::Gnome {
            schema: "org.gnome.settings-daemon.plugins.power",
            key: "sleep-inactive-ac-timeout",
        },
    ),
    applies: Applies::Live,
};

/// What an idle machine on battery does: suspend, or nothing.
const SUSPEND_ON_BATTERY_DEFINITION: Definition = Definition {
    name: "suspend_on_battery",
    kind: Kind::Choice {
        choices: &["suspend", "nothing"],
    },
    summary: Message::new("Whether an idle machine on battery suspends"),
    decided_by: offered(
        Constant::Choice("suspend"),
        GNOME,
        POWER_STAYS,
        Serves::Way(Way::Hardware),
        Admission::Gnome {
            schema: "org.gnome.settings-daemon.plugins.power",
            key: "sleep-inactive-battery-type",
        },
    ),
    applies: Applies::Live,
};

/// How long a machine on battery is idle before it suspends, in seconds.
const SUSPEND_DELAY_ON_BATTERY_DEFINITION: Definition = Definition {
    name: "suspend_delay_on_battery",
    kind: SUSPEND_DELAY,
    summary: Message::new("How many seconds an idle machine on battery suspends after"),
    decided_by: offered(
        Constant::Integer(900),
        GNOME,
        POWER_STAYS,
        Serves::Way(Way::Hardware),
        Admission::Gnome {
            schema: "org.gnome.settings-daemon.plugins.power",
            key: "sleep-inactive-battery-timeout",
        },
    ),
    applies: Applies::Live,
};

/// The suspend's delay: GNOME's signed integer of seconds, without its
/// nought, "never", which the choice of nothing says once.
const SUSPEND_DELAY: Kind = Kind::Integer {
    minimum: 1,
    maximum: 2_147_483_647,
};

/// The desktop's settings, in the order of the Settings' pages: the
/// appearance, the date and time, the notifications, the power.
pub static SETTINGS: [Definition; 12] = [
    APPEARANCE_DEFINITION,
    BACKGROUND_DEFINITION,
    BACKGROUND_DARK_DEFINITION,
    CLOCK_HOURS_DEFINITION,
    DO_NOT_DISTURB_DEFINITION,
    NOTIFICATIONS_ON_SCREEN_LOCK_DEFINITION,
    SCREEN_LOCK_DELAY_DEFINITION,
    SCREEN_DIM_DEFINITION,
    SUSPEND_ON_MAINS_DEFINITION,
    SUSPEND_DELAY_ON_MAINS_DEFINITION,
    SUSPEND_ON_BATTERY_DEFINITION,
    SUSPEND_DELAY_ON_BATTERY_DEFINITION,
];

/// Light or dark.
pub const APPEARANCE: Preference<Word> = Preference::new(&SETTINGS[0]);
/// The background of the default style.
pub const BACKGROUND: Preference<Picture> = Preference::new(&SETTINGS[1]);
/// The background of the dark style.
pub const BACKGROUND_DARK: Preference<Picture> = Preference::new(&SETTINGS[2]);
/// The clock's format.
pub const CLOCK_HOURS: Preference<Word> = Preference::new(&SETTINGS[3]);
/// Do Not Disturb.
pub const DO_NOT_DISTURB: Preference<bool> = Preference::new(&SETTINGS[4]);
/// Do Not Disturb's initial value, its declaration's: off, GNOME's banners
/// shown -- what is in force where the desktop's preferences cannot be
/// opened.
pub const DO_NOT_DISTURB_INITIAL: bool = false;
/// Whether the screen lock shows notifications.
pub const NOTIFICATIONS_ON_SCREEN_LOCK: Preference<bool> = Preference::new(&SETTINGS[5]);
/// The screen lock's delay, in seconds.
pub const SCREEN_LOCK_DELAY: Preference<u64> = Preference::new(&SETTINGS[6]);
/// Whether the screen dims before it locks.
pub const SCREEN_DIM: Preference<bool> = Preference::new(&SETTINGS[7]);
/// Whether an idle machine on mains suspends.
pub const SUSPEND_ON_MAINS: Preference<Word> = Preference::new(&SETTINGS[8]);
/// How many seconds an idle machine on mains suspends after.
pub const SUSPEND_DELAY_ON_MAINS: Preference<i64> = Preference::new(&SETTINGS[9]);
/// Whether an idle machine on battery suspends.
pub const SUSPEND_ON_BATTERY: Preference<Word> = Preference::new(&SETTINGS[10]);
/// How many seconds an idle machine on battery suspends after.
pub const SUSPEND_DELAY_ON_BATTERY: Preference<i64> = Preference::new(&SETTINGS[11]);

#[cfg(test)]
mod tests {
    use atomos_preferences_model::{
        Admission, Constant, DecidedBy, Definition, Evidence, Kind, Person, Travels, Value, refusal,
    };

    use super::{
        APPEARANCE, BACKGROUND, BACKGROUND_DARK, CLOCK_HOURS, DO_NOT_DISTURB, GNOME,
        NOTIFICATIONS_ON_SCREEN_LOCK, SCREEN_DIM, SCREEN_LOCK_DELAY, SETTINGS, SETTINGS_RECORD,
        SUSPEND_DELAY_ON_BATTERY, SUSPEND_DELAY_ON_MAINS, SUSPEND_ON_BATTERY, SUSPEND_ON_MAINS,
        offered,
    };

    /// The person's part of `definition`.
    fn person(definition: &Definition) -> Person {
        match definition.decided_by {
            DecidedBy::Person(person) => person,
            other => panic!("{} is the person's, not {other:?}", definition.name),
        }
    }

    /// GNOME's settings as the image's gsettings-desktop-schemas 48.0 and
    /// gnome-settings-daemon 48.1 declare them, each as its schema file's
    /// `<default>` writes it, and the initial value that default is in the
    /// desktop's words: the oracle, read from
    /// `/usr/share/glib-2.0/schemas/<schema>.gschema.xml` of the two
    /// packages at those versions, which `ci/oracles/packages.lock` pins
    /// and [`every_default_the_table_holds_is_the_pinned_schemas_own`]
    /// holds the table to.
    const GNOME_48: [(&str, &str, &str, &str, Constant); 12] = [
        (
            "appearance",
            "org.gnome.desktop.interface",
            "color-scheme",
            "'default'",
            Constant::Choice("default"),
        ),
        (
            "background",
            "org.gnome.desktop.background",
            "picture-uri",
            "'file:///usr/share/backgrounds/gnome/adwaita-l.jpg'",
            Constant::NoPicture,
        ),
        (
            "background_dark",
            "org.gnome.desktop.background",
            "picture-uri-dark",
            "'file:///usr/share/backgrounds/gnome/adwaita-d.jpg'",
            Constant::NoPicture,
        ),
        (
            "clock_hours",
            "org.gnome.desktop.interface",
            "clock-format",
            "'24h'",
            Constant::Choice("twenty_four"),
        ),
        (
            "do_not_disturb",
            "org.gnome.desktop.notifications",
            "show-banners",
            "true",
            Constant::Boolean(false),
        ),
        (
            "notifications_on_screen_lock",
            "org.gnome.desktop.notifications",
            "show-in-lock-screen",
            "true",
            Constant::Boolean(true),
        ),
        (
            "screen_lock_delay",
            "org.gnome.desktop.session",
            "idle-delay",
            "300",
            Constant::Unsigned(300),
        ),
        (
            "screen_dim",
            "org.gnome.settings-daemon.plugins.power",
            "idle-dim",
            "true",
            Constant::Boolean(true),
        ),
        (
            "suspend_on_mains",
            "org.gnome.settings-daemon.plugins.power",
            "sleep-inactive-ac-type",
            "'suspend'",
            Constant::Choice("suspend"),
        ),
        (
            "suspend_delay_on_mains",
            "org.gnome.settings-daemon.plugins.power",
            "sleep-inactive-ac-timeout",
            "900",
            Constant::Integer(900),
        ),
        (
            "suspend_on_battery",
            "org.gnome.settings-daemon.plugins.power",
            "sleep-inactive-battery-type",
            "'suspend'",
            Constant::Choice("suspend"),
        ),
        (
            "suspend_delay_on_battery",
            "org.gnome.settings-daemon.plugins.power",
            "sleep-inactive-battery-timeout",
            "900",
            Constant::Integer(900),
        ),
    ];

    /// Verifies: REQ-PREFERENCES-20. Technique: exhaustive. Oracle: reference (gsettings-desktop-schemas 48.0's and gnome-settings-daemon 48.1's schema files, their defaults pinned in the table).
    ///
    /// Every desktop setting matches the GNOME setting the oracle names and
    /// names its source; every initial value is GNOME's, in the desktop's
    /// words, and names GNOME as its source -- the screen lock's delay's
    /// five minutes among them, whose bound alone is the norm's -- but the
    /// backgrounds', which start with no picture (decision 0340).
    #[test]
    fn every_desktop_setting_is_gnome_s_with_its_source_and_initial_value() {
        assert_eq!(SETTINGS.len(), GNOME_48.len());
        for (definition, (name, schema, key, default, initial)) in SETTINGS.iter().zip(GNOME_48) {
            assert_eq!(definition.name, name);
            assert_eq!(definition.faults(), [], "{name}");
            let declared = person(definition);
            let Admission::Gnome {
                schema: matched_schema,
                key: matched_key,
            } = declared.admitted_by
            else {
                panic!("{name} matches no GNOME setting");
            };
            assert_eq!((matched_schema, matched_key), (schema, key), "{name}");
            assert_eq!(declared.initial, initial, "{name}: GNOME's {default}");
            let source = match name {
                "background" | "background_dark" => Evidence::decision(340),
                _ => Evidence::gnome("48"),
            };
            assert_eq!(declared.source, source, "{name}");
        }
    }

    /// No namespace: GLib's schemas'.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    struct Unnamed(bool);

    impl atomos_xml::Spaces for Unnamed {
        fn named(namespace: Option<&[u8]>) -> Self {
            Self(namespace.is_none())
        }
    }

    /// What a schema file of GNOME's may make its reader hold: far more
    /// than any of the five, each a few dozen keys.
    const SCHEMA_BOUNDS: atomos_xml::Bounds = atomos_xml::Bounds {
        bytes: 1 << 20,
        depth: 8,
        elements: 1 << 13,
        attributes: 16,
        declarations: 8,
        text: 1 << 16,
        namespaces: 8,
        definitions: 0,
    };

    /// The `<default>` of `key` in the schema `schema` of the schema file
    /// `bytes`, as written; none where the file holds no such key.
    fn default_of(bytes: &[u8], schema: &str, key: &str) -> Option<String> {
        let root: atomos_xml::Element<Unnamed> = atomos_xml::read(bytes, &SCHEMA_BOUNDS)
            .unwrap_or_else(|error| panic!("{schema}: {}", atomos_error::said(&error)));
        let none = Unnamed(true);
        root.all(none, "schema")
            .filter(|declared| declared.attribute("id") == Some(schema))
            .flat_map(|declared| declared.all(none, "key"))
            .find(|declared| declared.attribute("name") == Some(key))
            .and_then(|declared| declared.text_of(none, "default"))
            .map(|default| default.trim().to_owned())
    }

    /// Verifies: REQ-PREFERENCES-20. Technique: exhaustive. Oracle: reference (the schema files of gsettings-desktop-schemas 48.0-1 and gnome-settings-daemon-common 48.1-1, as ci/oracles/packages.lock pins them).
    ///
    /// Every default the oracle table holds is its key's `<default>` in
    /// the schema file the pinned packages carry: a raise of the packages
    /// that moves one of GNOME's defaults fails here. The breaker: a key
    /// no schema declares has no default.
    #[test]
    #[ignore = "an oracle: needs pinned, and the mechanism stage runs it"]
    fn every_default_the_table_holds_is_the_pinned_schemas_own() {
        let read = |schema: &str| {
            let file = atomos_testkit::oracle::path(&format!(
                "/usr/share/glib-2.0/schemas/{schema}.gschema.xml"
            ));
            std::fs::read(&file).unwrap_or_else(|error| {
                panic!("{}: {}", file.display(), atomos_error::said(&error))
            })
        };
        for (name, schema, key, default, _) in GNOME_48 {
            assert_eq!(
                default_of(&read(schema), schema, key).as_deref(),
                Some(default),
                "{name}: {schema} {key}"
            );
        }
        let interface = read("org.gnome.desktop.interface");
        assert_eq!(
            default_of(&interface, "org.gnome.desktop.interface", "lock-delay"),
            None
        );
    }

    /// Verifies: REQ-PREFERENCES-3. Technique: boundary. Oracle: specification (decision 0340 point 6: one to fifteen minutes, five before the person chooses, nought read as fifteen; PCI DSS 4.0, 8.2.8).
    ///
    /// The screen lock's delay takes no value past fifteen minutes, the
    /// most inactivity PCI DSS 4.0's 8.2.8 allows before a session locks,
    /// and takes nought, which its reader reads as fifteen minutes (held
    /// by atomos-settingsd's test of `LockDelay::nearest` against this
    /// declaration); the bounds themselves are taken. Its breakers: the
    /// second past the bound, and the largest a file may hold. Its five
    /// minutes are GNOME's, and say so: the norm fixes the bound, not the
    /// value.
    #[test]
    fn the_screen_lock_s_delay_is_at_most_fifteen_minutes_and_nought_is_taken() {
        let kind = SCREEN_LOCK_DELAY.definition().kind;
        assert_eq!(
            kind,
            Kind::Unsigned {
                minimum: 0,
                maximum: 900
            }
        );
        for taken in [0, 1, 60, 300, 900] {
            assert_eq!(refusal(&kind, &Value::Unsigned(taken)), None, "{taken}");
        }
        for refused in [901, u64::MAX] {
            assert!(
                refusal(&kind, &Value::Unsigned(refused)).is_some(),
                "{refused}"
            );
        }
        // PCI DSS 4.0's 8.2.8: fifteen minutes at the most.
        let Kind::Unsigned { maximum, .. } = kind else {
            panic!("the screen lock's delay is a number of seconds");
        };
        assert_eq!(maximum, 15 * 60);
        let declared = person(SCREEN_LOCK_DELAY.definition());
        assert_eq!(declared.initial, Constant::Unsigned(300));
        assert_eq!(
            declared.source,
            Evidence::gnome("48"),
            "GNOME's five minutes"
        );
    }

    /// Verifies: REQ-PREFERENCES-20. Technique: exhaustive, partition. Oracle: specification (docs/desktop/gnome-keys.tsv, GNOME's keys pinned).
    ///
    /// Every name and choice of a desktop setting is a rulebook word: none
    /// is a GNOME key, in GNOME's spelling or in the word's, and none is
    /// the lock's switch or a second delay of it, which 0340 point 6 keeps
    /// out of every part of atomos. The breakers: GNOME's key names as a
    /// declaration would spell them.
    #[test]
    fn no_desktop_setting_is_named_by_gnome_s_keys() {
        let pinned = include_str!("../../../../docs/desktop/gnome-keys.tsv");
        let mut gnome: Vec<String> = pinned
            .lines()
            .filter(|line| !line.starts_with('#'))
            .filter_map(|line| line.split('\t').nth(1))
            .map(|key| key.replace('-', "_"))
            .collect();
        // The screen saver's switch and its second delay, which no
        // schema atomos pins holds.
        gnome.extend(["lock_enabled", "lock_delay"].map(str::to_owned));
        let gnome_s = |word: &str| gnome.iter().any(|key| key == word);
        for definition in &SETTINGS {
            let mut words = vec![definition.name];
            if let Kind::Choice { choices } = definition.kind {
                words.extend(choices);
            }
            for word in words {
                assert!(!gnome_s(word), "{}: {word} is GNOME's", definition.name);
            }
        }
        // GNOME's keys as a declaration would spell them, read from the
        // pin: each is refused.
        for breaker in ["clock_format", "color_scheme", "idle_delay", "idle_dim"] {
            assert!(gnome_s(breaker), "{breaker}");
        }
    }

    /// Verifies: REQ-PREFERENCES-20. Technique: partition. Oracle: specification (decision 0340: what the Settings offer is live, neither private nor executed, offered by the Settings and bounded by no list).
    ///
    /// A setting the Settings offer, made at run time as the declarations
    /// make it at compile time: each of its parts as given, the rest the
    /// Settings' own.
    #[test]
    fn a_setting_the_settings_offer_is_made_of_its_parts() {
        let DecidedBy::Person(made) = offered(
            Constant::Boolean(true),
            GNOME,
            Travels::Yes,
            SETTINGS_RECORD,
            Admission::Record("0340"),
        ) else {
            panic!("a setting the Settings offer is the person's");
        };
        assert_eq!(made.initial, Constant::Boolean(true));
        assert_eq!(made.source, GNOME);
        assert_eq!(made.travels, Travels::Yes);
        assert_eq!(made.serves, SETTINGS_RECORD);
        assert_eq!(made.admitted_by, Admission::Record("0340"));
        assert!(!made.private && !made.executes);
        assert_eq!((made.command_only, made.offer), (None, None));
    }

    /// Verifies: REQ-PREFERENCES-2. Technique: exhaustive. Oracle: specification.
    ///
    /// Each handle is its setting's, in the table's order.
    #[test]
    fn each_handle_is_its_own_setting_s() {
        let handled = [
            APPEARANCE.definition(),
            BACKGROUND.definition(),
            BACKGROUND_DARK.definition(),
            CLOCK_HOURS.definition(),
            DO_NOT_DISTURB.definition(),
            NOTIFICATIONS_ON_SCREEN_LOCK.definition(),
            SCREEN_LOCK_DELAY.definition(),
            SCREEN_DIM.definition(),
            SUSPEND_ON_MAINS.definition(),
            SUSPEND_DELAY_ON_MAINS.definition(),
            SUSPEND_ON_BATTERY.definition(),
            SUSPEND_DELAY_ON_BATTERY.definition(),
        ];
        assert_eq!(handled.len(), SETTINGS.len());
        for (handle, definition) in handled.into_iter().zip(&SETTINGS) {
            assert!(std::ptr::eq(handle, definition), "{}", definition.name);
        }
    }
}
