// SPDX-License-Identifier: GPL-3.0-or-later

//! Follows `gnome-control-center`: `shell/cc-panel-loader.c`, `shell/cc-panel-list.c`,
//! `shell/cc-shell-model.c`, `shell/cc-search-provider.c`; ported to Rust, the pages decision
//! 0340 lists, folded by the desktop's one folding and kept in the sidebar's order.
//!
//! The panels and their search: GNOME Settings' sidebar
//! (`shell/cc-panel-list.c`, `shell/cc-panel-loader.c`) and each panel's
//! desktop entry (`panels/*/gnome-*-panel.desktop.in`), whose `Name`,
//! `Comment` and `Keywords` are its title, description and search words.
//!
//! The panels are the pages decision 0340 lists as built, in its order
//! and no other -- what a person changes at run time, and what the project
//! decides shown -- and a test reads the record's table to hold them so.
//! They stand in upstream's categories: connectivity (Wi-Fi, Network,
//! Bluetooth), devices (Displays, Sound, Power, Keyboard) and details
//! (System), whose subpages are Date & Time, Users and About, as GNOME 46
//! and later group them. A panel whose owning service has no interface yet
//! is [`Availability::Waits`] for the roadmap row that brings it, and its
//! page says so -- it is listed rather than left out, so that a person
//! finds it where GNOME has it.
//!
//! The search is upstream's `filter_func` (`shell/cc-panel-list.c`):
//! every word of the query matches, each as a prefix of a keyword or
//! anywhere in the name or description, all folded by the desktop's one
//! folding ([`atomos_matching::folded`], decision 0205). Upstream's
//! `cc_util_normalize_casefold_and_unaccent` (`panels/common/cc-util.c`)
//! folds by NFKD and case alike, but drops only the marks of the four
//! blocks of combining diacritical marks and the soft hyphen U+00AD: the
//! one folding drops every mark that stacks on its base -- Hebrew's
//! points, Arabic's vowel marks and Thai's tone marks too -- and every
//! default-ignorable code point but the zero-width joiner and non-joiner,
//! the soft hyphen a translated keyword is broken with among them, so
//! that a word typed whole finds it. The matches keep the sidebar's
//! sections and order, where upstream's `search_sort_function` sorts them
//! by where the query stands in the name (the port record's D2).

use atomos_gettext::Message;
use atomos_matching::folded;

/// A panel, or a subpage of System.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Panel {
    /// Wi-Fi.
    Wifi,
    /// Network: the wired networks.
    Network,
    /// Bluetooth.
    Bluetooth,
    /// Displays.
    Displays,
    /// Sound.
    Sound,
    /// Power.
    Power,
    /// Keyboard.
    Keyboard,
    /// System, whose rows lead to its subpages.
    System,
    /// System's Date & Time.
    DateTime,
    /// System's Users.
    Users,
    /// System's About.
    About,
}

/// The categories of the sidebar, each set off from the one before.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Category {
    /// Wi-Fi, Network, Bluetooth.
    Connectivity,
    /// Displays, Sound, Power, Keyboard.
    Devices,
    /// System.
    Details,
    /// The subpages of System, listed in the sidebar only by a search.
    System,
}

/// Whether a panel's page is served.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Availability {
    /// Its owning service is there to read, and its page shows it.
    Served,
    /// Its owning service's interface is not built yet: the roadmap row
    /// that brings it.
    Waits(&'static str),
}

/// The sidebar's panels, in its order, with System's subpages last.
pub const ALL: [Panel; 11] = [
    Panel::Wifi,
    Panel::Network,
    Panel::Bluetooth,
    Panel::Displays,
    Panel::Sound,
    Panel::Power,
    Panel::Keyboard,
    Panel::System,
    Panel::DateTime,
    Panel::Users,
    Panel::About,
];

/// The panels' messages: name, description and keywords, each panel's
/// desktop entry's.
pub(crate) mod messages {
    use atomos_gettext::Message;

    /// Wi-Fi's name.
    pub(crate) const WIFI: Message = Message::new("Wi-Fi");
    /// Wi-Fi's description.
    pub(crate) const WIFI_COMMENT: Message =
        Message::new("Control how you connect to Wi-Fi networks");
    /// Wi-Fi's keywords.
    pub(crate) const WIFI_KEYWORDS: Message =
        Message::new("Network;Wireless;Wi-Fi;Wifi;IP;LAN;Broadband;DNS;Hotspot;");
    /// Network's name.
    pub(crate) const NETWORK: Message = Message::new("Network");
    /// Network's description.
    pub(crate) const NETWORK_COMMENT: Message =
        Message::new("Control how you connect to the Internet");
    /// Network's keywords.
    pub(crate) const NETWORK_KEYWORDS: Message =
        Message::new("Network;IP;LAN;Proxy;WAN;Broadband;Modem;Bluetooth;vpn;DNS;");
    /// Bluetooth's name.
    pub(crate) const BLUETOOTH: Message = Message::new("Bluetooth");
    /// Bluetooth's description.
    pub(crate) const BLUETOOTH_COMMENT: Message =
        Message::new("Turn Bluetooth on and off and connect your devices");
    /// Bluetooth's keywords.
    pub(crate) const BLUETOOTH_KEYWORDS: Message = Message::new("share;sharing;bluetooth;obex;");
    /// Displays' name.
    pub(crate) const DISPLAYS: Message = Message::new("Displays");
    /// Displays' description: upstream's, whose Night Light is out
    /// (the rulebook, R1.6), is not used.
    pub(crate) const DISPLAYS_COMMENT: Message =
        Message::new("Choose how to use connected monitors and projectors");
    /// Displays' keywords, upstream's without Night Light's.
    pub(crate) const DISPLAYS_KEYWORDS: Message =
        Message::new("Panel;Projector;xrandr;Screen;Resolution;Refresh;Monitor;");
    /// Sound's name.
    pub(crate) const SOUND: Message = Message::new("Sound");
    /// Sound's description.
    pub(crate) const SOUND_COMMENT: Message =
        Message::new("Change sound levels, inputs, outputs, and alert sounds");
    /// Sound's keywords.
    pub(crate) const SOUND_KEYWORDS: Message =
        Message::new("Card;Microphone;Volume;Fade;Balance;Bluetooth;Headset;Audio;Output;Input;");
    /// Power's name.
    pub(crate) const POWER: Message = Message::new("Power");
    /// Power's description.
    pub(crate) const POWER_COMMENT: Message =
        Message::new("View your battery status and change power saving settings");
    /// Power's keywords.
    pub(crate) const POWER_KEYWORDS: Message = Message::new(
        "Power;Sleep;Suspend;Hibernate;Battery;Brightness;Dim;Blank;Monitor;DPMS;Idle;Energy;",
    );
    /// Keyboard's name.
    pub(crate) const KEYBOARD: Message = Message::new("Keyboard");
    /// Keyboard's description.
    pub(crate) const KEYBOARD_COMMENT: Message = Message::new(
        "Change keyboard shortcuts and set your typing preferences, keyboard layouts and input sources",
    );
    /// Keyboard's keywords.
    pub(crate) const KEYBOARD_KEYWORDS: Message = Message::new(
        "Shortcut;Workspace;Window;Resize;Zoom;Contrast;Input;Source;Lock;Volume;Hotkey;Compose;Character;",
    );
    /// System's name.
    pub(crate) const SYSTEM: Message = Message::new("System");
    /// System's description: upstream's About's, as System is what shows
    /// the system now; upstream's own names language settings, which the
    /// Settings do not hold (decision 0340).
    pub(crate) const SYSTEM_COMMENT: Message = Message::new("View information about your system");
    /// System's keywords: upstream's, whose translations every shipped
    /// language holds; a word of a page decision 0340 leaves out finds
    /// System, which shows the machine's facts, until roadmap M22.359
    /// leaves such results out (a table of positions cannot: each
    /// catalogue's list has its own length and order).
    pub(crate) const SYSTEM_KEYWORDS: Message = Message::new(
        "device;system;information;details;hostname;memory;processor;version;software;operating;os;model;language;region;country;formats;numbers;units;clock;timezone;date;location;remote;desktop;rdp;vnc;ssh;",
    );
    /// Date & Time's name.
    pub(crate) const DATE_TIME: Message = Message::new("Date & Time");
    /// Date & Time's description, the line under its row on System:
    /// upstream's own, where upstream's description offers to change the
    /// date and time, which are shown here and never changed (decision
    /// 0340).
    pub(crate) const DATE_TIME_COMMENT: Message = Message::new("Time zone and clock settings");
    /// Date & Time's keywords.
    pub(crate) const DATE_TIME_KEYWORDS: Message = Message::new("Clock;Timezone;Location;");
    /// Users' name.
    pub(crate) const USERS: Message = Message::new("Users");
    /// Users' description, the line under its row on System: upstream's
    /// heading of the person's own account, where upstream's descriptions
    /// offer to add and remove users, which are shown here and never
    /// changed (decision 0340).
    pub(crate) const USERS_COMMENT: Message = Message::new("Your Account");
    /// Users' keywords: upstream's, whose translations every shipped
    /// language holds.
    pub(crate) const USERS_KEYWORDS: Message = Message::new(
        "Login;Name;Fingerprint;Avatar;Logo;Face;Password;Parental;Restrictions;Usage;Kid;Child;",
    );
    /// About's name.
    pub(crate) const ABOUT: Message = Message::new("About");
    /// About's description, the line under its row on System: upstream's.
    pub(crate) const ABOUT_COMMENT: Message =
        Message::new("Hardware details and software versions");
    /// About's keywords: upstream's, whose translations every shipped
    /// language holds.
    pub(crate) const ABOUT_KEYWORDS: Message = Message::new(
        "device;system;information;hostname;memory;processor;version;default;application;preferred;cd;dvd;usb;audio;video;disc;removable;media;autorun;winver;",
    );
    /// Appearance's name. Its page's model is
    /// [`crate::appearance`]; the panel joins [`super::ALL`] with its
    /// page's view, on the desktop's own interface library (decision
    /// 0340's table: a page is listed once it is built).
    pub(crate) const APPEARANCE: Message = Message::new("Appearance");
    /// Appearance's description: upstream's, whose "UI colors" are light
    /// and dark here.
    pub(crate) const APPEARANCE_COMMENT: Message =
        Message::new("Change your background image or the UI colors");
    /// Appearance's keywords.
    pub(crate) const APPEARANCE_KEYWORDS: Message =
        Message::new("Background;Wallpaper;Screen;Desktop;Style;Light;Dark;Appearance;");
}

impl Panel {
    /// Its place in [`ALL`], the sidebar's order.
    #[must_use]
    pub const fn index(self) -> usize {
        self as usize
    }

    /// The panel after this one in the sidebar whose service is there to
    /// read, System's subpages aside: where a window that opened at the
    /// first panel goes on when this one's page does not show the machine
    /// (decision 0217).
    #[must_use]
    pub fn next_served(self) -> Option<Self> {
        ALL.into_iter()
            .skip(self.index() + 1)
            .find(|panel| panel.parent().is_none() && panel.availability() == Availability::Served)
    }

    /// The word the panel is named by: upstream's panel id, which
    /// `--panel`'s argument and the window's `show-panel` action take.
    #[must_use]
    pub const fn word(self) -> &'static str {
        match self {
            Self::Wifi => "wifi",
            Self::Network => "network",
            Self::Bluetooth => "bluetooth",
            Self::Displays => "display",
            Self::Sound => "sound",
            Self::Power => "power",
            Self::Keyboard => "keyboard",
            Self::System => "system",
            Self::DateTime => "datetime",
            Self::Users => "users",
            Self::About => "about",
        }
    }

    /// The panel `word` names, where one does.
    #[must_use]
    pub fn named(word: &str) -> Option<Self> {
        ALL.into_iter().find(|panel| panel.word() == word)
    }

    /// Its name.
    #[must_use]
    pub const fn title(self) -> Message {
        match self {
            Self::Wifi => messages::WIFI,
            Self::Network => messages::NETWORK,
            Self::Bluetooth => messages::BLUETOOTH,
            Self::Displays => messages::DISPLAYS,
            Self::Sound => messages::SOUND,
            Self::Power => messages::POWER,
            Self::Keyboard => messages::KEYBOARD,
            Self::System => messages::SYSTEM,
            Self::DateTime => messages::DATE_TIME,
            Self::Users => messages::USERS,
            Self::About => messages::ABOUT,
        }
    }

    /// Its description, which a search looks through, as upstream's does.
    #[must_use]
    pub const fn description(self) -> Message {
        match self {
            Self::Wifi => messages::WIFI_COMMENT,
            Self::Network => messages::NETWORK_COMMENT,
            Self::Bluetooth => messages::BLUETOOTH_COMMENT,
            Self::Displays => messages::DISPLAYS_COMMENT,
            Self::Sound => messages::SOUND_COMMENT,
            Self::Power => messages::POWER_COMMENT,
            Self::Keyboard => messages::KEYBOARD_COMMENT,
            Self::System => messages::SYSTEM_COMMENT,
            Self::DateTime => messages::DATE_TIME_COMMENT,
            Self::Users => messages::USERS_COMMENT,
            Self::About => messages::ABOUT_COMMENT,
        }
    }

    /// Its keywords: one message, separated by semicolons, as a desktop
    /// entry's `Keywords` is translated.
    #[must_use]
    pub const fn keywords(self) -> Message {
        match self {
            Self::Wifi => messages::WIFI_KEYWORDS,
            Self::Network => messages::NETWORK_KEYWORDS,
            Self::Bluetooth => messages::BLUETOOTH_KEYWORDS,
            Self::Displays => messages::DISPLAYS_KEYWORDS,
            Self::Sound => messages::SOUND_KEYWORDS,
            Self::Power => messages::POWER_KEYWORDS,
            Self::Keyboard => messages::KEYBOARD_KEYWORDS,
            Self::System => messages::SYSTEM_KEYWORDS,
            Self::DateTime => messages::DATE_TIME_KEYWORDS,
            Self::Users => messages::USERS_KEYWORDS,
            Self::About => messages::ABOUT_KEYWORDS,
        }
    }

    /// Its icon: upstream's, a name of the Settings' own icons.
    #[must_use]
    pub const fn icon(self) -> &'static str {
        match self {
            Self::Wifi => "network-wireless-symbolic",
            Self::Network => "org.gnome.Settings-network-symbolic",
            Self::Bluetooth => "org.gnome.Settings-bluetooth-symbolic",
            Self::Displays => "org.gnome.Settings-display-symbolic",
            Self::Sound => "org.gnome.Settings-sound-symbolic",
            Self::Power => "org.gnome.Settings-power-symbolic",
            Self::Keyboard => "org.gnome.Settings-keyboard-symbolic",
            Self::System => "org.gnome.Settings-system-symbolic",
            Self::DateTime => "org.gnome.Settings-time-symbolic",
            Self::Users => "org.gnome.Settings-users-symbolic",
            Self::About => "org.gnome.Settings-about-symbolic",
        }
    }

    /// Its category.
    #[must_use]
    pub const fn category(self) -> Category {
        match self {
            Self::Wifi | Self::Network | Self::Bluetooth => Category::Connectivity,
            Self::Displays | Self::Sound | Self::Power | Self::Keyboard => Category::Devices,
            Self::System => Category::Details,
            Self::DateTime | Self::Users | Self::About => Category::System,
        }
    }

    /// The panel it is a subpage of, where it is one.
    #[must_use]
    pub const fn parent(self) -> Option<Self> {
        match self.category() {
            Category::System => Some(Self::System),
            Category::Connectivity | Category::Devices | Category::Details => None,
        }
    }

    /// Whether its page is served, or the roadmap row it waits for.
    #[must_use]
    pub(crate) const fn availability(self) -> Availability {
        match self {
            Self::Wifi => Availability::Waits("M22.77"),
            Self::Displays => Availability::Waits("M22.76"),
            Self::Network
            | Self::Bluetooth
            | Self::Sound
            | Self::Users
            | Self::Power
            | Self::Keyboard
            | Self::System
            | Self::DateTime
            | Self::About => Availability::Served,
        }
    }
}

/// A panel's texts in the person's language, as the search reads them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Searched {
    /// The panel.
    pub panel: Panel,
    /// Its name.
    pub title: String,
    /// Its description.
    pub description: String,
    /// Its keywords, the translated list whole.
    pub keywords: String,
}

/// Whether `panel` matches every word of `query`: the query split at white
/// space before each word is folded, as the desktop's one matching splits,
/// so that a space the folding makes -- the spacing diaeresis' -- stays a
/// part of its word.
#[must_use]
pub fn matches(panel: &Searched, query: &str) -> bool {
    let title = folded(&panel.title);
    let description = folded(&panel.description);
    let keywords: Vec<String> = panel
        .keywords
        .split(';')
        .map(|keyword| folded(keyword).trim().to_owned())
        .filter(|keyword| !keyword.is_empty())
        .collect();
    query.split_whitespace().map(folded).all(|word| {
        keywords.iter().any(|keyword| keyword.starts_with(&word))
            || title.contains(&word)
            || description.contains(&word)
    })
}

/// The panels the shell's search finds for `terms` (decision 0262, as
/// upstream's `shell/cc-search-provider.c` answers it): every panel of
/// `searched` that [`matches()`] all of them, in the sidebar's order, as the
/// window's own search lists them; none where no term is given, which
/// would otherwise find every panel.
#[must_use]
pub fn found(searched: &[Searched], terms: &[String]) -> Vec<Panel> {
    let query = terms.join(" ");
    if query.trim().is_empty() {
        return Vec::new();
    }
    searched
        .iter()
        .filter(|panel| matches(panel, &query))
        .map(|panel| panel.panel)
        .collect()
}

/// The panels of a wider search's results, `previous` -- each by its
/// [`Panel::word`] -- that the narrower `terms` still find, in their
/// order: a narrower query finds nothing the wider did not
/// (`GetSubsearchResultSet`). A word that names no panel of `searched` is
/// dropped.
#[must_use]
pub fn narrowed(searched: &[Searched], previous: &[String], terms: &[String]) -> Vec<Panel> {
    let found = found(searched, terms);
    previous
        .iter()
        .filter_map(|word| Panel::named(word))
        .filter(|panel| found.contains(panel))
        .collect()
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::{ALL, Availability, Category, Panel, Searched, matches, narrowed};

    /// Decision 0340, whose table of pages is the panel list.
    const RECORD: &str = include_str!(
        "../../../docs/decisions/0340-the-settings-hold-what-a-person-changes-at-run-time.md"
    );

    /// A row of the record's table of pages: its word, its roadmap rows and
    /// its state.
    struct Recorded {
        word: String,
        rows: String,
        state: String,
    }

    /// The record's pages, in its order: the table that follows its point
    /// 2's heading.
    fn recorded() -> Vec<Recorded> {
        let (_, after) = RECORD
            .split_once("2. **The pages.**")
            .unwrap_or_else(|| panic!("decision 0340 has no point 2"));
        after
            .lines()
            .map(str::trim)
            .skip_while(|line| !line.starts_with("| Page |"))
            .skip(2)
            .take_while(|line| line.starts_with('|'))
            .map(|line| {
                let cells: Vec<&str> = line.trim_matches('|').split(" | ").map(str::trim).collect();
                assert_eq!(cells.len(), 5, "{line}");
                Recorded {
                    word: cells[1].trim_matches('`').to_owned(),
                    rows: cells[3].to_owned(),
                    state: cells[4].to_owned(),
                }
            })
            .collect()
    }

    /// Verifies: decision 0340, point 2 (the panel list is the record's).
    /// Technique: equivalence of the two lists, in order; partition of
    /// the rows by state (built, built but waiting, to build). Oracle: the
    /// decision's table.
    #[test]
    fn the_panels_are_the_record_s_built_pages() {
        let pages = recorded();
        let built: Vec<&str> = pages
            .iter()
            .filter(|page| page.state.starts_with("built"))
            .map(|page| page.word.as_str())
            .collect();
        let panels: Vec<&str> = ALL.into_iter().map(Panel::word).collect();
        assert_eq!(panels, built);
        for page in &pages {
            assert!(
                page.state.starts_with("built") || page.state.starts_with("to build: brief"),
                "{}: {}",
                page.word,
                page.state
            );
        }
        // A panel waits for its service exactly where the record says so,
        // for the roadmap row the record names.
        for panel in ALL {
            let page = pages
                .iter()
                .find(|page| page.word == panel.word())
                .unwrap_or_else(|| panic!("{panel:?} is not in the record"));
            match panel.availability() {
                Availability::Waits(row) => {
                    assert_eq!(page.state, "built, waits for its service", "{panel:?}");
                    assert!(page.rows.split(", ").any(|named| named == row), "{panel:?}");
                }
                Availability::Served => assert_eq!(page.state, "built", "{panel:?}"),
            }
        }
    }

    fn english(panel: Panel) -> Searched {
        Searched {
            panel,
            title: panel.title().identifier.to_owned(),
            description: panel.description().identifier.to_owned(),
            keywords: panel.keywords().identifier.to_owned(),
        }
    }

    /// The panels whose English texts match `query`, in the sidebar's
    /// order.
    fn found(query: &str) -> Vec<Panel> {
        ALL.into_iter()
            .filter(|&panel| matches(&english(panel), query))
            .collect()
    }

    #[test]
    fn every_panel_is_named_by_its_word() {
        for panel in ALL {
            assert_eq!(Panel::named(panel.word()), Some(panel));
        }
        assert_eq!(Panel::named("wellbeing"), None);
        assert_eq!(Panel::Displays.word(), "display");
    }

    #[test]
    fn every_panel_has_its_texts_and_icon() {
        for panel in ALL {
            assert_ne!(panel.title().identifier, "");
            assert_ne!(panel.description().identifier, "");
            assert!(panel.keywords().identifier.ends_with(';'), "{panel:?}");
            assert!(panel.icon().ends_with("-symbolic"), "{panel:?}");
        }
    }

    #[test]
    fn system_s_subpages_lead_back_to_system() {
        for panel in [Panel::DateTime, Panel::Users, Panel::About] {
            assert_eq!(panel.category(), Category::System);
            assert_eq!(panel.parent(), Some(Panel::System));
        }
        assert_eq!(Panel::System.category(), Category::Details);
        assert_eq!(Panel::Power.category(), Category::Devices);
        assert_eq!(Panel::Wifi.category(), Category::Connectivity);
        assert_eq!(Panel::Power.parent(), None);
    }

    #[test]
    fn the_unserved_panels_name_the_rows_they_wait_for() {
        let waiting: Vec<(Panel, &str)> = ALL
            .into_iter()
            .filter_map(|panel| match panel.availability() {
                Availability::Waits(row) => Some((panel, row)),
                Availability::Served => None,
            })
            .collect();
        assert_eq!(
            waiting,
            [(Panel::Wifi, "M22.77"), (Panel::Displays, "M22.76"),]
        );
    }

    #[test]
    fn night_light_is_found_nowhere() {
        // The rulebook, R1.6: no setting or keyword for night light.
        assert_eq!(found("night"), []);
        assert_eq!(found("redshift"), []);
    }

    #[test]
    fn a_word_matches_a_keyword_s_start_or_the_name_or_description_anywhere() {
        assert_eq!(found("batt"), [Panel::Power]);
        // A keyword's start: "dpm" of DPMS; "pms" starts no keyword and is
        // in no name or description.
        assert_eq!(found("dpm"), [Panel::Power]);
        assert_eq!(found("pms"), []);
        assert_eq!(found("  WIRELESS "), [Panel::Wifi]);
        // In a description, anywhere.
        assert_eq!(found("projectors"), [Panel::Displays]);
    }

    #[test]
    fn every_word_of_the_query_must_match() {
        assert_eq!(found("time zone"), [Panel::DateTime]);
        assert_eq!(found("battery bluetooth"), []);
    }

    #[test]
    fn a_name_or_a_keyword_finds_a_panel() {
        // "network" is Network's name and one of Wi-Fi's keywords.
        assert_eq!(found("network"), [Panel::Wifi, Panel::Network]);
    }

    #[test]
    fn the_next_served_panel_passes_the_waiting_ones_and_the_subpages() {
        assert_eq!(Panel::Network.next_served(), Some(Panel::Bluetooth));
        assert_eq!(Panel::Bluetooth.next_served(), Some(Panel::Sound));
        assert_eq!(Panel::Sound.next_served(), Some(Panel::Power));
        assert_eq!(Panel::Power.next_served(), Some(Panel::Keyboard));
        assert_eq!(Panel::Keyboard.next_served(), Some(Panel::System));
        assert_eq!(Panel::System.next_served(), None);
    }

    #[test]
    fn a_panel_s_index_is_its_place_in_the_sidebar() {
        for (index, panel) in ALL.into_iter().enumerate() {
            assert_eq!(panel.index(), index);
        }
    }

    #[test]
    fn an_empty_query_matches_every_panel() {
        assert_eq!(found("   "), ALL);
    }

    #[test]
    fn the_search_folds_by_the_desktops_one_folding() {
        // Written escaped, as the sources are English throughout: an E
        // with its acute accent, composed and decomposed, and the fi
        // ligature.
        let translated = Searched {
            panel: Panel::Power,
            title: String::from("\u{c9}nergie"),
            description: String::from("E\u{301}tat de la \u{fb01}abilit\u{e9}"),
            keywords: String::from(" Batterie ;"),
        };
        assert!(matches(&translated, "ENER"));
        assert!(matches(&translated, "\u{e9}nergie"));
        assert!(matches(&translated, "etat FIABILITE"));
        assert!(matches(&translated, "etat\u{3000}FIABILITE"));
        // The spacing diaeresis folds to a space, which parts no words.
        assert!(!matches(&translated, "etat\u{a8}fiabilite"));
        assert!(matches(&translated, "batt"), "a keyword's own spaces aside");
        assert!(!matches(&translated, "power"));
        // A Hindi title: its vowel signs (class 0) are kept, as upstream
        // keeps them, so that the other vowel finds nothing.
        let hindi = Searched {
            panel: Panel::Power,
            title: String::from("\u{915}\u{93F}\u{924}\u{93E}\u{92C}"),
            description: String::new(),
            keywords: String::new(),
        };
        assert!(matches(&hindi, "\u{915}\u{93F}"));
        assert!(!matches(&hindi, "\u{915}\u{93E}"));
        // A Hebrew title with its points, which stack on their letters:
        // found by the letters alone, where upstream keeps the points.
        let hebrew = Searched {
            panel: Panel::Power,
            title: String::from("\u{5E9}\u{5C1}\u{5B8}\u{5DC}\u{5D5}\u{5B9}\u{5DD}"),
            description: String::new(),
            keywords: String::new(),
        };
        assert!(matches(&hebrew, "\u{5E9}\u{5DC}\u{5D5}\u{5DD}"));
        // A German keyword broken by a soft hyphen, as translations break
        // long words: found by the word typed whole, or by its start.
        let german = Searched {
            panel: Panel::Displays,
            title: String::from("Anzeigeger\u{e4}te"),
            description: String::new(),
            keywords: String::from("Bild\u{ad}schirm;Monitor;"),
        };
        assert!(matches(&german, "bildschirm"));
        assert!(matches(&german, "Bildsch"));
        assert!(matches(&german, "anzeigegerate monitor"));
        assert!(!matches(&german, "schirm"));
    }

    /// Every panel's English texts, the sidebar's order.
    fn searched() -> Vec<Searched> {
        ALL.into_iter().map(english).collect()
    }

    /// The words of `terms`, owned.
    fn terms(terms: &[&str]) -> Vec<String> {
        terms.iter().map(|&term| term.to_owned()).collect()
    }

    /// Verifies: R21.6. Technique: partition (a name, a keyword's start,
    /// two terms, no match, no term). Oracle: specification (upstream's
    /// `cc-search-provider.c` over `filter_func`; the panels' entries).
    #[test]
    fn the_shell_s_search_finds_the_panels_every_term_matches_in_the_sidebar_s_order() {
        let searched = searched();
        assert_eq!(
            super::found(&searched, &terms(&["sound"])),
            vec![Panel::Sound]
        );
        assert_eq!(
            super::found(&searched, &terms(&["blue"])),
            vec![Panel::Network, Panel::Bluetooth, Panel::Sound]
        );
        assert_eq!(
            super::found(&searched, &terms(&["time", "zone"])),
            vec![Panel::DateTime]
        );
        assert_eq!(super::found(&searched, &terms(&["wellbeing"])), vec![]);
        assert_eq!(super::found(&searched, &[]), vec![]);
        assert_eq!(super::found(&searched, &terms(&[" "])), vec![]);
    }

    /// Verifies: R21.6. Technique: state transition (a wider search, then
    /// a narrower one). Oracle: invariant (a narrower query finds a subset
    /// of the wider's, in the wider's order).
    #[test]
    fn a_narrower_search_keeps_what_still_matches_of_the_wider_in_its_order() {
        let searched = searched();
        let previous = vec![
            "network".to_owned(),
            "wifi".to_owned(),
            "nothing".to_owned(),
            "sound".to_owned(),
        ];
        assert_eq!(
            narrowed(&searched, &previous, &terms(&["wi"])),
            vec![Panel::Wifi]
        );
        // The wider's order, not the sidebar's, where Network comes first.
        assert_eq!(
            narrowed(
                &searched,
                &["sound".to_owned(), "network".to_owned()],
                &terms(&["o"])
            ),
            vec![Panel::Sound, Panel::Network]
        );
        assert_eq!(
            narrowed(&searched, &previous, &terms(&["sound"])),
            vec![Panel::Sound]
        );
        assert_eq!(narrowed(&searched, &[], &terms(&["sound"])), vec![]);
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        #[test]
        fn a_panel_s_own_name_always_finds_it(index in 0..ALL.len()) {
            let panel = ALL[index];
            prop_assert!(found(panel.title().identifier).contains(&panel));
        }

        /// Verifies: R21.6. Technique: property. Oracle: relation (the
        /// shell's search is the window's: the same panels for the same
        /// words).
        #[test]
        fn the_shell_s_search_finds_what_the_window_s_lists(query in "[a-z ]{0,24}") {
            let words: Vec<String> = query.split_whitespace().map(str::to_owned).collect();
            let expected = if words.is_empty() { Vec::new() } else { found(&query) };
            prop_assert_eq!(super::found(&searched(), &words), expected);
        }

        #[test]
        fn the_order_of_a_query_s_words_does_not_matter(query in ".{0,40}") {
            let reversed: Vec<&str> = query.split_whitespace().rev().collect();
            prop_assert_eq!(found(&query), found(&reversed.join(" ")));
        }
    }
}
