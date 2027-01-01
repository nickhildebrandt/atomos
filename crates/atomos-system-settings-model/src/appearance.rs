// SPDX-License-Identifier: GPL-3.0-or-later

//! The Appearance page (roadmap M22.18, decision 0340): light or dark,
//! and the background picture -- GNOME Settings' background panel
//! (`panels/background/cc-background-panel.c` and `.blp`, its chooser
//! `cc-background-chooser.c` and the person's pictures of
//! `bg-recent-source.c`), without its accent colours.
//!
//! **What a person chooses here, and nothing else.** Light or dark is one
//! of the few choices where people differ, a matter of sight (decision
//! 0340 point 1; D-20261224-1421-2: chosen once, here, on the page of the
//! background picture, and every app follows it); of the desktop's look
//! only the background picture can be set besides (D-20261223-0742). No
//! accent colour, theme, font or layout of the shell
//! (D-20261223-0251-3), and no accessibility settings (D-20261226-1638).
//!
//! **The settings are the desktop's own** ([`Key`]), declared once beside
//! the desktop shell's entry in `atomos-programs`
//! (`atomos_programs::settings::desktop`; decision 0410, roadmap M22.617)
//! under rulebook words: `appearance`, `background` and
//! `background_dark`, the backgrounds with no picture before the person
//! chooses one, as the images carry none. Every app is to follow the style
//! through the Settings portal, and the shell's background part is to draw
//! the picture (brief 00-sessioncompose); the portal serves no background
//! (decision 0227): an app has no need of the person's picture. A choice
//! is a list of [`Change`]s, each a setting and its new value or its
//! reset, which the program is to make as one write of the desktop's
//! preferences, through atomos-preferences (decision 0398); what they hold
//! is read back into an [`Appearance`]. The portal keeps its own table
//! from each word to GNOME's wire name, and the portal, the compositor and
//! the settings daemon move from dconf to the desktop's preferences with
//! the claimed brief 05-prefsdesktop (M22.618): until it lands, a choice
//! written there changes nothing in the apps.
//!
//! ```
//! use std::collections::BTreeMap;
//!
//! use atomos_system_settings_model::appearance::{Appearance, Change, Choice, Key, Style};
//!
//! // A person who never chose has the initial values: the default style.
//! let shown = Appearance::of(&BTreeMap::new());
//! assert_eq!(shown.style, Style::Default);
//! // Choosing dark writes one setting; choosing it again would write none.
//! let changes = shown.choose(&Choice::Style(Style::Dark));
//! assert_eq!(changes, [Change { key: Key::Appearance, value: Some("dark".to_owned()) }]);
//! assert_eq!(Key::Appearance.definition().name, "appearance");
//! ```
//!
//! **The person's pictures** ([`Chooser`]) are the files of their
//! backgrounds folder, `$XDG_DATA_HOME/backgrounds`, where upstream copies
//! a picture the person adds: the program lists the folder and follows
//! it, and decodes each picture only through the confined decode helper
//! (decisions 0235 and 0247), never in its own process. So a file is a
//! picture here only in a format the helper decodes, told by its first
//! bytes as the helper tells them ([`Format::of_signature`]). A picture is
//! named by its `file:` URI ([`Picture`]), as upstream's
//! `CcBackgroundItem` is, and the chosen one is the one whose URI
//! `background` holds.
//!
//! Departures from upstream (**F**):
//!
//! - F: the chooser's first tile is the desktop's own background, the
//!   flat colour of `atomos-palette`: choosing it resets the two
//!   backgrounds, as upstream resets its keys when the person goes back to
//!   the distribution's default (`reset_settings_if_defaults`). An atomos
//!   image carries no pictures of its own, so the person's are the only
//!   others.
//! - F: only `background` and `background_dark` are written, the light
//!   and the dark style's picture, as GNOME's `picture-uri` and
//!   `picture-uri-dark`. Upstream also writes the picture's placement, its
//!   colours and shading, and the lock screen's keys: the shell draws a
//!   picture zoomed to the screen and the flat colour where none is, and
//!   no such setting is declared.
//! - F: only the helper's formats are listed, where upstream lists every
//!   `image/*` file: a picture no tile can show is one the shell cannot
//!   draw either.
//! - F: a removal made final that takes a picture either background names
//!   takes the desktop back to its own background, so that no setting
//!   names a file that is gone -- also where the file went meanwhile;
//!   upstream leaves its keys as they were.
//! - F: pictures modified in the same second are listed by their URIs,
//!   where upstream's order among them is the order it found them in.

use std::collections::BTreeMap;

use atomos_gettext::Message;
use atomos_picture::protocol::Format;
use atomos_preferences_model::Definition;
use atomos_programs::settings::desktop;

/// The page's messages: upstream's, every one translated by its
/// catalogues.
pub mod messages {
    use atomos_gettext::Message;

    /// The style's group.
    pub const STYLE: Message = Message::new("Style");
    /// The default style's toggle.
    pub const DEFAULT: Message = Message::new("_Default");
    /// The dark style's toggle.
    pub const DARK: Message = Message::new("Da_rk");
    /// The background's group, and the chooser's name.
    pub const BACKGROUND: Message = Message::new("Background");
    /// The button that adds a picture.
    pub const ADD_PICTURE: Message = Message::new("_Add Picture…");
    /// The title of the file chooser that picks one.
    pub const SELECT_PICTURE: Message = Message::new("Select Picture");
    /// The button on a picture of the person's that removes it.
    pub const REMOVE: Message = Message::new("Remove Background");
    /// What the toast says when one picture is removed.
    pub const REMOVED: Message = Message::new("Background removed");
    /// What it says when several are, `%d` their number.
    pub const REMOVED_COUNTED: Message =
        Message::counted("%d background removed", "%d backgrounds removed");
    /// The toast's button that takes the removals back.
    pub const UNDO: Message = Message::new("_Undo");
}

/// A setting the page writes: one of the desktop's, as
/// `atomos_programs::settings::desktop` declares it. Each value is said as
/// a text: a style by its choice's word, a background by its picture's
/// URI -- the page's interim form: the declaration keeps a picture as an
/// object of its own, into which the writer of the page's changes turns
/// the file the URI names (roadmap M22.617, its note of 2027-01-01).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Key {
    /// `appearance`: `default` or `dark`.
    Appearance,
    /// `background`: the picture of the default style.
    Background,
    /// `background_dark`: the picture of the dark style.
    BackgroundDark,
}

impl Key {
    /// Every setting, in the page's order.
    pub const ALL: [Self; 3] = [Self::Appearance, Self::Background, Self::BackgroundDark];

    /// Its declaration: the desktop's setting it is.
    #[must_use]
    pub const fn definition(self) -> &'static Definition {
        match self {
            Self::Appearance => desktop::APPEARANCE.definition(),
            Self::Background => desktop::BACKGROUND.definition(),
            Self::BackgroundDark => desktop::BACKGROUND_DARK.definition(),
        }
    }
}

/// A setting and what it becomes: a value, or its reset to its initial
/// value, the person's own value taken away.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Change {
    /// The setting.
    pub key: Key,
    /// Its new value; none for its initial value.
    pub value: Option<String>,
}

/// The style every app draws in.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Style {
    /// Upstream's "Default": no preference, which libadwaita and the
    /// portal take as light.
    Default,
    /// Dark.
    Dark,
}

impl Style {
    /// Both, in the page's order.
    pub const ALL: [Self; 2] = [Self::Default, Self::Dark];

    /// The word of `appearance`'s choices it is stored as.
    #[must_use]
    pub const fn word(self) -> &'static str {
        match self {
            Self::Default => "default",
            Self::Dark => "dark",
        }
    }

    /// Its toggle's label, with its access key.
    #[must_use]
    pub const fn label(self) -> Message {
        match self {
            Self::Default => messages::DEFAULT,
            Self::Dark => messages::DARK,
        }
    }

    /// The style whose toggle is active where `appearance` holds
    /// `stored`: the dark one for `dark`, else the default one -- for no
    /// value of the person's, the initial value, and for a word that is no
    /// choice of the setting, which its reading keeps unread.
    #[must_use]
    pub fn of(stored: Option<&str>) -> Self {
        match stored {
            Some("dark") => Self::Dark,
            Some(_) | None => Self::Default,
        }
    }
}

/// A picture, by its `file:` URI: the scheme, in any case, and something
/// after it. A picture key that holds anything else -- no value, an empty
/// one, another scheme -- names no picture of this machine, so no
/// [`Picture`] is made of it.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Picture {
    /// The URI.
    uri: String,
}

impl Picture {
    /// The picture `uri` names, where it is a `file:` URI with something
    /// after its scheme.
    #[must_use]
    pub fn of(uri: &str) -> Option<Self> {
        let scheme = uri.get(..5)?;
        (scheme.eq_ignore_ascii_case("file:") && uri.len() > scheme.len()).then(|| Self {
            uri: uri.to_owned(),
        })
    }

    /// Its URI, as a picture key holds it.
    #[must_use]
    pub fn uri(&self) -> &str {
        &self.uri
    }
}

/// The background the desktop draws beneath every workspace.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Background {
    /// The desktop's own: the picture keys at their atomos default, `""`,
    /// the flat colour of `atomos-palette`.
    Default,
    /// A picture.
    Picture(Picture),
}

/// What a person chooses on the page.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Choice {
    /// A style.
    Style(Style),
    /// A background.
    Background(Background),
}

impl Choice {
    /// The settings it writes: the style's one, or the two backgrounds, the
    /// default and the dark style's picture, which upstream writes alike
    /// for a picture that has no dark form.
    #[must_use]
    pub const fn keys(&self) -> &'static [Key] {
        match self {
            Self::Style(_) => &[Key::Appearance],
            Self::Background(_) => &[Key::Background, Key::BackgroundDark],
        }
    }
}

/// What the page shows: the style active, and the background, read from
/// the person's values of the settings.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Appearance {
    /// The style active.
    pub style: Style,
    /// The background `background` names; none where it holds a value
    /// that is no `file:` URI, which no tile stands for.
    pub background: Option<Background>,
    /// `background_dark`'s value, where the person has one that is not
    /// empty.
    pub dark_picture: Option<String>,
}

impl Appearance {
    /// What `stored`, the person's values of the settings, shows: a
    /// setting it lacks holds its initial value, and a background holding
    /// an empty value names the desktop's own, as upstream's
    /// `reload_current_bg` reads an empty `picture-uri` as no picture.
    #[must_use]
    pub fn of(stored: &BTreeMap<Key, String>) -> Self {
        let held = |key: Key| stored.get(&key).filter(|value| !value.is_empty());
        let background = match held(Key::Background) {
            None => Some(Background::Default),
            Some(uri) => Picture::of(uri).map(Background::Picture),
        };
        Self {
            style: Style::of(stored.get(&Key::Appearance).map(String::as_str)),
            background,
            dark_picture: held(Key::BackgroundDark).cloned(),
        }
    }

    /// The changes `choice` makes: none where it holds already, as
    /// upstream's `set_color_scheme` writes nothing then -- for a
    /// background, where both picture keys name it --; else a value, or a
    /// reset, for each of its [`Choice::keys`].
    #[must_use]
    pub fn choose(&self, choice: &Choice) -> Vec<Change> {
        match choice {
            Choice::Style(style) => {
                if self.style == *style {
                    return Vec::new();
                }
                vec![Change {
                    key: Key::Appearance,
                    value: Some(style.word().to_owned()),
                }]
            }
            Choice::Background(background) => {
                let value = match background {
                    Background::Default => None,
                    Background::Picture(picture) => Some(picture.uri().to_owned()),
                };
                if self.background.as_ref() == Some(background) && self.dark_picture == value {
                    return Vec::new();
                }
                vec![
                    Change {
                        key: Key::Background,
                        value: value.clone(),
                    },
                    Change {
                        key: Key::BackgroundDark,
                        value,
                    },
                ]
            }
        }
    }

    /// Whether either background names `picture`.
    fn names(&self, picture: &Picture) -> bool {
        self.background.as_ref() == Some(&Background::Picture(picture.clone()))
            || self.dark_picture.as_deref() == Some(picture.uri())
    }
}

/// A picture the program found in the person's backgrounds folder: one
/// the decode helper decodes, and when it was last modified.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Found {
    /// The picture.
    picture: Picture,
    /// When it was last modified, in seconds since the epoch.
    modified: u64,
}

impl Found {
    /// The file `picture` names, modified at `modified`, whose content
    /// begins with `first`: a picture of the chooser's where those bytes
    /// are of a format the helper decodes ([`Format::of_signature`]), so
    /// an empty file is none, as upstream takes none.
    #[must_use]
    pub fn of(picture: Picture, modified: u64, first: &[u8]) -> Option<Self> {
        Format::of_signature(first).map(|_| Self { picture, modified })
    }

    /// The picture.
    #[must_use]
    pub fn picture(&self) -> &Picture {
        &self.picture
    }

    /// When it was last modified, in seconds since the epoch.
    #[must_use]
    pub fn modified(&self) -> u64 {
        self.modified
    }
}

/// A tile of the chooser.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Tile {
    /// The background it stands for.
    pub background: Background,
    /// Whether it is the one `background` names. Choosing it may still
    /// write, where `background_dark` names another
    /// ([`Appearance::choose`]).
    pub chosen: bool,
    /// Whether it can be removed: a picture of the person's.
    pub removable: bool,
}

/// What the toast that offers to take removals back says: its message,
/// filled and chosen by `count`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Toast {
    /// Its title.
    pub title: Message,
    /// How many pictures it takes back.
    pub count: u64,
}

/// What the removals come to when the toast goes without its button
/// pressed: the files to delete, and the changes that take the desktop
/// back to its own background where a background names a picture
/// removed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Removed {
    /// The files to delete: the pictures removed that the folder still
    /// holds.
    pub files: Vec<Picture>,
    /// The changes to write.
    pub changes: Vec<Change>,
}

/// The chooser: the person's pictures, newest first, and those removed
/// while the toast that takes them back is shown.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Chooser {
    /// The pictures, newest first, each once.
    pictures: Vec<Found>,
    /// The pictures removed and not yet deleted, in the order they were
    /// removed, kept where the folder lost one meanwhile.
    pending: Vec<Picture>,
}

impl Chooser {
    /// The chooser of the pictures `found` in the folder, each taken as
    /// [`Chooser::gained`] takes it.
    #[must_use]
    pub fn new(found: impl IntoIterator<Item = Found>) -> Self {
        let mut chooser = Self::default();
        for picture in found {
            chooser.gained(picture);
        }
        chooser
    }

    /// Takes in a picture the folder gained, or one written to its end:
    /// in its place by when it was modified, the newest first. One the
    /// chooser holds already changes nothing, as upstream's
    /// `add_file_from_info` takes it once.
    pub fn gained(&mut self, found: Found) {
        if self.holds(&found.picture) {
            return;
        }
        // Newer first, and of one second the lesser URI first.
        let place = self.pictures.partition_point(|held| {
            held.modified > found.modified
                || (held.modified == found.modified && held.picture < found.picture)
        });
        self.pictures.insert(place, found);
    }

    /// Lets go of a picture the folder lost. A removal of it the person
    /// made stays, so that its end still takes the keys back.
    pub fn lost(&mut self, picture: &Picture) {
        self.pictures.retain(|held| held.picture != *picture);
    }

    /// The tiles, in order: the desktop's own background, then each
    /// picture not removed; the one `current` is marked.
    #[must_use]
    pub fn tiles(&self, current: Option<&Background>) -> Vec<Tile> {
        let own = Tile {
            background: Background::Default,
            chosen: current == Some(&Background::Default),
            removable: false,
        };
        let pictures = self
            .pictures
            .iter()
            .filter(|held| !self.pending.contains(&held.picture))
            .map(|held| {
                let background = Background::Picture(held.picture.clone());
                Tile {
                    chosen: current == Some(&background),
                    background,
                    removable: true,
                }
            });
        std::iter::once(own).chain(pictures).collect()
    }

    /// Removes `picture` from the tiles until the toast goes, and says
    /// what the toast says now; nothing where no tile shows it.
    pub fn remove(&mut self, picture: &Picture) -> Option<Toast> {
        if !self.holds(picture) || self.pending.contains(picture) {
            return None;
        }
        self.pending.push(picture.clone());
        let count = u64::try_from(self.pending.len()).unwrap_or(u64::MAX);
        Some(Toast {
            title: if count == 1 {
                messages::REMOVED
            } else {
                messages::REMOVED_COUNTED
            },
            count,
        })
    }

    /// Takes every removal back: the toast's button.
    pub fn undo(&mut self) {
        self.pending.clear();
    }

    /// Makes the removals final, the toast gone: the pictures leave the
    /// chooser, and what is to be deleted and written is said,
    /// `appearance` being what the page shows.
    #[must_use]
    pub fn confirm(&mut self, appearance: &Appearance) -> Removed {
        let pending = std::mem::take(&mut self.pending);
        let files: Vec<Picture> = pending
            .iter()
            .filter(|picture| self.holds(picture))
            .cloned()
            .collect();
        self.pictures
            .retain(|held| !pending.contains(&held.picture));
        let changes = if pending.iter().any(|picture| appearance.names(picture)) {
            appearance.choose(&Choice::Background(Background::Default))
        } else {
            Vec::new()
        };
        Removed { files, changes }
    }

    /// Whether the folder holds `picture`, as far as the chooser knows.
    fn holds(&self, picture: &Picture) -> bool {
        self.pictures.iter().any(|held| held.picture == *picture)
    }
}

/// Every message the page can show.
#[must_use]
pub fn all() -> Vec<Message> {
    vec![
        messages::STYLE,
        messages::DEFAULT,
        messages::DARK,
        messages::BACKGROUND,
        messages::ADD_PICTURE,
        messages::SELECT_PICTURE,
        messages::REMOVE,
        messages::REMOVED,
        messages::REMOVED_COUNTED,
        messages::UNDO,
    ]
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use atomos_preferences_model::Kind;
    use atomos_programs::settings::desktop;
    use proptest::prelude::*;

    use super::{
        Appearance, Background, Change, Choice, Chooser, Found, Key, Picture, Removed, Style, Tile,
        Toast, all, messages,
    };

    /// The first bytes of a PNG: its signature.
    const PNG: &[u8] = b"\x89PNG\r\n\x1a\n\0\0\0\x0dIHDR";
    /// The first bytes of a JPEG: its start of image and a first marker.
    const JPEG: &[u8] = b"\xff\xd8\xff\xe0\0\x10JFIF\0";

    /// The person's values of the keys, from `(key, value)` pairs.
    fn stored(values: &[(Key, &str)]) -> BTreeMap<Key, String> {
        values
            .iter()
            .map(|(key, value)| (*key, (*value).to_owned()))
            .collect()
    }

    /// `stored` after `changes` were written, as the desktop's
    /// preferences take a write: a value set, a reset taken away.
    fn applied(mut stored: BTreeMap<Key, String>, changes: &[Change]) -> BTreeMap<Key, String> {
        for change in changes {
            match &change.value {
                Some(value) => stored.insert(change.key, value.clone()),
                None => stored.remove(&change.key),
            };
        }
        stored
    }

    fn picture(uri: &str) -> Picture {
        Picture::of(uri).unwrap_or_else(|| panic!("{uri:?} is a file URI"))
    }

    fn background(uri: &str) -> Background {
        Background::Picture(picture(uri))
    }

    /// A PNG in the folder, modified at `modified`.
    fn file(uri: &str, modified: u64) -> Found {
        Found::of(picture(uri), modified, PNG).unwrap_or_else(|| panic!("a PNG is a picture"))
    }

    /// The URIs of the pictures the tiles hold, in order.
    fn tiled(chooser: &Chooser) -> Vec<String> {
        chooser
            .tiles(None)
            .into_iter()
            .filter_map(|tile| match tile.background {
                Background::Picture(picture) => Some(picture.uri().to_owned()),
                Background::Default => None,
            })
            .collect()
    }

    /// Verifies: R1.8, REQ-PREFERENCES-20. Technique: exhaustive. Oracle:
    /// specification -- the desktop's settings as `atomos-programs`
    /// declares them: each setting the page writes is one of them, by its
    /// word, and the style's words are `appearance`'s choices.
    #[test]
    fn every_key_is_a_declared_setting_of_the_desktop() {
        let named: Vec<&str> = Key::ALL
            .into_iter()
            .map(|key| key.definition().name)
            .collect();
        assert_eq!(named, ["appearance", "background", "background_dark"]);
        for key in Key::ALL {
            assert!(
                desktop::SETTINGS.contains(key.definition()),
                "{key:?} is the desktop's"
            );
        }
        let Kind::Choice { choices } = Key::Appearance.definition().kind else {
            panic!("appearance is a choice");
        };
        assert_eq!(choices, Style::ALL.map(Style::word));
        for key in [Key::Background, Key::BackgroundDark] {
            assert_eq!(key.definition().kind, Kind::Picture, "{key:?}");
        }
    }

    /// Verifies: R1.8, R8.3. Technique: partition of the choices. Oracle:
    /// specification -- upstream's `set_color_scheme` writes
    /// `color-scheme` alone, `set_background` the two picture keys (F):
    /// here `appearance`, and `background` and `background_dark`.
    #[test]
    fn each_choice_names_the_keys_it_writes() {
        for style in Style::ALL {
            assert_eq!(Choice::Style(style).keys(), [Key::Appearance]);
        }
        for chosen in [Background::Default, background("file:///p/1.png")] {
            assert_eq!(
                Choice::Background(chosen).keys(),
                [Key::Background, Key::BackgroundDark]
            );
        }
    }

    /// Verifies: R1.8. Technique: partition of the texts a picture key
    /// may hold -- empty, the scheme alone, another scheme, a `file:` URI
    /// in either case -- with the boundary of the scheme with one
    /// character after it. Oracle: specification -- RFC 8089's `file:`
    /// scheme, and upstream's `reload_current_bg`, which reads an empty
    /// value as no picture.
    #[test]
    fn a_picture_is_made_only_of_a_file_uri() {
        for refused in [
            "",
            "file",
            "file:",
            "http://host/a.png",
            "/home/a.png",
            "fil",
        ] {
            assert_eq!(Picture::of(refused), None, "{refused:?}");
        }
        for taken in ["file:///home/a.png", "FILE:///A.PNG", "file:a"] {
            assert_eq!(
                Picture::of(taken).map(|made| made.uri().to_owned()),
                Some(taken.to_owned())
            );
        }
    }

    /// Verifies: R1.8. Technique: partition. Oracle: specification --
    /// upstream's `reload_color_scheme` (cc-background-panel.c), and the
    /// desktop's `appearance`, whose value outside its choices its reading
    /// keeps unread: the initial value, `default`. The partitions: no
    /// value, each choice, a word of none.
    #[test]
    fn the_active_style_is_the_one_appearance_holds() {
        assert_eq!(Style::of(None), Style::Default);
        assert_eq!(Style::of(Some("default")), Style::Default);
        assert_eq!(Style::of(Some("dark")), Style::Dark);
        assert_eq!(Style::of(Some("prefer-dark")), Style::Default);
        assert_eq!(
            Style::ALL.map(Style::word),
            ["default", "dark"],
            "the choices of the desktop's appearance"
        );
        assert_eq!(Style::Default.label(), messages::DEFAULT);
        assert_eq!(Style::Dark.label(), messages::DARK);
    }

    /// Verifies: R8.3, R1.8. Technique: state-transition, from each
    /// stored style -- none, each choice, a word of none -- to each style
    /// chosen. Oracle: specification -- upstream's `set_color_scheme`,
    /// which writes the choice and nothing where the style is active
    /// already.
    #[test]
    fn choosing_a_style_writes_appearance_once_and_only_where_it_changes() {
        let unread = Appearance::of(&stored(&[(Key::Appearance, "light")]));
        assert_eq!(unread.style, Style::Default);
        assert_eq!(
            unread.choose(&Choice::Style(Style::Dark)),
            [Change {
                key: Key::Appearance,
                value: Some("dark".to_owned())
            }]
        );
        let default = Appearance::of(&BTreeMap::new());
        assert_eq!(default.choose(&Choice::Style(Style::Default)), []);
        assert_eq!(
            default.choose(&Choice::Style(Style::Dark))[0]
                .value
                .as_deref(),
            Some("dark")
        );
        let dark = Appearance::of(&stored(&[(Key::Appearance, "dark")]));
        assert_eq!(dark.choose(&Choice::Style(Style::Dark)), []);
        assert_eq!(
            dark.choose(&Choice::Style(Style::Default)),
            [Change {
                key: Key::Appearance,
                value: Some("default".to_owned())
            }]
        );
    }

    /// Verifies: R8.3, R1.8. Technique: state-transition over the
    /// background stored (none, the picture, the picture with another
    /// dark one, the dark key alone, empty values, a value of no file).
    /// Oracle: specification -- upstream's `set_background` for an item
    /// without a dark form, `reset_settings_if_defaults`, and
    /// `reload_current_bg`, which reads an empty `picture-uri` as no
    /// picture.
    #[test]
    fn choosing_a_background_writes_both_picture_keys_or_resets_them() {
        let chosen = Choice::Background(background("file:///home/a/b.png"));
        let both = |value: Option<&str>| {
            vec![
                Change {
                    key: Key::Background,
                    value: value.map(str::to_owned),
                },
                Change {
                    key: Key::BackgroundDark,
                    value: value.map(str::to_owned),
                },
            ]
        };
        let own = Appearance::of(&BTreeMap::new());
        assert_eq!(own.background, Some(Background::Default));
        assert_eq!(own.choose(&chosen), both(Some("file:///home/a/b.png")));
        assert_eq!(own.choose(&Choice::Background(Background::Default)), []);
        let set = Appearance::of(&stored(&[
            (Key::Background, "file:///home/a/b.png"),
            (Key::BackgroundDark, "file:///home/a/b.png"),
        ]));
        assert_eq!(set.choose(&chosen), []);
        assert_eq!(
            set.choose(&Choice::Background(Background::Default)),
            both(None)
        );
        // The dark key another's: both are written, so that the light and
        // the dark style show the one picture.
        let mixed = Appearance::of(&stored(&[
            (Key::Background, "file:///home/a/b.png"),
            (Key::BackgroundDark, "file:///home/a/c.png"),
        ]));
        assert_eq!(mixed.choose(&chosen), both(Some("file:///home/a/b.png")));
        // The dark key alone the person's: going back resets both.
        let half = Appearance::of(&stored(&[(Key::BackgroundDark, "file:///x.png")]));
        assert_eq!(
            half.choose(&Choice::Background(Background::Default)),
            both(None)
        );
        // Keys that hold empty values: the desktop's own.
        let empty = Appearance::of(&stored(&[(Key::Background, ""), (Key::BackgroundDark, "")]));
        assert_eq!(empty.background, Some(Background::Default));
        assert_eq!(empty.dark_picture, None);
        assert_eq!(empty.choose(&Choice::Background(Background::Default)), []);
        // A value that is no file: no background a tile stands for, and
        // the own background resets it.
        let foreign = Appearance::of(&stored(&[(Key::Background, "http://host/a.png")]));
        assert_eq!(foreign.background, None);
        assert_eq!(
            foreign.choose(&Choice::Background(Background::Default)),
            both(None)
        );
    }

    /// Verifies: R1.8. Technique: partition of a file's first bytes -- a
    /// PNG, a JPEG, a WebP and an SVG (pictures of `image/*` the helper
    /// does not decode), an empty file. Oracle: specification -- the
    /// decode helper's formats (decisions 0235 and 0247), told by their
    /// signatures as it tells them.
    #[test]
    fn only_a_picture_the_helper_decodes_is_found() {
        let found = |first: &[u8]| Found::of(picture("file:///b/x"), 7, first);
        assert_eq!(found(PNG).map(|made| made.modified()), Some(7));
        assert_eq!(
            found(JPEG).map(|made| made.picture().uri().to_owned()),
            Some("file:///b/x".to_owned())
        );
        assert_eq!(found(b"RIFF\0\0\0\0WEBPVP8 "), None);
        assert_eq!(found(b"<svg xmlns=\"http://www.w3.org/2000/svg\">"), None);
        assert_eq!(found(b""), None);
    }

    /// Verifies: R1.8. Technique: boundary -- a second of one
    /// modification, a picture found twice. Oracle: specification --
    /// upstream's `sort_func` and `add_file_from_info`
    /// (bg-recent-source.c), and F's order within one second.
    #[test]
    fn the_person_s_pictures_are_listed_newest_first_and_each_once() {
        let chooser = Chooser::new([
            file("file:///b/old.png", 10),
            file("file:///b/new.png", 30),
            file("file:///b/z.png", 20),
            file("file:///b/a.png", 20),
            file("file:///b/new.png", 5),
        ]);
        assert_eq!(
            tiled(&chooser),
            [
                "file:///b/new.png",
                "file:///b/a.png",
                "file:///b/z.png",
                "file:///b/old.png"
            ]
        );
    }

    /// Verifies: R1.8. Technique: partition of the background named (the
    /// own, a listed picture, a picture not listed, a value of no file).
    /// Oracle: specification -- upstream's chooser, which puts the remove
    /// button on the recent source's items alone, and F's first tile.
    #[test]
    fn the_tiles_lead_with_the_desktop_s_own_background_and_mark_the_chosen_one() {
        let chooser = Chooser::new([file("file:///p/1.png", 1), file("file:///p/2.png", 2)]);
        assert_eq!(
            chooser.tiles(Some(&background("file:///p/1.png"))),
            [
                Tile {
                    background: Background::Default,
                    chosen: false,
                    removable: false
                },
                Tile {
                    background: background("file:///p/2.png"),
                    chosen: false,
                    removable: true
                },
                Tile {
                    background: background("file:///p/1.png"),
                    chosen: true,
                    removable: true
                },
            ]
        );
        let own = chooser.tiles(Some(&Background::Default));
        assert_eq!(
            own.iter().map(|tile| tile.chosen).collect::<Vec<_>>(),
            [true, false, false]
        );
        // A picture set elsewhere, not in the folder, or a value of no
        // file: no tile is marked.
        let elsewhere = chooser.tiles(Some(&background("file:///elsewhere.png")));
        assert!(elsewhere.iter().all(|tile| !tile.chosen));
        assert!(chooser.tiles(None).iter().all(|tile| !tile.chosen));
        assert_eq!(
            Chooser::default().tiles(Some(&Background::Default)),
            [Tile {
                background: Background::Default,
                chosen: true,
                removable: false
            }]
        );
    }

    /// Verifies: R1.8. Technique: state-transition -- shown, removed,
    /// taken back, deleted -- with the events refused: a picture removed
    /// twice, one no tile shows, a confirmation with nothing removed.
    /// Oracle: specification -- upstream's
    /// `on_delete_background_clicked_cb`, `on_removed_backgrounds_undo`
    /// and `on_removed_backgrounds_dismissed` (cc-background-chooser.c),
    /// whose toast says "Background removed" first and the counted
    /// message after.
    #[test]
    fn a_removal_hides_a_picture_until_its_toast_goes_and_can_be_taken_back() {
        let found = [
            file("file:///p/1.png", 1),
            file("file:///p/2.png", 2),
            file("file:///p/3.png", 3),
        ];
        let mut chooser = Chooser::new(found.clone());
        assert_eq!(
            chooser.remove(&picture("file:///p/2.png")),
            Some(Toast {
                title: messages::REMOVED,
                count: 1
            })
        );
        assert_eq!(
            chooser.remove(&picture("file:///p/2.png")),
            None,
            "removed already"
        );
        assert_eq!(
            chooser.remove(&picture("file:///p/9.png")),
            None,
            "not shown"
        );
        assert_eq!(
            chooser.remove(&picture("file:///p/3.png")),
            Some(Toast {
                title: messages::REMOVED_COUNTED,
                count: 2
            })
        );
        assert_eq!(tiled(&chooser), ["file:///p/1.png"]);
        chooser.undo();
        assert_eq!(chooser, Chooser::new(found));
        assert_eq!(
            chooser
                .remove(&picture("file:///p/1.png"))
                .map(|toast| toast.count),
            Some(1)
        );
        let appearance = Appearance::of(&stored(&[(Key::Background, "file:///p/3.png")]));
        assert_eq!(
            chooser.confirm(&appearance),
            Removed {
                files: vec![picture("file:///p/1.png")],
                changes: Vec::new()
            }
        );
        assert_eq!(tiled(&chooser), ["file:///p/3.png", "file:///p/2.png"]);
        assert_eq!(
            chooser.confirm(&Appearance::of(&BTreeMap::new())),
            Removed {
                files: Vec::new(),
                changes: Vec::new()
            }
        );
    }

    /// Verifies: R1.8. Technique: partition of the key that names the
    /// picture removed -- both, `background_dark` alone -- and of the
    /// file's fate while the toast is shown: still there, lost. Oracle:
    /// specification -- F: no key names a file that is gone, and the
    /// style is no part of it.
    #[test]
    fn removing_a_picture_a_key_names_takes_the_desktop_back_to_its_own_background() {
        let cases = [
            stored(&[
                (Key::Background, "file:///p/1.png"),
                (Key::BackgroundDark, "file:///p/1.png"),
                (Key::Appearance, "dark"),
            ]),
            stored(&[
                (Key::Background, "file:///p/2.png"),
                (Key::BackgroundDark, "file:///p/1.png"),
                (Key::Appearance, "dark"),
            ]),
        ];
        for person in cases {
            for lost_meanwhile in [false, true] {
                let removed_picture = picture("file:///p/1.png");
                let mut chooser = Chooser::new([file("file:///p/1.png", 1)]);
                chooser.remove(&removed_picture);
                if lost_meanwhile {
                    chooser.lost(&removed_picture);
                }
                let removed = chooser.confirm(&Appearance::of(&person));
                let deleted = if lost_meanwhile {
                    Vec::new()
                } else {
                    vec![removed_picture.clone()]
                };
                assert_eq!(removed.files, deleted, "lost meanwhile: {lost_meanwhile}");
                let after = applied(person.clone(), &removed.changes);
                assert_eq!(after.get(&Key::Background), None);
                assert_eq!(after.get(&Key::BackgroundDark), None);
                assert_eq!(
                    after.get(&Key::Appearance).map(String::as_str),
                    Some("dark"),
                    "the style untouched"
                );
                assert_eq!(chooser, Chooser::default());
            }
        }
    }

    /// Verifies: R1.8. Technique: state-transition -- a picture the
    /// folder loses, shown or removed and taken back, and one it gains
    /// again. Oracle: specification -- upstream's monitor
    /// (`on_file_changed_cb`).
    #[test]
    fn a_picture_the_folder_loses_leaves_the_chooser() {
        let mut chooser = Chooser::new([file("file:///p/1.png", 1), file("file:///p/2.png", 2)]);
        chooser.remove(&picture("file:///p/2.png"));
        chooser.lost(&picture("file:///p/2.png"));
        chooser.lost(&picture("file:///p/1.png"));
        chooser.undo();
        assert_eq!(chooser, Chooser::default());
        chooser.gained(file("file:///p/2.png", 2));
        assert_eq!(tiled(&chooser), ["file:///p/2.png"]);
    }

    /// Verifies: R9.5. Technique: exhaustive. Oracle: specification --
    /// upstream's messages, each once, and the form `ngettext` chooses in
    /// English.
    #[test]
    fn the_page_lists_each_of_its_messages_once() {
        let listed = all();
        for (index, message) in listed.iter().enumerate() {
            assert!(!listed[index + 1..].contains(message), "{message:?} twice");
        }
        assert_eq!(listed.len(), 10);
        assert_eq!(
            messages::REMOVED_COUNTED.english(Some(2)),
            "%d backgrounds removed"
        );
        assert_eq!(
            messages::REMOVED_COUNTED.english(Some(1)),
            "%d background removed"
        );
    }

    /// A stored value of a key: none, an empty one, a nick, a `file:` URI,
    /// a value of another scheme, any text -- every partition the reading
    /// tells apart.
    fn value() -> impl Strategy<Value = Option<String>> {
        prop_oneof![
            Just(None),
            Just(Some(String::new())),
            Just(Some("default".to_owned())),
            Just(Some("dark".to_owned())),
            Just(Some("prefer-dark".to_owned())),
            Just(Some("file:///p/1.png".to_owned())),
            Just(Some("http://host/p.png".to_owned())),
            "[a-zA-Z:/.]{0,12}".prop_map(Some),
        ]
    }

    /// A choice: every style, the own background, and a picture of any
    /// `file:` URI, the shortest among them.
    fn choice() -> impl Strategy<Value = Choice> {
        prop_oneof![
            Just(Choice::Style(Style::Default)),
            Just(Choice::Style(Style::Dark)),
            Just(Choice::Background(Background::Default)),
            Just(Choice::Background(background("file:///p/1.png"))),
            "(file|FILE):[a-z/.]{1,12}".prop_map(|uri| Choice::Background(background(&uri))),
        ]
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]

        /// Verifies: R8.3, R1.8. Technique: property, over the stored
        /// values and the choices. Oracle: invariant -- the changes name
        /// each of the choice's keys once (the style's one, the
        /// background's two: F) or none at all, leave every other key as
        /// it was, read back as the choice, and a second choice of it
        /// writes nothing.
        #[test]
        fn every_choice_writes_its_own_keys_and_reads_back_as_chosen(
            values in proptest::collection::vec(value(), 3),
            choice in choice(),
        ) {
            let person: BTreeMap<Key, String> = Key::ALL
                .into_iter()
                .zip(values)
                .filter_map(|(key, value)| value.map(|value| (key, value)))
                .collect();
            let changes = Appearance::of(&person).choose(&choice);
            let keys: Vec<Key> = changes.iter().map(|change| change.key).collect();
            prop_assert!(keys.is_empty() || keys == choice.keys());
            let after = applied(person.clone(), &changes);
            for key in Key::ALL.into_iter().filter(|key| !choice.keys().contains(key)) {
                prop_assert_eq!(after.get(&key), person.get(&key));
            }
            let read = Appearance::of(&after);
            match &choice {
                Choice::Style(style) => prop_assert_eq!(read.style, *style),
                Choice::Background(chosen) => {
                    prop_assert_eq!(read.background.as_ref(), Some(chosen));
                    let light = match chosen {
                        Background::Picture(picture) => Some(picture.uri()),
                        Background::Default => None,
                    };
                    prop_assert_eq!(read.dark_picture.as_deref(), light);
                }
            }
            prop_assert!(read.choose(&choice).is_empty());
        }

        /// Verifies: R1.8. Technique: metamorphic -- a permutation of the
        /// pictures found gives the same chooser. Oracle: relation.
        #[test]
        fn the_order_found_in_does_not_change_the_chooser(
            times in proptest::collection::vec(0_u64..4, 0..8),
            turn in 0_usize..8,
        ) {
            let found: Vec<Found> = times
                .iter()
                .enumerate()
                .map(|(index, time)| file(&format!("file:///p/{index}.png"), *time))
                .collect();
            let mut permuted = found.clone();
            let length = permuted.len().max(1);
            permuted.rotate_left(turn % length);
            permuted.reverse();
            prop_assert_eq!(Chooser::new(found), Chooser::new(permuted));
        }
    }
}
