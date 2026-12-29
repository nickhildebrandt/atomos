// SPDX-License-Identifier: GPL-3.0-or-later

//! atomos's own.
//!
//! What a page shows, without a screen: its groups of rows, each row's
//! title, subtitle and kind (decision 0217).
//!
//! GNOME Settings writes each panel as widgets of its own. Most of what
//! the atomos Desktop's Settings shows is state another service owns --
//! a power profile, a network, a time zone -- which the page shows and,
//! where the service allows, changes through it. So a page here is a
//! function from the service's state to a [`View`], tested without a
//! display, and the program draws every view with one page widget: a group
//! is GNOME's `AdwPreferencesGroup` of boxed-list rows, and a row's
//! [`Kind`] is the row GNOME Settings uses for it. A row's `key` keeps it
//! the same row across views, so that the program updates it in place, its
//! focus kept, when only its values change.

use atomos_gettext::Message;

use crate::text::Text;

/// A page: its groups, in order, or the status it shows in their place.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct View {
    /// The groups.
    pub groups: Vec<Group>,
    /// A status shown in the groups' place: `AdwStatusPage`'s icon, title
    /// and description.
    pub status: Option<Status>,
}

/// A page's status, shown where it has nothing else to show.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Status {
    /// Its icon: a name of the icon theme's.
    pub icon: &'static str,
    /// Its title.
    pub title: Text,
    /// The sentence under it.
    pub description: Text,
}

/// A group of rows, with its title and description where it has them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Group {
    /// What names the group among the page's.
    pub key: &'static str,
    /// Its title.
    pub title: Option<Text>,
    /// The sentence under its title.
    pub description: Option<Text>,
    /// What stands at the end of its title, libadwaita's `header-suffix`,
    /// in order.
    pub header: Vec<Header>,
    /// Its rows, in order.
    pub rows: Vec<Row>,
}

/// What stands at the end of a group's title.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Header {
    /// A meter, upstream's `CcLevelBar`: a level the page is fed live, apart
    /// from its views, under the name `key`.
    Meter(&'static str),
    /// A button: activating it activates `action` with `target`.
    Button {
        /// Its label, with its access key.
        label: Message,
        /// The action.
        action: &'static str,
        /// What it is activated with.
        target: String,
    },
}

/// A row of a group.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Row {
    /// What names the row among the group's.
    pub key: String,
    /// Its title, with a mnemonic where upstream's has one.
    pub title: Text,
    /// The line under its title.
    pub subtitle: Option<Text>,
    /// The icon before its title: a name of the icon theme's.
    pub icon: Option<&'static str>,
    /// What it is.
    pub kind: Kind,
}

/// What a row is.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Kind {
    /// A value, read only, shown at the row's end where there is one.
    Value(Option<Text>),
    /// One of several choices, a radio button: chosen where `action`'s
    /// state is `target`, which activating the row asks for.
    Choice {
        /// The window's stateful action.
        action: &'static str,
        /// The state the row stands for.
        target: String,
    },
    /// A toggle group at the row's end, libadwaita's `AdwToggleGroup`: one
    /// of `toggles` active, the one `active` names, choosing another
    /// activating `action` with its name.
    Toggles {
        /// The window's stateful action.
        action: &'static str,
        /// The toggles, in order.
        toggles: Vec<Toggle>,
        /// The name of the toggle active.
        active: String,
    },
    /// A switch at the row's end, libadwaita's `AdwSwitchRow`: on or
    /// off as `on` says, switching it activating `action` with
    /// `(target, on)`.
    Switch {
        /// The action.
        action: &'static str,
        /// What it switches: an adapter's object.
        target: String,
        /// Whether it is on.
        on: bool,
    },
    /// A row that leads on: activating it activates `action` with
    /// `target`.
    Link {
        /// The window's action.
        action: &'static str,
        /// What it is activated with.
        target: String,
    },
    /// A notice, with its information icon: GNOME Settings'
    /// `CcPowerProfileInfoRow`.
    Notice,
    /// A level, in percent: a battery's, as `CcBatteryRow` shows it, its
    /// percentage beside it written by the program through the one writer
    /// of a share, as the top bar writes the same battery (§5d rule 55).
    Level {
        /// The level, from 0 to 100.
        level: u8,
    },
    /// A person's picture, `AdwAvatar` as upstream's user page shows it:
    /// the picture's file, where there is one; the initials of the row's
    /// title where not.
    Picture(Option<String>),
    /// One of several entries, a drop-down at the row's end,
    /// libadwaita's `AdwComboRow`, as upstream's `CcDeviceComboRow`: the
    /// entry `active` names chosen, choosing another activating `action`
    /// with its name.
    Choices {
        /// The action.
        action: &'static str,
        /// The entries, in order.
        entries: Vec<Entry>,
        /// The name of the entry chosen.
        active: String,
    },
    /// A slider without a button, upstream's balance, fade and subwoofer
    /// sliders: a scale from `lower` to a thousand, in thousandths, a mark
    /// at nought where it leans both ways. Moving it activates `action`
    /// with `(target, value)`, the value in ones (`-1` to `1`).
    Slider {
        /// The action.
        action: &'static str,
        /// What it is of: a device's name.
        target: String,
        /// Where it stands, in thousandths.
        value: i32,
        /// Its lowest value, in thousandths: `-1000` for a balance or a
        /// fade, nought for a level.
        lower: i32,
    },
    /// A volume, upstream's `CcVolumeSlider`: a button that mutes, and a
    /// scale from 0 to 100 percent. Moving the scale activates `action`
    /// with `(target, percent)`; the button activates `mute` with
    /// `(target, muted)`.
    Volume {
        /// The action the scale activates.
        action: &'static str,
        /// The action the button activates.
        mute: &'static str,
        /// What the volume is of: a device's name.
        target: String,
        /// The volume, from 0 to 100 percent.
        level: u8,
        /// Whether it is muted.
        muted: bool,
    },
}

/// An entry of a [`Kind::Choices`] row.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    /// Its name: what choosing it activates the action with.
    pub name: String,
    /// What it is shown as: a device's own description, never translated.
    pub label: String,
}

/// A toggle of a [`Kind::Toggles`] row.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Toggle {
    /// Its name: the state it stands for.
    pub name: String,
    /// Its label, with its access key: always one of the program's
    /// messages.
    pub label: Message,
}

impl View {
    /// The row `key` of the group `group`, where there is one.
    #[must_use]
    pub fn row(&self, group: &str, key: &str) -> Option<&Row> {
        self.groups
            .iter()
            .find(|candidate| candidate.key == group)
            .and_then(|found| found.rows.iter().find(|row| row.key == key))
    }

    /// Whether `other` has the same groups and rows, by their keys,
    /// headers and kinds' shape -- all but a value, a level, a picture, the
    /// toggle or entry chosen, a slider's value and a volume's level and
    /// muting, which change in place -- so that it is drawn by changing
    /// those.
    #[must_use]
    pub fn same_shape(&self, other: &Self) -> bool {
        self.status == other.status
            && self.groups.len() == other.groups.len()
            && self.groups.iter().zip(&other.groups).all(|(mine, theirs)| {
                mine.key == theirs.key
                    && mine.header == theirs.header
                    && mine.rows.len() == theirs.rows.len()
                    && mine.rows.iter().zip(&theirs.rows).all(|(row, other)| {
                        row.key == other.key
                            && match (&row.kind, &other.kind) {
                                (
                                    Kind::Switch { action, target, .. },
                                    Kind::Switch {
                                        action: others_action,
                                        target: others_target,
                                        ..
                                    },
                                ) => action == others_action && target == others_target,
                                (Kind::Value(_), Kind::Value(_))
                                | (Kind::Notice, Kind::Notice)
                                | (Kind::Picture(_), Kind::Picture(_))
                                | (Kind::Level { .. }, Kind::Level { .. }) => true,
                                (
                                    Kind::Choices {
                                        action, entries, ..
                                    },
                                    Kind::Choices {
                                        action: others_action,
                                        entries: others,
                                        ..
                                    },
                                ) => action == others_action && entries == others,
                                (
                                    Kind::Volume {
                                        action,
                                        mute,
                                        target,
                                        ..
                                    },
                                    Kind::Volume {
                                        action: others_action,
                                        mute: others_mute,
                                        target: others_target,
                                        ..
                                    },
                                ) => {
                                    action == others_action
                                        && mute == others_mute
                                        && target == others_target
                                }
                                (
                                    Kind::Slider {
                                        action,
                                        target,
                                        lower,
                                        ..
                                    },
                                    Kind::Slider {
                                        action: others_action,
                                        target: others_target,
                                        lower: others_lower,
                                        ..
                                    },
                                ) => {
                                    action == others_action
                                        && target == others_target
                                        && lower == others_lower
                                }
                                (
                                    Kind::Toggles {
                                        action, toggles, ..
                                    },
                                    Kind::Toggles {
                                        action: others_action,
                                        toggles: others,
                                        ..
                                    },
                                ) => action == others_action && toggles == others,
                                (kind, other) => kind == other,
                            }
                    })
            })
    }
}

impl Row {
    /// A row of `kind` titled `title`, without a subtitle or an icon.
    #[must_use]
    pub fn new(key: &str, title: Text, kind: Kind) -> Self {
        Self {
            key: key.to_owned(),
            title,
            subtitle: None,
            icon: None,
            kind,
        }
    }

    /// The row, with `subtitle` under its title.
    #[must_use]
    pub(crate) fn under(mut self, subtitle: Text) -> Self {
        self.subtitle = Some(subtitle);
        self
    }

    /// The row, with `icon` before its title.
    #[must_use]
    pub fn with_icon(mut self, icon: &'static str) -> Self {
        self.icon = Some(icon);
        self
    }
}

#[cfg(test)]
mod tests {
    use atomos_gettext::Message;

    use super::{Entry, Group, Header, Kind, Row, Status, Toggle, View};
    use crate::text::Text;

    fn view(keys: &[&str], kind: &Kind) -> View {
        View {
            groups: vec![Group {
                key: "group",
                title: None,
                description: None,
                header: Vec::new(),
                rows: keys
                    .iter()
                    .map(|key| Row::new(key, Text::verbatim(key), kind.clone()))
                    .collect(),
            }],
            status: None,
        }
    }

    #[test]
    fn a_row_is_found_by_its_group_and_key() {
        let shown = view(&["a", "b"], &Kind::Notice);
        assert_eq!(
            shown.row("group", "b").map(|row| row.title.to_string()),
            Some(String::from("b"))
        );
        assert_eq!(shown.row("group", "c"), None);
        assert_eq!(shown.row("other", "a"), None);
    }

    #[test]
    fn values_alone_changed_keep_the_shape() {
        let before = view(&["a", "b"], &Kind::Value(None));
        let mut after = before.clone();
        after.groups[0].rows[0].kind = Kind::Value(Some(Text::verbatim("x")));
        after.groups[0].rows[1] = after.groups[0].rows[1]
            .clone()
            .under(Text::of(Message::new("Charging")))
            .with_icon("battery-symbolic");
        assert!(before.same_shape(&after));
    }

    #[test]
    fn rows_keys_or_kinds_changed_change_the_shape() {
        let before = view(&["a", "b"], &Kind::Value(None));
        assert!(!before.same_shape(&view(&["a"], &Kind::Value(None))));
        assert!(!before.same_shape(&view(&["a", "c"], &Kind::Value(None))));
        assert!(!before.same_shape(&view(&["a", "b"], &Kind::Notice)));
        assert!(!before.same_shape(&View::default()));
        let status = View {
            status: Some(Status {
                icon: "x-symbolic",
                title: Text::verbatim("x"),
                description: Text::verbatim("y"),
            }),
            ..View::default()
        };
        assert!(!status.same_shape(&View::default()));
        assert!(status.same_shape(&status.clone()));
        let mut renamed = before.clone();
        renamed.groups[0].key = "other";
        assert!(!before.same_shape(&renamed));
    }

    #[test]
    fn toggles_keep_the_shape_only_with_the_same_toggles() {
        let toggles = |names: &[&str], active: &str| Kind::Toggles {
            action: "win.x",
            toggles: names
                .iter()
                .map(|name| Toggle {
                    name: (*name).to_owned(),
                    label: Message::new("_Toggle"),
                })
                .collect(),
            active: active.to_owned(),
        };
        let before = view(&["a"], &toggles(&["p", "q"], "p"));
        assert!(before.same_shape(&view(&["a"], &toggles(&["p", "q"], "q"))));
        assert!(!before.same_shape(&view(&["a"], &toggles(&["p"], "p"))));
        assert!(!before.same_shape(&view(&["a"], &Kind::Notice)));
    }

    #[test]
    fn choices_and_links_keep_the_shape_only_with_the_same_targets() {
        let choice = |target: &str| Kind::Choice {
            action: "win.x",
            target: target.to_owned(),
        };
        let link = |target: &str| Kind::Link {
            action: "win.y",
            target: target.to_owned(),
        };
        assert!(view(&["a"], &choice("p")).same_shape(&view(&["a"], &choice("p"))));
        assert!(!view(&["a"], &choice("p")).same_shape(&view(&["a"], &choice("q"))));
        assert!(view(&["a"], &link("p")).same_shape(&view(&["a"], &link("p"))));
        assert!(!view(&["a"], &link("p")).same_shape(&view(&["a"], &link("q"))));
        assert!(!view(&["a"], &choice("p")).same_shape(&view(&["a"], &link("p"))));
    }

    #[test]
    fn pictures_choices_and_volumes_change_in_place() {
        let picture = |file: Option<&str>| Kind::Picture(file.map(str::to_owned));
        assert!(view(&["a"], &picture(None)).same_shape(&view(&["a"], &picture(Some("/p")))));
        let choices = |names: &[&str], active: &str| Kind::Choices {
            action: "sound.output",
            entries: names
                .iter()
                .map(|name| Entry {
                    name: (*name).to_owned(),
                    label: (*name).to_owned(),
                })
                .collect(),
            active: active.to_owned(),
        };
        let before = view(&["a"], &choices(&["p", "q"], "p"));
        assert!(before.same_shape(&view(&["a"], &choices(&["p", "q"], "q"))));
        assert!(!before.same_shape(&view(&["a"], &choices(&["p"], "p"))));
        let volume = |target: &str, level: u8, muted: bool| Kind::Volume {
            action: "sound.output-volume",
            mute: "sound.output-mute",
            target: target.to_owned(),
            level,
            muted,
        };
        let before = view(&["a"], &volume("p", 40, false));
        assert!(before.same_shape(&view(&["a"], &volume("p", 70, true))));
        assert!(!before.same_shape(&view(&["a"], &volume("q", 40, false))));
        assert!(!before.same_shape(&view(&["a"], &picture(None))));
    }

    #[test]
    fn a_slider_changes_in_place_and_a_header_is_part_of_the_shape() {
        let slider = |target: &str, value: i32, lower: i32| Kind::Slider {
            action: "sound.balance",
            target: target.to_owned(),
            value,
            lower,
        };
        let before = view(&["a"], &slider("p", 0, -1000));
        assert!(before.same_shape(&view(&["a"], &slider("p", 500, -1000))));
        assert!(!before.same_shape(&view(&["a"], &slider("q", 0, -1000))));
        assert!(!before.same_shape(&view(&["a"], &slider("p", 0, 0))));
        let mut metered = before.clone();
        metered.groups[0].header = vec![Header::Meter("output")];
        assert!(!before.same_shape(&metered));
        let mut tested = metered.clone();
        tested.groups[0].header.push(Header::Button {
            label: Message::new("_Test"),
            action: "sound.test",
            target: String::from("p"),
        });
        assert!(!metered.same_shape(&tested));
        assert!(tested.same_shape(&tested.clone()));
    }

    #[test]
    fn a_switch_changes_in_place_and_keeps_its_shape_only_for_the_same_target() {
        let switch = |target: &str, on: bool| Kind::Switch {
            action: "bluetooth.powered",
            target: target.to_owned(),
            on,
        };
        let before = view(&["a"], &switch("p", false));
        assert!(before.same_shape(&view(&["a"], &switch("p", true))));
        assert!(!before.same_shape(&view(&["a"], &switch("q", false))));
        assert!(!before.same_shape(&view(&["a"], &Kind::Notice)));
    }
}
