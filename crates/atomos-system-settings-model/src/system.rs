// SPDX-License-Identifier: GPL-3.0-or-later

//! Follows `gnome-control-center`: `panels/system/cc-system-panel.c`,
//! `panels/system/cc-system-panel.blp`, `panels/system/about/cc-about-page.c`,
//! `panels/system/about/cc-about-page.blp`; ported to Rust, shown and never changed, About
//! the system's version alone.
//!
//! The System page and its About subpage: GNOME Settings'
//! `panels/system/cc-system-panel.blp` and `about/cc-about-page.blp`.
//!
//! System's rows lead to its subpages, as upstream's do: Date & Time,
//! Users and About, each row's line its subpage's description, one message
//! for both. What System shows is shown, never changed (decision 0340):
//! upstream's Region & Language and Remote Desktop are left out, as the
//! project decides them; Secure Shell, read only, waits for its own block;
//! upstream's Software Updates row opens another app, which atomos's
//! updates do not need.
//!
//! About shows the system's version alone, as decided for the first slice:
//! the operating system's name and its image's version, as the machine's
//! `os-release` states them -- not the Settings' own build, which an
//! update of the desktop's apps alone would change. Upstream's hardware details,
//! its device name and its "Support GNOME" row are not ported.

use atomos_gettext::Message;

use crate::panel::Panel;
use crate::text::Text;
use crate::view::{Group, Kind, Row, View};

/// The window's action a row that leads to a panel activates, with the
/// panel's word.
pub(crate) const SHOW_PANEL: &str = "win.show-panel";

/// The pages' messages, upstream's.
pub(crate) mod messages {
    use atomos_gettext::Message;

    /// Date & Time's row.
    pub(crate) const DATE_TIME: Message = Message::new("_Date &amp; Time");
    /// Users' row.
    pub(crate) const USERS: Message = Message::new("_Users");
    /// About's row.
    pub(crate) const ABOUT: Message = Message::new("_About");
    /// About's group.
    pub(crate) const SOFTWARE: Message = Message::new("Software Information");
    /// The system's name.
    pub(crate) const OS_NAME: Message = Message::new("Operating System Name");
    /// The system's build.
    pub(crate) const OS_BUILD: Message = Message::new("Operating System Build");
}

/// The operating system's name where its `os-release` names none: the name
/// the system goes by (decision 0429).
pub const OS: &str = atomos_namespace::system::NAME;

/// What the machine says of itself in `/etc/os-release` (the
/// freedesktop.org specification), the part About shows -- as upstream's
/// About reads it.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Release {
    /// `PRETTY_NAME`: the name a person sees.
    pub name: Option<String>,
    /// `IMAGE_VERSION`: the version of the image the machine runs, which
    /// atomos's updates write and claim (`updates:slot`).
    pub version: Option<String>,
}

/// What System shows: a row leading to each subpage, its line the
/// subpage's description.
#[must_use]
pub fn view() -> View {
    let row = |panel: Panel, title: Message| {
        Row::new(
            panel.word(),
            Text::of(title),
            Kind::Link {
                action: SHOW_PANEL,
                target: panel.word().to_owned(),
            },
        )
        .under(Text::of(panel.description()))
        .with_icon(panel.icon())
    };
    View {
        groups: vec![Group {
            key: "subpages",
            title: None,
            description: None,
            header: Vec::new(),
            rows: vec![
                row(Panel::DateTime, messages::DATE_TIME),
                row(Panel::Users, messages::USERS),
                row(Panel::About, messages::ABOUT),
            ],
        }],
        status: None,
    }
}

/// What About shows of the machine that says `release` of itself: its
/// name, or [`OS`] where it names none, and its image's version, where it
/// states one -- upstream's About leaves the row out alike.
#[must_use]
pub fn about(release: &Release) -> View {
    let mut rows = vec![Row::new(
        "name",
        Text::of(messages::OS_NAME),
        Kind::Value(Some(Text::verbatim(release.name.as_deref().unwrap_or(OS)))),
    )];
    if let Some(version) = &release.version {
        rows.push(Row::new(
            "build",
            Text::of(messages::OS_BUILD),
            Kind::Value(Some(Text::verbatim(version))),
        ));
    }
    View {
        groups: vec![Group {
            key: "software",
            title: Some(Text::of(messages::SOFTWARE)),
            description: None,
            header: Vec::new(),
            rows,
        }],
        status: None,
    }
}

/// Every message the pages can show.
#[must_use]
pub(crate) fn all() -> Vec<Message> {
    vec![
        messages::DATE_TIME,
        messages::USERS,
        messages::ABOUT,
        messages::SOFTWARE,
        messages::OS_NAME,
        messages::OS_BUILD,
    ]
}

#[cfg(test)]
mod tests {
    use super::{OS, Release, SHOW_PANEL, about, all, messages, view};
    use crate::panel::Panel;
    use crate::text::Text;
    use crate::view::Kind;

    #[test]
    fn system_leads_to_its_three_subpages() {
        let shown = view();
        let targets: Vec<Kind> = shown.groups[0]
            .rows
            .iter()
            .map(|row| row.kind.clone())
            .collect();
        assert_eq!(
            targets,
            ["datetime", "users", "about"].map(|word| Kind::Link {
                action: SHOW_PANEL,
                target: word.to_owned()
            })
        );
        assert_eq!(shown.groups[0].rows[2].title, Text::of(messages::ABOUT));
        // Each row's line is its subpage's description, said once.
        let lines: Vec<Option<Text>> = shown.groups[0]
            .rows
            .iter()
            .map(|row| row.subtitle.clone())
            .collect();
        assert_eq!(
            lines,
            [Panel::DateTime, Panel::Users, Panel::About]
                .map(|panel| Some(Text::of(panel.description())))
        );
        assert_eq!(
            shown.groups[0].rows[0].icon,
            Some("org.gnome.Settings-time-symbolic")
        );
    }

    #[test]
    fn about_shows_the_machine_s_name_and_its_image_s_version() {
        let shown = about(&Release {
            name: Some(String::from("atomos laptop")),
            version: Some(String::from("20261221t1200z")),
        });
        assert_eq!(
            shown.row("software", "name").map(|row| row.kind.clone()),
            Some(Kind::Value(Some(Text::verbatim("atomos laptop"))))
        );
        assert_eq!(
            shown.row("software", "build").map(|row| row.kind.clone()),
            Some(Kind::Value(Some(Text::verbatim("20261221t1200z"))))
        );
        assert_eq!(all().len(), 6);
    }

    #[test]
    fn a_machine_that_states_nothing_is_atomos_without_a_build() {
        let shown = about(&Release::default());
        assert_eq!(
            shown.row("software", "name").map(|row| row.kind.clone()),
            Some(Kind::Value(Some(Text::verbatim(OS))))
        );
        assert_eq!(shown.row("software", "build"), None);
    }
}
