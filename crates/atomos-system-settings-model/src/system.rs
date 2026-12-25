// SPDX-License-Identifier: GPL-3.0-or-later

//! The System page and its About subpage: GNOME Settings'
//! `panels/system/cc-system-panel.blp` and `about/cc-about-page.blp`.
//!
//! System's rows lead to its subpages, as upstream's do: Date & Time,
//! Users and About. Region & Language, Remote Desktop and Secure Shell are
//! not in the first slice (roadmap M22.18); upstream's Software Updates row
//! opens another app, which atomos's updates do not need.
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
    /// Its line.
    pub(crate) const DATE_TIME_LINE: Message = Message::new("Time zone and clock settings");
    /// Users' row.
    pub(crate) const USERS: Message = Message::new("_Users");
    /// Its line.
    pub(crate) const USERS_LINE: Message = Message::new("Add and remove accounts, change password");
    /// About's row.
    pub(crate) const ABOUT: Message = Message::new("_About");
    /// Its line.
    pub(crate) const ABOUT_LINE: Message = Message::new("Hardware details and software versions");
    /// About's group.
    pub(crate) const SOFTWARE: Message = Message::new("Software Information");
    /// The system's name.
    pub(crate) const OS_NAME: Message = Message::new("Operating System Name");
    /// The system's build.
    pub(crate) const OS_BUILD: Message = Message::new("Operating System Build");
}

/// The operating system's name where its `os-release` names none.
pub const OS: &str = "atomos";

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

/// What System shows: a row leading to each subpage.
#[must_use]
pub fn view() -> View {
    let row = |panel: Panel, title: Message, line: Message| {
        Row::new(
            panel.word(),
            Text::of(title),
            Kind::Link {
                action: SHOW_PANEL,
                target: panel.word().to_owned(),
            },
        )
        .under(Text::of(line))
        .with_icon(panel.icon())
    };
    View {
        groups: vec![Group {
            key: "subpages",
            title: None,
            description: None,
            rows: vec![
                row(
                    Panel::DateTime,
                    messages::DATE_TIME,
                    messages::DATE_TIME_LINE,
                ),
                row(Panel::Users, messages::USERS, messages::USERS_LINE),
                row(Panel::About, messages::ABOUT, messages::ABOUT_LINE),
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
        messages::DATE_TIME_LINE,
        messages::USERS,
        messages::USERS_LINE,
        messages::ABOUT,
        messages::ABOUT_LINE,
        messages::SOFTWARE,
        messages::OS_NAME,
        messages::OS_BUILD,
    ]
}

#[cfg(test)]
mod tests {
    use super::{OS, Release, SHOW_PANEL, about, all, messages, view};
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
        assert_eq!(
            shown.groups[0].rows[0].icon,
            Some("org.gnome.Settings-time-symbolic")
        );
    }

    #[test]
    fn about_shows_the_machine_s_name_and_its_image_s_version() {
        let shown = about(&Release {
            name: Some(String::from("atomos laptop")),
            version: Some(String::from("20261221T1200Z")),
        });
        assert_eq!(
            shown.row("software", "name").map(|row| row.kind.clone()),
            Some(Kind::Value(Some(Text::verbatim("atomos laptop"))))
        );
        assert_eq!(
            shown.row("software", "build").map(|row| row.kind.clone()),
            Some(Kind::Value(Some(Text::verbatim("20261221T1200Z"))))
        );
        assert_eq!(all().len(), 9);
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
