// SPDX-License-Identifier: GPL-3.0-or-later

//! atomos's own.
//!
//! The page of a panel whose owning service has no interface yet
//! ([`Availability::Waits`]): its icon and name, and a sentence that says
//! it is not available yet -- listed where GNOME lists it, so that a person
//! looks where they would, rather than missing; and the page of a panel
//! whose service does not answer, or does not let this account read it.

use atomos_gettext::Message;

use crate::panel::{Availability, Panel};
use crate::text::Text;
use crate::view::{Status, View};

/// The page's message: the port's.
pub(crate) const NOT_YET: Message = Message::new("This setting is not available yet.");

/// What a page says where the service that owns its setting does not
/// answer -- it is not running, did not answer in time, or its answer
/// could not be read: the port's.
pub const UNREACHABLE: Message =
    Message::new("The service that owns this setting does not answer.");

/// What a page says where the service that owns its setting refuses this
/// account: the port's.
pub const DENIED: Message =
    Message::new("The service that owns this setting does not let this account read it.");

/// What the page of `panel` shows, where it waits; nothing where it is
/// served.
#[must_use]
pub fn view(panel: Panel) -> Option<View> {
    match panel.availability() {
        Availability::Served => None,
        Availability::Waits(_) => Some(View {
            groups: Vec::new(),
            status: Some(Status {
                icon: panel.icon(),
                title: Text::of(panel.title()),
                description: Text::of(NOT_YET),
            }),
        }),
    }
}

/// What the page of `panel` shows while its service does not answer.
#[must_use]
pub fn unreachable(panel: Panel) -> View {
    status(panel, UNREACHABLE)
}

/// What the page of `panel` shows while its service refuses this account.
#[must_use]
pub fn denied(panel: Panel) -> View {
    status(panel, DENIED)
}

/// The page of `panel` with `description` in place of its groups.
fn status(panel: Panel, description: Message) -> View {
    View {
        groups: Vec::new(),
        status: Some(Status {
            icon: panel.icon(),
            title: Text::of(panel.title()),
            description: Text::of(description),
        }),
    }
}

#[cfg(test)]
mod tests {
    use super::{DENIED, NOT_YET, UNREACHABLE, denied, unreachable, view};
    use crate::panel::Panel;
    use crate::text::Text;

    #[test]
    fn a_waiting_panel_says_it_is_not_available_yet() {
        let shown = view(Panel::Displays).unwrap_or_else(|| panic!("Displays is served"));
        let status = shown.status.unwrap_or_else(|| panic!("no status"));
        assert_eq!(status.title, Text::of(Panel::Displays.title()));
        assert_eq!(status.description, Text::of(NOT_YET));
        assert_eq!(status.icon, Panel::Displays.icon());
        assert_eq!(shown.groups, []);
    }

    #[test]
    fn a_page_whose_service_is_away_says_so() {
        let status = unreachable(Panel::Power)
            .status
            .unwrap_or_else(|| panic!("no status"));
        assert_eq!(status.description, Text::of(UNREACHABLE));
        assert_eq!(status.title, Text::of(Panel::Power.title()));
    }

    #[test]
    fn a_page_whose_service_refuses_the_account_says_so() {
        let status = denied(Panel::Network)
            .status
            .unwrap_or_else(|| panic!("no status"));
        assert_eq!(status.description, Text::of(DENIED));
        assert_eq!(status.icon, Panel::Network.icon());
    }

    #[test]
    fn a_served_panel_has_no_waiting_page() {
        assert_eq!(view(Panel::Power), None);
    }
}
