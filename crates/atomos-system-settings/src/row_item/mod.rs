// SPDX-License-Identifier: GPL-3.0-or-later

//! A row of a page, the `ViewModel`'s item (the rulebook, R4.2): the model's
//! [`Row`], translated and made markup, as properties a row widget binds
//! to. A row keeps its item while its page's view keeps its shape, and the
//! item's values change under it (decision 0217).
//!
//! A row's title and line are markup, as libadwaita's rows read them --
//! upstream's titles carry `&amp;` -- so a value that is no message (a
//! network's name, an application's) is escaped first, and so is every
//! argument filled into a message.

mod imp;

use atomos_system_settings_model::text::Text;
use atomos_system_settings_model::view::{Kind, Row};

use crate::messages;

glib::wrapper! {
    /// A row of a page.
    pub struct RowItem(ObjectSubclass<imp::RowItem>);
}

impl RowItem {
    /// The item of `row`.
    #[must_use]
    pub fn of(row: &Row) -> Self {
        let (kind, action, target, toggles) = match &row.kind {
            Kind::Value(_) => ("value", "", "", &[][..]),
            Kind::Choice { action, target } => ("choice", *action, target.as_str(), &[][..]),
            Kind::Toggles {
                action, toggles, ..
            } => ("toggles", *action, "", toggles.as_slice()),
            Kind::Link { action, target } => ("link", *action, target.as_str(), &[][..]),
            Kind::Notice => ("notice", "", "", &[][..]),
            Kind::Level { .. } => ("level", "", "", &[][..]),
        };
        let item: Self = glib::Object::builder()
            .property("kind", kind)
            .property("action", action)
            .property("target", target)
            .property(
                "toggle-names",
                toggles
                    .iter()
                    .map(|toggle| toggle.name.clone())
                    .collect::<Vec<String>>(),
            )
            .property(
                "toggle-labels",
                toggles
                    .iter()
                    .map(|toggle| messages::translated(toggle.label))
                    .collect::<Vec<String>>(),
            )
            .build();
        item.update(row);
        item
    }

    /// Takes `row`'s values: its kind's shape is the item's own.
    pub fn update(&self, row: &Row) {
        self.set_title(markup(&row.title));
        self.set_subtitle(row.subtitle.as_ref().map_or_else(String::new, markup));
        self.set_icon_name(row.icon.unwrap_or_default());
        if let Kind::Toggles { active, .. } = &row.kind {
            self.set_active(active.clone());
        }
        let (value, level) = match &row.kind {
            Kind::Value(Some(value)) => (markup(value), 0.0),
            Kind::Level { level, text } => (markup(text), f64::from(*level) / 100.0),
            Kind::Value(None)
            | Kind::Choice { .. }
            | Kind::Toggles { .. }
            | Kind::Link { .. }
            | Kind::Notice => (String::new(), 0.0),
        };
        self.set_value(value);
        self.set_level(level);
    }
}

/// `text` translated as markup: a message's arguments and a verbatim
/// value escaped, a message's own markup kept.
#[must_use]
pub fn markup(text: &Text) -> String {
    match text {
        Text::Message(message, arguments) => {
            let escaped: Vec<String> = arguments
                .iter()
                .map(|argument| glib::markup_escape_text(argument).to_string())
                .collect();
            atomos_gettext::filled(&messages::translated(*message), &escaped)
        }
        Text::Verbatim(value) => glib::markup_escape_text(value).to_string(),
    }
}
