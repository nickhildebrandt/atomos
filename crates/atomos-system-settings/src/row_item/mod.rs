// SPDX-License-Identifier: GPL-3.0-or-later

//! atomos's own.
//!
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

use atomos_desktop_kit::numbers;
use atomos_quantity_notation::Share;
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
        let (kind, action, target, mute, entries): (_, &str, &str, &str, Vec<(String, String)>) =
            match &row.kind {
                Kind::Value(_) => ("value", "", "", "", Vec::new()),
                Kind::Choice { action, target } => ("choice", action, target, "", Vec::new()),
                Kind::Toggles {
                    action, toggles, ..
                } => (
                    "toggles",
                    action,
                    "",
                    "",
                    toggles
                        .iter()
                        .map(|toggle| (toggle.name.clone(), messages::translated(toggle.label)))
                        .collect(),
                ),
                Kind::Link { action, target } => ("link", action, target, "", Vec::new()),
                Kind::Switch { action, target, .. } => ("switch", action, target, "", Vec::new()),
                Kind::Notice => ("notice", "", "", "", Vec::new()),
                Kind::Level { .. } => ("level", "", "", "", Vec::new()),
                Kind::Picture(_) => ("picture", "", "", "", Vec::new()),
                Kind::Choices {
                    action, entries, ..
                } => (
                    "choices",
                    action,
                    "",
                    "",
                    entries
                        .iter()
                        .map(|entry| (entry.name.clone(), entry.label.clone()))
                        .collect(),
                ),
                Kind::Volume {
                    action,
                    mute,
                    target,
                    ..
                } => ("volume", action, target, mute, Vec::new()),
                Kind::Slider { action, target, .. } => ("slider", action, target, "", Vec::new()),
            };
        let lower = match &row.kind {
            Kind::Slider { lower, .. } => f64::from(*lower) / 1000.0,
            _ => 0.0,
        };
        let item: Self = glib::Object::builder()
            .property("kind", kind)
            .property("action", action)
            .property("target", target)
            .property("mute-action", mute)
            .property("lower", lower)
            .property(
                "names",
                entries
                    .iter()
                    .map(|(name, _)| name.clone())
                    .collect::<Vec<String>>(),
            )
            .property(
                "labels",
                entries
                    .iter()
                    .map(|(_, label)| label.clone())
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
        if let Kind::Toggles { active, .. } | Kind::Choices { active, .. } = &row.kind {
            self.set_active(active.clone());
        }
        if let Kind::Switch { on, .. } = &row.kind {
            self.set_active(on.to_string());
        }
        if matches!(row.kind, Kind::Choices { .. } | Kind::Switch { .. }) {
            // Told though unchanged: a list a person chose another entry
            // in, which the service did not take, shows the service's again.
            self.notify_active();
        }
        let (value, level) = match &row.kind {
            Kind::Value(Some(value)) => (markup(value), 0.0),
            Kind::Level { level } => (
                // The one writer of a share (§5d rule 55), as the top bar
                // writes the same battery.
                Share::whole(f64::from(*level)).written(&numbers::notation()),
                f64::from(*level) / 100.0,
            ),
            Kind::Picture(file) => (file.clone().unwrap_or_default(), 0.0),
            Kind::Volume { level, muted, .. } => {
                self.set_muted(*muted);
                (String::new(), f64::from(*level) / 100.0)
            }
            Kind::Slider { value, lower, .. } => (
                String::new(),
                (f64::from(value - lower) / f64::from((1000 - lower).max(1))).clamp(0.0, 1.0),
            ),
            Kind::Value(None)
            | Kind::Choice { .. }
            | Kind::Toggles { .. }
            | Kind::Choices { .. }
            | Kind::Link { .. }
            | Kind::Switch { .. }
            | Kind::Notice => (String::new(), 0.0),
        };
        self.set_value(value);
        self.set_level(level);
        if matches!(row.kind, Kind::Volume { .. } | Kind::Slider { .. }) {
            // Told though unchanged, as a list's choice is.
            self.notify_level();
        }
        if matches!(row.kind, Kind::Picture(_)) {
            // Told though unchanged: a picture written anew where the old
            // one was is read again.
            self.notify_value();
        }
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

#[cfg(test)]
mod tests {
    use atomos_gettext::Message;
    use atomos_system_settings_model::text::Text;

    use super::markup;

    #[test]
    fn a_message_s_arguments_are_escaped_and_its_own_markup_kept() {
        // Requirement: a row's text is markup in which only what fills a
        // message is escaped. Technique: example-based, an argument that is
        // markup; oracle: GLib's escaping of the five characters.
        let text = Text::Message(Message::new("%s remaining"), vec!["<1 & 2>".to_owned()]);
        assert_eq!(markup(&text), "&lt;1 &amp; 2&gt; remaining");
        assert_eq!(markup(&Text::Verbatim("a<b".to_owned())), "a&lt;b");
    }
}
