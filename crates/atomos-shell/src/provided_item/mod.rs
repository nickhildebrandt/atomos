// SPDX-License-Identifier: GPL-3.0-or-later

//! Follows `gnome-shell`: `js/ui/search.js`; ported to Rust as a list item, which live items and
//! date-menu entries share.
//!
//! What a provider gave, as the shell's lists hold it (decision 0262): a
//! live item of the top bar, an entry of the date menu, or a search
//! result of the overview -- its title, its line more, its icon, and the
//! text the shell shows beside it: a count's time, a clock's time, or a
//! result's description.

mod imp;

use atomos_shell_model::provided::{Item, Meta};
use glib::subclass::prelude::*;

glib::wrapper! {
    /// What a provider gave.
    pub struct ProvidedItem(ObjectSubclass<imp::ProvidedItem>);
}

impl ProvidedItem {
    /// The item `item`, which the provider named `provider` on the bus
    /// gave.
    #[must_use]
    pub fn of(provider: &str, item: &Item) -> Self {
        let made: Self = glib::Object::builder()
            .property("provider", provider)
            .property("title", &item.title)
            .property("subtitle", item.subtitle.as_deref().unwrap_or_default())
            .property("icon", item.icon.as_deref().map(themed))
            .property("urgent", item.urgent)
            .build();
        made.imp().item.replace(item.clone());
        made
    }

    /// The search result `meta`, which the provider named `provider` on
    /// the bus described; its icon, where it names a themed icon: a file or
    /// a URI as an icon would have the shell open what a provider names
    /// (decision 0262, point 7).
    #[must_use]
    pub fn of_result(provider: &str, meta: &Meta) -> Self {
        let icon = meta
            .icon
            .as_deref()
            .and_then(|icon| gio::Icon::for_string(icon).ok())
            .filter(glib::object::ObjectExt::is::<gio::ThemedIcon>);
        let made: Self = glib::Object::builder()
            .property("provider", provider)
            .property("title", &meta.name)
            .property("subtitle", meta.description.as_deref().unwrap_or_default())
            .property("icon", icon)
            .build();
        made.imp().item.replace(Item {
            id: meta.id.clone(),
            title: meta.name.clone(),
            ..Item::default()
        });
        made
    }

    /// The item as the provider gave it.
    #[must_use]
    pub fn item(&self) -> Item {
        self.imp().item.borrow().clone()
    }
}

/// The themed icon `name`.
fn themed(name: &str) -> gio::Icon {
    use gio::prelude::*;
    gio::ThemedIcon::new(name).upcast()
}

#[cfg(test)]
mod tests {
    use atomos_shell_model::provided::Meta;

    use super::ProvidedItem;

    #[test]
    fn a_result_s_icon_is_a_themed_icon_and_never_a_file() {
        let meta = |icon: &str| Meta {
            id: "a".to_owned(),
            name: "A".to_owned(),
            description: None,
            icon: Some(icon.to_owned()),
        };
        let themed = ProvidedItem::of_result("p", &meta(". GThemedIcon text-x-generic"));
        assert!(themed.icon().is_some());
        for icon in ["/etc/hostname", "file:///etc/hostname"] {
            assert!(
                ProvidedItem::of_result("p", &meta(icon)).icon().is_none(),
                "{icon}"
            );
        }
    }
}
