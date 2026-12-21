// SPDX-License-Identifier: GPL-3.0-or-later

//! A page of the Settings: one widget that draws every panel's view
//! (decision 0217). Each group of the view is GNOME's `AdwPreferencesGroup`
//! holding a boxed list bound to the group's items ([`RowItem`]), each row
//! made by [`row`] for its kind and bound to its item's properties; a view
//! with a status shows it in `AdwStatusPage` instead.
//!
//! A new view of the same shape as the one shown -- the same groups and
//! rows by key and kind -- changes the items' values, so that the rows stay
//! and keep the focus; a view of another shape builds the groups anew.
//! A page is built when its panel is first shown (the rulebook, R16.2).

mod imp;

use adw::prelude::*;
use adw::subclass::prelude::*;
use atomos_system_settings_model::panel::Panel;
use atomos_system_settings_model::view::View;

use crate::messages;
use crate::row_item::{self, RowItem};

glib::wrapper! {
    /// A page of the Settings.
    pub struct Page(ObjectSubclass<imp::Page>)
        @extends adw::NavigationPage, gtk::Widget,
        @implements gtk::Accessible, gtk::Buildable, gtk::ConstraintTarget;
}

impl Page {
    /// The page of `panel`, its view empty.
    #[must_use]
    pub fn new(panel: Panel) -> Self {
        glib::Object::builder()
            .property("title", messages::translated(panel.title()))
            .property("tag", panel.word())
            .build()
    }

    /// Stops feeding the page: its tasks ended, what feeds it let go and
    /// its handlers disconnected (the rulebook, R12.3). Its window stops
    /// it as the window goes, so that a page and its services' streams
    /// never outlive the window; the tasks hold the page, and let it go as
    /// they end.
    pub fn stop(&self) {
        let imp = self.imp();
        for task in imp.tasks.take() {
            task.abort();
        }
        imp.kept.take();
        for (source, handler) in imp.watched.take() {
            source.disconnect(handler);
        }
    }

    /// The view shown.
    #[must_use]
    pub fn view(&self) -> View {
        self.imp().view.borrow().clone()
    }

    /// Keeps `feeder` -- a service's proxy whose signals feed the page --
    /// as long as the page lives.
    pub fn keep(&self, feeder: glib::Object) {
        self.imp().kept.borrow_mut().push(feeder);
    }

    /// Keeps `handler`, connected to `source`, which outlives the page,
    /// until the page goes, and disconnects it then.
    pub fn watch(&self, source: &impl IsA<glib::Object>, handler: glib::SignalHandlerId) {
        self.imp()
            .watched
            .borrow_mut()
            .push((source.clone().upcast(), handler));
    }

    /// Runs `feeding`, a task that feeds the page, until the page goes.
    pub fn feed(&self, feeding: impl std::future::Future<Output = ()> + 'static) {
        let task = glib::spawn_future_local(feeding);
        self.imp().tasks.borrow_mut().push(task);
    }

    /// Shows `view`: its values in the rows shown where it has their shape,
    /// its groups or its status anew where not.
    pub fn show(&self, view: View) {
        let imp = self.imp();
        if imp.view.borrow().same_shape(&view) && !imp.shown.borrow().is_empty() {
            for (group, (widget, items)) in view.groups.iter().zip(imp.shown.borrow().iter()) {
                group_texts(widget, group);
                for (row, item) in group.rows.iter().zip(items.iter::<RowItem>().flatten()) {
                    item.update(row);
                }
            }
        } else {
            self.rebuilt(&view);
        }
        imp.view.replace(view);
        self.emit_by_name::<()>("view-shown", &[]);
    }

    /// The groups of `view` built anew, or its status shown.
    fn rebuilt(&self, view: &View) {
        let imp = self.imp();
        for (group, _) in imp.shown.take() {
            imp.groups.remove(&group);
        }
        if let Some(status) = &view.status {
            imp.status.set_icon_name(Some(status.icon));
            imp.status.set_title(&row_item::markup(&status.title));
            imp.status
                .set_description(Some(&row_item::markup(&status.description)));
            imp.stack.set_visible_child_name("status");
            return;
        }
        let mut shown = Vec::with_capacity(view.groups.len());
        for group in &view.groups {
            let widget = adw::PreferencesGroup::new();
            group_texts(&widget, group);
            let items = gio::ListStore::new::<RowItem>();
            for row in &group.rows {
                items.append(&RowItem::of(row));
            }
            let list = gtk::ListBox::builder()
                .selection_mode(gtk::SelectionMode::None)
                .css_classes(["boxed-list"])
                .build();
            list.bind_model(Some(&items), row);
            list.set_visible(items.n_items() > 0);
            widget.add(&list);
            imp.groups.add(&widget);
            shown.push((widget, items));
        }
        imp.shown.replace(shown);
        imp.stack.set_visible_child_name("groups");
    }
}

/// `widget` given `group`'s title and description.
fn group_texts(widget: &adw::PreferencesGroup, group: &atomos_system_settings_model::view::Group) {
    widget.set_title(
        &group
            .title
            .as_ref()
            .map_or_else(String::new, row_item::markup),
    );
    widget.set_description(group.description.as_ref().map(row_item::markup).as_deref());
}

/// The row of `item`, a [`RowItem`], for its kind, bound to its properties
/// by their names: the rows GNOME Settings uses for each.
#[must_use]
pub fn row(item: &glib::Object) -> gtk::Widget {
    let text = |name: &str| item.property::<String>(name);
    let row = adw::ActionRow::builder().use_underline(true).build();
    item.bind_property("title", &row, "title")
        .sync_create()
        .build();
    item.bind_property("subtitle", &row, "subtitle")
        .sync_create()
        .build();
    let icon = gtk::Image::new();
    item.bind_property("icon-name", &icon, "icon-name")
        .sync_create()
        .build();
    item.bind_property("icon-name", &icon, "visible")
        .transform_to(|_, name: String| Some(!name.is_empty()))
        .sync_create()
        .build();
    row.add_prefix(&icon);
    match text("kind").as_str() {
        "choice" => {
            let check = gtk::CheckButton::builder()
                .valign(gtk::Align::Center)
                .action_name(text("action"))
                .action_target(&text("target").to_variant())
                .build();
            row.add_prefix(&check);
            row.set_activatable_widget(Some(&check));
        }
        "toggles" => {
            let group = adw::ToggleGroup::builder()
                .valign(gtk::Align::Center)
                .homogeneous(true)
                .build();
            let names = item.property::<Vec<String>>("toggle-names");
            let labels = item.property::<Vec<String>>("toggle-labels");
            for (name, label) in names.iter().zip(&labels) {
                group.add(
                    adw::Toggle::builder()
                        .name(name)
                        .label(label)
                        .use_underline(true)
                        .build(),
                );
            }
            item.bind_property("active", &group, "active-name")
                .sync_create()
                .build();
            // A toggle chosen asks the window's action for its state; the
            // item's `active` then follows the setting, as the page is
            // shown again, and moves the group only where it differs.
            let action = text("action");
            group.connect_active_name_notify(glib::clone!(
                #[weak]
                item,
                move |group| {
                    let chosen = group.active_name().map(|name| name.to_string());
                    if let Some(chosen) = chosen
                        && chosen != item.property::<String>("active")
                    {
                        // The window adds the action as it is made, so
                        // that it is there for every page it shows.
                        let _ = group.activate_action(&action, Some(&chosen.to_variant()));
                    }
                }
            ));
            row.add_suffix(&group);
        }
        "link" => {
            row.set_activatable(true);
            row.set_action_name(Some(&text("action")));
            row.set_action_target_value(Some(&text("target").to_variant()));
            row.add_suffix(&gtk::Image::from_icon_name("go-next-symbolic"));
        }
        "notice" => {
            icon.set_icon_name(Some("dialog-information-symbolic"));
            icon.set_visible(true);
            row.set_title_lines(0);
        }
        "level" => {
            let bar = gtk::LevelBar::builder().valign(gtk::Align::Center).build();
            item.bind_property("level", &bar, "value")
                .sync_create()
                .build();
            row.add_suffix(&bar);
            row.add_suffix(&value_label(item));
        }
        _ => row.add_suffix(&value_label(item)),
    }
    row.upcast()
}

/// The label of a row's value, at its end: on one line where the row has
/// the room, wrapped only where it has not.
fn value_label(item: &glib::Object) -> gtk::Label {
    let label = gtk::Label::builder()
        .use_markup(true)
        .wrap(true)
        .natural_wrap_mode(gtk::NaturalWrapMode::None)
        .xalign(1.0)
        .css_classes(["dim-label"])
        .build();
    item.bind_property("value", &label, "label")
        .sync_create()
        .build();
    item.bind_property("value", &label, "visible")
        .transform_to(|_, value: String| Some(!value.is_empty()))
        .sync_create()
        .build();
    label
}
