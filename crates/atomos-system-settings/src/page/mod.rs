// SPDX-License-Identifier: GPL-3.0-or-later

//! Follows `gnome-control-center`: `panels/sound/cc-level-bar.c`,
//! `panels/sound/cc-device-combo-row.c`, `panels/sound/cc-volume-slider.c`,
//! `panels/sound/cc-balance-slider.c`, `panels/sound/cc-fade-slider.c`,
//! `panels/sound/cc-subwoofer-slider.c`, `panels/system/users/cc-user-page.c`; ported to
//! Rust as the rows of one page widget that draws every panel's view.
//!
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

use std::cell::Cell;
use std::path::Path;
use std::rc::Rc;
use std::time::{Duration, Instant};

use adw::prelude::*;
use adw::subclass::prelude::*;
use atomos_desktop_kit::label::Label;
use atomos_desktop_kit::operations::launcher;
use atomos_journal::Priority;
use atomos_journal::message::system_settings::SYSTEM_SETTINGS_PICTURE_NOT_READ;
use atomos_system_settings_model::panel::Panel;
use atomos_system_settings_model::sound;
use atomos_system_settings_model::view::{Header, Kind, View};

use crate::messages;
use crate::portrait;
use crate::row_item::{self, RowItem};
use crate::sources::Sources;

glib::wrapper! {
    /// A page of the Settings.
    pub struct Page(ObjectSubclass<imp::Page>)
        @extends adw::NavigationPage, gtk::Widget,
        @implements gtk::Accessible, gtk::Buildable, gtk::ConstraintTarget;
}

impl Page {
    /// The page of `panel`, its view empty, a picture of its views decoded
    /// by the decode helper of `sources`.
    #[must_use]
    pub fn new(panel: Panel, sources: Sources) -> Self {
        let page: Self = glib::Object::builder()
            .property("title", messages::translated(panel.title()))
            .property("tag", panel.word())
            .build();
        // The page was made just now: nothing set its sources before.
        let _ = page.imp().sources.set(sources);
        page
    }

    /// Where the page's pictures are decoded: the sources it was made
    /// with, none where it was not made by [`Page::new`].
    fn sources(&self) -> Option<Sources> {
        self.imp().sources.get().cloned()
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
        imp.meters.take();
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
            if !group.header.is_empty() {
                widget.set_header_suffix(Some(&self.header(&group.header)));
            }
            let items = gio::ListStore::new::<RowItem>();
            let made: Vec<RowItem> = group.rows.iter().map(RowItem::of).collect();
            for item in &made {
                items.append(item);
            }
            match (group.rows.as_slice(), made.as_slice()) {
                // A picture stands alone in its group, as upstream's user
                // page shows it, not in a list.
                ([single], [item]) if matches!(single.kind, Kind::Picture(_)) => {
                    widget.add(&picture(item.upcast_ref(), self.sources()));
                }
                _ => {
                    let list = gtk::ListBox::builder()
                        .selection_mode(gtk::SelectionMode::None)
                        .css_classes(["boxed-list"])
                        .build();
                    list.bind_model(Some(&items), row);
                    list.set_visible(items.n_items() > 0);
                    widget.add(&list);
                }
            }
            imp.groups.add(&widget);
            shown.push((widget, items));
        }
        imp.shown.replace(shown);
        imp.stack.set_visible_child_name("groups");
    }
}

impl Page {
    /// What stands at the end of a group's title: each meter a level bar,
    /// upstream's `CcLevelBar` as its panel's header holds it, kept by its
    /// key; each button one that activates its action.
    fn header(&self, header: &[Header]) -> gtk::Box {
        let suffix = gtk::Box::builder()
            .spacing(24)
            .valign(gtk::Align::Center)
            .build();
        for part in header {
            match part {
                Header::Meter(key) => {
                    let bar = gtk::LevelBar::builder()
                        .valign(gtk::Align::Center)
                        .width_request(METER_WIDTH)
                        .build();
                    suffix.append(&bar);
                    self.imp().meters.borrow_mut().push((key, bar));
                }
                Header::Button {
                    label,
                    action,
                    target,
                } => {
                    // Its action is found through the page's muxer, made
                    // as the page is (`imp::Page::constructed`), whenever
                    // the feed inserts the actions' group.
                    let button = gtk::Button::builder()
                        .use_underline(true)
                        .action_name(*action)
                        .action_target(&target.to_variant())
                        .build();
                    // A header's button is labelled by the kit's one way,
                    // from a label; every model message a header's button
                    // takes is one of `messages::LABELS`, made a label in
                    // a constant, so none ends in an ellipsis (R23.6).
                    atomos_desktop_kit::label::set_button(
                        &button,
                        Label::of(*label),
                        messages::translated,
                    );
                    suffix.append(&button);
                }
            }
        }
        suffix
    }

    /// The meter `key` fed `peak`, a level from nought to one: smoothed by
    /// an exponential moving average, as upstream's `update_level` smooths
    /// it, so that it moves without jitter. A page without the meter takes
    /// nothing.
    pub fn metered(&self, key: &str, peak: f64) {
        for (shown, bar) in self.imp().meters.borrow().iter() {
            if *shown == key {
                bar.set_value(smoothed(bar.value(), peak));
            }
        }
    }

    /// The level the meter `key` shows; none where the page has no such
    /// meter.
    #[must_use]
    pub fn meter(&self, key: &str) -> Option<f64> {
        self.imp()
            .meters
            .borrow()
            .iter()
            .find(|(shown, _)| *shown == key)
            .map(|(_, bar)| bar.value())
    }
}

/// The width of a meter, upstream's.
const METER_WIDTH: i32 = 40;

/// How much of a new peak a meter takes, upstream's `SMOOTHING`.
pub const SMOOTHING: f64 = 0.3;

/// The level a meter showing `shown` shows after `peak`: their average,
/// the new peak weighed [`SMOOTHING`], between nought and one.
#[must_use]
pub fn smoothed(shown: f64, peak: f64) -> f64 {
    let peak = if peak.is_nan() { 0.0 } else { peak };
    (peak * SMOOTHING + shown * (1.0 - SMOOTHING)).clamp(0.0, 1.0)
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
            let names = item.property::<Vec<String>>("names");
            let labels = item.property::<Vec<String>>("labels");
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
        "switch" => {
            let switch = switch(item);
            row.add_suffix(&switch);
            row.set_activatable_widget(Some(&switch));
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
        "choices" => return choices(item),
        "volume" => return volume(item),
        "slider" => return slider(item),
        _ => row.add_suffix(&value_label(item)),
    }
    row.upcast()
}

/// A switch, `AdwSwitchRow`'s at the row's end: on as the item's `active`
/// says. Switched by a person, it activates the item's action with
/// `(target, on)`, which asks the service; the item's `active` then
/// follows the service's word, and moves the switch back where the service
/// did not take it.
fn switch(item: &glib::Object) -> gtk::Switch {
    let switch = gtk::Switch::builder().valign(gtk::Align::Center).build();
    item.bind_property("active", &switch, "active")
        .transform_to(|_, active: String| Some(active == "true"))
        .sync_create()
        .build();
    let (action, target) = (
        item.property::<String>("action"),
        item.property::<String>("target"),
    );
    switch.connect_state_set(glib::clone!(
        #[weak]
        item,
        #[upgrade_or]
        glib::Propagation::Proceed,
        move |switch, on| {
            if (item.property::<String>("active") == "true") != on {
                let _ = switch.activate_action(&action, Some(&(target.clone(), on).to_variant()));
            }
            glib::Propagation::Proceed
        }
    ));
    switch
}

/// A person's picture, `AdwAvatar` as upstream's user page has it: the
/// picture's file read on the main loop and decoded by the decode helper
/// of `sources` ([`crate::portrait::portrait`]), the initials of the item's
/// title where there is none or it cannot be decoded, or where the page
/// has no sources. A picture is shown once it is decoded, one decode at a
/// time, the last said shown last.
fn picture(item: &glib::Object, sources: Option<Sources>) -> gtk::Widget {
    let avatar = adw::Avatar::builder()
        .size(AVATAR)
        .show_initials(true)
        .halign(gtk::Align::Center)
        .build();
    item.bind_property("title", &avatar, "text")
        .transform_to(|_, title: String| {
            Some(
                gtk::pango::parse_markup(&title, '\0')
                    .map_or(title, |(_, text, _)| text.to_string()),
            )
        })
        .sync_create()
        .build();
    let Some(sources) = sources else {
        return avatar.upcast();
    };
    // One decode at a time: a picture said while one is decoded is decoded
    // once that one ends, the last said winning, so that pictures are shown
    // in the order they were said -- a decode of one since replaced never
    // comes back -- and a burst of changes starts one helper, not one each.
    let decoding = Rc::new(Cell::new(false));
    let again = Rc::new(Cell::new(false));
    let loaded = glib::clone!(
        #[weak]
        avatar,
        move |item: &glib::Object| {
            if decoding.replace(true) {
                again.set(true);
                return;
            }
            let sources = sources.clone();
            let decoding = Rc::clone(&decoding);
            let again = Rc::clone(&again);
            glib::spawn_future_local(glib::clone!(
                #[weak]
                item,
                async move {
                    loop {
                        // What was said before this read is read by it: a
                        // change said before the first poll asks for no
                        // second decode of the same picture.
                        again.set(false);
                        let file = item.property::<String>("value");
                        let side =
                            u32::try_from(AVATAR * avatar.scale_factor().max(1)).unwrap_or(0);
                        let read = if file.is_empty() {
                            Ok(None)
                        } else {
                            portrait::portrait(&sources, Path::new(&file), side).await
                        };
                        if again.get() {
                            continue;
                        }
                        avatar.set_custom_image(read.as_ref().ok().and_then(Option::as_ref));
                        if let Err(error) = read {
                            atomos_journal::say(
                                Priority::Notice,
                                &SYSTEM_SETTINGS_PICTURE_NOT_READ,
                                format_args!(
                                    "the person's picture could not be shown: {}",
                                    atomos_desktop_kit::journal::said(&error)
                                ),
                            );
                        }
                        break;
                    }
                    decoding.set(false);
                }
            ));
        }
    );
    loaded(item);
    item.connect_notify_local(Some("value"), move |item, _| loaded(item));
    avatar.upcast()
}

/// The size of a person's picture, upstream's.
pub const AVATAR: i32 = 120;

/// A drop-down of entries, `AdwComboRow` as upstream's `CcDeviceComboRow`:
/// choosing an entry other than the item's active one activates the item's
/// action with its name; the item's active one, as the service then says
/// it, is the one shown.
fn choices(item: &glib::Object) -> gtk::Widget {
    let names = item.property::<Vec<String>>("names");
    let labels = item.property::<Vec<String>>("labels");
    let strings: Vec<&str> = labels.iter().map(String::as_str).collect();
    let row = adw::ComboRow::builder()
        .use_underline(true)
        .model(&gtk::StringList::new(&strings))
        .build();
    item.bind_property("title", &row, "title")
        .sync_create()
        .build();
    let position = {
        let names = names.clone();
        move |active: &str| {
            names
                .iter()
                .position(|name| name == active)
                .and_then(|index| u32::try_from(index).ok())
                .unwrap_or(gtk::INVALID_LIST_POSITION)
        }
    };
    row.set_selected(position(&item.property::<String>("active")));
    item.connect_notify_local(
        Some("active"),
        glib::clone!(
            #[weak]
            row,
            move |item, _| row.set_selected(position(&item.property::<String>("active")))
        ),
    );
    let action = item.property::<String>("action");
    row.connect_selected_notify(glib::clone!(
        #[weak]
        item,
        move |row| {
            let chosen = usize::try_from(row.selected())
                .ok()
                .and_then(|index| names.get(index));
            if let Some(chosen) = chosen
                && *chosen != item.property::<String>("active")
            {
                let _ = row.activate_action(&action, Some(&chosen.to_variant()));
            }
        }
    ));
    row.upcast()
}

/// How long after a person moved a volume's scale the service's word on
/// the volume is not shown on it: the service's answer to an earlier step
/// would move the scale back under the pointer.
pub const MOVED: Duration = Duration::from_millis(500);

/// A volume, upstream's `CcVolumeSlider` in its row: the row's title, a
/// button that mutes and a scale to 100 percent. Moving the scale
/// activates the item's action with `(target, percent)`; the button, its
/// icon the item's, asks what [`sound::pressed`] says -- its mute action
/// with `(target, muted)`, or the volume raised; the item's level and
/// muting, as the service then says them, are what is shown.
fn volume(item: &glib::Object) -> gtk::Widget {
    let target = item.property::<String>("target");
    let label = gtk::Label::builder()
        .use_underline(true)
        .xalign(0.0)
        .ellipsize(gtk::pango::EllipsizeMode::End)
        .build();
    item.bind_property("title", &label, "label")
        .sync_create()
        .build();
    let mute = mute_button(item);
    let adjustment = gtk::Adjustment::new(0.0, 0.0, 100.0, 1.0, 10.0, 0.0);
    let scale = gtk::Scale::builder()
        .adjustment(&adjustment)
        .hexpand(true)
        .round_digits(0)
        .build();
    scale.update_property(&[gtk::accessible::Property::Label(&messages::translated(
        sound::messages::VOLUME,
    ))]);
    label.set_mnemonic_widget(Some(&scale));
    let moved: Rc<Cell<Option<Instant>>> = Rc::default();
    let following = Rc::new(Cell::new(false));
    let follow = glib::clone!(
        #[weak]
        adjustment,
        #[strong]
        moved,
        #[strong]
        following,
        move |item: &glib::Object| {
            following.set(true);
            if moved.get().is_none_or(|at| at.elapsed() >= MOVED) {
                adjustment.set_value((item.property::<f64>("level") * 100.0).round());
            }
            following.set(false);
        }
    );
    follow(item);
    let followed = follow.clone();
    item.connect_notify_local(Some("level"), move |item, _| followed(item));
    let action = item.property::<String>("action");
    adjustment.connect_value_changed(glib::clone!(
        #[weak]
        scale,
        #[weak]
        item,
        move |adjustment| {
            if following.get() {
                return;
            }
            moved.set(Some(Instant::now()));
            // The service's word as it stands once the person has let the
            // scale be: what it said meanwhile -- a refusal's level among
            // it -- was held back, and is shown then.
            let follow = follow.clone();
            glib::timeout_add_local_once(
                MOVED,
                glib::clone!(
                    #[weak]
                    item,
                    move || follow(&item)
                ),
            );
            let percent = u32::from(launcher::percent(adjustment.value() / 100.0));
            let _ = scale.activate_action(&action, Some(&(target.clone(), percent).to_variant()));
        }
    ));
    let line = gtk::Box::builder()
        .spacing(12)
        .margin_top(12)
        .margin_bottom(12)
        .margin_start(12)
        .margin_end(12)
        .build();
    line.append(&label);
    line.append(&mute);
    line.append(&scale);
    let row = adw::PreferencesRow::builder()
        .activatable(false)
        .child(&line)
        .build();
    item.bind_property("title", &row, "title")
        .sync_create()
        .build();
    row.upcast()
}

/// A slider in its row, upstream's balance, fade and subwoofer sliders:
/// the row's title and a scale from the item's `lower` to one, a mark at
/// nought where it leans both ways, never flipped for a language written
/// from the right, as upstream keeps it. Moving it activates the item's
/// action with `(target, value)`; what the service then says is shown, held
/// back while the person moves it, as a volume's scale is ([`MOVED`]).
fn slider(item: &glib::Object) -> gtk::Widget {
    let target = item.property::<String>("target");
    let lower = item.property::<f64>("lower");
    let label = gtk::Label::builder()
        .use_underline(true)
        .xalign(0.0)
        .ellipsize(gtk::pango::EllipsizeMode::End)
        .build();
    item.bind_property("title", &label, "label")
        .sync_create()
        .build();
    let adjustment = gtk::Adjustment::new(lower, lower, 1.0, 0.02, 0.2, 0.0);
    let scale = gtk::Scale::builder()
        .adjustment(&adjustment)
        .hexpand(true)
        .has_origin(lower >= 0.0)
        .build();
    if lower < 0.0 {
        scale.add_mark(0.0, gtk::PositionType::Bottom, None);
    }
    scale.set_direction(gtk::TextDirection::Ltr);
    let action = item.property::<String>("action");
    scale.update_property(&[gtk::accessible::Property::Label(&messages::translated(
        sound::slider_name(&action),
    ))]);
    label.set_mnemonic_widget(Some(&scale));
    let moved: Rc<Cell<Option<Instant>>> = Rc::default();
    let following = Rc::new(Cell::new(false));
    let follow = glib::clone!(
        #[weak]
        adjustment,
        #[strong]
        moved,
        #[strong]
        following,
        move |item: &glib::Object| {
            following.set(true);
            if moved.get().is_none_or(|at| at.elapsed() >= MOVED) {
                let lower = item.property::<f64>("lower");
                adjustment.set_value(lower + item.property::<f64>("level") * (1.0 - lower));
            }
            following.set(false);
        }
    );
    follow(item);
    let followed = follow.clone();
    item.connect_notify_local(Some("level"), move |item, _| followed(item));
    adjustment.connect_value_changed(glib::clone!(
        #[weak]
        scale,
        #[weak]
        item,
        move |adjustment| {
            if following.get() {
                return;
            }
            moved.set(Some(Instant::now()));
            let follow = follow.clone();
            glib::timeout_add_local_once(
                MOVED,
                glib::clone!(
                    #[weak]
                    item,
                    move || follow(&item)
                ),
            );
            // Near the middle, the middle: upstream's snap, so that arrow
            // keys find it.
            let value = adjustment.value();
            let value = if value.abs() < 0.01 { 0.0 } else { value };
            let _ = scale.activate_action(&action, Some(&(target.clone(), value).to_variant()));
        }
    ));
    let line = gtk::Box::builder()
        .spacing(12)
        .margin_top(12)
        .margin_bottom(12)
        .margin_start(12)
        .margin_end(12)
        .build();
    line.append(&label);
    line.append(&scale);
    let row = adw::PreferencesRow::builder()
        .activatable(false)
        .child(&line)
        .build();
    item.bind_property("title", &row, "title")
        .sync_create()
        .build();
    row.upcast()
}

/// A volume's button, upstream's `mute_button`: its icon the item's, its
/// tooltip and name [`sound::tooltip`]'s of the item's level, and pressed,
/// what [`sound::pressed`] says -- the item's mute action with `(target,
/// muted)`, or its action with `(target, percent)` raising the volume.
fn mute_button(item: &glib::Object) -> gtk::Button {
    let mute = gtk::Button::builder()
        .valign(gtk::Align::Center)
        .css_classes(["flat"])
        .build();
    item.bind_property("icon-name", &mute, "icon-name")
        .sync_create()
        .build();
    let said = glib::clone!(
        #[weak]
        mute,
        move |item: &glib::Object| {
            let level = launcher::percent(item.property::<f64>("level"));
            let said = messages::translated(sound::tooltip(level));
            mute.set_tooltip_text(Some(&said));
            mute.update_property(&[gtk::accessible::Property::Label(&said)]);
        }
    );
    said(item);
    item.connect_notify_local(Some("level"), move |item, _| said(item));
    let target = item.property::<String>("target");
    let action = item.property::<String>("action");
    let muting = item.property::<String>("mute-action");
    mute.connect_clicked(glib::clone!(
        #[weak]
        item,
        move |mute| {
            let level = launcher::percent(item.property::<f64>("level"));
            let _ = match sound::pressed(level, item.property::<bool>("muted")) {
                sound::Press::Muted(muted) => {
                    mute.activate_action(&muting, Some(&(target.clone(), muted).to_variant()))
                }
                sound::Press::Raised(raised) => mute.activate_action(
                    &action,
                    Some(&(target.clone(), u32::from(raised)).to_variant()),
                ),
            };
        }
    ));
    mute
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
