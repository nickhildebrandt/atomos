// SPDX-License-Identifier: Apache-2.0

//! The path bar's subclass: its template, its properties, its signal, and
//! the crumbs it makes of the location.

#![expect(
    clippy::disallowed_types,
    reason = "the template's stack, held by its widget's struct and given its kind by atomos_desktop_kit::motion as the widget is constructed (rulebook R20.8); the module's, since gtk4-macros' CompositeTemplate names each child's type again in an impl of its own"
)]

use std::cell::{Cell, RefCell};
use std::sync::OnceLock;

use glib::subclass::Signal;
use gtk::accessible::{Property, State};
use gtk::prelude::*;
use gtk::subclass::prelude::*;

use super::Mode;
use crate::application::Watch;
use crate::search::Search;
use crate::translation;

/// The characters of a crumb's name shown whole; a longer name is
/// ellipsized in the middle, and its tooltip is the whole name.
const SHOWN_CHARACTERS: u16 = 20;

/// The path bar's subclass.
#[derive(Debug, gtk::CompositeTemplate, glib::Properties)]
#[properties(wrapper_type = super::PathBar)]
#[template(file = "../../../data/ui/path_bar.ui")]
pub struct PathBar {
    /// The root crumb's text: the archive's name, Files's "Home".
    #[property(get, set = Self::set_root_label, explicit_notify)]
    pub(super) root_label: RefCell<String>,
    /// The root crumb's icon.
    #[property(get, set = Self::set_root_icon_name, explicit_notify)]
    pub(super) root_icon_name: RefCell<String>,
    /// Where the app is: absolute, its components joined by `/`.
    #[property(get, set = Self::set_location, explicit_notify)]
    pub(super) location: RefCell<String>,
    /// The text the location entry opens with, where it is not the
    /// location: Files's crumbs start at "Home", while its entry holds
    /// the folder's whole path. Empty means the location.
    #[property(get, set)]
    pub(super) typed_location: RefCell<String>,
    /// What is searched: empty unless the mode is the search.
    #[property(get, set = Self::set_query, explicit_notify)]
    pub(super) query: RefCell<String>,
    /// Whether the bar itself sets its search entry's text: GTK replaces a
    /// text by deleting it, and says the empty text searched for at once,
    /// which is then no one's typing.
    pub(super) showing_query: Cell<bool>,
    /// What the bar shows.
    #[property(get, set = Self::set_mode, explicit_notify, builder(Mode::Path))]
    pub(super) mode: Cell<Mode>,
    /// One page a mode.
    #[template_child]
    pub(super) stack: TemplateChild<gtk::Stack>,
    /// What scrolls the crumbs, kept at their end.
    #[template_child]
    pub(super) scroller: TemplateChild<gtk::ScrolledWindow>,
    /// The crumbs, a group named for the location.
    #[template_child]
    pub(super) crumbs: TemplateChild<gtk::Box>,
    /// The location as text.
    #[template_child]
    pub(super) location_entry: TemplateChild<gtk::Entry>,
    /// The search.
    #[template_child]
    pub(super) search_entry: TemplateChild<gtk::SearchEntry>,
    /// The search's toggle, active exactly while the mode is the search.
    #[template_child]
    pub(super) search_button: TemplateChild<gtk::ToggleButton>,
    /// A crumb's context menu, where the app gives one; the menu keys
    /// act only while there is one.
    #[property(get, set = Self::set_menu_model, explicit_notify, nullable)]
    pub(super) menu_model: RefCell<Option<gio::MenuModel>>,
    /// The location of the crumb whose menu is asked for, open, or not yet
    /// said closed: one at a time.
    pub(super) menu_location: RefCell<Option<String>>,
    /// The crumbs shown and the location each stands for.
    pub(super) crumb_locations: RefCell<Vec<(gtk::Button, String)>>,
    /// The watch of its window's application, which a window made of a
    /// template gets after it is rooted.
    pub(super) watch: Watch,
}

impl Default for PathBar {
    fn default() -> Self {
        Self {
            root_label: RefCell::default(),
            root_icon_name: RefCell::new("folder-symbolic".to_owned()),
            location: RefCell::new("/".to_owned()),
            typed_location: RefCell::default(),
            query: RefCell::default(),
            showing_query: Cell::new(false),
            mode: Cell::default(),
            stack: TemplateChild::default(),
            scroller: TemplateChild::default(),
            crumbs: TemplateChild::default(),
            location_entry: TemplateChild::default(),
            search_entry: TemplateChild::default(),
            search_button: TemplateChild::default(),
            menu_model: RefCell::default(),
            menu_location: RefCell::default(),
            crumb_locations: RefCell::default(),
            watch: Watch::default(),
        }
    }
}

#[glib::object_subclass]
impl ObjectSubclass for PathBar {
    const NAME: &'static str = "AtomosKitPathBar";
    type Type = super::PathBar;
    type ParentType = gtk::Widget;

    fn class_init(class: &mut Self::Class) {
        class.bind_template();
        class.set_layout_manager_type::<gtk::BinLayout>();
        class.set_css_name("pathbar");
        // A crumb's context menu by the keys every context menu has, as
        // libadwaita's sidebar binds them.
        class.install_action("menu.popup", None, |bar, _, _| bar.imp().menu_by_key());
        class.add_binding_action(
            gtk::gdk::Key::F10,
            gtk::gdk::ModifierType::SHIFT_MASK,
            "menu.popup",
        );
        class.add_binding_action(
            gtk::gdk::Key::Menu,
            gtk::gdk::ModifierType::empty(),
            "menu.popup",
        );
    }

    fn instance_init(object: &glib::subclass::InitializingObject<Self>) {
        object.init_template();
    }
}

#[glib::derived_properties]
impl ObjectImpl for PathBar {
    fn signals() -> &'static [Signal] {
        static SIGNALS: OnceLock<Vec<Signal>> = OnceLock::new();
        SIGNALS.get_or_init(|| {
            vec![
                // A location a person asks for; the handler answers whether
                // the app went there.
                Signal::builder("navigate")
                    .param_types([String::static_type()])
                    .return_type::<bool>()
                    .build(),
                // The location of the crumb whose context menu is about to
                // open; none once it has closed.
                Signal::builder("setup-menu")
                    .param_types([String::static_type()])
                    .build(),
            ]
        })
    }

    fn constructed(&self) {
        self.parent_constructed();
        // The crumbs and the entry are one control's two faces, the focus
        // moving into the entry with it: they change at once.
        crate::motion::instant(&self.stack);
        let bar = self.obj();
        // The toggle follows the mode; toggled by a person, it searches or
        // leaves the search.
        bar.bind_property("mode", &*self.search_button, "active")
            .transform_to(|_, mode: Mode| Some(mode == Mode::Search))
            .sync_create()
            .build();
        self.search_button.connect_toggled(glib::clone!(
            #[weak]
            bar,
            move |button| match (button.is_active(), bar.mode() == Mode::Search) {
                (true, false) => bar.search(),
                (false, true) => bar.leave(),
                // The toggle followed the mode.
                _ => {}
            }
        ));
        self.location_entry.connect_activate(glib::clone!(
            #[weak]
            bar,
            move |entry| bar.imp().went_to(&entry.text())
        ));
        // An edit takes the error away.
        self.location_entry.connect_changed(|entry| {
            entry.remove_css_class("error");
            entry.reset_state(gtk::AccessibleState::Invalid);
        });
        let escape = gtk::EventControllerKey::new();
        escape.connect_key_pressed(glib::clone!(
            #[weak]
            bar,
            #[upgrade_or]
            glib::Propagation::Proceed,
            move |_, key, _, _| {
                if key == gtk::gdk::Key::Escape {
                    bar.leave();
                    glib::Propagation::Stop
                } else {
                    glib::Propagation::Proceed
                }
            }
        ));
        self.location_entry.add_controller(escape);
        // What is typed is searched for; what the bar shows of a query set
        // from outside is not typed.
        Search::new(
            &self.search_entry,
            glib::clone!(
                #[weak]
                bar,
                move |text: &str| {
                    if !bar.imp().showing_query.get() {
                        bar.set_query(text);
                    }
                }
            ),
        );
        self.search_entry.connect_stop_search(glib::clone!(
            #[weak]
            bar,
            move |_| bar.leave()
        ));
        self.search_entry.connect_search_started(glib::clone!(
            #[weak]
            bar,
            move |entry| {
                bar.set_mode(Mode::Search);
                entry.grab_focus();
                entry.set_position(-1);
            }
        ));
        // Kept at the end, the current crumb in view, whenever the crumbs
        // or the room for them change. The viewport changes its adjustment
        // while it is laid out, and a value set then would move the crumbs
        // only in the adjustment: the end is scrolled to once the layout is
        // done.
        self.scroller.hadjustment().connect_changed(|adjustment| {
            glib::idle_add_local_once(glib::clone!(
                #[weak]
                adjustment,
                move || adjustment.set_value(adjustment.upper() - adjustment.page_size())
            ));
        });
        // The menu keys act once the app gives the crumbs a menu.
        bar.action_set_enabled("menu.popup", false);
        self.show_crumbs();
        self.translate();
    }

    fn dispose(&self) {
        // The template's box, and with it every widget of the bar.
        while let Some(child) = self.obj().first_child() {
            child.unparent();
        }
    }
}

impl WidgetImpl for PathBar {
    fn root(&self) {
        self.parent_root();
        // In an app's window now: its texts in the app's language, said
        // again when the window gets its application.
        self.translate();
        self.watch
            .watch(&*self.obj(), |bar: &super::PathBar| bar.imp().translate());
    }

    fn unroot(&self) {
        self.watch.stop();
        self.parent_unroot();
    }
}

impl PathBar {
    fn set_root_label(&self, label: String) {
        if *self.root_label.borrow() != label {
            self.root_label.replace(label);
            self.show_crumbs();
            self.obj().notify_root_label();
        }
    }

    fn set_root_icon_name(&self, icon: String) {
        if *self.root_icon_name.borrow() != icon {
            self.root_icon_name.replace(icon);
            self.show_crumbs();
            self.obj().notify_root_icon_name();
        }
    }

    fn set_location(&self, location: String) {
        if *self.location.borrow() != location {
            self.location.replace(location);
            self.show_crumbs();
            self.obj().notify_location();
        }
    }

    fn set_query(&self, query: String) {
        if *self.query.borrow() == query {
            return;
        }
        let typed = self.search_entry.text() == query;
        self.query.replace(query);
        // Typed, the entry holds it already, and is not told again; set
        // from outside, it is shown, the query already the entry's. GTK
        // replaces a text in two steps, its deletion said at once and the
        // new text 150 ms later: the first would end the bar's query while
        // the app's kept the new one, and the bar and its entry disagree.
        if !typed {
            let query = self.query.borrow().clone();
            self.showing_query.set(true);
            self.search_entry.set_text(&query);
            self.showing_query.set(false);
        }
        self.obj().notify_query();
    }

    fn set_menu_model(&self, model: Option<gio::MenuModel>) {
        if *self.menu_model.borrow() != model {
            let bar = self.obj();
            bar.action_set_enabled("menu.popup", model.is_some());
            self.menu_model.replace(model);
            bar.notify_menu_model();
        }
    }

    fn set_mode(&self, mode: Mode) {
        let left = self.mode.replace(mode);
        if left == mode {
            return;
        }
        if mode == Mode::Location {
            let typed = self.typed_location.borrow().clone();
            let location = if typed.is_empty() {
                self.location.borrow().clone()
            } else {
                typed
            };
            self.location_entry.set_text(&location);
        }
        self.stack.set_visible_child_name(mode.page());
        let bar = self.obj();
        if left == Mode::Search {
            bar.set_query("");
        }
        bar.notify_mode();
    }

    /// Asks the app to go to `location`, typed in the location entry:
    /// where it went, the crumbs are shown; where it did not, the entry
    /// stays, marked as an error, and keeps the focus.
    fn went_to(&self, location: &str) {
        let bar = self.obj();
        if bar.emit_by_name::<bool>("navigate", &[&location]) {
            bar.set_mode(Mode::Path);
        } else {
            let entry = &self.location_entry;
            entry.add_css_class("error");
            entry.update_state(&[State::Invalid(gtk::AccessibleInvalidState::True)]);
            entry.grab_focus();
        }
    }

    /// Makes the crumbs anew: the root's, one a component, the last marked
    /// as the current one. Where a crumb had the focus, the current one
    /// takes it.
    fn show_crumbs(&self) {
        let focused = self.crumbs.focus_child().is_some();
        // A crumb's menu goes with the crumbs, told closed: the app hears
        // that it is for no location any more.
        crate::menu::close(&*self.crumbs);
        self.crumb_locations.borrow_mut().clear();
        while let Some(child) = self.crumbs.first_child() {
            self.crumbs.remove(&child);
        }
        let root = self.root_label.borrow().clone();
        let icon = self.root_icon_name.borrow().clone();
        let mut current = self.crumb(&root, Some(&icon), "/".to_owned());
        let location = self.location.borrow().clone();
        for (name, reached) in super::crumbs(&location) {
            let separator = gtk::Label::builder()
                .label("/")
                .accessible_role(gtk::AccessibleRole::Presentation)
                .css_classes(["dimmed"])
                .build();
            self.crumbs.append(&separator);
            current = self.crumb(name, None, reached);
        }
        current.add_css_class("current");
        if focused {
            current.grab_focus();
        }
    }

    /// A crumb of the crumbs: a flat button with `name`, after `icon`
    /// where it has one, that asks the app to go to `location`.
    fn crumb(&self, name: &str, icon: Option<&str>, location: String) -> gtk::Button {
        let content = gtk::Box::new(gtk::Orientation::Horizontal, 6);
        if let Some(icon) = icon {
            // The root's icon tells nothing its name does not.
            content.append(
                &gtk::Image::builder()
                    .icon_name(icon)
                    .accessible_role(gtk::AccessibleRole::Presentation)
                    .build(),
            );
        }
        content.append(
            &gtk::Label::builder()
                .label(name)
                .ellipsize(gtk::pango::EllipsizeMode::Middle)
                .max_width_chars(i32::from(SHOWN_CHARACTERS))
                .build(),
        );
        let button = gtk::Button::builder()
            .child(&content)
            .css_classes(["flat", "crumb"])
            .build();
        if name.chars().count() > usize::from(SHOWN_CHARACTERS) {
            button.set_tooltip_text(Some(name));
        }
        button.update_property(&[Property::Label(name)]);
        self.crumb_menu_wired(&button, &location);
        let bar = self.obj();
        button.connect_clicked(glib::clone!(
            #[weak]
            bar,
            move |_| {
                // The app sets the location where it went; the crumbs stay.
                let _went: bool = bar.emit_by_name("navigate", &[&location]);
            }
        ));
        self.crumbs.append(&button);
        button
    }

    /// The context menu of the crumb `button` for `location`, on a
    /// secondary click and on a touch's long press, which point it at
    /// where they were.
    fn crumb_menu_wired(&self, button: &gtk::Button, location: &str) {
        self.crumb_locations
            .borrow_mut()
            .push((button.clone(), location.to_owned()));
        let bar = self.obj();
        let click = gtk::GestureClick::builder()
            .button(gtk::gdk::BUTTON_SECONDARY)
            .build();
        click.connect_pressed(glib::clone!(
            #[weak]
            bar,
            #[weak]
            button,
            move |click, _, x, y| {
                click.set_state(gtk::EventSequenceState::Claimed);
                bar.imp().menu_opened(&button, Some((x, y)));
            }
        ));
        button.add_controller(click);
        let press = gtk::GestureLongPress::builder()
            .touch_only(true)
            .delay_factor(2.0)
            .build();
        press.connect_pressed(glib::clone!(
            #[weak]
            bar,
            #[weak]
            button,
            move |press, x, y| {
                press.set_state(gtk::EventSequenceState::Claimed);
                bar.imp().menu_opened(&button, Some((x, y)));
            }
        ));
        button.add_controller(press);
    }

    /// The Menu key or Shift+F10: the context menu of the crumb that has
    /// the focus, pointing at the whole crumb; nothing where none has it.
    fn menu_by_key(&self) {
        let focused = self
            .obj()
            .root()
            .and_then(|root| root.focus())
            .and_then(|focus| focus.ancestor(gtk::Button::static_type()))
            .and_downcast::<gtk::Button>()
            .filter(|button| button.parent().as_ref() == Some(self.crumbs.upcast_ref()));
        if let Some(button) = focused {
            self.menu_opened(&button, None);
        }
    }

    /// Opens the context menu of the crumb `button`, where the app gave
    /// the bar one, pointing at `at` of it or at the whole crumb, once
    /// `setup-menu` has said which location it is for: the kit's context
    /// menu, held by the crumbs ([`crate::menu::context`]). While a crumb's
    /// menu is asked for, open, or not yet said closed, no other is.
    fn menu_opened(&self, button: &gtk::Button, at: Option<(f64, f64)>) {
        let bar = self.obj();
        let location = self
            .crumb_locations
            .borrow()
            .iter()
            .find(|(crumb, _)| crumb == button)
            .map(|(_, location)| location.clone());
        let (Some(model), Some(location)) = (bar.menu_model(), location) else {
            return;
        };
        if self.menu_location.borrow().is_some() {
            return;
        }
        self.menu_location.replace(Some(location.clone()));
        bar.emit_by_name::<()>("setup-menu", &[&Some(location)]);
        let menu = crate::menu::context(&*self.crumbs, button, &model, at);
        menu.connect_closed(glib::clone!(
            #[weak]
            bar,
            move |_| {
                // Told once what the menu did is done: its item's action
                // runs after the menu has closed.
                glib::idle_add_local_once(glib::clone!(
                    #[weak]
                    bar,
                    move || {
                        bar.imp().menu_location.replace(None);
                        bar.emit_by_name::<()>("setup-menu", &[&None::<String>]);
                    }
                ));
            }
        ));
        crate::menu::open(&menu);
    }

    /// Says the bar's texts in the language of the app it is in: English
    /// until it is in one (`translation::in_app_of`).
    fn translate(&self) {
        let bar = self.obj();
        let search = translation::in_app_of(&*bar, &translation::SEARCH);
        let location = translation::in_app_of(&*bar, &translation::LOCATION);
        self.crumbs.update_property(&[Property::Label(&location)]);
        self.location_entry
            .update_property(&[Property::Label(&location)]);
        self.search_entry
            .update_property(&[Property::Label(&search)]);
        self.search_entry.set_placeholder_text(Some(&search));
        self.search_button.set_tooltip_text(Some(&search));
        self.search_button
            .update_property(&[Property::Label(&search)]);
    }
}
