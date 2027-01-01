// SPDX-License-Identifier: GPL-3.0-or-later

//! atomos's own.
//!
//! The page's subclass: its template's children, the view it shows and
//! the rows of each of its groups.

#![expect(
    clippy::disallowed_types,
    reason = "the template's stack, held by its widget's struct and given its kind by atomos_desktop_kit::motion as the widget is constructed (rulebook R20.8); the module's, since gtk4-macros' CompositeTemplate names each child's type again in an impl of its own"
)]

use std::cell::{OnceCell, RefCell};

use adw::subclass::prelude::*;
use atomos_system_settings_model::view::View;

use crate::sources::Sources;

/// The page's subclass.
#[derive(Debug, Default, gtk::CompositeTemplate)]
#[template(file = "../../data/ui/page.ui")]
pub struct Page {
    /// Its groups' page or its status, crossfading as the view changes
    /// from one to the other.
    #[template_child]
    pub(super) stack: TemplateChild<adw::ViewStack>,
    /// Where its groups are.
    #[template_child]
    pub(super) groups: TemplateChild<adw::PreferencesPage>,
    /// Its status.
    #[template_child]
    pub(super) status: TemplateChild<adw::StatusPage>,
    /// Where its view's pictures are decoded: the window's sources, which
    /// [`super::Page::new`] sets, and nothing else; a page made another
    /// way decodes no picture.
    pub(super) sources: OnceCell<Sources>,
    /// The view shown.
    pub(super) view: RefCell<View>,
    /// The groups shown, each with the items of its rows.
    pub(super) shown: RefCell<Vec<(adw::PreferencesGroup, gio::ListStore)>>,
    /// The meters of the groups shown, by their keys.
    pub(super) meters: RefCell<Vec<(&'static str, gtk::LevelBar)>>,
    /// What feeds the page and lives as long as it: a service's proxy.
    pub(super) kept: RefCell<Vec<glib::Object>>,
    /// The tasks that feed it, ended with it (the rulebook, R12.3).
    pub(super) tasks: RefCell<Vec<glib::JoinHandle<()>>>,
    /// The handlers it connected to what outlives it, the desktop's
    /// settings, disconnected with it.
    pub(super) watched: RefCell<Vec<(glib::Object, glib::SignalHandlerId)>>,
}

#[glib::object_subclass]
impl ObjectSubclass for Page {
    const NAME: &'static str = "AtomosSystemSettingsPage";
    type Type = super::Page;
    type ParentType = adw::NavigationPage;

    fn class_init(class: &mut Self::Class) {
        class.bind_template();
    }

    fn instance_init(object: &glib::subclass::InitializingObject<Self>) {
        object.init_template();
    }
}

impl ObjectImpl for Page {
    /// `view-shown`: a view was shown, the page's first or a new one (the
    /// navigation page's own `shown` says the page came into view).
    fn signals() -> &'static [glib::subclass::Signal] {
        static SIGNALS: std::sync::OnceLock<Vec<glib::subclass::Signal>> =
            std::sync::OnceLock::new();
        SIGNALS.get_or_init(|| vec![glib::subclass::Signal::builder("view-shown").build()])
    }

    fn constructed(&self) {
        self.parent_constructed();
        // The page's action muxer made now, before a child of the page
        // makes its own: GTK links a child's muxer to the nearest
        // ancestor's that exists when the child's is made, and not anew
        // when an ancestor makes one later, so a group a feed inserts once
        // its service answers -- after the page was drawn -- would not be
        // found from the page's rows. A child built apart and given its
        // parent later is linked as it is given it. Inserting no group
        // makes the muxer and adds nothing.
        gtk::prelude::WidgetExt::insert_action_group(
            &*self.obj(),
            "page",
            None::<&gio::ActionGroup>,
        );
        atomos_desktop_kit::motion::content(&self.stack);
    }

    fn dispose(&self) {
        self.obj().stop();
    }
}
impl WidgetImpl for Page {}
impl NavigationPageImpl for Page {}
