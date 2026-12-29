// SPDX-License-Identifier: GPL-3.0-or-later

//! Follows `gnome-text-editor`: `src/editor-search-bar.c`; ported to Rust as a gtk-rs
//! subclass.
//!
//! The search bar's subclass: its template's children, its state, its
//! actions and its keys.

use std::cell::{Cell, RefCell};
use std::sync::LazyLock;

use glib::subclass::Signal;
use gtk::prelude::*;
use gtk::subclass::prelude::*;

use super::entry::SearchEntry;
use super::{Direction, Mode};

/// The search bar's subclass.
#[derive(Debug, Default, gtk::CompositeTemplate, glib::Properties)]
#[properties(wrapper_type = super::SearchBar)]
#[template(file = "../../data/ui/search_bar.ui")]
pub struct SearchBar {
    /// The text searched for, with the match count.
    #[template_child]
    pub(super) search_entry: TemplateChild<SearchEntry>,
    /// The replacement, shown in the replace mode.
    #[template_child]
    pub(super) replace_entry: TemplateChild<gtk::Entry>,
    /// Moves to the previous match.
    #[template_child]
    pub(super) move_previous: TemplateChild<gtk::Button>,
    /// Moves to the next match.
    #[template_child]
    pub(super) move_next: TemplateChild<gtk::Button>,
    /// Switches between searching and replacing.
    #[template_child]
    pub(super) replace_mode_button: TemplateChild<gtk::ToggleButton>,
    /// Opens the search options.
    #[template_child]
    pub(super) options_button: TemplateChild<gtk::MenuButton>,
    /// Closes the search.
    #[template_child]
    pub(super) close_button: TemplateChild<gtk::Button>,
    /// Replaces the selected match.
    #[template_child]
    pub(super) replace_button: TemplateChild<gtk::Button>,
    /// Replaces every match.
    #[template_child]
    pub(super) replace_all_button: TemplateChild<gtk::Button>,
    /// Whether the bar searches or also replaces.
    #[property(get, set = Self::set_mode, explicit_notify, builder(Mode::Search))]
    pub(super) mode: Cell<Mode>,
    /// Whether there is a match to move to.
    #[property(get)]
    pub(super) can_move: Cell<bool>,
    /// Whether the selection is a match that can be replaced.
    #[property(get)]
    pub(super) can_replace: Cell<bool>,
    /// Whether there are matches to replace.
    #[property(get)]
    pub(super) can_replace_all: Cell<bool>,
    /// What is searched for, and how.
    pub(super) settings: sourceview5::SearchSettings,
    /// The view searched in.
    pub(super) view: glib::WeakRef<sourceview5::View>,
    /// The search in the view's buffer, while the bar is shown.
    pub(super) context: RefCell<Option<sourceview5::SearchContext>>,
    /// What follows the buffer while the bar is shown: its cursor and its
    /// style scheme.
    pub(super) buffer_handlers: RefCell<Vec<glib::SignalHandlerId>>,
    /// The tag that marks the selected match more strongly than the rest.
    pub(super) current_tag: RefCell<Option<gtk::TextTag>>,
    /// Where the current-match tag lies, so that only that range is cleared
    /// when the cursor moves (upstream cleared the whole buffer, #58).
    pub(super) current_range: RefCell<Option<(gtk::TextMark, gtk::TextMark)>>,
    /// The cursor and the selection's bound when the search began, which
    /// Escape returns to.
    pub(super) saved_selection: RefCell<Option<(gtk::TextMark, gtk::TextMark)>>,
    /// The character offset of the cursor when the search began, from
    /// which the first match is scrolled to.
    pub(super) offset_when_shown: Cell<i32>,
    /// Whether the first match is to be scrolled to once it is counted.
    pub(super) scroll_to_first_match: Cell<bool>,
    /// Whether closing the bar scrolls back to the cursor, after the view
    /// was scrolled to a first match the cursor did not move to.
    pub(super) jump_back_on_hide: Cell<bool>,
    /// A move asked for while the buffer was still being scanned, made
    /// once the count is known: its direction and whether it hides the bar.
    pub(super) pending_move: Cell<Option<(Direction, bool)>>,
    /// Whether an update of the current match waits for the main loop's
    /// next idle moment, so that a run of cursor moves costs one update.
    pub(super) update_pending: Cell<bool>,
}

#[glib::object_subclass]
impl ObjectSubclass for SearchBar {
    const NAME: &'static str = "AtomosTextEditorSearchBar";
    type Type = super::SearchBar;
    type ParentType = gtk::Widget;

    fn class_init(class: &mut Self::Class) {
        SearchEntry::ensure_type();
        class.bind_template();
        class.set_layout_manager_type::<gtk::BinLayout>();
        class.set_css_name("searchbar");
        class.set_accessible_role(gtk::AccessibleRole::Search);
        class.install_action("search.activate", None, |bar, _, _| bar.activate_search());
        class.install_action("search.cancel", None, |bar, _, _| bar.cancel());
        class.install_action("search.close", None, |bar, _, _| bar.request_stop());
        class.install_action(
            "search.move-next",
            Some(glib::VariantTy::BOOLEAN),
            |bar, _, hide| {
                bar.move_next(hide.and_then(glib::Variant::get::<bool>).unwrap_or(false));
            },
        );
        class.install_action(
            "search.move-previous",
            Some(glib::VariantTy::BOOLEAN),
            |bar, _, hide| {
                bar.move_previous(hide.and_then(glib::Variant::get::<bool>).unwrap_or(false));
            },
        );
        class.install_action("search.replace-one", None, |bar, _, _| bar.replace_one());
        class.install_action("search.replace-all", None, |bar, _, _| bar.replace_all());
        super::bind_keys(class);
    }

    fn instance_init(object: &glib::subclass::InitializingObject<Self>) {
        object.init_template();
    }
}

#[glib::derived_properties]
impl ObjectImpl for SearchBar {
    fn signals() -> &'static [Signal] {
        static SIGNALS: LazyLock<Vec<Signal>> = LazyLock::new(|| {
            // The bar asks to be hidden: after Enter on a match, Escape,
            // its close button, or a move asked to hide it. The page hides
            // its revealer, calls `stop` and gives the view the focus.
            vec![Signal::builder("stopped").build()]
        });
        SIGNALS.as_ref()
    }

    fn constructed(&self) {
        self.parent_constructed();
        atomos_desktop_kit::accessible::name_toggle(&self.options_button);
        self.obj().wire();
    }

    fn dispose(&self) {
        self.obj().stop();
        self.dispose_template();
        // The grid is no template child of its own: unparented here.
        while let Some(child) = gtk::prelude::WidgetExt::first_child(&*self.obj()) {
            gtk::prelude::WidgetExt::unparent(&child);
        }
    }
}

impl WidgetImpl for SearchBar {
    fn grab_focus(&self) -> bool {
        self.search_entry.grab_focus()
    }
}

impl SearchBar {
    /// Shows the replacement's widgets in the replace mode, and keeps the
    /// mode button pressed with it.
    fn set_mode(&self, mode: Mode) {
        let replacing = mode == Mode::Replace;
        // A mirror: three widgets shown together, which one binding to
        // each would say no shorter.
        self.replace_entry.set_visible(replacing);
        self.replace_button.set_visible(replacing);
        self.replace_all_button.set_visible(replacing);
        self.replace_mode_button.set_active(replacing);
        if self.mode.replace(mode) != mode {
            self.obj().notify_mode();
        }
    }
}
