// SPDX-License-Identifier: GPL-3.0-or-later

//! Follows `gnome-text-editor`: `src/editor-page.c`, `src/editor-page-actions.c`,
//! `src/editor-info-bar.c`; ported to Rust as a gtk-rs subclass, the info bar a revealer
//! around a stack in place of the deprecated `GtkInfoBar`.
//!
//! The page's subclass: its template, its parts made in code, its
//! properties and its actions (GNOME Text Editor's `EditorPage`,
//! `src/editor-page.c`, `src/editor-page-actions.c`,
//! `src/editor-info-bar.c`).

#![expect(
    clippy::disallowed_types,
    reason = "the template's stack, held by its widget's struct and given its kind by atomos_desktop_kit::motion as the widget is constructed (rulebook R20.8); the module's, since gtk4-macros' CompositeTemplate names each child's type again in an impl of its own"
)]

use std::cell::{Cell, OnceCell, RefCell};

use adw::subclass::prelude::*;
use atomos_text_editor_model::keeping::Keeping;
use gtk::prelude::*;

use crate::document::Document;
use crate::page_settings::PageSettings;
use crate::position_label::PositionLabel;
use crate::search_bar::SearchBar;
use crate::source_map::SourceMap;
use crate::source_view::SourceView;

/// The page's subclass.
#[derive(Debug, Default, gtk::CompositeTemplate, glib::Properties)]
#[template(file = "../../data/ui/page.ui")]
#[properties(wrapper_type = super::Page)]
pub struct Page {
    /// The column of the info bar, the text and the bars below it.
    #[template_child(id = "box")]
    pub(super) column: TemplateChild<gtk::Box>,
    /// The revealer of the info bar.
    #[template_child]
    pub(super) info_revealer: TemplateChild<gtk::Revealer>,
    /// The info bar's states, one page each.
    #[template_child]
    pub(super) info_stack: TemplateChild<adw::ViewStack>,
    /// Why the document could not be read.
    #[template_child]
    pub(super) failure_label: TemplateChild<gtk::Label>,
    /// What the restored draft's bar says: when it was last changed.
    #[template_child]
    pub(super) restored_draft_said: TemplateChild<gtk::Label>,
    /// What the bar of a file's restored changes says: when they were made.
    #[template_child]
    pub(super) restored_file_said: TemplateChild<gtk::Label>,
    /// Reading the file again, offered where it may succeed.
    #[template_child]
    pub(super) retry_button: TemplateChild<gtk::Button>,
    /// What a read that showed bytes as their codes did, and what saving
    /// does with them.
    #[template_child]
    pub(super) shown_label: TemplateChild<gtk::Label>,
    /// That the person may read the file but not change it, said by the
    /// encoding bar for the read-only banner while the bar is shown, where
    /// its own words do not say it.
    #[template_child]
    pub(super) read_only_said: TemplateChild<gtk::Label>,
    /// Saving a copy, offered by the encoding bar of a file the person may
    /// not change, for the read-only banner while the bar is shown.
    #[template_child]
    pub(super) read_only_copy_button: TemplateChild<gtk::Button>,
    /// The overlay over the text.
    #[template_child]
    pub(super) overlay: TemplateChild<gtk::Overlay>,
    /// The box of the text and its map.
    #[template_child]
    pub(super) view_box: TemplateChild<gtk::Box>,
    /// The changed bar's sentence that the file was changed elsewhere,
    /// hidden where it was renamed, which `renamed_said` says.
    #[template_child]
    pub(super) changed_said: TemplateChild<gtk::Label>,
    /// The changed bar's sentence that another program renamed the file, and
    /// to which name, shown only then.
    #[template_child]
    pub(super) renamed_said: TemplateChild<gtk::Label>,
    /// What the info bar of a file changed elsewhere says once a save by
    /// hand was refused over the change.
    #[template_child]
    pub(super) overwrite_refused_label: TemplateChild<gtk::Label>,
    /// Saving the text as another file, offered once a save by hand was
    /// refused over a change elsewhere.
    #[template_child]
    pub(super) save_copy_button: TemplateChild<gtk::Button>,
    /// The text's scrolled window.
    #[template_child]
    pub(super) scroller: TemplateChild<gtk::ScrolledWindow>,
    /// The progress of a load or save.
    #[template_child]
    pub(super) progress_bar: TemplateChild<gtk::ProgressBar>,
    /// The go-to-line bar's revealer.
    #[template_child]
    pub(super) go_to_line_revealer: TemplateChild<gtk::Revealer>,
    /// The line, and column, to go to.
    #[template_child]
    pub(super) go_to_line_entry: TemplateChild<gtk::Entry>,
    /// The search bar's revealer.
    #[template_child]
    pub(super) search_revealer: TemplateChild<gtk::Revealer>,
    /// The clamp the search bar sits in.
    #[template_child]
    pub(super) search_clamp: TemplateChild<adw::Clamp>,
    /// The document the page shows.
    #[property(get, construct_only)]
    pub(super) document: OnceCell<Document>,
    /// Whether the document has changes not saved.
    #[property(name = "is-modified", get = |imp: &Self| imp.document.get().is_some_and(gtk::prelude::TextBufferExt::is_modified), type = bool)]
    pub(super) is_modified: std::marker::PhantomData<bool>,
    /// The name of the document's language, or "Plain Text".
    #[property(name = "language-name", get = |imp: &Self| imp.document.get().map_or_else(String::new, super::language_name), type = String)]
    pub(super) language_name: std::marker::PhantomData<String>,
    /// The page's settings.
    #[property(get, construct_only, name = "page-settings")]
    pub(super) settings: OnceCell<PageSettings>,
    /// The program's preferences, which the page reads beside its own
    /// settings.
    #[property(get, construct_only)]
    pub(super) preferences: OnceCell<gio::Settings>,
    /// The page's title: the document's.
    #[property(get)]
    pub(super) title: RefCell<String>,
    /// Where the document's file lies, home-relative, or "Draft".
    #[property(get)]
    pub(super) subtitle: RefCell<String>,
    /// The cursor's position, as the status shows it.
    #[property(get)]
    pub(super) position: RefCell<String>,
    /// The text view.
    pub(super) view: OnceCell<SourceView>,
    /// The overview map beside the text.
    pub(super) map: OnceCell<SourceMap>,
    /// The position shown a moment after a jump.
    pub(super) position_label: OnceCell<PositionLabel>,
    /// The search bar.
    pub(super) search_bar: OnceCell<SearchBar>,
    /// The page's own actions.
    pub(super) actions: OnceCell<super::actions::Actions>,
    /// The banner that says the unsaved changes could not be kept as a
    /// draft, made the first time they could not.
    pub(super) draft_banner: OnceCell<adw::Banner>,
    /// The banner that says the text is only the part a read in part took
    /// in, made the first time it is.
    pub(super) remnant_banner: OnceCell<adw::Banner>,
    /// The banner that says why the document is in the large-file mode,
    /// made the first time it is.
    pub(super) large_file_banner: OnceCell<adw::Banner>,
    /// The banner that says the person may not change the file, made the
    /// first time they may not.
    pub(super) read_only_banner: OnceCell<adw::Banner>,
    /// The document's large-file mode as the page last showed it.
    pub(super) large_file_mode: Cell<Option<crate::document::LargeFileMode>>,
    /// The pending save by itself, the preferences' delay after the last
    /// edit (`keeping`).
    pub(super) autosave_source: RefCell<Keeping<glib::SourceId>>,
    /// Whether a save by itself failed, after which the document saves
    /// itself no more until a save by hand succeeds.
    pub(super) autosave_failed: Cell<bool>,
    /// How many questions about the document's changes are open, during
    /// which it saves itself not.
    pub(super) autosave_held: Cell<u32>,
    /// The banner that says a save by itself failed, made the first time
    /// one did.
    pub(super) autosave_banner: OnceCell<adw::Banner>,
    /// The window the page is in, held weakly as the window holds the
    /// page, and the handler that follows its focus.
    pub(super) window_handler: RefCell<Option<(glib::WeakRef<gtk::Window>, glib::SignalHandlerId)>>,
    /// The bindings of settings onto the view.
    pub(super) bindings: RefCell<Vec<glib::Binding>>,
    /// The handlers on the document.
    pub(super) handlers: RefCell<Vec<glib::SignalHandlerId>>,
    /// The handlers on the desktop's style, which outlives the page.
    pub(super) style_handlers: RefCell<Vec<glib::SignalHandlerId>>,
    /// The handlers on the preferences, which outlive the page.
    pub(super) preferences_handlers: RefCell<Vec<(gio::Settings, glib::SignalHandlerId)>>,
}

#[glib::object_subclass]
impl ObjectSubclass for Page {
    const NAME: &'static str = "AtomosTextEditorPage";
    type Type = super::Page;
    type ParentType = gtk::Widget;

    fn class_init(class: &mut Self::Class) {
        class.bind_template();
        class.set_css_name("page");
        class.set_accessible_role(gtk::AccessibleRole::Group);
        super::actions::install(class);
    }

    fn instance_init(object: &glib::subclass::InitializingObject<Self>) {
        object.init_template();
    }
}

#[glib::derived_properties]
impl ObjectImpl for Page {
    fn constructed(&self) {
        self.parent_constructed();
        atomos_desktop_kit::motion::content(&self.info_stack);
        self.obj().set_up();
    }

    fn dispose(&self) {
        for binding in self.bindings.take() {
            binding.unbind();
        }
        let document = self.obj().document();
        for handler in self.handlers.take() {
            document.disconnect(handler);
        }
        let style = adw::StyleManager::default();
        for handler in self.style_handlers.take() {
            style.disconnect(handler);
        }
        for (preferences, handler) in self.preferences_handlers.take() {
            preferences.disconnect(handler);
        }
        // The template's column, the page's one child, goes with it.
        self.dispose_template();
    }
}

impl WidgetImpl for Page {
    fn root(&self) {
        self.parent_root();
        self.obj().follow_window();
    }

    fn unroot(&self) {
        self.obj().leave_window();
        self.parent_unroot();
    }

    fn grab_focus(&self) -> bool {
        self.view
            .get()
            .is_some_and(gtk::prelude::WidgetExt::grab_focus)
    }
}
