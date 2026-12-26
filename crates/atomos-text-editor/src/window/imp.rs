// SPDX-License-Identifier: GPL-3.0-or-later

//! The window's subclass: its template, the parts made in code, its
//! properties and the handling of its close (GNOME Text Editor 51.0's
//! `EditorWindow`, `src/editor-window.c`).

#![expect(
    clippy::disallowed_types,
    reason = "the template's stacks, held by its widget's struct and each given its kind by atomos_desktop_kit::motion as the widget is constructed (rulebook R20.8); the module's, since gtk4-macros' CompositeTemplate names each child's type again in an impl of its own"
)]

use std::cell::{Cell, OnceCell, RefCell};

use adw::prelude::*;
use adw::subclass::prelude::*;

use crate::application::Windows;
use crate::folder_pane::FolderPane;
use crate::open_popover::OpenPopover;
use crate::page::Page;
use crate::properties::Panel;
use crate::statusbar::Statusbar;

/// The window's subclass.
#[derive(Debug, Default, gtk::CompositeTemplate, glib::Properties)]
#[template(file = "../../data/ui/window.ui")]
#[properties(wrapper_type = super::Window)]
pub struct Window {
    /// The layouts: wide, with the properties beside the text; narrow,
    /// with them in a bottom sheet.
    #[template_child]
    pub(super) multi_layout: TemplateChild<adw::MultiLayoutView>,
    /// The folder the window opened, as a tree.
    #[template_child]
    pub(super) folder_pane: TemplateChild<FolderPane>,
    /// Where the properties panel goes.
    #[template_child]
    pub(super) properties_box: TemplateChild<gtk::Box>,
    /// The pages, or the empty state.
    #[template_child]
    pub(super) stack: TemplateChild<adw::ViewStack>,
    /// The tab view and the status bar.
    #[template_child]
    pub(super) pages_box: TemplateChild<gtk::Box>,
    /// The tabs.
    #[template_child]
    pub(super) tab_view: TemplateChild<adw::TabView>,
    /// The tabs' overview, the window's content.
    #[template_child]
    pub(super) tab_overview: TemplateChild<adw::TabOverview>,
    /// The header bar.
    #[template_child]
    pub(super) header_bar: TemplateChild<adw::HeaderBar>,
    /// The mark of a document with changes not saved.
    #[template_child]
    pub(super) is_modified: TemplateChild<gtk::Label>,
    /// The visible document's title.
    #[template_child]
    pub(super) title: TemplateChild<gtk::Label>,
    /// The mark of a document read-only or reached as the administrator.
    #[template_child]
    pub(super) indicator: TemplateChild<gtk::Image>,
    /// Where the visible document's file lies.
    #[template_child]
    pub(super) subtitle: TemplateChild<gtk::Label>,
    /// The button that shows the folder pane, while there is a folder.
    #[template_child]
    pub(super) folder_button: TemplateChild<gtk::ToggleButton>,
    /// The button of the open popover.
    #[template_child]
    pub(super) open_button: TemplateChild<gtk::MenuButton>,
    /// The open button's face: its label, or its icon alone where the
    /// window is narrow.
    #[template_child]
    pub(super) open_button_stack: TemplateChild<gtk::Stack>,
    /// The button that leaves fullscreen.
    #[template_child]
    pub(super) restore_button: TemplateChild<gtk::Button>,
    /// The primary menu's button.
    #[template_child]
    pub(super) primary_menu: TemplateChild<gtk::MenuButton>,
    /// The primary menu, with the zoom row.
    #[template_child]
    pub(super) primary_popover: TemplateChild<gtk::PopoverMenu>,
    /// The primary menu's model.
    #[template_child]
    pub(super) primary_menu_model: TemplateChild<gio::MenuModel>,
    /// The primary menu's section of the actions apps offer on the file
    /// shown.
    #[template_child]
    pub(super) file_actions_section: TemplateChild<gio::Menu>,
    /// Where the window's toasts show.
    #[template_child]
    pub(super) toasts: TemplateChild<adw::ToastOverlay>,
    /// The button that shows the properties.
    #[template_child]
    pub(super) properties_button: TemplateChild<gtk::ToggleButton>,
    /// The wide layout's split of the folder pane and the rest.
    #[template_child]
    pub(super) folder_split: TemplateChild<adw::OverlaySplitView>,
    /// The narrow layout's folder pane, over the text.
    #[template_child]
    pub(super) narrow_folder_split: TemplateChild<adw::OverlaySplitView>,
    /// The wide layout's split of text and properties.
    #[template_child]
    pub(super) split_view: TemplateChild<adw::OverlaySplitView>,
    /// The narrow layout's sheet of the properties.
    #[template_child]
    pub(super) bottom_sheet: TemplateChild<adw::BottomSheet>,
    /// The wide layout's bars and content.
    #[template_child]
    pub(super) wide_toolbar: TemplateChild<adw::ToolbarView>,
    /// The narrow layout's bars and content.
    #[template_child]
    pub(super) narrow_toolbar: TemplateChild<adw::ToolbarView>,
    /// The application's windows, this one among them.
    pub(super) windows: OnceCell<Windows>,
    /// The open popover, made at its first use.
    open_popover: OnceCell<OpenPopover>,
    /// The Vim status bar, made at its first use.
    statusbar: OnceCell<Statusbar>,
    /// The zoom level the menu shows, made at its first use.
    zoom_label: OnceCell<gtk::Label>,
    /// The page shown.
    #[property(get, nullable, name = "visible-page")]
    pub(super) visible_page: RefCell<Option<Page>>,
    /// Whether the properties are shown.
    #[property(get, set = Self::set_show_properties, name = "show-properties")]
    pub(super) show_properties: Cell<bool>,
    /// Whether the folder pane is shown.
    #[property(get, set = Self::set_show_folder, name = "show-folder")]
    pub(super) show_folder: Cell<bool>,
    /// The bindings and handlers on the visible page.
    pub(super) page_bindings: RefCell<Vec<glib::Binding>>,
    /// The handlers on the visible page and its document, which live as
    /// long as `visible_page` holds the page.
    pub(super) page_handlers: RefCell<Vec<(glib::Object, glib::SignalHandlerId)>>,
    /// The handler on each page of the window that follows whether it is
    /// modified, for the inhibition of the logout.
    pub(super) page_watches: RefCell<Vec<(Page, glib::SignalHandlerId)>>,
    /// The session's end held off while a page is modified (the kit's
    /// `inhibit`, R23.15).
    pub(super) inhibition: RefCell<Option<atomos_desktop_kit::inhibit::Inhibitor>>,
    /// Whether the window may close without asking again: the person
    /// answered for its unsaved documents.
    pub(super) closing: Cell<bool>,
    /// Whether the person is asked about the unsaved documents, or the
    /// pages are being saved after the answer: a close requested meanwhile
    /// is that one already.
    pub(super) answering: Cell<bool>,
    /// The pointer's watch that reveals the header bar in fullscreen.
    pub(super) fullscreen_motion: OnceCell<gtk::EventControllerMotion>,
}

#[glib::object_subclass]
impl ObjectSubclass for Window {
    const NAME: &'static str = "AtomosTextEditorWindow";
    type Type = super::Window;
    type ParentType = adw::ApplicationWindow;

    fn class_init(class: &mut Self::Class) {
        FolderPane::ensure_type();
        class.bind_template();
        super::actions::install(class);
    }

    fn instance_init(object: &glib::subclass::InitializingObject<Self>) {
        object.init_template();
    }
}

#[glib::derived_properties]
impl ObjectImpl for Window {
    fn constructed(&self) {
        self.parent_constructed();
        self.obj().set_up();
    }

    fn dispose(&self) {
        // What the window put on its pages and documents goes with it, so
        // that they are freed with it.
        for binding in self.page_bindings.take() {
            binding.unbind();
        }
        for (object, handler) in self.page_handlers.take() {
            object.disconnect(handler);
        }
        for (page, handler) in self.page_watches.take() {
            page.disconnect(handler);
        }
        self.inhibition.replace(None);
        // Once the window has laid its tab view out in its other layout,
        // with the tab overview following it, libadwaita (1.7) keeps the
        // view after the window, and with it the window's bars and panels
        // (roadmap M22.450). What they hold or follow is let go here: the
        // pages, each with its view and document, move to a tab view of
        // their own, which goes with them -- each after those moved before
        // it, so that a pinned page stays among the pinned ones, as
        // libadwaita asks; the properties' panel, whose binding to the
        // visible page ended as the window began to go, is told the window
        // shows none; the open popover no longer follows the session's
        // recent documents, which it would rank again at every change; and
        // the folder pane closes its folder, whose watches would follow
        // every change below it.
        let tab_view = &*self.tab_view;
        let released = adw::TabView::new();
        for _ in 0..tab_view.n_pages() {
            tab_view.transfer_page(&tab_view.nth_page(0), &released, released.n_pages());
        }
        self.visible_page.replace(None);
        // The panel and the popover are made with the window (`set_up`).
        self.properties_box
            .first_child()
            .and_downcast::<Panel>()
            .iter()
            .for_each(|panel| panel.set_page(None::<&Page>));
        self.open_popover().set_model(None::<&gio::ListModel>);
        self.folder_pane.set_folder(None::<&gio::File>);
        self.dispose_template();
    }
}

impl WidgetImpl for Window {}

impl WindowImpl for Window {
    fn close_request(&self) -> glib::Propagation {
        let window = self.obj();
        if self.closing.get() {
            window.closed();
            return self.parent_close_request();
        }
        if self.answering.get() {
            return glib::Propagation::Stop;
        }
        if window.pages().iter().any(Page::is_modified) {
            window.close_after_asking();
            return glib::Propagation::Stop;
        }
        window.closed();
        self.parent_close_request()
    }
}

impl ApplicationWindowImpl for Window {}
impl AdwApplicationWindowImpl for Window {}

impl Window {
    /// The open popover.
    pub(super) fn open_popover(&self) -> &OpenPopover {
        self.open_popover.get_or_init(glib::Object::new)
    }

    /// The Vim status bar.
    pub(super) fn statusbar(&self) -> &Statusbar {
        self.statusbar.get_or_init(glib::Object::new)
    }

    /// The zoom level the menu shows.
    pub(super) fn zoom_label(&self) -> &gtk::Label {
        self.zoom_label.get_or_init(|| {
            let label = gtk::Label::new(Some("100%"));
            label.add_css_class("numeric");
            label
        })
    }

    /// Shows or hides the properties, in the sidebar or the sheet the
    /// layout has.
    fn set_show_properties(&self, show: bool) {
        if self.show_properties.replace(show) != show {
            self.split_view.set_show_sidebar(show);
            self.bottom_sheet.set_open(show);
            self.obj().notify_show_properties();
        }
    }

    /// Shows or hides the folder pane, beside the text or over it as the
    /// layout has it; shown only while the window has a folder.
    fn set_show_folder(&self, show: bool) {
        let show = show && self.folder_pane.folder().is_some();
        if self.show_folder.replace(show) != show {
            self.folder_split.set_show_sidebar(show);
            self.narrow_folder_split.set_show_sidebar(show);
            self.obj().notify_show_folder();
        }
    }
}
