// SPDX-License-Identifier: GPL-3.0-or-later

//! The window's subclass: its template's children, its properties, its
//! actions and the document it holds.

use std::cell::{Cell, OnceCell, RefCell};

use adw::prelude::*;
use adw::subclass::prelude::*;
use atomos_desktop_kit::empty_state::EmptyState;
use atomos_desktop_kit::inhibit::Inhibitor;
use atomos_desktop_kit::operations::{Indicator, Operation, Operations};
use atomos_document_scanner_model::book::Book;
use atomos_document_scanner_model::options::ScanType;
use atomos_document_scanner_model::page::Page;
use atomos_document_scanner_model::scanner::{Capabilities, Scanner};
use atomos_scanner_interface::service::Stopper;

use crate::drafting::Drafted;
use crate::page_item::PageItem;
use crate::page_view::PageView;
use crate::scanning::Scanning;
use crate::settings::keys;

/// The window's subclass.
#[derive(Debug, gtk::CompositeTemplate, glib::Properties)]
#[properties(wrapper_type = super::Window)]
#[template(file = "../../data/ui/window.ui")]
pub struct Window {
    /// Where failures and the saved document are said.
    #[template_child]
    pub(super) toasts: TemplateChild<adw::ToastOverlay>,
    /// The main menu's button.
    #[template_child]
    pub(super) menu_button: TemplateChild<gtk::MenuButton>,
    /// Stop, while a scan runs.
    #[template_child]
    pub(super) stop_button: TemplateChild<gtk::Button>,
    /// Scan, and its options.
    #[template_child]
    pub(super) scan_button: TemplateChild<adw::SplitButton>,
    /// The banner of a scanner that compresses every page with loss.
    #[template_child]
    pub(super) lossy_banner: TemplateChild<adw::Banner>,
    /// The status page and the document.
    #[template_child]
    pub(super) stack: TemplateChild<adw::ViewStack>,
    /// The startup page's state: the search for the scanners, none found,
    /// or ready to scan.
    #[template_child]
    pub(super) status_page: TemplateChild<EmptyState>,
    /// The scanners' choice and its refresh.
    #[template_child]
    pub(super) device_box: TemplateChild<gtk::Box>,
    /// The scanners' choice.
    #[template_child]
    pub(super) device_drop_down: TemplateChild<gtk::DropDown>,
    /// The pages.
    #[template_child]
    pub(super) page_list: TemplateChild<gtk::ListView>,
    #[template_child]
    pub(super) crop_button: TemplateChild<gtk::MenuButton>,
    /// The window's settings.
    #[property(get, set, construct_only)]
    pub(super) settings: OnceCell<gio::Settings>,
    /// The application's work, of which each search for the scanners is
    /// one.
    #[property(get, set, construct_only)]
    pub(super) operations: OnceCell<Operations>,
    /// Whether a scan runs.
    #[property(get, set = Self::set_scanning, explicit_notify)]
    pub(super) scanning: Cell<bool>,
    /// The scan service.
    pub(super) service: RefCell<Scanning>,
    /// The document.
    pub(super) book: RefCell<Book>,
    /// The pages as the list shows them.
    pub(super) pages: gtk::SingleSelection,
    /// The pages' items, which the selection is made over.
    pub(super) store: gio::ListStore,
    /// The scanners found by the last browse.
    pub(super) scanners: RefCell<Vec<Scanner>>,
    /// The scanner chosen and what it can do, once it said.
    pub(super) capabilities: RefCell<Option<(String, Capabilities)>>,
    /// What the Scan button takes.
    pub(super) scan_type: Cell<Option<ScanType>>,
    /// What stops the scan that runs.
    pub(super) stopper: RefCell<Option<Stopper>>,
    /// Whether the person stopped a batch.
    pub(super) batch_stopped: Cell<bool>,
    /// The session's end held off while the document is unsaved.
    pub(super) inhibitor: RefCell<Option<Inhibitor>>,
    /// Whether the window closes once the document is saved.
    pub(super) close_after_save: Cell<bool>,
    /// Whether the browse runs now.
    pub(super) browsing: Cell<bool>,
    /// The operation of the browse that runs (R23.5): the search for the
    /// scanners, a look for the startup page.
    pub(super) searching: RefCell<Option<Operation>>,
    /// The pages last kept in the draft, each with its file's name.
    pub(super) drafted: RefCell<Vec<Drafted>>,
    /// The number the next page file of the draft is tried with.
    pub(super) draft_number: Cell<u64>,
    /// The draft's keeping, waiting for the edits to settle.
    pub(super) draft_timer: RefCell<Option<glib::SourceId>>,
    /// Whether the draft is being read back now.
    pub(super) restoring: Cell<bool>,
    /// Whether the list of scanners is being replaced, in which the
    /// scanners' choice asks nothing of the scanner shown.
    pub(super) listing: Cell<bool>,
}

impl Default for Window {
    fn default() -> Self {
        let store = gio::ListStore::new::<PageItem>();
        Self {
            toasts: TemplateChild::default(),
            menu_button: TemplateChild::default(),
            stop_button: TemplateChild::default(),
            scan_button: TemplateChild::default(),
            lossy_banner: TemplateChild::default(),
            stack: TemplateChild::default(),
            status_page: TemplateChild::default(),
            device_box: TemplateChild::default(),
            device_drop_down: TemplateChild::default(),
            page_list: TemplateChild::default(),
            crop_button: TemplateChild::default(),
            settings: OnceCell::default(),
            operations: OnceCell::default(),
            scanning: Cell::default(),
            service: RefCell::default(),
            book: RefCell::default(),
            pages: gtk::SingleSelection::new(Some(store.clone())),
            store,
            scanners: RefCell::default(),
            capabilities: RefCell::default(),
            scan_type: Cell::default(),
            stopper: RefCell::default(),
            batch_stopped: Cell::default(),
            inhibitor: RefCell::default(),
            close_after_save: Cell::default(),
            browsing: Cell::default(),
            searching: RefCell::default(),
            drafted: RefCell::default(),
            draft_number: Cell::default(),
            draft_timer: RefCell::default(),
            restoring: Cell::default(),
            listing: Cell::default(),
        }
    }
}

impl Window {
    /// Shows Stop instead of Scan while a scan runs.
    fn set_scanning(&self, scanning: bool) {
        if self.scanning.replace(scanning) != scanning {
            self.stop_button.set_visible(scanning);
            self.scan_button.set_visible(!scanning);
            self.obj().notify_scanning();
            self.obj().update_actions();
        }
    }
}

#[glib::object_subclass]
impl ObjectSubclass for Window {
    const NAME: &'static str = "AtomosDocumentScannerWindow";
    type Type = super::Window;
    type ParentType = adw::ApplicationWindow;

    fn class_init(class: &mut Self::Class) {
        EmptyState::ensure_type();
        Indicator::ensure_type();
        PageView::ensure_type();
        class.bind_template();
        class.install_action(
            "win.scan",
            Some(glib::VariantTy::STRING),
            // The action's type holds its word; `scan` takes a word it does
            // not know as the scan type now chosen.
            |window, _, word| window.scan(word.and_then(glib::Variant::str).unwrap_or_default()),
        );
        class.install_action("win.stop", None, |window, _, _| window.stop());
        class.install_action("win.save", None, |window, _, _| window.save(false));
        class.install_action("win.new-document", None, |window, _, _| {
            window.new_document();
        });
        class.install_action("win.refresh-devices", None, |window, _, _| window.browse());
        class.install_action("win.rotate-left", None, |window, _, _| {
            window.change_page(Page::rotate_left);
        });
        class.install_action("win.rotate-right", None, |window, _, _| {
            window.change_page(Page::rotate_right);
        });
        class.install_action("win.rotate-crop", None, |window, _, _| {
            window.change_page(Page::rotate_crop);
        });
        class.install_action("win.delete-page", None, |window, _, _| window.delete_page());
        class.install_action("win.reorder", None, |window, _, _| window.ask_reorder());
        class.install_action("win.move-left", None, |window, _, _| window.move_page(-1));
        class.install_action("win.move-right", None, |window, _, _| window.move_page(1));
    }

    fn instance_init(object: &glib::subclass::InitializingObject<Self>) {
        object.init_template();
    }
}

#[glib::derived_properties]
impl ObjectImpl for Window {
    fn constructed(&self) {
        self.parent_constructed();
        // The status page and the document are states of one view: one
        // crossfades into the other.
        atomos_desktop_kit::motion::content(&self.stack);
        self.obj().build();
    }

    fn dispose(&self) {
        // The search for the scanners ends with the window.
        if let Some(operation) = self.searching.take() {
            operation.cancelled();
        }
        // GTK 4.18 keeps an application window's action group after the
        // window is freed, and forwards its actions' state to it; the
        // settings' action changes with its key from anywhere, so it goes
        // with the window.
        self.obj().remove_action(keys::DOCUMENT_TYPE);
    }
}

impl WidgetImpl for Window {}

impl WindowImpl for Window {
    /// Asks before a document with changes is closed (upstream's
    /// `window_close_request_cb`).
    fn close_request(&self) -> glib::Propagation {
        if self.obj().ask_before_closing() {
            return glib::Propagation::Stop;
        }
        self.parent_close_request()
    }
}

impl ApplicationWindowImpl for Window {}

impl AdwApplicationWindowImpl for Window {}
