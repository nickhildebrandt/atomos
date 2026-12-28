// SPDX-License-Identifier: GPL-3.0-or-later

//! The window (upstream's `AppWindow`, `src/app-window.vala`, and the
//! scanning half of `src/simple-scan.vala`): the scanners found and the
//! one chosen, the scans and the pages they bring, the page selected
//! turned, cropped, moved or deleted, and the document saved. A page's
//! context menu offers those edits; a secondary click or a touch held on
//! a page selects it first, as the edits act on the page selected.
//!
//! Every call to the scan service and every page decoded runs on a worker
//! ([`crate::scanning`]). A scan brings its pages one by one; each is
//! taken in as the scanner sent it and shown as soon as its picture is
//! decoded. A scanner whose key nobody confirmed is confirmed in a dialog
//! that shows its fingerprints to compare, and the scan starts again once
//! it is. Every failure is a dialog of a heading and a sentence saying
//! what to do ([`atomos_document_scanner_model::advice`]); a scan the
//! person stopped is none. While the document has changes not saved, the
//! session's end asks first, and so does closing the window or starting
//! a new document, as upstream asks. The document is kept in a draft
//! ([`crate::drafting`]) half a second after each change, read back
//! without a question when the window opens again (the rulebook, R22.13),
//! and ended once it is saved, or discarded after the person was asked.
//! A draft the decode helper failed on at the start is held and read back
//! again as the next change is kept: its pages then go before the
//! document's own, or, the helper failing again, the person is told once
//! that they are kept for later -- and, the draft then refused, that they
//! are lost.

mod imp;

use std::path::{Path, PathBuf};

use adw::prelude::*;
use adw::subclass::prelude::*;
use atomos_desktop_kit::inhibit::{Inhibitor, Reason};
use atomos_desktop_kit::label;
use atomos_document_scanner_model::advice::{self, Advice};
use atomos_document_scanner_model::book::Every;
use atomos_document_scanner_model::export::{self, Kind, Saving};
use atomos_document_scanner_model::options::{self, Choices, DocumentType, PageSide, ScanType};
use atomos_document_scanner_model::page::{CropChoice, Page};
use atomos_document_scanner_model::pixels::{Pixels, Rectangle};
use atomos_document_scanner_model::scanner::{Key, Refusal, Request, Scanner};
use atomos_drafts::{Confirmation, Ending, Newer};
use atomos_journal::Priority;
use atomos_journal::message::document_scanner::{
    DOCUMENT_SCANNER_DOCUMENT_NOT_SAVED, DOCUMENT_SCANNER_PAGE_NOT_SHOWN,
    DOCUMENT_SCANNER_SCAN_REFUSED,
};
use atomos_quantity_notation::paper;
use atomos_scanner_interface::service::{self, Scan, Scanned};

use crate::drafting::{self, Drafts, Kept};
use crate::messages;
use crate::page_item::PageItem;
use crate::page_view::PageView;
use crate::scanning::{self, Panicked, Scanning};
use crate::settings::keys;

/// How long the edits are let settle before the document is kept in the
/// draft: well within the two seconds the rulebook allows (R22.13).
const DRAFT_SETTLING: std::time::Duration = std::time::Duration::from_millis(500);

glib::wrapper! {
    /// The Document Scanner's window.
    pub struct Window(ObjectSubclass<imp::Window>)
        @extends adw::ApplicationWindow, gtk::ApplicationWindow, gtk::Window, gtk::Widget,
        @implements gio::ActionGroup, gio::ActionMap, gtk::Accessible, gtk::Buildable,
            gtk::ConstraintTarget, gtk::Native, gtk::Root, gtk::ShortcutManager;
}

impl Window {
    /// A window of `application`, keeping its state in `settings`, scanning
    /// through `scanning`. The scanners are looked for at once.
    #[must_use]
    pub fn new(
        application: &adw::Application,
        settings: &gio::Settings,
        scanning: Scanning,
    ) -> Self {
        let window: Self = glib::Object::builder()
            .property("application", application)
            .property("settings", settings)
            .build();
        window.imp().service.replace(scanning);
        window.say_unkept();
        window.add_setting_actions();
        window.restore_draft();
        window.browse();
        window
    }

    /// Whether a keep of the draft is asked and not yet answered, and
    /// whether a change made since waits for that answer: for the tests.
    #[must_use]
    pub fn draft_keeping(&self) -> (bool, bool) {
        let imp = self.imp();
        (imp.draft_keeping.get(), imp.draft_again.get())
    }

    /// Whether the window waits for the scan service or a page's picture:
    /// for the tests.
    #[must_use]
    pub fn is_busy(&self) -> bool {
        let imp = self.imp();
        imp.browsing.get()
            || imp.restoring.get()
            || imp.scanning.get()
            || imp.capabilities.borrow().is_none() && !imp.scanners.borrow().is_empty()
            || self.items().iter().any(|item| item.texture().is_none())
    }

    /// The page items, in order.
    #[must_use]
    pub fn items(&self) -> Vec<PageItem> {
        self.store()
            .iter::<PageItem>()
            .filter_map(Result::ok)
            .collect()
    }

    /// The document's pages.
    #[must_use]
    pub fn pages(&self) -> Vec<Page> {
        self.imp().book.borrow().pages().to_vec()
    }

    /// Whether the document has changes not saved.
    #[must_use]
    pub fn changed(&self) -> bool {
        self.imp().book.borrow().changed()
    }

    /// The name of the status page and the document shown: `startup` or
    /// `document`.
    #[must_use]
    pub fn stack_page(&self) -> String {
        self.imp()
            .stack
            .visible_child_name()
            .map_or_else(String::new, String::from)
    }

    /// The pages' list.
    fn store(&self) -> gio::ListStore {
        self.imp().store.clone()
    }

    /// The service.
    fn service(&self) -> Scanning {
        self.imp().service.borrow().clone()
    }

    /// Names what GTK and libadwaita leave unnamed to a screen reader: the
    /// crop button's inner toggle (the kit names the primary menu's), and
    /// the Scan button's arrow, by its dropdown tooltip.
    fn name_buttons(&self) {
        let imp = self.imp();
        atomos_desktop_kit::accessible::name_toggle(&imp.crop_button);
        atomos_desktop_kit::accessible::name_split_button(&imp.scan_button);
    }

    /// Wires what the template cannot: the pages' list and its factory,
    /// a page's context menu, the scanners' choice, and the actions' state.
    fn build(&self) {
        let imp = self.imp();
        self.name_buttons();
        self.page_list_built();
        imp.pages.connect_selected_notify(glib::clone!(
            #[weak(rename_to = window)]
            self,
            move |_| {
                // A page's menu acts on the page selected: another page
                // selected -- a scan's new page -- takes the menu away.
                atomos_desktop_kit::menu::close(&*window.imp().menu_host);
                window.update_actions();
            }
        ));
        imp.device_drop_down
            .set_model(Some(&gtk::StringList::new(&[])));
        imp.device_drop_down.connect_selected_notify(glib::clone!(
            #[weak(rename_to = window)]
            self,
            move |_| {
                if !window.imp().listing.get() {
                    window.device_chosen();
                }
            }
        ));
        let scan_type = gio::SimpleAction::new_stateful(
            "scan-type",
            Some(glib::VariantTy::STRING),
            &ScanType::Single.word().to_variant(),
        );
        scan_type.connect_change_state(glib::clone!(
            #[weak(rename_to = window)]
            self,
            move |action, state| {
                if let Some(kind) = state.and_then(glib::Variant::str).and_then(ScanType::of) {
                    action.set_state(&kind.word().to_variant());
                    window.set_scan_type(kind);
                }
            }
        ));
        self.add_action(&scan_type);
        self.add_crop();
        self.set_scan_type(ScanType::Single);
        self.update_actions();
    }

    /// The crop action, its state the crop of the page selected, and the
    /// crop menu's papers between None and Custom: the one catalogue's, in
    /// its order, each by its name in the person's language (§5d rule 55).
    fn add_crop(&self) {
        let crop = gio::SimpleAction::new_stateful(
            "crop",
            Some(glib::VariantTy::STRING),
            &CropChoice::None.word().to_variant(),
        );
        crop.connect_change_state(glib::clone!(
            #[weak(rename_to = window)]
            self,
            move |action, state| {
                if let Some(choice) = state.and_then(glib::Variant::str).and_then(CropChoice::of) {
                    action.set_state(&choice.word().to_variant());
                    window.change_page(|page| page.set_crop(choice));
                }
            }
        ));
        self.add_action(&crop);
        let notation = atomos_desktop_kit::numbers::notation();
        for (position, paper) in (1..).zip(paper::PAPERS) {
            label::insert_entry(
                &self.imp().crop_papers,
                position,
                label::Label::of(paper.title),
                &format!("win.crop({})", paper.name.to_variant().print(true)),
                |_| paper.titled(&notation),
            );
        }
    }

    /// The pages' list: its factory -- each page's view, its crop dragged,
    /// its selection shown, its context menu's gestures -- its model, and
    /// a page's context menu.
    fn page_list_built(&self) {
        let imp = self.imp();
        let factory = gtk::SignalListItemFactory::new();
        let window = self.downgrade();
        factory.connect_setup(move |_, object| {
            let Some(item) = object.downcast_ref::<gtk::ListItem>() else {
                return;
            };
            let view = PageView::default();
            let window = window.clone();
            view.connect_closure(
                "crop-dragged",
                false,
                glib::closure_local!(move |view: PageView,
                                           x: f64,
                                           y: f64,
                                           width: f64,
                                           height: f64| {
                    if let Some(window) = window.upgrade() {
                        window.cropped(&view, (x, y, width, height));
                    }
                }),
            );
            item.connect_selected_notify(glib::clone!(
                #[weak]
                view,
                move |item| view.set_selected(item.is_selected())
            ));
            page_gestures(item, &view);
            item.set_child(Some(&view));
        });
        factory.connect_bind(|_, object| {
            let Some(item) = object.downcast_ref::<gtk::ListItem>() else {
                return;
            };
            if let Some(view) = item.child().and_downcast::<PageView>() {
                view.show(item.item().and_downcast::<PageItem>().as_ref());
                view.set_selected(item.is_selected());
            }
        });
        factory.connect_unbind(|_, object| {
            if let Some(view) = object
                .downcast_ref::<gtk::ListItem>()
                .and_then(gtk::ListItem::child)
                .and_downcast::<PageView>()
            {
                view.show(None);
            }
        });
        imp.page_list.set_factory(Some(&factory));
        imp.page_list.set_model(Some(&imp.pages));
        self.add_page_menu();
    }

    /// A page's context menu: its crop submenu given the crop menu's
    /// choices, the one model of them, and the menu key and Shift+F10
    /// opening it where the list has the focus.
    fn add_page_menu(&self) {
        let imp = self.imp();
        let crop = &*imp.crop_menu;
        for section in
            (0..crop.n_items()).filter_map(|index| crop.item_link(index, gio::MENU_LINK_SECTION))
        {
            imp.page_crop_menu.append_section(None, &section);
        }
        let keys = gtk::ShortcutController::new();
        for key in ["<Shift>F10", "Menu"] {
            keys.add_shortcut(gtk::Shortcut::new(
                gtk::ShortcutTrigger::parse_string(key),
                Some(gtk::NamedAction::new("win.page-menu")),
            ));
        }
        imp.page_list.add_controller(keys);
    }

    /// Opens the context menu of the page selected, held by the pages'
    /// host (the rulebook, R23.18): at `at`, a point of the view of the
    /// page pressed, or along the list where a key opens it. Without a
    /// page selected, none opens.
    fn show_page_menu(&self, at: Option<(&gtk::Widget, (f64, f64))>) {
        let imp = self.imp();
        if self.selected_index().is_none() {
            return;
        }
        let list = imp.page_list.upcast_ref::<gtk::Widget>();
        let (owner, point) = at.map_or((list, None), |(view, point)| (view, Some(point)));
        atomos_desktop_kit::menu::open(&atomos_desktop_kit::menu::context(
            &*imp.menu_host,
            owner,
            &*imp.page_menu,
            point,
        ));
    }

    /// The text or image choice, kept in the settings.
    fn add_setting_actions(&self) {
        atomos_desktop_kit::settings::action(self, &self.settings(), keys::DOCUMENT_TYPE);
    }

    /// Makes `kind` what the Scan button takes, its tooltip saying so.
    fn set_scan_type(&self, kind: ScanType) {
        let imp = self.imp();
        imp.scan_type.set(Some(kind));
        imp.scan_button
            .set_tooltip_text(Some(&messages::translated(match kind {
                ScanType::Single => messages::SCAN_SINGLE,
                ScanType::Feeder | ScanType::Batch => messages::SCAN_MULTIPLE,
            })));
        self.update_lossy();
    }

    /// Enables what can be done now.
    fn update_actions(&self) {
        let imp = self.imp();
        let scanning = imp.scanning.get();
        let selected = self.selected_index().is_some();
        let has_pages = !imp.book.borrow().is_empty();
        let ready = imp.capabilities.borrow().is_some();
        self.action_set_enabled("win.scan", ready && !scanning);
        self.action_set_enabled("win.stop", scanning);
        self.action_set_enabled("win.save", has_pages && !scanning);
        self.action_set_enabled("win.new-document", has_pages && !scanning);
        for action in [
            "win.rotate-left",
            "win.rotate-right",
            "win.delete-page",
            "win.move-left",
            "win.move-right",
            "win.rotate-crop",
            "win.crop",
            "win.page-menu",
        ] {
            self.action_set_enabled(action, selected);
        }
        self.action_set_enabled("win.reorder", has_pages && !scanning);
        let choice = self
            .selected_index()
            .and_then(|index| imp.book.borrow().page(index).map(Page::crop_choice))
            .unwrap_or(CropChoice::None);
        if let Some(crop) = self
            .lookup_action("crop")
            .and_downcast::<gio::SimpleAction>()
        {
            crop.set_state(&choice.word().to_variant());
        }
        if !scanning && has_pages && imp.stack.visible_child_name().as_deref() != Some("document") {
            imp.stack.set_visible_child_name("document");
        }
    }

    /// The index of the page selected.
    fn selected_index(&self) -> Option<usize> {
        let selected = self.imp().pages.selected();
        (selected != gtk::INVALID_LIST_POSITION)
            .then(|| usize::try_from(selected).ok())
            .flatten()
    }

    /// Says the status page's `title` and, where there is one, `sentence`.
    fn status(&self, title: atomos_gettext::Message, sentence: Option<atomos_gettext::Message>) {
        let imp = self.imp();
        imp.status_page.set_title(&messages::translated(title));
        imp.status_label.set_visible(sentence.is_some());
        if let Some(sentence) = sentence {
            imp.status_label.set_label(&messages::translated(sentence));
        }
    }

    /// Looks for the scanners (upstream's "Refresh Device List").
    pub fn browse(&self) {
        let imp = self.imp();
        if imp.browsing.replace(true) {
            return;
        }
        self.status(messages::SEARCHING, None);
        imp.device_box.set_visible(false);
        let service = self.service();
        self.after(async move { service.scanners().await }, |window, found| {
            window.imp().browsing.set(false);
            if let Ok(found) = found {
                window.found(found);
            } else {
                window.found(Ok(Vec::new()));
                window.alert(&panicked(Work::Scan));
            }
        });
    }

    /// Waits for `work`, then hands its outcome to `then` with the window,
    /// where the window still is. The window is held weakly across the
    /// wait, as the Text Editor's is: a window closed meanwhile is freed,
    /// and the session it holds off is let go with it (measurement 0461).
    fn after<T: 'static>(
        &self,
        work: impl Future<Output = T> + 'static,
        then: impl FnOnce(&Self, T) + 'static,
    ) {
        let window = self.downgrade();
        glib::spawn_future_local(async move {
            let outcome = work.await;
            if let Some(window) = window.upgrade() {
                then(&window, outcome);
            }
        });
    }

    /// Shows the scanners `found`, the one last scanned from chosen again.
    fn found(&self, found: Result<Vec<Scanner>, service::Error>) {
        let imp = self.imp();
        let scanners = match found {
            Ok(scanners) => scanners,
            Err(error) => {
                self.failed(&error);
                Vec::new()
            }
        };
        let names: Vec<String> = scanners.iter().map(Scanner::shown_name).collect();
        let names: Vec<&str> = names.iter().map(String::as_str).collect();
        let chosen = self.settings().string(keys::SELECTED_DEVICE);
        let index = scanners
            .iter()
            .position(|scanner| scanner.id == chosen.as_str())
            .unwrap_or(0);
        let empty = scanners.is_empty();
        imp.scanners.replace(scanners);
        imp.capabilities.replace(None);
        // The list replaced and the remembered scanner chosen without the
        // choice asking each step: the scanner chosen is asked once, below.
        imp.listing.set(true);
        imp.device_drop_down
            .set_model(Some(&gtk::StringList::new(&names)));
        imp.device_drop_down
            .set_selected(u32::try_from(index).unwrap_or(0));
        imp.listing.set(false);
        if empty {
            self.status(messages::NO_SCANNERS, Some(messages::CHECK_SCANNER));
            self.update_actions();
            return;
        }
        self.status(messages::READY, None);
        imp.device_box.set_visible(true);
        self.device_chosen();
    }

    /// Asks the scanner chosen what it can do.
    fn device_chosen(&self) {
        let imp = self.imp();
        let index = usize::try_from(imp.device_drop_down.selected()).unwrap_or(usize::MAX);
        let Some(scanner) = imp.scanners.borrow().get(index).cloned() else {
            return;
        };
        let _ = self
            .settings()
            .set_string(keys::SELECTED_DEVICE, &scanner.id);
        imp.capabilities.replace(None);
        self.update_actions();
        let service = self.service();
        let id = scanner.id.clone();
        self.after(
            async move { service.capabilities(id).await },
            move |window, answer| {
                // An answer for a scanner no longer chosen is not this one's.
                if window.chosen().as_deref() != Some(scanner.id.as_str()) {
                    return;
                }
                match answer {
                    Err(Panicked { .. }) => window.alert(&panicked(Work::Scan)),
                    Ok(Ok(capabilities)) => {
                        window
                            .imp()
                            .capabilities
                            .replace(Some((scanner.id, capabilities)));
                        window.update_lossy();
                        window.update_actions();
                    }
                    Ok(Err(error)) => {
                        window.refused(&error, Some(&scanner.id), None);
                    }
                }
            },
        );
    }

    /// The id of the scanner the list shows chosen.
    fn chosen(&self) -> Option<String> {
        let imp = self.imp();
        let index = usize::try_from(imp.device_drop_down.selected()).unwrap_or(usize::MAX);
        imp.scanners
            .borrow()
            .get(index)
            .map(|scanner| scanner.id.clone())
    }

    /// Says in a banner under the lossy one that the scanned pages are not
    /// kept until they are saved, and why, where the draft's store has no
    /// place (R13.2: a banner for a state that lasts). Made only then, so
    /// that every other window is as it was.
    fn say_unkept(&self) {
        let Some(why) = self
            .service()
            .drafts()
            .and_then(|drafts| drafts.unkept().map(str::to_owned))
        else {
            return;
        };
        let imp = self.imp();
        let banner = adw::Banner::new(&messages::filled(messages::PAGES_UNKEPT, &[&why]));
        // The template's banner always lies in the toolbar's top bars.
        imp.lossy_banner
            .parent()
            .iter()
            .for_each(|bars| banner.insert_after(bars, Some(&*imp.lossy_banner)));
        banner.set_revealed(true);
    }

    /// Shows the banner where the source the Scan button takes from
    /// compresses every page with loss (SC-11).
    fn update_lossy(&self) {
        let imp = self.imp();
        let input = imp.scan_type.get().unwrap_or(ScanType::Single).input();
        let lossy = imp
            .capabilities
            .borrow()
            .as_ref()
            .and_then(|(_, capabilities)| capabilities.source(input))
            .is_some_and(|source| !source.lossless);
        imp.lossy_banner
            .set_title(&messages::translated(messages::LOSSY_ONLY));
        imp.lossy_banner.set_revealed(lossy);
    }

    /// The person's choices, as the settings keep them.
    fn choices(&self, scan_type: ScanType) -> Choices {
        let settings = self.settings();
        let dpi = |key| u32::try_from(settings.int(key)).unwrap_or(0);
        let paper = (
            u32::try_from(settings.int(keys::PAPER_WIDTH)).unwrap_or(0),
            u32::try_from(settings.int(keys::PAPER_HEIGHT)).unwrap_or(0),
        );
        Choices {
            scan_type,
            document_type: DocumentType::of(&settings.string(keys::DOCUMENT_TYPE))
                .unwrap_or(DocumentType::Photo),
            text_resolution: dpi(keys::TEXT_DPI),
            photo_resolution: dpi(keys::PHOTO_DPI),
            page_side: PageSide::of(&settings.string(keys::PAGE_SIDE)).unwrap_or(PageSide::Both),
            paper: (paper.0 > 0 && paper.1 > 0).then_some(paper),
        }
    }

    /// Scans as `word` says: `current` for what the Scan button takes, or
    /// a scan type's word.
    fn scan(&self, word: &str) {
        let imp = self.imp();
        // A scan type's word chosen through the action, so that the Scan
        // Options menu shows it; `current` is no state and changes nothing.
        self.change_action_state("scan-type", &word.to_variant());
        let kind = imp.scan_type.get().unwrap_or(ScanType::Single);
        let Some((scanner, capabilities)) = imp.capabilities.borrow().clone() else {
            return;
        };
        if imp.scanning.get() {
            return;
        }
        match options::request(&scanner, &capabilities, &self.choices(kind)) {
            Ok(request) => {
                imp.batch_stopped.set(false);
                self.begin(request, kind);
            }
            Err(unoffered) => self.alert(&advice::of_unoffered(unoffered)),
        }
    }

    /// Begins the scan `request` asks, of `kind`.
    fn begin(&self, request: Request, kind: ScanType) {
        self.set_scanning(true);
        let service = self.service();
        let asked = request.clone();
        self.after(
            async move { service.begin(asked).await },
            move |window, begun| match begun {
                Ok(Ok((scan, stopper))) => {
                    // Stop pressed while the scan began ends it now.
                    if window.imp().batch_stopped.get() {
                        stopper.stop();
                    }
                    window.imp().stopper.replace(Some(stopper));
                    window.pages_of(scan, request, kind, false);
                }
                Ok(Err(error)) => {
                    window.set_scanning(false);
                    let scanner = request.scanner.clone();
                    window.refused(&error, Some(&scanner), Some((request, kind)));
                }
                // The worker panicked as the scan began: the scan was the
                // worker's, and went with it.
                Err(Panicked { .. }) => window.scan_panicked(),
            },
        );
    }

    /// Takes in the pages of `scan`, which `request` asked, one after the
    /// other until it ends; `brought` whether it brought one yet.
    fn pages_of(&self, scan: Scan, request: Request, kind: ScanType, brought: bool) {
        let service = self.service();
        self.after(
            async move { service.next_page(scan).await },
            move |window, next| match next {
                Ok((scan, Ok(Some(scanned)))) => window.take_in(scan, scanned, request, kind),
                Ok((_, Ok(None))) => window.scan_ended(request, kind, brought),
                Ok((_, Err(error))) => {
                    window.imp().stopper.replace(None);
                    window.set_scanning(false);
                    let scanner = request.scanner.clone();
                    window.refused(&error, Some(&scanner), Some((request, kind)));
                }
                // The worker panicked while the scan ran: the scan was the
                // worker's, and went with it.
                Err(Panicked { .. }) => window.scan_panicked(),
            },
        );
    }

    /// Takes in `scanned`, the page `scan` brought, decoded once by the
    /// decode helper on a worker -- a page it refuses said, and not kept --
    /// and then the rest of `scan`'s pages.
    fn take_in(&self, scan: Scan, scanned: Scanned, request: Request, kind: ScanType) {
        let resolution = request.resolution.unwrap_or(300);
        let service = self.service();
        self.after(
            async move {
                service
                    .taken(scanned.format, scanned.bytes, resolution)
                    .await
            },
            move |window, taken| {
                match taken {
                    Ok(Ok((page, preview))) => window.take(page, preview),
                    Ok(Err(undecodable)) => {
                        window.alert(&advice::of_page(&undecodable, resolution));
                    }
                    // The worker panicked as it decoded the page: the page
                    // went with it, the scan goes on.
                    Err(Panicked { .. }) => window.alert(&panicked(Work::Show)),
                }
                window.pages_of(scan, request, kind, true);
            },
        );
    }

    /// Says that the worker panicked as a scan began or while it ran, the
    /// scan gone with it.
    fn scan_panicked(&self) {
        self.imp().stopper.replace(None);
        self.set_scanning(false);
        self.alert(&panicked(Work::Scan));
    }

    /// After a scan `request` asked of `kind` ended, `brought` whether it
    /// brought a page: a batch scans again after its pause until it is
    /// stopped or a scan brings no page.
    fn scan_ended(&self, request: Request, kind: ScanType, brought: bool) {
        let imp = self.imp();
        imp.stopper.replace(None);
        // A batch scans again only after a scan that brought a page: one
        // that brought none would ask for nothing again and again.
        if kind == ScanType::Batch && brought && !imp.batch_stopped.get() {
            // The pause in which the person turns the page (upstream's
            // `page-delay`).
            let pause = u64::try_from(self.settings().int(keys::PAGE_DELAY)).unwrap_or(0);
            glib::timeout_add_local_once(
                std::time::Duration::from_millis(pause),
                glib::clone!(
                    #[weak(rename_to = window)]
                    self,
                    move || {
                        if window.imp().batch_stopped.get() {
                            window.set_scanning(false);
                        } else {
                            window.set_scanning(false);
                            window.begin(request, kind);
                        }
                    }
                ),
            );
            return;
        }
        self.set_scanning(false);
    }

    /// Ends the scan that runs, and a batch's next.
    fn stop(&self) {
        let imp = self.imp();
        imp.batch_stopped.set(true);
        if let Some(stopper) = imp.stopper.borrow().as_ref() {
            stopper.stop();
        }
    }

    /// Takes `page` into the document, its picture for the screen
    /// `preview`, and selects it.
    fn take(&self, page: Page, preview: Pixels) {
        let imp = self.imp();
        imp.book.borrow_mut().append(page.clone());
        self.reshown_with(Some((page, preview)));
        imp.pages
            .set_selected(self.store().n_items().saturating_sub(1));
    }

    /// An item of `page`: its picture `preview` where the page was just
    /// decoded, else decoded again on a worker and shown once it is.
    fn item_of(&self, page: Page, preview: Option<Pixels>) -> PageItem {
        let item = PageItem::new(page.clone());
        if let Some(preview) = preview {
            item.set_texture(Some(scanning::texture(&preview)));
            return item;
        }
        let page_of_item = page.clone();
        let shown = item.clone();
        let service = self.service();
        self.after(
            async move { service.preview(page).await },
            move |window, preview| match preview {
                Ok(Ok(pixels)) => shown.set_texture(Some(scanning::texture(&pixels))),
                Err(Panicked { .. }) => {
                    window.drop_page(&page_of_item);
                    window.alert(&panicked(Work::Show));
                }
                // A helper that failed -- past its time under load, or
                // unable to start -- judged nothing of the page, which was
                // decoded whole as it was taken in: it stays in the
                // document, shown as paper until it is decoded again, and
                // is saved as it was sent.
                Ok(Err(undecodable)) if undecodable.helper_failed() => {
                    atomos_journal::say(
                        Priority::Warning,
                        &DOCUMENT_SCANNER_PAGE_NOT_SHOWN,
                        format_args!(
                            "a page's picture could not be made: {}",
                            atomos_desktop_kit::journal::said(&undecodable)
                        ),
                    );
                }
                Ok(Err(undecodable)) => {
                    // A page the helper refuses is no page of the document:
                    // taken out, and said.
                    window.drop_page(&page_of_item);
                    window.alert(&advice::of_page(
                        &undecodable,
                        page_of_item.scan().resolution(),
                    ));
                }
            },
        );
        item
    }

    /// Removes `page` from the document, where it still is in it.
    fn drop_page(&self, page: &Page) {
        let index = self
            .pages()
            .iter()
            .position(|shown| std::ptr::eq(shown.scan(), page.scan()));
        self.imp()
            .book
            .borrow_mut()
            .delete(index.unwrap_or(usize::MAX));
        self.reshown();
    }

    /// Changes the page selected by `change`, and shows it changed.
    fn change_page(&self, change: impl FnOnce(&mut Page)) {
        let Some(index) = self.selected_index() else {
            return;
        };
        self.imp().book.borrow_mut().change(index, change);
        self.reshown();
    }

    /// Asks how to reorder the pages (upstream's Reorder Pages dialog):
    /// each of its five reorderings is a response.
    fn ask_reorder(&self) {
        let dialog =
            adw::AlertDialog::new(Some(&messages::translated(messages::REORDER_TITLE)), None);
        label::add_responses(
            &dialog,
            &[
                ("cancel", messages::CANCEL),
                ("combine", messages::COMBINE_SIDES),
                ("combine-reverse", messages::COMBINE_SIDES_REVERSE),
                ("flip-odd", messages::FLIP_ODD),
                ("flip-even", messages::FLIP_EVEN),
                ("reverse", messages::REVERSE),
            ],
            messages::translated,
        );
        dialog.set_prefer_wide_layout(false);
        dialog.set_close_response("cancel");
        dialog.connect_response(
            None,
            glib::clone!(
                #[weak(rename_to = window)]
                self,
                move |_, response| window.reorder(response)
            ),
        );
        dialog.present(Some(self));
    }

    /// Reorders the pages as `how` names: `combine`, `combine-reverse`,
    /// `flip-odd`, `flip-even` or `reverse`; anything else changes nothing.
    pub fn reorder(&self, how: &str) {
        {
            let mut book = self.imp().book.borrow_mut();
            match how {
                "combine" => book.combine_sides(),
                "combine-reverse" => book.combine_sides_reverse(),
                "flip-odd" => book.flip_every_second(Every::Odd),
                "flip-even" => book.flip_every_second(Every::Even),
                "reverse" => book.reverse(),
                _ => return,
            }
        }
        self.reshown();
    }

    /// The list made again of the document's pages, the one way the list
    /// follows the document: each page shown by the item that showed it,
    /// with its picture, and a page new to the list by an item of its own.
    /// The list is replaced only where its items changed or moved, and the
    /// page selected stays selected where it still is one.
    fn reshown(&self) {
        self.reshown_with(None);
    }

    /// The same, the page of `fresh` -- one just decoded -- shown by its
    /// picture for the screen, which is decoded again for no other page.
    fn reshown_with(&self, fresh: Option<(Page, Pixels)>) {
        let mut fresh = fresh;
        let imp = self.imp();
        let store = self.store();
        let shown = self.items();
        let mut kept: Vec<Option<PageItem>> = shown.iter().cloned().map(Some).collect();
        let items: Vec<PageItem> = self
            .pages()
            .into_iter()
            .map(|page| {
                let found = kept.iter_mut().find(|item| {
                    item.as_ref()
                        .and_then(PageItem::page)
                        .is_some_and(|shown| std::ptr::eq(shown.scan(), page.scan()))
                });
                let item = found.and_then(Option::take).unwrap_or_else(|| {
                    let preview = fresh
                        .take_if(|(taken, _)| std::ptr::eq(taken.scan(), page.scan()))
                        .map(|(_, preview)| preview);
                    self.item_of(page.clone(), preview)
                });
                item.show(page);
                item
            })
            .collect();
        if items != shown {
            let selected = imp.pages.selected();
            store.splice(0, store.n_items(), &items);
            imp.pages
                .set_selected(selected.min(store.n_items().saturating_sub(1)));
        }
        self.unsaved();
        self.update_actions();
    }

    /// Gives the crop a person dragged on `view` -- fractions of the page --
    /// to its page, which holds it within itself.
    fn cropped(&self, view: &PageView, (x, y, width, height): (f64, f64, f64, f64)) {
        let Some(item) = view.item() else {
            return;
        };
        let Some(index) = self
            .store()
            .find(&item)
            .and_then(|index| usize::try_from(index).ok())
        else {
            return;
        };
        self.imp().book.borrow_mut().change(index, |page| {
            let (page_width, page_height) = (f64::from(page.width()), f64::from(page.height()));
            page.set_crop_rectangle(Rectangle {
                x: pixels(x * page_width),
                y: pixels(y * page_height),
                width: pixels(width * page_width),
                height: pixels(height * page_height),
            });
        });
        self.reshown();
    }

    /// Deletes the page selected.
    fn delete_page(&self) {
        let Some(index) = self.selected_index() else {
            return;
        };
        self.imp().book.borrow_mut().delete(index);
        self.reshown();
    }

    /// Moves the page selected by `by` places.
    fn move_page(&self, by: isize) {
        let Some(index) = self.selected_index() else {
            return;
        };
        let Some(to) = index.checked_add_signed(by) else {
            return;
        };
        let imp = self.imp();
        if to >= imp.book.borrow().len() {
            return;
        }
        imp.book.borrow_mut().move_page(index, to);
        self.reshown();
        imp.pages
            .set_selected(u32::try_from(to).unwrap_or(u32::MAX));
    }

    /// Holds the session's end off while the document is unsaved, and
    /// lets it go once it is saved or empty.
    fn unsaved(&self) {
        let imp = self.imp();
        let changed = imp.book.borrow().changed();
        self.draft_changed(changed);
        if !changed {
            imp.inhibitor.replace(None);
            return;
        }
        if imp.inhibitor.borrow().is_none()
            && let Some(application) = self.application()
        {
            imp.inhibitor.replace(Some(Inhibitor::hold(
                &application,
                Some(self),
                Reason::Unsaved,
                &messages::translated(messages::UNSAVED),
            )));
        }
    }

    /// Says what failed and what to do, in a dialog; a scan the person
    /// stopped is none. A scanner's key to confirm is asked for instead,
    /// and the scan `retry` names begun again once it is confirmed.
    fn refused(
        &self,
        error: &service::Error,
        scanner: Option<&str>,
        retry: Option<(Request, ScanType)>,
    ) {
        atomos_journal::say(
            Priority::Warning,
            &DOCUMENT_SCANNER_SCAN_REFUSED,
            format_args!(
                "the scan service refused: {}",
                atomos_desktop_kit::journal::said(error)
            ),
        );
        match (error.refusal(), scanner) {
            (Some(Refusal::KeyUnconfirmed(key)), Some(scanner)) => {
                self.confirm(scanner, key, false, retry);
            }
            (Some(Refusal::KeyChanged { shown, .. }), Some(scanner)) => {
                self.confirm(scanner, shown, true, retry);
            }
            _ => self.failed(error),
        }
    }

    /// Says a failure of the scan service.
    fn failed(&self, error: &service::Error) {
        if let Some(advice) = error.advice() {
            self.alert(&advice);
        }
    }

    /// A dialog of `advice`.
    fn alert(&self, advice: &Advice) {
        let dialog = adw::AlertDialog::new(
            Some(&messages::text(&advice.heading)),
            Some(&messages::text(&advice.advice)),
        );
        label::add_responses(&dialog, &[("close", messages::CLOSE)], messages::translated);
        dialog.present(Some(self));
    }

    /// Asks the person to compare the scanner's `key` with what the scanner
    /// shows, and confirms it where they say it is the same; where it
    /// `changed` from the key confirmed before, warned first that another
    /// device may be answering in the scanner's place.
    fn confirm(&self, scanner: &str, key: &Key, changed: bool, retry: Option<(Request, ScanType)>) {
        let imp = self.imp();
        let name = imp
            .scanners
            .borrow()
            .iter()
            .find(|found| found.id == scanner)
            .map_or_else(|| scanner.to_owned(), Scanner::shown_name);
        let fingerprints = messages::filled(
            messages::CONFIRM_BODY,
            &[&name, &key.certificate_sha256, &key.key_sha256],
        );
        // A key other than the one confirmed before is said first: another
        // device may be answering in the scanner's place.
        let body = if changed {
            format!(
                "{}\n\n{fingerprints}",
                messages::translated(advice::KEY_CHANGED)
            )
        } else {
            fingerprints
        };
        let dialog = adw::AlertDialog::new(
            Some(&messages::translated(messages::CONFIRM_HEADING)),
            Some(&body),
        );
        label::add_responses(
            &dialog,
            &[("cancel", messages::CANCEL), ("confirm", messages::CONFIRM)],
            messages::translated,
        );
        if changed {
            dialog.set_response_appearance("confirm", adw::ResponseAppearance::Destructive);
        }
        dialog.set_default_response(Some("cancel"));
        dialog.set_close_response("cancel");
        let scanner = scanner.to_owned();
        let fingerprint = key.fingerprint.clone();
        dialog.connect_response(
            None,
            glib::clone!(
                #[weak(rename_to = window)]
                self,
                move |_, response| {
                    if response == "confirm" {
                        window.confirmed(scanner.clone(), fingerprint.clone(), retry.clone());
                    }
                }
            ),
        );
        dialog.present(Some(self));
    }

    /// Confirms `fingerprint` for `scanner`, then asks what it can do again
    /// and begins `retry`.
    fn confirmed(&self, scanner: String, fingerprint: String, retry: Option<(Request, ScanType)>) {
        let service = self.service();
        let id = scanner.clone();
        self.after(
            async move { service.confirm_key(id, fingerprint).await },
            move |window, confirmed| match confirmed {
                Err(Panicked { .. }) => window.alert(&panicked(Work::Scan)),
                Ok(Ok(())) => {
                    if let Some((request, kind)) = retry {
                        window.begin(request, kind);
                    } else {
                        window.device_chosen();
                    }
                }
                Ok(Err(error)) => window.refused(&error, Some(&scanner), None),
            },
        );
    }

    /// Starts a new document, asking first where this one has changes not
    /// saved (upstream's `new_document`).
    fn new_document(&self) {
        if !self.changed() {
            self.clear(Ending::Superseded(self.newer()));
            return;
        }
        let dialog = adw::AlertDialog::new(
            Some(&messages::translated(messages::SAVE_CURRENT)),
            Some(&lost()),
        );
        label::add_responses(
            &dialog,
            &[
                ("cancel", messages::CANCEL),
                ("discard", messages::DISCARD),
                ("save", messages::SAVE),
            ],
            messages::translated,
        );
        dialog.set_response_appearance("discard", adw::ResponseAppearance::Destructive);
        dialog.set_response_appearance("save", adw::ResponseAppearance::Suggested);
        dialog.set_default_response(Some("save"));
        dialog.set_close_response("cancel");
        dialog.connect_response(
            None,
            glib::clone!(
                #[weak(rename_to = window)]
                self,
                move |_, response| match response {
                    "discard" => window.clear(Ending::Confirmed(Confirmation::given())),
                    "save" => window.save(false),
                    _ => {}
                }
            ),
        );
        dialog.present(Some(self));
    }

    /// Empties the document, its draft ended for `ending`.
    fn clear(&self, ending: Ending) {
        let imp = self.imp();
        imp.book.borrow_mut().clear();
        self.store().remove_all();
        imp.inhibitor.replace(None);
        self.draft_ended(ending);
        imp.saved_to.replace(None);
        imp.stack.set_visible_child_name("startup");
        self.update_actions();
    }

    /// Whether closing is held to ask first: the document has changes not
    /// saved (upstream's "Save document before quitting?").
    fn ask_before_closing(&self) -> bool {
        if !self.changed() {
            return false;
        }
        let dialog = adw::AlertDialog::new(
            Some(&messages::translated(messages::SAVE_BEFORE_QUITTING)),
            Some(&lost()),
        );
        label::add_responses(
            &dialog,
            &[
                ("cancel", messages::CANCEL),
                ("discard", messages::QUIT_WITHOUT_SAVING),
                ("save", messages::SAVE),
            ],
            messages::translated,
        );
        dialog.set_response_appearance("discard", adw::ResponseAppearance::Destructive);
        dialog.set_response_appearance("save", adw::ResponseAppearance::Suggested);
        dialog.set_default_response(Some("save"));
        dialog.set_close_response("cancel");
        dialog.connect_response(
            None,
            glib::clone!(
                #[weak(rename_to = window)]
                self,
                move |_, response| match response {
                    "discard" => {
                        window.clear(Ending::Confirmed(Confirmation::given()));
                        window.close();
                    }
                    "save" => window.save(true),
                    _ => {}
                }
            ),
        );
        dialog.present(Some(self));
        true
    }

    /// Asks where to save the document, then saves it there; closes the
    /// window after where `close` (upstream's `save_document_async`).
    fn save(&self, close: bool) {
        let dialog = gtk::FileDialog::new();
        dialog.set_title(&messages::translated(messages::SAVE_AS));
        label::set_accept_label(&dialog, messages::SAVE, messages::translated);
        let settings = self.settings();
        let kind = Kind::of(&settings.string(keys::SAVE_FORMAT)).unwrap_or(Kind::Pdf);
        dialog.set_initial_name(Some(&format!(
            "{}.{}",
            messages::translated(messages::SCANNED_DOCUMENT),
            kind.extension()
        )));
        let directory = settings.string(keys::SAVE_DIRECTORY);
        if !directory.is_empty() {
            dialog.set_initial_folder(Some(&gio::File::for_uri(&directory)));
        } else if let Some(documents) = glib::user_special_dir(glib::UserDirectory::Documents) {
            // Upstream's first folder, where none was saved in yet.
            dialog.set_initial_folder(Some(&gio::File::for_path(documents)));
        }
        let filters = gio::ListStore::new::<gtk::FileFilter>();
        for (kind, name) in [
            (Kind::Pdf, messages::PDF_FILTER),
            (Kind::Jpeg, messages::JPEG_FILTER),
            (Kind::Png, messages::PNG_FILTER),
        ] {
            let filter = gtk::FileFilter::new();
            filter.set_name(Some(&messages::translated(name)));
            filter.add_mime_type(kind.media());
            filters.append(&filter);
        }
        dialog.set_filters(Some(&filters));
        self.imp().close_after_save.set(close);
        self.after(dialog.save_future(Some(self)), |window, file| {
            // Nothing to save at: the dialog cancelled, or a file with no
            // path of its own.
            let Some(chosen) = file.ok().and_then(|file| file.path()) else {
                return;
            };
            let (kind, path) = window.named(&chosen);
            // The file dialog asked before replacing the file it was told;
            // the files of the pages, and a name an extension was added to,
            // are asked of here, each one there is.
            let files: Vec<PathBuf> = if kind.image().is_some() {
                let count = window.pages().len();
                (0..count)
                    .map(|index| export::indexed(&path, index, count))
                    .collect()
            } else {
                vec![path.clone()]
            };
            let existing = if files.len() > 1 || path != chosen {
                files.into_iter().filter(|file| file.exists()).collect()
            } else {
                Vec::new()
            };
            window.replaced(existing.into_iter(), path);
        });
    }

    /// Asks of each file in `existing`, in turn, whether to replace it,
    /// and saves at `path` once each is to be replaced.
    fn replaced(&self, mut existing: std::vec::IntoIter<PathBuf>, path: PathBuf) {
        let Some(asked) = existing.next() else {
            self.save_to(&path);
            return;
        };
        self.after(self.replace(&asked), move |window, answer| {
            if answer == "replace" {
                window.replaced(existing, path);
            }
        });
    }

    /// The person's answer to whether to replace the file at `path`:
    /// `replace` or `cancel`.
    fn replace(&self, path: &Path) -> impl Future<Output = glib::GString> + 'static {
        let name = path
            .file_name()
            .map_or_else(String::new, |name| name.to_string_lossy().into_owned());
        let dialog = adw::AlertDialog::new(
            Some(&messages::filled(messages::REPLACE_HEADING, &[&name])),
            None,
        );
        label::add_responses(
            &dialog,
            &[("cancel", messages::CANCEL), ("replace", messages::REPLACE)],
            messages::translated,
        );
        dialog.set_response_appearance("replace", adw::ResponseAppearance::Destructive);
        dialog.set_default_response(Some("cancel"));
        dialog.set_close_response("cancel");
        dialog.choose_future(Some(self))
    }

    /// The format a file the person named `path` is saved in, and the path
    /// it is saved at: the format its extension names, or the format last
    /// saved in, its extension added.
    fn named(&self, path: &Path) -> (Kind, PathBuf) {
        let name = path
            .file_name()
            .map_or_else(String::new, |name| name.to_string_lossy().into_owned());
        if let Some(kind) = Kind::of_name(&name) {
            return (kind, path.to_owned());
        }
        let kind = Kind::of(&self.settings().string(keys::SAVE_FORMAT)).unwrap_or(Kind::Pdf);
        let mut named = path.as_os_str().to_owned();
        named.push(".");
        named.push(kind.extension());
        (kind, PathBuf::from(named))
    }

    /// Saves the document at `path`, in the format its extension names --
    /// or the format last saved in, its extension added.
    pub fn save_to(&self, path: &Path) {
        let settings = self.settings();
        let (kind, path) = self.named(path);
        let _ = settings.set_string(keys::SAVE_FORMAT, kind.media());
        // `named` leaves a file's name, so the path has a folder.
        let directory = path.parent().unwrap_or(&path);
        let _ = settings.set_string(keys::SAVE_DIRECTORY, &gio::File::for_path(directory).uri());
        let saving =
            saving(u8::try_from(settings.int(keys::JPEG_QUALITY).clamp(1, 100)).unwrap_or(75));
        let pages = self.pages();
        let version = self.imp().book.borrow().version();
        let target = path.clone();
        let service = self.service();
        self.after(
            async move { service.save(pages, kind, path, saving).await },
            move |window, saved| match saved {
                Ok(Ok(_)) => window.saved(version, target),
                Err(Panicked { .. }) => window.alert(&panicked(Work::Save)),
                Ok(Err(error)) => {
                    atomos_journal::say(
                        Priority::Warning,
                        &DOCUMENT_SCANNER_DOCUMENT_NOT_SAVED,
                        format_args!(
                            "the document could not be saved: {}",
                            atomos_desktop_kit::journal::said(&error)
                        ),
                    );
                    window.alert(&advice::of_saving(&error));
                }
            },
        );
    }

    /// Reads the draft back, where the document is kept in one, and takes
    /// its pages in as the document, with its changes not saved. A draft
    /// that cannot be read is said in the journal and left alone until the
    /// next change replaces it.
    fn restore_draft(&self) {
        let service = self.service();
        if service.drafts().is_none() {
            return;
        }
        self.imp().restoring.set(true);
        self.after(
            async move { service.restored().await },
            |window, restored| {
                window.imp().restoring.set(false);
                match restored {
                    Some(Ok(pages)) => {
                        for (page, preview) in pages {
                            window.take(page, preview);
                        }
                        window.update_actions();
                    }
                    Some(Err(error)) => drafting::not_restored(&error),
                    None => {}
                }
                // Pages scanned while the draft was read are kept now.
                if window.changed() {
                    window.draft_changed(true);
                }
            },
        );
    }

    /// After the document changed: kept in the draft once the edits settle
    /// where it has changes not saved, the draft ended where it has none --
    /// saved, or empty: nothing of it is lost. Nothing is asked while the
    /// draft is read back, as the pages it holds are not yet the
    /// document's.
    fn draft_changed(&self, changed: bool) {
        if changed {
            self.draft_kept();
        } else {
            self.draft_ended(Ending::Superseded(self.newer()));
        }
    }

    /// What holds the document's work where it has no changes not saved:
    /// the file it was last saved to, or nothing where it is empty.
    fn newer(&self) -> Newer {
        let imp = self.imp();
        if imp.book.borrow().is_empty() {
            return Newer::Emptied;
        }
        imp.saved_to
            .borrow()
            .as_ref()
            .map_or(Newer::Emptied, |path| {
                Newer::File(path.to_string_lossy().into_owned())
            })
    }

    /// The draft ended for `ending`.
    fn draft_ended(&self, ending: Ending) {
        if let Some(drafts) = self.draft_asked() {
            drafts.end(ending);
        }
    }

    /// The document kept in the draft once the edits settle.
    fn draft_kept(&self) {
        let Some(drafts) = self.draft_asked() else {
            return;
        };
        let window = self.downgrade();
        self.imp()
            .draft_timer
            .replace(Some(glib::timeout_add_local_once(
                DRAFT_SETTLING,
                move || {
                    if let Some(window) = window.upgrade() {
                        window.imp().draft_timer.replace(None);
                        window.keep_draft(drafts);
                    }
                },
            )));
    }

    /// The document kept in `drafts` now, one keep asked at a time, so that
    /// what a keep answers is taken in before the next is asked: the pages
    /// of a draft held for a later start, read back at last, put before
    /// the document's own; that draft met by a failed decode helper again,
    /// said once; and, where that was said, the draft refused when read
    /// again, said too. A change made while a keep is asked is kept once
    /// it is answered.
    fn keep_draft(&self, drafts: Drafts) {
        let imp = self.imp();
        if imp.draft_keeping.replace(true) {
            imp.draft_again.set(true);
            return;
        }
        let pages = self.pages();
        self.after(async move { drafts.kept(pages).await }, |window, kept| {
            let imp = window.imp();
            imp.draft_keeping.set(false);
            match kept {
                Some(Kept::Joined(earlier)) => window.joined(earlier),
                Some(Kept::Held) if !imp.draft_held_said.replace(true) => {
                    window.alert(&Advice::of(advice::DRAFT_HELD, advice::DRAFT_HELD_KEPT));
                }
                // The person was told the draft's pages are kept: that they
                // are not is said too. A draft replaced before that was
                // said is replaced as one refused at the start is.
                Some(Kept::Replaced) if imp.draft_held_said.get() => {
                    window.alert(&Advice::of(advice::DRAFT_UNREAD, advice::DRAFT_UNREAD_KEPT));
                }
                Some(Kept::Asked | Kept::Held | Kept::Replaced) | None => {}
            }
            if imp.draft_again.take() && window.changed() {
                window.draft_kept();
            }
        });
    }

    /// The pages of the draft held for a later start, read back at last,
    /// each with its picture: put before the document's own, in their
    /// order.
    fn joined(&self, earlier: Vec<(Page, Pixels)>) {
        for (index, (page, preview)) in earlier.into_iter().enumerate() {
            {
                let mut book = self.imp().book.borrow_mut();
                book.append(page.clone());
                let last = book.len().saturating_sub(1);
                book.move_page(last, index);
            }
            self.reshown_with(Some((page, preview)));
        }
    }

    /// The draft, where the document is kept in one and may be asked now,
    /// its keeping pending dropped: none while the draft is read back.
    fn draft_asked(&self) -> Option<Drafts> {
        let imp = self.imp();
        let drafts = self.service().drafts().cloned()?;
        if imp.restoring.get() {
            return None;
        }
        if let Some(timer) = imp.draft_timer.take() {
            timer.remove();
        }
        Some(drafts)
    }

    /// After the document was saved as it was at `version` to `path`:
    /// said, the session let go where nothing changed since, and the
    /// window closed where that was asked.
    fn saved(&self, version: u64, path: PathBuf) {
        let imp = self.imp();
        imp.book.borrow_mut().saved(version);
        imp.saved_to.replace(Some(path));
        self.unsaved();
        imp.toasts
            .add_toast(adw::Toast::new(&messages::translated(messages::SAVED)));
        if imp.close_after_save.replace(false) {
            self.close();
        }
    }
}

/// Makes a secondary click on `view`, which shows the page of `item`, and
/// a touch held on it select that page and open its context menu where it
/// was pressed.
fn page_gestures(item: &gtk::ListItem, view: &PageView) {
    let click = gtk::GestureClick::builder()
        .button(gtk::gdk::BUTTON_SECONDARY)
        .build();
    click.connect_pressed(glib::clone!(
        #[weak]
        item,
        #[weak]
        view,
        move |click, _, x, y| page_pressed(click, &item, &view, (x, y))
    ));
    view.add_controller(click);
    let hold = gtk::GestureLongPress::builder().touch_only(true).build();
    hold.connect_pressed(glib::clone!(
        #[weak]
        item,
        #[weak]
        view,
        move |hold, x, y| page_pressed(hold, &item, &view, (x, y))
    ));
    view.add_controller(hold);
}

/// A secondary click or a touch held at `at` of `view`, which shows the
/// page of `item`, taken by `gesture`: the page is selected -- the menu's
/// edits act on the page selected, and a person means the page clicked --
/// and its context menu opened there. A view in no window opens none.
fn page_pressed(
    gesture: &impl IsA<gtk::Gesture>,
    item: &gtk::ListItem,
    view: &PageView,
    at: (f64, f64),
) {
    gesture.set_state(gtk::EventSequenceState::Claimed);
    let Some(window) = view.root().and_downcast::<Window>() else {
        return;
    };
    window.imp().pages.set_selected(item.position());
    window.show_page_menu(Some((view.upcast_ref::<gtk::Widget>(), at)));
}

/// `value` as a whole number of pixels, nought for anything below.
#[expect(
    clippy::cast_possible_truncation,
    clippy::cast_sign_loss,
    reason = "a fraction of a page's pixels is within the page's 32 bits, and a negative one is nought"
)]
fn pixels(value: f64) -> u32 {
    value.round().max(0.0) as u32
}

/// What a document is saved with now: at JPEG `quality`, made at the
/// local time now, as a PDF dates it.
fn saving(quality: u8) -> Saving {
    let now = glib::DateTime::now_local().ok();
    let part = |value: i32| u8::try_from(value).unwrap_or(0);
    let created = now.map_or(export::moment(1970, 1, 1, 0, 0, 0, 0), |now| {
        export::moment(
            u16::try_from(now.year()).unwrap_or(1970),
            part(now.month()),
            part(now.day_of_month()),
            part(now.hour()),
            part(now.minute()),
            part(now.second()),
            i16::try_from(now.utc_offset().as_minutes()).unwrap_or(0),
        )
    });
    Saving { quality, created }
}

/// What a worker that panicked was doing for the person.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Work {
    /// Speaking to the scan service: a browse, a scanner's capabilities,
    /// a key confirmed, a scan begun or its next page.
    Scan,
    /// Decoding a page to show it.
    Show,
    /// Writing the document.
    Save,
}

/// What the person is told where a worker panicked doing `work` (the
/// rulebook, R12.2, R13.2): the heading of the step that failed, and the
/// next step its other failures advise -- [`scanning::joined`] has said
/// the panic to the journal.
fn panicked(work: Work) -> Advice {
    match work {
        Work::Scan => Advice::of(advice::ERROR_COMMUNICATING, advice::SERVICE_FAILED),
        Work::Show => Advice::of(advice::FAILED_TO_SCAN, advice::PAGE_CORRUPT),
        Work::Save => Advice::of(advice::FAILED_TO_SAVE, advice::ENCODE_FAILED),
    }
}

/// What the questions before a document with changes is dropped say under
/// their heading: what goes, then the desktop's sentence of a final act.
fn lost() -> String {
    format!(
        "{} {}",
        messages::translated(messages::CHANGES_LOST),
        messages::translated(messages::CANNOT_BE_UNDONE)
    )
}

#[cfg(test)]
mod tests {
    use atomos_document_scanner_model::advice::{self, Advice};

    use super::{Work, panicked};

    /// Verifies: R12.2, R13.2 (the desktop's rulebook) for the Document
    /// Scanner, whose worker's panic ended the app before (archreview-r45
    /// P-4). Technique: equivalence partitioning -- the three kinds of
    /// work a worker does for the window. Oracle: specification -- each
    /// panic is said with its step's heading and a next step, as the
    /// step's other failures are.
    #[test]
    fn a_worker_that_panicked_is_said_as_the_failure_of_its_step() {
        assert_eq!(
            panicked(Work::Scan),
            Advice::of(advice::ERROR_COMMUNICATING, advice::SERVICE_FAILED)
        );
        assert_eq!(
            panicked(Work::Show),
            Advice::of(advice::FAILED_TO_SCAN, advice::PAGE_CORRUPT)
        );
        assert_eq!(
            panicked(Work::Save),
            Advice::of(advice::FAILED_TO_SAVE, advice::ENCODE_FAILED)
        );
    }
}
