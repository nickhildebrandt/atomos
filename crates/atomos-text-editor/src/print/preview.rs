// SPDX-License-Identifier: GPL-3.0-or-later

//! atomos's own.
//!
//! The print preview: the pages a print would print, in a dialog of the
//! program's own, drawn by GTK's print operation itself through its
//! `GtkPrintOperationPreview` -- where GTK, left to itself, writes them to a
//! PDF and starts the program its setting `gtk-print-preview-command`
//! names (R22.16: an app starts no other program). The shape is GTK's own
//! for a preview an application draws (GTK 3's demo "Printing", gedit's
//! print preview): a cairo context given to the operation's print context
//! before the pages are laid out, the pages drawn with `render_page` once
//! `ready` says they are laid out, each scaled as its `got-page-size` says,
//! and `end_preview` when the dialog closes.
//!
//! The pages are laid out and drawn by the print's own `begin-print`,
//! `paginate` and `draw-page` handlers, at 72 dots an inch -- a point a
//! unit, the resolution of the PDF and PostScript surfaces GTK prints and
//! exports to, and of GTK's own preview -- so that GtkSourceView's
//! compositor, which lays a document out once and in points, lays it out
//! as for the print; the drawing alone is scaled to the dialog.
//!
//! The pages shown are those the print settings select (a range, the
//! current page), in the order of the document; "Page N of M" counts them.
//! Where they select none, GTK cancels the operation, as it cancels such a
//! print, and the dialog closes with it. The dialog has no Print button:
//! the operation of a preview is spent once the preview ends, and printing
//! is the window's Print again, with the settings the preview kept.

use std::cell::{Cell, RefCell};

use adw::prelude::*;
use adw::subclass::prelude::*;
use gtk::{cairo, gdk, graphene};

use super::{NEXT_PAGE, PAGE_SHOWN, PREVIOUS_PAGE, PRINT_PREVIEW};
use crate::messages::{filled, translated};

/// The resolution the pages are laid out and drawn at: a point a unit.
const POINTS_PER_INCH: f64 = 72.0;

/// The action that shows the page before.
const PREVIOUS: &str = "preview.previous";

/// The action that shows the page after.
const NEXT: &str = "preview.next";

/// The action that shows the first page.
const FIRST: &str = "preview.first";

/// The action that shows the last page.
const LAST: &str = "preview.last";

/// The space around the page, in pixels: room for its shadow.
const PAGE_MARGIN: i32 = 12;

mod imp {
    use adw::subclass::prelude::*;

    use super::{Cell, FIRST, LAST, NEXT, PREVIOUS, RefCell, gdk};

    /// The print preview's subclass.
    #[derive(Debug, Default)]
    pub struct Preview {
        /// The page, drawn by the operation.
        pub(super) area: gtk::DrawingArea,
        /// The page's frame, which keeps the paper's proportions.
        pub(super) frame: gtk::AspectFrame,
        /// "Page N of M".
        pub(super) label: gtk::Label,
        /// The pages the print settings select, by their number in the
        /// document from 0, once laid out.
        pub(super) pages: RefCell<Vec<i32>>,
        /// The place among them of the page shown, from 0.
        pub(super) shown: Cell<usize>,
        /// The number in the document of the page shown.
        pub(super) page: Cell<i32>,
        /// The size the page is drawn at, in pixels.
        pub(super) drawn: Cell<(f64, f64)>,
        /// Whether the pages are laid out.
        pub(super) ready: Cell<bool>,
        /// Whether the dialog closed.
        pub(super) closed: Cell<bool>,
        /// Whether the preview ended.
        pub(super) ended: Cell<bool>,
    }

    #[glib::object_subclass]
    impl ObjectSubclass for Preview {
        const NAME: &'static str = "AtomosTextEditorPrintPreview";
        type Type = super::Preview;
        type ParentType = adw::Dialog;

        fn class_init(class: &mut Self::Class) {
            class.install_action(PREVIOUS, None, |preview, _, _| {
                preview.turn_to(preview.imp().shown.get().saturating_sub(1));
            });
            class.install_action(NEXT, None, |preview, _, _| {
                preview.turn_to(preview.imp().shown.get() + 1);
            });
            class.install_action(FIRST, None, |preview, _, _| preview.turn_to(0));
            class.install_action(LAST, None, |preview, _, _| preview.turn_to(usize::MAX));
            let none = gdk::ModifierType::empty();
            for (keys, action) in [
                ([gdk::Key::Page_Up, gdk::Key::KP_Page_Up], PREVIOUS),
                ([gdk::Key::Page_Down, gdk::Key::KP_Page_Down], NEXT),
                ([gdk::Key::Home, gdk::Key::KP_Home], FIRST),
                ([gdk::Key::End, gdk::Key::KP_End], LAST),
            ] {
                for key in keys {
                    class.add_binding_action(key, none, action);
                }
            }
        }
    }

    impl ObjectImpl for Preview {
        fn constructed(&self) {
            self.parent_constructed();
            self.obj().build();
        }
    }

    impl WidgetImpl for Preview {}

    impl AdwDialogImpl for Preview {}
}

glib::wrapper! {
    /// The print preview: the pages a print would print, one at a time,
    /// gone through by the buttons under them or by Page Up, Page Down,
    /// Home and End.
    pub struct Preview(ObjectSubclass<imp::Preview>)
        @extends adw::Dialog, gtk::Widget,
        @implements gtk::Accessible, gtk::Buildable, gtk::ConstraintTarget, gtk::ShortcutManager;
}

impl Preview {
    /// The preview of `operation`, whose pages GTK lays out on `context`,
    /// from the operation's `preview` signal: the context is given the
    /// cairo context the pages are laid out on before the signal returns,
    /// as GTK requires of a preview it does not draw itself, and the dialog
    /// follows the preview to its end.
    #[must_use]
    pub(super) fn new(operation: &gtk::PrintOperation, context: &gtk::PrintContext) -> Self {
        let preview: Self = glib::Object::new();
        // The pages are laid out without a surface to draw on: a cairo
        // context that records is enough, and is the operation's again
        // after each drawing, which lends it the frame's.
        let laying_out =
            gtk::Snapshot::new().append_cairo(&graphene::Rect::new(0.0, 0.0, 1.0, 1.0));
        context.set_cairo_context(&laying_out, POINTS_PER_INCH, POINTS_PER_INCH);
        // The operation holds the dialog until the preview ends; the dialog
        // holds the operation weakly, which its caller holds until then.
        operation.connect_ready(glib::clone!(
            #[strong]
            preview,
            move |operation, context| preview.ready(operation, context)
        ));
        operation.connect_got_page_size(glib::clone!(
            #[strong]
            preview,
            move |_, context, setup| preview.scale(context, setup)
        ));
        operation.connect_done(glib::clone!(
            #[strong]
            preview,
            move |_, _| preview.ended()
        ));
        preview.imp().area.set_draw_func(glib::clone!(
            #[weak]
            operation,
            #[weak]
            context,
            #[weak]
            preview,
            move |_, cairo, width, height| {
                preview.draw(&operation, &context, cairo, width, height);
                context.set_cairo_context(&laying_out, POINTS_PER_INCH, POINTS_PER_INCH);
            }
        ));
        preview.connect_closed(glib::clone!(
            #[weak]
            operation,
            move |preview| preview.close_preview(&operation)
        ));
        preview
    }

    /// The place of the page shown among the pages to be printed, from 1;
    /// 0 before they are laid out.
    #[must_use]
    pub fn shown_page(&self) -> usize {
        let imp = self.imp();
        (imp.shown.get() + 1).min(imp.pages.borrow().len())
    }

    /// The number of pages to be printed; 0 before they are laid out.
    #[must_use]
    pub fn page_count(&self) -> usize {
        self.imp().pages.borrow().len()
    }

    /// Whether the pages are laid out.
    #[must_use]
    pub fn is_ready(&self) -> bool {
        self.imp().ready.get()
    }

    /// The page's widget: the drawing area GTK draws it in.
    #[must_use]
    pub fn page_area(&self) -> gtk::DrawingArea {
        self.imp().area.clone()
    }

    /// Builds the dialog: a header, the page on the view's background, and
    /// under it the buttons that turn the pages around what is shown.
    fn build(&self) {
        let imp = self.imp();
        self.set_title(&translated(PRINT_PREVIEW));
        self.set_content_width(480);
        self.set_content_height(640);
        imp.area.add_css_class("print-preview-page");
        imp.area.set_visible(false);
        imp.frame.set_child(Some(&imp.area));
        imp.frame.set_obey_child(false);
        imp.frame.set_margin_top(PAGE_MARGIN);
        imp.frame.set_margin_bottom(PAGE_MARGIN);
        imp.frame.set_margin_start(PAGE_MARGIN);
        imp.frame.set_margin_end(PAGE_MARGIN);
        imp.frame.set_hexpand(true);
        imp.frame.set_vexpand(true);
        let content = gtk::Box::new(gtk::Orientation::Vertical, 0);
        content.add_css_class("view");
        content.append(&imp.frame);
        let turning = gtk::Box::new(gtk::Orientation::Horizontal, 6);
        turning.set_halign(gtk::Align::Center);
        turning.set_margin_top(6);
        turning.set_margin_bottom(6);
        turning.append(&button(
            "go-previous-symbolic",
            PREVIOUS,
            &translated(PREVIOUS_PAGE),
        ));
        imp.label.add_css_class("numeric");
        turning.append(&imp.label);
        turning.append(&button("go-next-symbolic", NEXT, &translated(NEXT_PAGE)));
        let toolbar = adw::ToolbarView::new();
        toolbar.add_top_bar(&adw::HeaderBar::new());
        toolbar.add_bottom_bar(&turning);
        toolbar.set_content(Some(&content));
        self.set_child(Some(&toolbar));
        // Nothing to turn to before the pages are laid out.
        for action in [PREVIOUS, NEXT, FIRST, LAST] {
            self.action_set_enabled(action, false);
        }
    }

    /// The pages are laid out: the paper's proportions taken, the first
    /// page to be printed shown, and a preview closed meanwhile ended.
    fn ready(&self, operation: &gtk::PrintOperation, context: &gtk::PrintContext) {
        let imp = self.imp();
        let setup = context.page_setup();
        #[expect(
            clippy::cast_possible_truncation,
            reason = "a paper's proportion is near 1, which an f32 holds"
        )]
        let ratio =
            (setup.paper_width(gtk::Unit::Points) / setup.paper_height(gtk::Unit::Points)) as f32;
        imp.frame.set_ratio(ratio);
        let count = operation.property::<i32>("n-pages");
        imp.pages.replace(
            (0..count)
                .filter(|page| operation.is_selected(*page))
                .collect(),
        );
        imp.ready.set(true);
        self.turn_to(0);
        if imp.closed.get() {
            operation.end_preview();
        }
    }

    /// Shows the page at `place` among those to be printed, the last where
    /// there are fewer, and turns on the buttons that lead somewhere. GTK
    /// lays out no preview whose settings select no page: it cancels the
    /// operation, which ends the preview before it is ready.
    fn turn_to(&self, place: usize) {
        let imp = self.imp();
        let count = imp.pages.borrow().len();
        let place = place.min(count.saturating_sub(1));
        imp.shown.set(place);
        imp.page
            .set(imp.pages.borrow().get(place).copied().unwrap_or_default());
        let said = filled(PAGE_SHOWN, &[&(place + 1).to_string(), &count.to_string()]);
        imp.label.set_label(&said);
        imp.area
            .update_property(&[gtk::accessible::Property::Label(&said)]);
        imp.area.set_visible(true);
        imp.area.queue_draw();
        self.action_set_enabled(PREVIOUS, place > 0);
        self.action_set_enabled(FIRST, place > 0);
        self.action_set_enabled(NEXT, place + 1 < count);
        self.action_set_enabled(LAST, place + 1 < count);
    }

    /// Draws the page shown on `cairo`, `width` by `height` pixels, by the
    /// operation's own drawing.
    fn draw(
        &self,
        operation: &gtk::PrintOperation,
        context: &gtk::PrintContext,
        cairo: &cairo::Context,
        width: i32,
        height: i32,
    ) {
        let imp = self.imp();
        imp.drawn.set((f64::from(width), f64::from(height)));
        context.set_cairo_context(cairo, POINTS_PER_INCH, POINTS_PER_INCH);
        operation.render_page(imp.page.get());
    }

    /// Scales the drawing of a page of `setup`'s paper, about to be drawn
    /// on `context`, to the size it is drawn at.
    fn scale(&self, context: &gtk::PrintContext, setup: &gtk::PageSetup) {
        let (width, height) = self.imp().drawn.get();
        let factor = (width / setup.paper_width(gtk::Unit::Points))
            .min(height / setup.paper_height(gtk::Unit::Points));
        context.cairo_context().scale(factor, factor);
    }

    /// The dialog closed: the preview ends, once its pages are laid out.
    fn close_preview(&self, operation: &gtk::PrintOperation) {
        let imp = self.imp();
        imp.closed.set(true);
        if imp.ready.get() && !imp.ended.get() {
            operation.end_preview();
        }
    }

    /// The preview ended: the dialog closes, where it is still open.
    fn ended(&self) {
        let imp = self.imp();
        imp.ended.set(true);
        if !imp.closed.get() {
            self.close();
        }
    }
}

/// A flat button with `icon` that activates `action`, named and explained
/// by `name`.
fn button(icon: &str, action: &str, name: &str) -> gtk::Button {
    let button = gtk::Button::from_icon_name(icon);
    button.set_action_name(Some(action));
    button.set_tooltip_text(Some(name));
    button.update_property(&[gtk::accessible::Property::Label(name)]);
    button.add_css_class("flat");
    button
}
