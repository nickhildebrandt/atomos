// SPDX-License-Identifier: Apache-2.0

//! The utility pane's subclass: its template's breakpoints, layouts, split
//! view, bottom sheet and region, and its state.

use std::cell::{Cell, RefCell};

use adw::prelude::*;
use adw::subclass::prelude::*;

use super::{PANE_MAXIMUM_WIDTH, PANE_MINIMUM_WIDTH, PANE_WIDTH_FRACTION, Presentation};

/// The name of the layout of a split view: beside the content, or over it.
const BESIDE_LAYOUT: &str = "beside";

/// The name of the layout of a bottom sheet.
const SHEET_LAYOUT: &str = "sheet";

/// The utility pane's subclass.
#[derive(Debug, gtk::CompositeTemplate, glib::Properties)]
#[template(file = "../../data/ui/utility_pane.ui")]
#[properties(wrapper_type = super::UtilityPane)]
pub struct UtilityPane {
    /// The two layouts, and the content and pane they move between.
    #[template_child]
    layouts: TemplateChild<adw::MultiLayoutView>,
    /// Beside the content, or over it at its side.
    #[template_child]
    pub(super) split: TemplateChild<adw::OverlaySplitView>,
    /// Over the content from below.
    #[template_child]
    pub(super) sheet: TemplateChild<adw::BottomSheet>,
    /// The pane's region, which holds the app's pane.
    #[template_child]
    pub(super) region: TemplateChild<adw::Bin>,
    /// The app's content.
    #[property(get, set = Self::set_content, nullable)]
    content: RefCell<Option<gtk::Widget>>,
    /// The app's pane.
    #[property(get, set = Self::set_pane, nullable)]
    pane: RefCell<Option<gtk::Widget>>,
    /// What the pane is, in the app's words: the region's accessible name.
    #[property(get, set = Self::set_title)]
    title: RefCell<String>,
    /// The side of the content the pane stands at, beside it or over it.
    #[property(get, set = Self::set_position, builder(gtk::PackType::Start))]
    position: Cell<gtk::PackType>,
    /// Where the pane is shown, as the room it is given asks.
    #[property(get, builder(Presentation::Beside))]
    presentation: Cell<Presentation>,
    /// Whether the pane is shown now.
    #[property(get, set = Self::set_open, explicit_notify)]
    open: Cell<bool>,
    /// Whether the pane is shown where it stands beside the content: the
    /// person's lasting choice, which the app keeps.
    #[property(get, set = Self::set_open_beside, explicit_notify)]
    open_beside: Cell<bool>,
    /// Whether the pane can be shown at all: an app's view or state
    /// without one -- no folder opened -- sets it false, which hides the
    /// pane and keeps the person's choice.
    #[property(get, set = Self::set_available, explicit_notify, default = true)]
    available: Cell<bool>,
    /// The breakpoint bins above the pane -- the window's, another
    /// pane's -- and the handler on each that keeps the focus as they
    /// change.
    watched: RefCell<Vec<(adw::BreakpointBin, glib::SignalHandlerId)>>,
}

impl Default for UtilityPane {
    fn default() -> Self {
        Self {
            layouts: TemplateChild::default(),
            split: TemplateChild::default(),
            sheet: TemplateChild::default(),
            region: TemplateChild::default(),
            content: RefCell::default(),
            pane: RefCell::default(),
            title: RefCell::default(),
            position: Cell::new(gtk::PackType::Start),
            presentation: Cell::default(),
            open: Cell::new(false),
            open_beside: Cell::new(false),
            available: Cell::new(true),
            watched: RefCell::default(),
        }
    }
}

#[glib::object_subclass]
impl ObjectSubclass for UtilityPane {
    const NAME: &'static str = "AtomosKitUtilityPane";
    type Type = super::UtilityPane;
    type ParentType = adw::BreakpointBin;

    fn class_init(class: &mut Self::Class) {
        class.bind_template();
    }

    fn instance_init(object: &glib::subclass::InitializingObject<Self>) {
        object.init_template();
    }
}

// No disposal of the template: the layouts go with the bin, which owns its
// child, and the template's own disposal would unparent them first and leave
// the bin a child already gone.
#[glib::derived_properties]
impl ObjectImpl for UtilityPane {
    fn constructed(&self) {
        self.parent_constructed();
        self.split.set_min_sidebar_width(PANE_MINIMUM_WIDTH);
        self.split.set_max_sidebar_width(PANE_MAXIMUM_WIDTH);
        self.split.set_sidebar_width_fraction(PANE_WIDTH_FRACTION);
        self.split.set_sidebar_width_unit(adw::LengthUnit::Sp);
        // What libadwaita's own widgets change by themselves -- Escape, a
        // click on the dimmed content, a swipe -- is the pane's state too.
        self.split.connect_show_sidebar_notify(glib::clone!(
            #[weak(rename_to = pane)]
            self.obj(),
            move |split| pane
                .imp()
                .shown_by_toolkit(split.shows_sidebar(), BESIDE_LAYOUT)
        ));
        // No swipe shows a pane that is not available. The sheet has no
        // bottom bar, by which alone a person opens one.
        self.obj()
            .bind_property("available", &*self.split, "enable-show-gesture")
            .sync_create()
            .build();
        self.sheet.connect_open_notify(glib::clone!(
            #[weak(rename_to = pane)]
            self.obj(),
            move |sheet| pane.imp().shown_by_toolkit(sheet.is_open(), SHEET_LAYOUT)
        ));
        // The bin's breakpoint, told as libadwaita applies it: before the
        // bin lays its child out at the new width, as setters are applied.
        self.obj().connect_current_breakpoint_notify(|pane| {
            pane.imp().apply(pane.current_breakpoint().as_ref());
        });
    }
}

impl WidgetImpl for UtilityPane {
    fn root(&self) {
        self.parent_root();
        self.watch();
    }

    fn unroot(&self) {
        self.unwatch();
        self.parent_unroot();
    }
}

impl BreakpointBinImpl for UtilityPane {}

impl UtilityPane {
    /// Puts the app's content in both layouts.
    fn set_content(&self, content: Option<gtk::Widget>) {
        if *self.content.borrow() == content {
            return;
        }
        // The layouts hold a widget in each slot: no content is an empty
        // one.
        let shown = content.clone().unwrap_or_else(|| adw::Bin::new().upcast());
        self.layouts.set_child("content", &shown);
        self.content.replace(content);
    }

    /// Puts the app's pane in the region both layouts show.
    fn set_pane(&self, pane: Option<gtk::Widget>) {
        self.region.set_child(pane.as_ref());
        self.pane.replace(pane);
    }

    /// Names the pane's region.
    fn set_title(&self, title: String) {
        self.region
            .update_property(&[gtk::accessible::Property::Label(&title)]);
        self.title.replace(title);
    }

    /// Stands the pane at a side of the content.
    fn set_position(&self, position: gtk::PackType) {
        self.position.set(position);
        self.split.set_sidebar_position(position);
    }

    /// Shows or hides the pane: where it stands beside the content, as the
    /// person's lasting choice; over the content, until it is used, and
    /// closing every other pane of the window over the content. A pane
    /// that is not available stays hidden, and the choice as it was.
    fn set_open(&self, open: bool) {
        if !self.available.get() {
            return;
        }
        if self.presentation.get() == Presentation::Beside {
            self.keep_beside(open);
        } else if open {
            self.close_others();
        }
        self.show(open);
    }

    /// Keeps whether the pane is shown beside the content, and shows it so
    /// where it stands there now.
    fn set_open_beside(&self, open: bool) {
        self.keep_beside(open);
        if self.presentation.get() == Presentation::Beside {
            self.show(open && self.available.get());
        }
    }

    /// Lets the pane be shown, or hides it until it may be: the person's
    /// choice beside the content stays as it was, and is shown again with
    /// the pane.
    fn set_available(&self, available: bool) {
        if self.available.replace(available) == available {
            return;
        }
        self.obj().notify_available();
        let shown =
            available && self.presentation.get() == Presentation::Beside && self.open_beside.get();
        self.show(shown);
    }

    /// Records the person's choice beside the content.
    fn keep_beside(&self, open: bool) {
        if self.open_beside.replace(open) != open {
            self.obj().notify_open_beside();
        }
    }

    /// Shows the pane or hides it, in the layout the presentation has.
    fn show(&self, open: bool) {
        let changed = self.open.replace(open) != open;
        if self.presentation.get() == Presentation::Sheet {
            self.sheet.set_open(open);
        } else {
            self.split.set_show_sidebar(open);
        }
        if changed {
            self.obj().notify_open();
        }
    }

    /// Follows what libadwaita's widget of `layout` showed or hid by
    /// itself, where that layout is the one shown.
    fn shown_by_toolkit(&self, open: bool, layout: &str) {
        if self.layouts.layout_name().as_deref() == Some(layout) && self.open.get() != open {
            self.set_open(open);
        }
    }

    /// Hides every other pane of the window that stands over the content,
    /// so that the window shows one at a time (R23.7: one pane).
    fn close_others(&self) {
        let own = self.obj();
        let Some(root) = own.root() else {
            return;
        };
        for other in crate::widgets::all::<super::UtilityPane>(&root) {
            if other != *own && other.presentation().over_content() && other.open() {
                other.set_open(false);
            }
        }
    }

    /// Takes the presentation of the breakpoint the bin applies, the focus
    /// kept where it was.
    fn apply(&self, breakpoint: Option<&adw::Breakpoint>) {
        let condition = breakpoint
            .and_then(adw::Breakpoint::condition)
            .map(|condition| condition.to_str().to_string());
        self.present(Presentation::at(condition.as_deref()));
        self.keep_focus();
    }

    /// Keeps a focus inside the pane where it is as a breakpoint bin -- the
    /// pane's own, or one above it, the window's -- changes. As a bin
    /// changes, libadwaita hides its child for a frame to draw the change,
    /// and GTK then moves a focus inside it to the bin's first focusable
    /// widget after that frame's painting (`gtk_widget_set_child_visible`
    /// and `_gtk_window_unset_focus_and_default`, GTK 4.18). Giving the
    /// window its focus widget again before then is GTK's own way to keep
    /// it, as libadwaita's layout view does when it moves a focused widget.
    fn keep_focus(&self) {
        let own = self.obj();
        if let Some(root) = own.root()
            && let Some(focus) = root.focus()
            && focus.is_ancestor(&*own)
        {
            root.set_focus(Some(&focus));
        }
    }

    /// Watches every breakpoint bin above the pane, to keep the focus as
    /// one changes.
    fn watch(&self) {
        self.unwatch();
        let mut watched = Vec::new();
        let mut above = self.obj().parent();
        while let Some(widget) = above {
            above = widget.parent();
            if let Ok(bin) = widget.downcast::<adw::BreakpointBin>() {
                let handler = bin.connect_current_breakpoint_notify(glib::clone!(
                    #[weak(rename_to = pane)]
                    self.obj(),
                    move |_| pane.imp().keep_focus()
                ));
                watched.push((bin, handler));
            }
        }
        self.watched.replace(watched);
    }

    /// Stops watching the breakpoint bins above the pane.
    fn unwatch(&self) {
        for (bin, handler) in self.watched.take() {
            bin.disconnect(handler);
        }
    }

    /// Shows the pane in `presentation`. A pane that holds the focus stays
    /// shown; any other is shown beside the content as the person last
    /// chose there, and hidden over it until asked for.
    fn present(&self, presentation: Presentation) {
        if self.presentation.replace(presentation) == presentation {
            return;
        }
        let focus = self.focus_inside();
        let open = self.available.get()
            && (focus.is_some()
                || (presentation == Presentation::Beside && self.open_beside.get()));
        // The state first, so that what the widgets below say back of
        // themselves is no change of it.
        let changed = self.open.replace(open) != open;
        if open && presentation.over_content() {
            self.close_others();
        }
        // The layout taking the pane is given its state before it is
        // shown, so that a change between the split view and the sheet
        // neither animates nor moves the focus; between beside and over
        // the content the split view slides as libadwaita has it.
        let sheet = presentation == Presentation::Sheet;
        if sheet {
            self.sheet.set_open(open);
        } else {
            self.split
                .set_collapsed(presentation == Presentation::Overlay);
            self.split.set_show_sidebar(open);
        }
        self.layouts
            .set_layout_name(if sheet { SHEET_LAYOUT } else { BESIDE_LAYOUT });
        self.obj().notify_presentation();
        if changed {
            self.obj().notify_open();
        }
    }

    /// The widget of the shown pane that holds the window's focus, where
    /// one does: one of the app's pane, the only part of it that takes the
    /// focus (libadwaita's close button of the sheet takes none).
    fn focus_inside(&self) -> Option<gtk::Widget> {
        let focus = self.obj().root()?.focus()?;
        (self.open.get() && focus.is_ancestor(&*self.region)).then_some(focus)
    }
}
