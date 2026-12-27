// SPDX-License-Identifier: Apache-2.0

//! The utility pane: the one pane beside a window's content that works on
//! it -- a calculator's history, an editor's folder or a document's
//! properties -- for every app of the atomos Desktop (the desktop's
//! rulebook, R23.1, R23.7 and R23.9).
//!
//! The pane is drawn by libadwaita's own widgets, laid out by the room it
//! is given -- the window's width where it spans the window, as the
//! Calculator's and the Text Editor's do -- at the desktop's widths
//! (`atomos_layout::Breakpoint`), as [`Presentation`] says:
//!
//! | The room it is given | The pane | Shown |
//! |---|---|---|
//! | above the two-column width | beside the content, in an `AdwOverlaySplitView` | as the person last chose there ([`UtilityPane::open_beside`]), which the app keeps |
//! | the two-column width | over the content at its side, the split view collapsed | hidden until asked for, and closed once used ([`UtilityPane::close_after_use`]) |
//! | the narrow and the compact width | over the content from below, in an `AdwBottomSheet` | as over the side |
//!
//! The pane is a breakpoint bin with the kit's three widths, so that it
//! changes at them and at no width of an app's own, with no breakpoint or
//! setter for an app to forget; a pane inside another's content is laid
//! out by the room the other leaves it. A pane over the content shows until
//! it is used: a window shows one such pane at a time, opening one closing
//! the other. A pane that holds the focus as the width changes stays shown in
//! its new place, the focus where it was (libadwaita's layout view moves
//! it, and the pane keeps it as its own and the window's breakpoint bins
//! change); one that does not is hidden as it goes over the content, and
//! shown again beside it as the person left it. A focus in the content
//! stays where it is through every change.
//!
//! Escape, a click on the dimmed content and a swipe close a pane over the
//! content, and the focus goes back into the content -- to the widget that
//! had it when the pane opened, where the width has not changed since:
//! libadwaita's split view and bottom sheet do both, and the pane follows
//! them. No swipe shows a pane that is not available.
//! Their motion is libadwaita's own (the kit's
//! `motion`, "a pane shown or hidden"), and ends at once where the person
//! reduces animation.
//!
//! The app gives the content, the pane and its title, the side it stands at
//! and whether it can be shown at all ([`UtilityPane::set_available`]: a
//! view without a history, a window without a folder). Its key -- `F9`
//! for the pane that affects the main view (R23.9) -- and its toggle in the
//! header (R23.1) both run the pane's [`UtilityPane::action`]:
//!
//! ```xml
//! <object class="AtomosKitUtilityPane" id="history_pane">
//!   <property name="title" translatable="yes">History</property>
//!   <property name="position">end</property>
//!   <property name="content">
//!     <object class="AdwTabView" id="tab_view"/>
//!   </property>
//!   <property name="pane">
//!     <object class="GtkStack" id="history_stack"/>
//!   </property>
//! </object>
//! ```
//!
//! An app whose template names it registers the type first, with
//! `UtilityPane::ensure_type()` in its class's `class_init`, as for any type
//! of its own.

mod imp;
mod presentation;

use adw::prelude::*;
use adw::subclass::prelude::*;

pub use presentation::Presentation;

/// The narrowest a utility pane is drawn beside the content, in `sp`:
/// libadwaita's own widest sidebar by default, which a list of results or
/// a folder's tree needs to show names unclipped. An app's pane asks for
/// no more; one that did would be scrolled sideways, as a pane libadwaita
/// lays out narrower to draw a change is (the rulebook, R23.7).
pub const PANE_MINIMUM_WIDTH: f64 = 280.0;

/// The widest a utility pane is drawn beside the content, in `sp`: the
/// narrowest window's width (`atomos_layout::MINIMUM_SIZE`), so that a
/// pane is never wider than the smallest window it serves.
pub const PANE_MAXIMUM_WIDTH: f64 = atomos_layout::MINIMUM_SIZE.width as f64;

/// The share of the width a utility pane takes beside the content, within
/// [`PANE_MINIMUM_WIDTH`] and [`PANE_MAXIMUM_WIDTH`]: libadwaita's own
/// share of a sidebar.
pub const PANE_WIDTH_FRACTION: f64 = 0.25;

glib::wrapper! {
    /// A content and the utility pane that works on it.
    pub struct UtilityPane(ObjectSubclass<imp::UtilityPane>)
        @extends adw::BreakpointBin, gtk::Widget,
        @implements gtk::Accessible, gtk::Buildable, gtk::ConstraintTarget;
}

impl Default for UtilityPane {
    fn default() -> Self {
        glib::Object::new()
    }
}

impl UtilityPane {
    /// A pane titled `title` at the `position` side of `content`, hidden.
    #[must_use]
    pub fn new(
        title: &str,
        position: gtk::PackType,
        content: &impl IsA<gtk::Widget>,
        pane: &impl IsA<gtk::Widget>,
    ) -> Self {
        glib::Object::builder()
            .property("title", title)
            .property("position", position)
            .property("content", content.as_ref())
            .property("pane", pane.as_ref())
            .build()
    }

    /// The action that shows and hides the pane, `name` in the window's
    /// group: its state whether the pane is shown, enabled while it can
    /// be. A header's toggle button that names it is pressed while the
    /// pane is shown; a key bound to it toggles it. The app adds it to its
    /// window and binds its key in its key table.
    #[must_use]
    pub fn action(&self, name: &str) -> gio::SimpleAction {
        let action = gio::SimpleAction::new_stateful(name, None, &self.open().to_variant());
        action.connect_change_state(glib::clone!(
            #[weak(rename_to = pane)]
            self,
            move |_, state| {
                if let Some(open) = state.and_then(glib::Variant::get::<bool>) {
                    pane.set_open(open);
                }
            }
        ));
        self.bind_property("open", &action, "state")
            .transform_to(|_, open: bool| Some(open.to_variant()))
            .sync_create()
            .build();
        self.bind_property("available", &action, "enabled")
            .sync_create()
            .build();
        action
    }

    /// Closes the pane once it has done its work -- an answer inserted, a
    /// file opened -- where it stands over the content. Beside the content
    /// it stays, as the person left it.
    pub fn close_after_use(&self) {
        if self.presentation().over_content() {
            self.set_open(false);
        }
    }

    /// The split view of the layout beside the content, for the kit's
    /// checks and an app's tests.
    #[must_use]
    pub fn split_view(&self) -> adw::OverlaySplitView {
        self.imp().split.get()
    }

    /// The bottom sheet of the narrow layout, for the kit's checks and an
    /// app's tests.
    #[must_use]
    pub fn bottom_sheet(&self) -> adw::BottomSheet {
        self.imp().sheet.get()
    }

    /// The pane's region, the accessible that holds the app's pane.
    #[must_use]
    pub fn region(&self) -> adw::Bin {
        self.imp().region.get()
    }
}
