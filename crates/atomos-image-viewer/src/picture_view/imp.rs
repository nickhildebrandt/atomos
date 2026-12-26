// SPDX-License-Identifier: GPL-3.0-or-later

//! The picture view's subclass: its viewer, its size and its drawing.

use std::cell::{Cell, RefCell};

use adw::prelude::*;
use adw::subclass::prelude::*;
use atomos_image_viewer_model::view::viewport::Point;
use gtk::{graphene, gsk};

use crate::viewer::Viewer;

/// The picture view's subclass.
#[derive(Debug, Default, glib::Properties)]
#[properties(wrapper_type = super::PictureView)]
pub struct PictureView {
    /// The picture it draws and whose view it moves.
    #[property(get, set = Self::set_viewer, nullable, explicit_notify)]
    pub(super) viewer: RefCell<Option<Viewer>>,
    /// The handler on the viewer's `moved`.
    pub(super) moved: RefCell<Option<glib::SignalHandlerId>>,
    /// Where the pointer is over the view, while it is.
    pub(super) pointer: Cell<Option<Point>>,
    /// How far the drag under way has moved the picture already.
    pub(super) dragged: Cell<(f64, f64)>,
    /// The zoom when the fingers' pinch began.
    pub(super) pinch_start: Cell<f64>,
}

#[glib::object_subclass]
impl ObjectSubclass for PictureView {
    const NAME: &'static str = "AtomosImageViewerPictureView";
    type Type = super::PictureView;
    type ParentType = gtk::Widget;

    fn class_init(class: &mut Self::Class) {
        class.set_css_name("picture-view");
        class.set_accessible_role(gtk::AccessibleRole::Img);
    }
}

#[glib::derived_properties]
impl ObjectImpl for PictureView {
    fn constructed(&self) {
        self.parent_constructed();
        let view = self.obj();
        view.set_focusable(false);
        view.set_overflow(gtk::Overflow::Hidden);
        view.add_gestures();
    }

    fn dispose(&self) {
        self.set_viewer(None);
    }
}

impl PictureView {
    /// Sets the viewer drawn, told where it changes.
    fn set_viewer(&self, viewer: Option<Viewer>) {
        if *self.viewer.borrow() == viewer {
            return;
        }
        if let (Some(old), Some(handler)) = (self.viewer.borrow().as_ref(), self.moved.take()) {
            old.disconnect(handler);
        }
        if let Some(viewer) = &viewer {
            let handler = viewer.connect_local(
                "moved",
                false,
                glib::clone!(
                    #[weak(rename_to = view)]
                    self.obj(),
                    #[upgrade_or]
                    None,
                    move |_| {
                        view.queue_draw();
                        None
                    }
                ),
            );
            self.moved.replace(Some(handler));
        }
        self.viewer.replace(viewer);
        self.obj().notify_viewer();
        self.obj().told_size();
    }
}

impl WidgetImpl for PictureView {
    fn size_allocate(&self, width: i32, height: i32, baseline: i32) {
        self.parent_size_allocate(width, height, baseline);
        self.obj().told_size();
    }

    fn snapshot(&self, snapshot: &gtk::Snapshot) {
        let viewer = self.viewer.borrow().clone();
        let Some((viewer, texture, (placement, orientation))) = viewer.and_then(|viewer| {
            let texture = viewer.texture()?;
            let placement = viewer.placement()?;
            Some((viewer, texture, placement))
        }) else {
            return;
        };
        let (width, height) = if orientation.transposes() {
            (placement.height, placement.width)
        } else {
            (placement.width, placement.height)
        };
        // Sharp pixels where a picture pixel takes a logical pixel or more,
        // as Loupe draws them; smoothed below.
        let filter = if viewer
            .viewport()
            .is_some_and(|viewport| viewport.magnifies())
        {
            gsk::ScalingFilter::Nearest
        } else {
            gsk::ScalingFilter::Trilinear
        };
        snapshot.save();
        // The frame is mirrored first, where its orientation mirrors it,
        // then turned, about the placement's centre: a snapshot's
        // transforms apply to what is drawn after them in the reverse
        // order of their calls.
        snapshot.translate(&graphene::Point::new(
            narrowed(placement.x + placement.width / 2.0),
            narrowed(placement.y + placement.height / 2.0),
        ));
        snapshot.rotate(f32::from(orientation.quarter_turns()) * 90.0);
        if orientation.mirrored() {
            snapshot.scale(-1.0, 1.0);
        }
        snapshot.append_scaled_texture(
            &texture,
            filter,
            &graphene::Rect::new(
                narrowed(-width / 2.0),
                narrowed(-height / 2.0),
                narrowed(width),
                narrowed(height),
            ),
        );
        snapshot.restore();
    }
}

/// `value` as the single precision GTK draws with.
#[expect(
    clippy::cast_possible_truncation,
    reason = "a length on the screen is far within single precision"
)]
fn narrowed(value: f64) -> f32 {
    value as f32
}
