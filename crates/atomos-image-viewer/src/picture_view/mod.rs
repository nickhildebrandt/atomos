// SPDX-License-Identifier: GPL-3.0-or-later

//! The picture drawn (Loupe 48.1's `LpImage`, `src/widgets/image.rs` and
//! `src/widgets/image/{rendering,input_handling}.rs`): the viewer's frame
//! at the place, the size and the turns the view gives it, drawn by GTK's
//! renderer from the texture the helper's pixels were handed to, turned
//! and scaled by the snapshot's transform -- nothing is decoded or copied
//! to draw it.
//!
//! The view tells its viewer its size and scale as it is allocated, and
//! turns the gestures into the viewer's commands, as upstream's do:
//!
//! - a mouse wheel zooms about the pointer, and with `Ctrl` or `Shift`
//!   moves the picture; a touchpad's scroll moves the picture, and zooms
//!   with `Ctrl` (the model's `Viewport::scrolled`);
//! - a drag with the first button, or a finger, moves the picture;
//! - two fingers' pinch zooms about their centre;
//! - a double click toggles the window's fullscreen
//!   (`win.toggle-fullscreen`); a double tap on a touchscreen zooms in
//!   about it, or back to the best fit.

mod imp;

use adw::prelude::*;
use adw::subclass::prelude::*;
use atomos_image_viewer_model::view::viewport::{Point, Scroll, ScrollUnit};

glib::wrapper! {
    /// The picture drawn.
    pub struct PictureView(ObjectSubclass<imp::PictureView>)
        @extends gtk::Widget,
        @implements gtk::Accessible, gtk::Buildable, gtk::ConstraintTarget;
}

impl Default for PictureView {
    fn default() -> Self {
        glib::Object::new()
    }
}

impl PictureView {
    /// Tells the viewer the view's size and scale: the surface's, which
    /// may be fractional (125 %), as Loupe reads it; the widget's whole
    /// one before the view is on a surface.
    fn told_size(&self) {
        if let Some(viewer) = self.viewer() {
            let scale = self
                .native()
                .and_then(|native| native.surface())
                .map_or_else(|| f64::from(self.scale_factor()), |surface| surface.scale());
            viewer.resized(f64::from(self.width()), f64::from(self.height()), scale);
        }
    }

    /// The first button pressed twice at `at`: by a finger on a
    /// touchscreen it zooms in about `at`, or back to the best fit; by a
    /// mouse or a touchpad it toggles the window's fullscreen (Loupe's).
    pub fn pressed_twice(&self, touchscreen: bool, at: Point) {
        if touchscreen {
            if let Some(viewer) = self.viewer() {
                viewer.double_tapped(Some(at));
            }
        } else {
            let _ = self.activate_action("win.toggle-fullscreen", None);
        }
    }

    /// The gestures that move and zoom the picture.
    fn add_gestures(&self) {
        let motion = gtk::EventControllerMotion::new();
        motion.connect_motion(glib::clone!(
            #[weak(rename_to = view)]
            self,
            move |_, x, y| view.imp().pointer.set(Some(Point { x, y }))
        ));
        motion.connect_leave(glib::clone!(
            #[weak(rename_to = view)]
            self,
            move |_| view.imp().pointer.set(None)
        ));
        self.add_controller(motion);
        let scroll = gtk::EventControllerScroll::new(gtk::EventControllerScrollFlags::BOTH_AXES);
        scroll.connect_scroll(glib::clone!(
            #[weak(rename_to = view)]
            self,
            #[upgrade_or]
            glib::Propagation::Proceed,
            move |controller, dx, dy| view.scrolled(controller, dx, dy)
        ));
        self.add_controller(scroll);
        let drag = gtk::GestureDrag::new();
        drag.connect_drag_begin(glib::clone!(
            #[weak(rename_to = view)]
            self,
            move |_, _, _| view.imp().dragged.set((0.0, 0.0))
        ));
        drag.connect_drag_update(glib::clone!(
            #[weak(rename_to = view)]
            self,
            move |_, x, y| view.dragged_to(x, y)
        ));
        self.add_controller(drag);
        let pinch = gtk::GestureZoom::new();
        pinch.connect_begin(glib::clone!(
            #[weak(rename_to = view)]
            self,
            move |_, _| {
                let zoom = view
                    .viewer()
                    .and_then(|viewer| viewer.viewport())
                    .map_or(1.0, |viewport| viewport.zoom());
                view.imp().pinch_start.set(zoom);
            }
        ));
        pinch.connect_scale_changed(glib::clone!(
            #[weak(rename_to = view)]
            self,
            move |gesture, scale| {
                let around = gesture.bounding_box_center().map(|(x, y)| Point { x, y });
                if let Some(viewer) = view.viewer() {
                    viewer.zoom_to_exact(view.imp().pinch_start.get() * scale, around);
                }
            }
        ));
        self.add_controller(pinch);
        let click = gtk::GestureClick::new();
        click.connect_pressed(glib::clone!(
            #[weak(rename_to = view)]
            self,
            move |gesture, presses, x, y| {
                if presses == 2 {
                    let touchscreen = gesture.device().as_ref().map(gtk::gdk::Device::source)
                        == Some(gtk::gdk::InputSource::Touchscreen);
                    view.pressed_twice(touchscreen, Point { x, y });
                }
            }
        ));
        self.add_controller(click);
    }

    /// A scroll of `dx` and `dy`, given to the viewer with its unit, its
    /// device and the keys held.
    fn scrolled(
        &self,
        controller: &gtk::EventControllerScroll,
        dx: f64,
        dy: f64,
    ) -> glib::Propagation {
        let Some(viewer) = self.viewer() else {
            return glib::Propagation::Proceed;
        };
        let keys = controller.current_event_state();
        viewer.scrolled(
            Scroll {
                unit: scroll_unit(controller.unit()),
                touchpad: controller
                    .current_event_device()
                    .as_ref()
                    .map(gtk::gdk::Device::source)
                    == Some(gtk::gdk::InputSource::Touchpad),
                control: keys.contains(gtk::gdk::ModifierType::CONTROL_MASK),
                shift: keys.contains(gtk::gdk::ModifierType::SHIFT_MASK),
                dx,
                dy,
            },
            self.imp().pointer.get(),
        );
        glib::Propagation::Stop
    }

    /// The drag under way has moved by `x` and `y` from where it began.
    fn dragged_to(&self, x: f64, y: f64) {
        let (before_x, before_y) = self.imp().dragged.replace((x, y));
        let Some(viewer) = self.viewer() else {
            return;
        };
        viewer.pan(x - before_x, y - before_y);
    }
}

/// What GDK's scroll unit counts, in the model's words: a wheel's notches,
/// or pixels -- a touchpad's and a precise wheel's.
#[must_use]
pub fn scroll_unit(unit: gtk::gdk::ScrollUnit) -> ScrollUnit {
    match unit {
        gtk::gdk::ScrollUnit::Wheel => ScrollUnit::Notches,
        _ => ScrollUnit::Pixels,
    }
}
