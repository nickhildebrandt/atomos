// SPDX-License-Identifier: GPL-3.0-or-later

//! The `ViewModel` of a window's picture (the rulebook, R4.2): the file
//! shown, the frame the decode helper made of it, its folder and its view,
//! as the properties the window's template binds, and the commands its
//! actions and the picture's gestures run. It holds no widget.
//!
//! It ports what Loupe 48.1's `LpImage` and `LpImageView` decide
//! (`src/widgets/image.rs`, `src/widgets/image/zoom.rs`,
//! `src/widgets/image_view.rs`), every decision of which is now the model's
//! (`atomos_image_viewer_model::view`): this type asks the model and tells
//! the view what changed.
//!
//! A picture opened is decoded at the screen's size first -- the largest
//! monitor's, in its device pixels -- so the window shows it as soon as
//! the helper has resized it; the whole picture is asked of the same
//! helper only when the view is zoomed past that frame, and replaces it
//! when it comes. An answer for a picture the person has moved on from is
//! dropped.

mod imp;

use std::path::{Path, PathBuf};

use adw::prelude::*;
use adw::subclass::prelude::*;
use atomos_desktop_kit::journal;
use atomos_image_viewer_model::geometry::Orientation;
use atomos_image_viewer_model::view::folder::{Folder, Step};
use atomos_image_viewer_model::view::viewport::{
    BUTTON_FACTOR, Placement, Point, Scroll, Viewport,
};
use atomos_journal::Priority;
use gtk::gdk;

use crate::decoding::{Decoded, Failure, Source};
use crate::messages::{self, translated};

glib::wrapper! {
    /// The `ViewModel` of a window's picture.
    pub struct Viewer(ObjectSubclass<imp::Viewer>);
}

impl Default for Viewer {
    /// A viewer with no picture, whose pictures the installed helper
    /// decodes.
    fn default() -> Self {
        let viewer: Self = glib::Object::new();
        let imp = viewer.imp();
        imp.helper
            .replace(crate::decoding::installed().to_path_buf());
        imp.page.replace(page::EMPTY.to_owned());
        imp.title.replace(translated(messages::IMAGE_VIEWER));
        viewer
    }
}

/// The pages a window shows, by the names its stack knows them by.
pub mod page {
    /// No picture opened yet: the status page that asks for one.
    pub const EMPTY: &str = "empty";
    /// A picture opened, its first frame not yet come.
    pub const LOADING: &str = "loading";
    /// A picture shown.
    pub const SHOWN: &str = "shown";
    /// A picture that could not be shown, and why.
    pub const FAILED: &str = "failed";
}

impl Viewer {
    /// Its pictures from now on decoded by the helper at `helper`: the
    /// installed one's place, or the one a test built.
    pub fn decode_by(&self, helper: &Path) {
        self.imp().helper.replace(helper.to_path_buf());
    }

    /// The picture's file, once one is opened.
    #[must_use]
    pub fn path(&self) -> Option<PathBuf> {
        self.imp().path.borrow().clone()
    }

    /// The view, once a picture is shown.
    #[must_use]
    pub fn viewport(&self) -> Option<Viewport> {
        self.imp().viewport.borrow().clone()
    }

    /// Where the frame is drawn and in which orientation, once a picture is
    /// shown.
    #[must_use]
    pub fn placement(&self) -> Option<(Placement, Orientation)> {
        self.imp()
            .viewport
            .borrow()
            .as_ref()
            .map(|viewport| (viewport.placement(), viewport.orientation()))
    }

    /// Whether the whole picture is asked of the helper now.
    #[must_use]
    pub fn asks_whole(&self) -> bool {
        self.imp().asking_whole.get()
    }

    /// The folder's pictures, once the folder is read.
    #[must_use]
    pub fn folder(&self) -> Option<Folder> {
        self.imp().folder.borrow().clone()
    }

    /// Opens the picture at `path`: its frame decoded at the screen's size,
    /// its folder read beside it.
    pub fn open(&self, path: &Path) {
        let imp = self.imp();
        let generation = imp.generation.get() + 1;
        imp.generation.set(generation);
        imp.path.replace(Some(path.to_path_buf()));
        imp.source.replace(None);
        imp.viewport.replace(None);
        imp.asking_whole.set(false);
        imp.whole_failed.set(false);
        self.set_texture(None);
        self.told_no_view();
        self.set_title(&display_name(path));
        self.set_page(page::LOADING);
        self.read_folder(path, generation);
        let helper = imp.helper.borrow().clone();
        let screen = screen_pixels();
        let path = path.to_path_buf();
        glib::spawn_future_local(glib::clone!(
            #[weak(rename_to = viewer)]
            self,
            async move {
                let opened = Source::open(helper, path, screen).await;
                viewer.opened(generation, opened);
            }
        ));
    }

    /// Moves to the folder's picture `step` names, where there is one.
    pub fn step(&self, step: Step) {
        let next = self
            .imp()
            .folder
            .borrow_mut()
            .as_mut()
            .and_then(|folder| folder.step(step));
        if let Some(path) = next {
            self.open_in_folder(&path);
        }
    }

    /// The area the view is drawn in changed: `width` by `height` logical
    /// pixels at `scale` device pixels each.
    pub fn resized(&self, width: f64, height: f64, scale: f64) {
        self.imp().area.set((width, height, scale));
        self.changed(|viewport| viewport.resized(width, height, scale));
    }

    /// Zooms in by `factor`, keeping the picture's point at `around` -- the
    /// area's centre where none is given -- where it is.
    pub fn zoom_in(&self, factor: f64, around: Option<Point>) {
        self.changed(|viewport| viewport.zoom_in(factor, around));
    }

    /// Zooms out by `factor`, alike.
    pub fn zoom_out(&self, factor: f64, around: Option<Point>) {
        self.changed(|viewport| viewport.zoom_out(factor, around));
    }

    /// Zooms to exactly `zoom` device pixels per picture pixel -- `1.0` is
    /// 100 % --, never snapped to the best fit (Loupe's `zoom_to_exact`).
    pub fn zoom_to_exact(&self, zoom: f64, around: Option<Point>) {
        self.changed(|viewport| viewport.zoom_to_exact(zoom, around));
    }

    /// Fits the picture into the area again.
    pub fn fit(&self) {
        self.changed(Viewport::fit);
    }

    /// The zoom level's button (Loupe's "Toggle Zoom"): from the best fit
    /// a button's step in, about the centre; from any other zoom back to
    /// the best fit.
    pub fn toggle_zoom(&self) {
        self.changed(|viewport| {
            if viewport.is_fitted() {
                viewport.zoom_in(BUTTON_FACTOR, None);
            } else {
                viewport.fit();
            }
        });
    }

    /// A double tap on a touchscreen at `around` (Loupe's): a fitted
    /// picture zoomed in about it, another fitted again.
    pub fn double_tapped(&self, around: Option<Point>) {
        self.changed(|viewport| viewport.double_tapped(around));
    }

    /// Zooms in or out one button's step.
    pub fn step_zoom(&self, inwards: bool) {
        if inwards {
            self.zoom_in(BUTTON_FACTOR, None);
        } else {
            self.zoom_out(BUTTON_FACTOR, None);
        }
    }

    /// Turns the picture by `turn` -- a quarter clockwise or anticlockwise
    /// -- in the view only: the file is not changed, as Loupe's view mode
    /// changes none.
    pub fn turn(&self, turn: Orientation) {
        self.changed(|viewport| viewport.turned(turn));
    }

    /// A scroll over the picture, the pointer at `around`: it zooms or
    /// moves the picture as the model's `Viewport::scrolled` decides,
    /// Loupe's way.
    pub fn scrolled(&self, scroll: Scroll, around: Option<Point>) {
        self.changed(|viewport| viewport.scrolled(scroll, around));
    }

    /// Moves the picture by `dx` and `dy` logical pixels, as a drag moves
    /// it.
    pub fn pan(&self, dx: f64, dy: f64) {
        self.changed(|viewport| viewport.pan(dx, dy));
    }

    /// The whole picture, every stored pixel: the frame shown where it is
    /// whole, else asked of the helper.
    pub async fn whole_texture(&self) -> Option<gdk::Texture> {
        if self.imp().asking_whole.get() || !self.frame_is_whole() {
            let source = self.imp().source.borrow().clone()?;
            return match source.whole().await {
                Ok(decoded) => Some(decoded.texture),
                Err(failure) => {
                    said_in_the_journal(&failure);
                    None
                }
            };
        }
        self.texture()
    }

    /// Changes the view by `change`, and says what changed: the derived
    /// properties, the frame drawn anew, and the whole picture asked for
    /// where the view now needs more pixels than the frame holds.
    fn changed(&self, change: impl FnOnce(&mut Viewport)) {
        let changed = self.imp().viewport.borrow_mut().as_mut().map(|viewport| {
            change(viewport);
            viewport.clone()
        });
        if let Some(viewport) = changed {
            self.told(&viewport);
            self.emit_by_name::<()>("moved", &[]);
            self.ask_whole_where_needed(&viewport);
        }
    }

    /// No view: no command on a picture can zoom, told where it changes.
    fn told_no_view(&self) {
        let imp = self.imp();
        set_flag(&imp.can_zoom_in, false, || self.notify_can_zoom_in());
        set_flag(&imp.can_zoom_out, false, || self.notify_can_zoom_out());
    }

    /// The properties derived from `viewport`, told where they change.
    fn told(&self, viewport: &Viewport) {
        let imp = self.imp();
        let label = messages::filled(messages::ZOOM_LEVEL, &[&viewport.percent().to_string()]);
        set_text(&imp.zoom_label, &label, || self.notify_zoom_label());
        set_flag(&imp.can_zoom_in, viewport.can_zoom_in(), || {
            self.notify_can_zoom_in();
        });
        set_flag(&imp.can_zoom_out, viewport.can_zoom_out(), || {
            self.notify_can_zoom_out();
        });
    }

    /// The frame shown's size in pixels, in the stored orientation.
    fn frame_size(&self) -> Option<(u32, u32)> {
        let texture = self.texture()?;
        Some((
            u32::try_from(texture.width()).ok()?,
            u32::try_from(texture.height()).ok()?,
        ))
    }

    /// Whether the frame shown holds every stored pixel.
    fn frame_is_whole(&self) -> bool {
        let frame = self.frame_size();
        self.imp()
            .viewport
            .borrow()
            .as_ref()
            .zip(frame)
            .is_some_and(|(viewport, frame)| viewport.is_whole(frame))
    }

    /// Asks the helper for the whole picture where `viewport` needs more
    /// pixels than the frame holds, once: not while it is asked, and not
    /// again for this picture once it did not come.
    fn ask_whole_where_needed(&self, viewport: &Viewport) {
        let imp = self.imp();
        let wanted = self
            .frame_size()
            .is_some_and(|frame| viewport.wants_more_than(frame))
            && !imp.asking_whole.get()
            && !imp.whole_failed.get();
        let Some(source) = imp.source.borrow().clone().filter(|_| wanted) else {
            return;
        };
        imp.asking_whole.set(true);
        let generation = imp.generation.get();
        glib::spawn_future_local(glib::clone!(
            #[weak(rename_to = viewer)]
            self,
            async move {
                let whole = source.whole().await;
                if viewer.imp().generation.get() != generation {
                    return;
                }
                viewer.imp().asking_whole.set(false);
                match whole {
                    Ok(decoded) => {
                        viewer.set_texture(Some(&decoded.texture));
                        viewer.emit_by_name::<()>("moved", &[]);
                    }
                    // The screen's frame stays: the view is drawn from it,
                    // scaled, the journal says why the whole did not come,
                    // and it is not asked for again.
                    Err(failure) => {
                        viewer.imp().whole_failed.set(true);
                        said_in_the_journal(&failure);
                    }
                }
            }
        ));
    }

    /// The first frame of the picture of `generation` came, or why none
    /// did.
    fn opened(&self, generation: u64, opened: Result<(Source, Decoded), Failure>) {
        let imp = self.imp();
        if imp.generation.get() != generation {
            return;
        }
        match opened {
            Ok((source, decoded)) => {
                let mut viewport =
                    Viewport::new(decoded.stored.0, decoded.stored.1, decoded.orientation);
                let (width, height, scale) = imp.area.get();
                viewport.resized(width, height, scale);
                imp.source.replace(Some(source));
                imp.viewport.replace(Some(viewport.clone()));
                self.set_texture(Some(&decoded.texture));
                self.told(&viewport);
                self.set_page(page::SHOWN);
                self.emit_by_name::<()>("moved", &[]);
            }
            Err(failure) => {
                said_in_the_journal(&failure);
                imp.failure.replace(translated(failure.said));
                self.notify_failure();
                self.set_page(page::FAILED);
            }
        }
    }

    /// Reads the folder of the picture at `path` off the main thread; a
    /// folder that cannot be read leaves the picture alone in it.
    fn read_folder(&self, path: &Path, generation: u64) {
        if self
            .imp()
            .folder
            .borrow_mut()
            .as_mut()
            .is_some_and(|folder| folder.moved_to(path))
        {
            self.told_folder();
            return;
        }
        // Another folder's pictures are no neighbours of this one: none
        // until its own folder is read.
        self.imp().folder.replace(None);
        self.told_folder();
        let file = path.to_path_buf();
        glib::spawn_future_local(glib::clone!(
            #[weak(rename_to = viewer)]
            self,
            async move {
                let reading = file.clone();
                let read = gio::spawn_blocking(move || Folder::read(&reading)).await;
                if viewer.imp().generation.get() != generation {
                    return;
                }
                let folder = match read {
                    Ok(Ok(folder)) => folder,
                    Ok(Err(error)) => {
                        journal::failed(
                            Priority::Warning,
                            "the picture's folder could not be read",
                            &error,
                        );
                        Folder::alone(&file)
                    }
                    Err(_) => Folder::alone(&file),
                };
                viewer.imp().folder.replace(Some(folder));
                viewer.told_folder();
            }
        ));
    }

    /// Opens `path`, a picture of the folder already read, which stays.
    fn open_in_folder(&self, path: &Path) {
        self.open(path);
        self.told_folder();
    }

    /// Whether pictures come before and after the one shown, told where it
    /// changes.
    fn told_folder(&self) {
        let imp = self.imp();
        let (previous, next) = imp
            .folder
            .borrow()
            .as_ref()
            .map_or((false, false), |folder| {
                (
                    folder.neighbour(Step::Previous).is_some(),
                    folder.neighbour(Step::Next).is_some(),
                )
            });
        set_flag(&imp.has_previous, previous, || self.notify_has_previous());
        set_flag(&imp.has_next, next, || self.notify_has_next());
    }

    /// Sets the page shown, told where it changes.
    fn set_page(&self, name: &str) {
        let imp = self.imp();
        set_text(&imp.page, name, || self.notify_page());
        set_flag(&imp.has_picture, name == page::SHOWN, || {
            self.notify_has_picture();
        });
    }

    /// Sets the title, told where it changes.
    fn set_title(&self, title: &str) {
        set_text(&self.imp().title, title, || self.notify_title());
    }

    /// Sets the frame drawn, told always: two frames are never the same.
    fn set_texture(&self, texture: Option<&gdk::Texture>) {
        self.imp().texture.replace(texture.cloned());
        self.notify_texture();
    }
}

/// Sets `cell` to `value`, and runs `told` where it changed.
fn set_text(cell: &std::cell::RefCell<String>, value: &str, told: impl FnOnce()) {
    if *cell.borrow() != value {
        cell.replace(value.to_owned());
        told();
    }
}

/// Sets `cell` to `value`, and runs `told` where it changed.
fn set_flag(cell: &std::cell::Cell<bool>, value: bool, told: impl FnOnce()) {
    if cell.replace(value) != value {
        told();
    }
}

/// The name a person knows `path` by: its file name, as GLib displays it.
fn display_name(path: &Path) -> String {
    glib::filename_display_name(path.file_name().unwrap_or(path.as_os_str())).to_string()
}

/// The largest monitor's size in device pixels: the box the first frame
/// is fitted into, so that a window as large as the screen shows the
/// picture sharp at its best fit. 1920 by 1080 where no monitor is known.
fn screen_pixels() -> (u32, u32) {
    let largest = gdk::Display::default().and_then(|display| {
        display
            .monitors()
            .iter::<gdk::Monitor>()
            .flatten()
            .map(|monitor| {
                let geometry = monitor.geometry();
                let scale = monitor.scale().max(1.0);
                (
                    device(f64::from(geometry.width()) * scale),
                    device(f64::from(geometry.height()) * scale),
                )
            })
            .max_by_key(|(width, height)| u64::from(*width) * u64::from(*height))
    });
    largest.unwrap_or((1920, 1080))
}

/// A length on the screen in whole device pixels.
#[expect(
    clippy::cast_possible_truncation,
    clippy::cast_sign_loss,
    reason = "a monitor's side in device pixels is far within 32 bits and never negative"
)]
fn device(length: f64) -> u32 {
    length.ceil().max(1.0) as u32
}

/// Says in the journal why a picture or its whole frame did not come.
fn said_in_the_journal(failure: &Failure) {
    journal::failed(Priority::Warning, "a picture could not be shown", failure);
}
