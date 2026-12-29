// SPDX-License-Identifier: GPL-3.0-or-later

//! Follows `gnome-text-editor`: `src/editor-source-map.c`; ported to Rust, one buffer
//! followed at a time.
//!
//! The source map: GtkSourceView's overview of the whole document beside
//! the text, on the background of the text's style scheme (GNOME Text
//! Editor's `EditorSourceMap`, `src/editor-source-map.c`).
//!
//! Upstream bound the background anew each time the view's buffer changed,
//! leaving the former binding in place, read a scheme without a `text`
//! style as a critical warning, and took a background that was not set for
//! one; here the map follows one buffer at a time, and a scheme that sets
//! no text background leaves the map's own.

mod imp;

use gtk::prelude::*;
use gtk::subclass::prelude::*;
use sourceview5::prelude::*;

glib::wrapper! {
    /// The overview map beside a view.
    pub struct SourceMap(ObjectSubclass<imp::SourceMap>)
        @extends gtk::Widget,
        @implements gtk::Accessible, gtk::Buildable, gtk::ConstraintTarget;
}

impl SourceMap {
    /// Follows the view's buffer: its style scheme's text background is
    /// the map's.
    fn follow_buffer(&self) {
        let imp = self.imp();
        if let Some((buffer, handler)) = imp.buffer_handler.take()
            && let Some(buffer) = buffer.upgrade()
        {
            buffer.disconnect(handler);
        }
        let buffer = imp.map.view().map(|view| view.buffer());
        if let Some(buffer) = &buffer {
            let handler = buffer.connect_notify_local(
                Some("style-scheme"),
                glib::clone!(
                    #[weak(rename_to = map)]
                    self,
                    move |buffer, _| map.set_background(background(buffer))
                ),
            );
            imp.buffer_handler
                .replace(Some((buffer.downgrade(), handler)));
        }
        self.set_background(buffer.as_ref().and_then(background));
    }

    /// Sets the background painted behind the map.
    fn set_background(&self, background: Option<gtk::gdk::RGBA>) {
        self.imp().background.replace(background);
        self.queue_draw();
    }
}

/// The background of the `text` style of `buffer`'s style scheme, where it
/// sets one.
fn background(buffer: &gtk::TextBuffer) -> Option<gtk::gdk::RGBA> {
    let scheme = buffer
        .downcast_ref::<sourceview5::Buffer>()?
        .style_scheme()?;
    let style = scheme.style("text")?;
    if !style.property::<bool>("background-set") {
        return None;
    }
    let colour = style.property::<Option<String>>("background")?;
    gtk::gdk::RGBA::parse(colour.as_str()).ok()
}
