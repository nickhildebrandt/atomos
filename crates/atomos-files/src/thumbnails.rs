// SPDX-License-Identifier: GPL-3.0-or-later

//! Follows `nautilus`: `src/nautilus-thumbnails.c`; ported to Rust, the
//! thumbnails made by atomos's own confined helper.
//!
//! The thumbnails a window's items show, made by the confined thumbnailer
//! a few at a time (GNOME Files's `src/nautilus-thumbnails.c`,
//! which runs gnome-desktop's thumbnailers in bubblewrap; atomos decodes
//! in its own helper, confined by decision 0139's layers).
//!
//! An item is asked for once it is listed; the queue starts at most
//! [`RUNNING`] helpers at once, each off the main thread, and an item no
//! longer shown when its turn comes is skipped. As its window goes, the
//! queue is stopped ([`Queue::stop`]): the helpers running for it are ended
//! then, never left to the end of their work or of the program, and none
//! is started for it any more.

use std::cell::{Cell, RefCell};
use std::collections::VecDeque;
use std::path::{Path, PathBuf};
use std::rc::Rc;
use std::time::Duration;

use atomos_files_model::thumbnail::{self, Stop};
use atomos_files_thumbnailer_interface::Thumbnail;
use glib::prelude::*;

use crate::item::Item;

/// How many thumbnailers run at once.
pub const RUNNING: usize = 2;
/// How long a thumbnailer may take before it is ended.
pub const WITHIN: Duration = Duration::from_secs(5);

/// The thumbnails asked for, and the thumbnailer that makes them.
#[derive(Debug, Clone, Default)]
pub struct Queue(Rc<Inner>);

/// What the queue holds.
#[derive(Debug, Default)]
struct Inner {
    /// The thumbnailer's path.
    helper: RefCell<PathBuf>,
    /// The items waiting, each with the size its thumbnail is made at.
    waiting: RefCell<VecDeque<(glib::WeakRef<Item>, u32)>>,
    /// How many thumbnailers run.
    running: Cell<usize>,
    /// What ends the thumbnailers running as the window goes.
    stop: Stop,
}

impl Queue {
    /// Makes the thumbnails with the thumbnailer at `helper`.
    pub fn set_helper(&self, helper: &Path) {
        self.0.helper.replace(helper.to_path_buf());
    }

    /// Asks for `item`'s thumbnail at `size` pixels, where its type is one
    /// the thumbnailer decodes and it is no larger than `limit` bytes.
    pub fn ask(&self, item: &Item, limit: u64, size: u32) {
        if item.thumbnail().is_some()
            || !thumbnail::thumbnailed(&item.content_type(), item.size(), limit)
        {
            return;
        }
        self.0
            .waiting
            .borrow_mut()
            .push_back((item.downgrade(), size));
        self.pump();
    }

    /// Ends the thumbnailers running, and starts none any more: the window
    /// goes.
    pub fn stop(&self) {
        self.0.waiting.borrow_mut().clear();
        self.0.stop.stop();
    }

    /// Starts thumbnailers for the items waiting, up to [`RUNNING`].
    fn pump(&self) {
        while self.0.running.get() < RUNNING {
            let Some((next, size)) = self.0.waiting.borrow_mut().pop_front() else {
                return;
            };
            let Some(item) = next.upgrade() else {
                continue;
            };
            self.0.running.set(self.0.running.get() + 1);
            let helper = self.0.helper.borrow().clone();
            let path = item.path();
            let queue = self.clone();
            let stop = self.0.stop.clone();
            glib::spawn_future_local(async move {
                let made = gio::spawn_blocking(move || {
                    thumbnail::make(&helper, &path, size, WITHIN, &stop)
                })
                .await;
                if let Ok(Ok(made)) = made {
                    item.set_thumbnail(Some(texture(&made).upcast::<gtk::gdk::Paintable>()));
                }
                queue.0.running.set(queue.0.running.get().saturating_sub(1));
                queue.pump();
            });
        }
    }
}

/// The texture of `thumbnail`'s pixels.
#[must_use]
pub fn texture(thumbnail: &Thumbnail) -> gtk::gdk::Texture {
    gtk::gdk::MemoryTexture::new(
        i32::try_from(thumbnail.width).unwrap_or(0),
        i32::try_from(thumbnail.height).unwrap_or(0),
        gtk::gdk::MemoryFormat::R8g8b8a8,
        &glib::Bytes::from(&thumbnail.pixels),
        usize::try_from(thumbnail.stride).unwrap_or(0),
    )
    .upcast()
}
