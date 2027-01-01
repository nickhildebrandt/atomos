// SPDX-License-Identifier: GPL-3.0-or-later

//! The thumbnails a window's items show, made by the confined decode helper
//! a few at a time (GNOME Files 52.alpha's `src/nautilus-thumbnails.c`,
//! which runs gnome-desktop's thumbnailers in bubblewrap; atomos asks the
//! one decode helper of decision 0247, confined by decision 0139's layers,
//! one helper for each picture: decision 0350 keeps a helper to the inputs
//! of one origin).
//!
//! An item is asked for once it is listed; the queue starts at most
//! [`RUNNING`] helpers at once, each off the main thread, and an item no
//! longer shown when its turn comes is skipped. A picture the helper
//! refuses, or on which it fails, keeps its type's icon: the helper's
//! end is its own process's, never Files's. As its window goes, the
//! queue is stopped ([`Queue::stop`]): the helpers running for it are
//! ended then, never left to the end of their work or of the program,
//! and none is started for it any more.

use std::cell::{Cell, RefCell};
use std::collections::VecDeque;
use std::path::{Path, PathBuf};
use std::rc::Rc;
use std::time::Duration;

use atomos_desktop_kit::texture::{Layout, memory_format};
use atomos_files_model::thumbnail::{self, Stop, Thumbnail};
use glib::prelude::*;

use crate::item::Item;

/// How many decode helpers run at once.
pub const RUNNING: usize = 2;
/// How long a decode helper may take for a thumbnail before it is ended.
pub const WITHIN: Duration = Duration::from_secs(5);

/// The thumbnails asked for, and the decode helper that makes them.
#[derive(Debug, Clone, Default)]
pub struct Queue(Rc<Inner>);

/// What the queue holds.
#[derive(Debug, Default)]
struct Inner {
    /// The decode helper's path.
    helper: RefCell<PathBuf>,
    /// The items waiting, each with the size its thumbnail is made at.
    waiting: RefCell<VecDeque<(glib::WeakRef<Item>, u32)>>,
    /// How many decode helpers run.
    running: Cell<usize>,
    /// What ends the decode helpers running as the window goes.
    stop: Stop,
}

impl Queue {
    /// Makes the thumbnails with the decode helper at `helper`.
    pub fn set_helper(&self, helper: &Path) {
        self.0.helper.replace(helper.to_path_buf());
    }

    /// Asks for `item`'s thumbnail at `size` pixels, where its type is one
    /// the decode helper decodes and it is no larger than `limit` bytes.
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

    /// Ends the decode helpers running, and starts none any more: the
    /// window goes.
    pub fn stop(&self) {
        self.0.waiting.borrow_mut().clear();
        self.0.stop.stop();
    }

    /// Starts decode helpers for the items waiting, up to [`RUNNING`].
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

/// The texture of `thumbnail`'s pixels, as the helper laid them.
#[must_use]
pub fn texture(thumbnail: &Thumbnail) -> gtk::gdk::Texture {
    // A thumbnail's sides are at most 1024 pixels and its stride a row's
    // bytes: each fits.
    gtk::gdk::MemoryTexture::new(
        i32::try_from(thumbnail.width).unwrap_or(0),
        i32::try_from(thumbnail.height).unwrap_or(0),
        memory_format(Layout {
            grey: thumbnail.memory.grey(),
            alpha: thumbnail.memory.has_alpha(),
            sixteen: thumbnail.memory.sixteen_bits(),
        }),
        &glib::Bytes::from(&thumbnail.pixels),
        usize::try_from(thumbnail.stride).unwrap_or(0),
    )
    .upcast()
}
