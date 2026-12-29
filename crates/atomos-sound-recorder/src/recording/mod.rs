// SPDX-License-Identifier: GPL-3.0-or-later

//! Follows `vocalis`: `src/recording.ts`; ported to Rust, made of what the listing said, its
//! name without its profile's extension.
//!
//! One recording, an item of the list (upstream's `Recording`,
//! `src/recording.ts`): its file and name -- the file's name without the
//! extension its profile gave it, which the list does not show (the port's
//! D3) -- its modification time and size, its profile, its duration once
//! discovered, and its waveform once read.
//!
//! Upstream asked the file system for its times and type synchronously as
//! the item was made, and started a `Discoverer` -- a thread -- for each
//! recording (#93); here the item is made of what the directory's listing
//! already said, and the list discovers durations one at a time.

mod imp;

use std::path::{Path, PathBuf};

use atomos_sound_recorder_model::naming;
use atomos_sound_recorder_model::peaks::Origin;
use atomos_sound_recorder_model::profile::Profile;
use glib::subclass::prelude::*;

/// Where a recording's waveform stands.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, glib::Enum)]
#[enum_type(name = "AtomosSoundRecorderPeaksState")]
pub enum PeaksState {
    /// Not asked for yet.
    #[default]
    Unread,
    /// Being read from its cache or decoded.
    Reading,
    /// Read: its peaks, which are none where the file could not be decoded.
    Read,
}

glib::wrapper! {
    /// A recording.
    pub struct Recording(ObjectSubclass<imp::Recording>);
}

impl Recording {
    /// The recording at `path`, modified at `modified` (microseconds since
    /// 1970), `size` bytes long, of `content_type`.
    #[must_use]
    pub fn new(path: &Path, origin: Origin, content_type: Option<&str>) -> Self {
        let recording: Self = glib::Object::builder()
            .property("name", name_of(path))
            .property("modified", origin.modified)
            .build();
        recording.imp().path.replace(path.to_owned());
        recording.imp().size.set(origin.size);
        recording
            .imp()
            .profile
            .set(content_type.and_then(Profile::of_content_type));
        recording
    }

    /// Its file.
    #[must_use]
    pub fn path(&self) -> PathBuf {
        self.imp().path.borrow().clone()
    }

    /// Its file's name, the extension with it.
    #[must_use]
    pub fn file_name(&self) -> String {
        self.path()
            .file_name()
            .map_or_default(|name| name.to_string_lossy().into_owned())
    }

    /// The extension its name is shown without, where it has one.
    #[must_use]
    pub fn extension(&self) -> Option<String> {
        naming::shown(&self.file_name()).1.map(str::to_owned)
    }

    /// Its file as a URI, as `GStreamer` opens it.
    #[must_use]
    pub fn uri(&self) -> String {
        gio::prelude::FileExt::uri(&gio::File::for_path(self.path())).to_string()
    }

    /// The file its waveform's cache is made from.
    #[must_use]
    pub fn origin(&self) -> Origin {
        Origin {
            size: self.imp().size.get(),
            modified: self.modified(),
        }
    }

    /// The profile it was recorded in, where its type is one of them.
    #[must_use]
    pub fn profile(&self) -> Option<Profile> {
        self.imp().profile.get()
    }

    /// Its peaks: none until they are read.
    #[must_use]
    pub fn peaks(&self) -> Vec<f32> {
        self.imp().peaks.borrow().clone()
    }

    /// Takes its waveform's reading in hand: whether it was unread.
    #[must_use = "only the caller that begins the reading reads"]
    pub fn begin_reading(&self) -> bool {
        if self.peaks_state() != PeaksState::Unread {
            return false;
        }
        self.set_peaks_state(PeaksState::Reading);
        true
    }

    /// Gives it its peaks.
    pub fn set_peaks(&self, peaks: Vec<f32>) {
        self.imp().peaks.replace(peaks);
        self.set_peaks_state(PeaksState::Read);
    }

    /// Moves it to `path`, as a rename did: its name follows.
    pub fn moved_to(&self, path: &Path) {
        self.imp().path.replace(path.to_owned());
        self.set_name(name_of(path));
    }
}

/// The name a recording whose file is at `path` is shown by: the file's
/// name without a recording's extension.
fn name_of(path: &Path) -> String {
    let file = path
        .file_name()
        .map_or_default(|name| name.to_string_lossy().into_owned());
    naming::shown(&file).0.to_owned()
}
