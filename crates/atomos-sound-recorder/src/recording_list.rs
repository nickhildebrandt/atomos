// SPDX-License-Identifier: GPL-3.0-or-later

//! The list of recordings, the view model of the window's list (upstream's
//! `RecordingList`, `src/recordingList.ts`, and the file operations of
//! `src/recording.ts`): a `gio::ListStore` of [`Recording`]s, newest first,
//! read from the recordings directory after the window's first frame and
//! kept by its monitor; their durations, discovered one at a time; their
//! waveforms, read from their caches or decoded, one at a time, when a row
//! first asks; and renaming, deleting and exporting their files.
//!
//! Upstream made a `Discoverer` per recording and decoded every recording
//! without a cache in real time, all at once, as the list was made (#96):
//! an hour of recordings took an hour of decoding in parallel. Here a
//! waveform is decoded only when its row is first opened, as fast as the
//! decoder runs, and written to a cache keyed by the recording's name and
//! held to its size and time, which moves with a rename (#128) and is
//! deleted with the recording rather than put in the person's trash. A
//! cache that is there and cannot be read is decoded anew too, and the
//! journal says why.
//!
//! The directory is a folder of the person's music now (the owner's
//! answer to Q10), which other files may share: only a regular file of
//! sound that is not hidden is listed (the model's
//! [`listing::listed`], the port's D9), where upstream listed every file.

use std::cell::{Cell, RefCell};
use std::collections::{BTreeSet, VecDeque};
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::rc::Rc;

use atomos_desktop_kit::worker::Serial;
use atomos_sound_recorder_model::deletions::Deletions;
use atomos_sound_recorder_model::peaks::{self, Cache, LONGEST, Origin, amplitude};
use atomos_sound_recorder_model::{listing, naming};
use atomos_syscall_process::replacement::{Attributes, Existing, Name, moved, replace};
use gio::prelude::*;
use gstreamer::prelude::*;

use crate::places::Places;
use crate::recording::Recording;

/// What a listing asks of each file.
const ATTRIBUTES: &str = "standard::name,standard::type,standard::size,standard::content-type,\
     time::modified,time::modified-usec";

/// The pipeline a waveform is decoded by, after the decoder of its file: as
/// fast as it runs, its level measured every tenth of a second.
const DECODER: &str =
    "audioconvert ! audio/x-raw,channels=1 ! level ! fakesink sync=false qos=false";

/// How many files a listing asks for at once.
const BATCH: i32 = 32;

/// How long the discoverer may take for one file.
const DISCOVERING: u64 = 10;

/// What a task of the list's could not do.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// `GStreamer` could not start.
    #[error("GStreamer could not start")]
    Started(#[source] glib::Error),
    /// The thread panicked.
    #[error("the worker thread panicked")]
    Panicked,
    /// `GStreamer`'s discoverer could not read the file.
    #[error("the discoverer could not read the file")]
    Discovery(#[source] glib::Error),
    /// The discoverer read the file and found no duration in it.
    #[error("the file has no duration")]
    Unmeasured,
    /// A waveform's cache could not be written, moved or deleted.
    #[error("the cache file could not be changed")]
    Cache(#[source] std::io::Error),
    /// A waveform's cache is there and could not be read.
    #[error(transparent)]
    CacheUnread(glib::Error),
    /// A waveform's cache was read and is no cache of the model's format.
    #[error(transparent)]
    CacheMalformed(peaks::Error),
    /// The recordings directory could not be made.
    #[error("the recordings directory could not be made")]
    Directory(#[source] std::io::Error),
}

/// The list's state that its callbacks share.
#[derive(Debug)]
struct Shared {
    /// The directories.
    places: Places,
    /// The recordings, newest first.
    store: gio::ListStore,
    /// Cancels the listing when the window goes.
    cancellable: gio::Cancellable,
    /// The directory's monitor, from the listing until the list closes.
    monitor: RefCell<Option<gio::FileMonitor>>,
    /// Whether the directory is being listed.
    listing: Cell<bool>,
    /// The files the monitor saw leave the directory while it was being
    /// listed, not listed then: a listing that read one before it left
    /// does not list it after.
    left: RefCell<BTreeSet<PathBuf>>,
    /// The window's deletions: a recording whose deletion is pending -- a
    /// row deleted, a recording cancelled -- is not listed whatever the
    /// directory says of it meanwhile, until the deletion is undone. A
    /// listing still reading the directory read the file of a recording
    /// cancelled after it was kept, and listed it again (measurement
    /// 0163).
    deletions: Rc<RefCell<Deletions<Recording>>>,
    /// The recordings whose durations are to be discovered, in order.
    undiscovered: RefCell<VecDeque<Recording>>,
    /// Whether a duration is being discovered.
    discovering: Cell<bool>,
    /// The recordings whose waveforms are to be read, in order.
    waiting: RefCell<VecDeque<Recording>>,
    /// Whether a waveform is being read.
    reading: Cell<bool>,
    /// The task reading the waveform being read, which the list's close
    /// aborts.
    reading_task: RefCell<Option<glib::JoinHandle<()>>>,
    /// The decoding of the waveform being decoded.
    decoding: RefCell<Option<Decoding>>,
}

/// A waveform's decoding: its pipeline, and the pipeline's bus with the
/// handler of its messages, which holds the list until it is disconnected.
#[derive(Debug)]
struct Decoding {
    pipeline: gstreamer::Element,
    bus: gstreamer::Bus,
    handler: glib::SignalHandlerId,
}

impl Decoding {
    /// Stops the pipeline and lets the list go.
    fn stop(self) {
        let _ = self.pipeline.set_state(gstreamer::State::Null);
        self.bus.disconnect(self.handler);
        self.bus.remove_signal_watch();
    }
}

/// The list of recordings.
#[derive(Debug, Clone)]
pub struct RecordingList {
    /// Its state.
    shared: Rc<Shared>,
}

impl Default for RecordingList {
    /// A list of no directory, which nothing loads: a window's until it is
    /// given its own.
    fn default() -> Self {
        Self::new(Places::new(PathBuf::new(), PathBuf::new()), Rc::default())
    }
}

impl RecordingList {
    /// The list of the recordings in `places`, empty until it is
    /// [`load`]ed, of which the recordings whose deletion is pending in
    /// `deletions` are not.
    ///
    /// [`load`]: Self::load
    #[must_use]
    pub fn new(places: Places, deletions: Rc<RefCell<Deletions<Recording>>>) -> Self {
        Self {
            shared: Rc::new(Shared {
                places,
                store: gio::ListStore::new::<Recording>(),
                cancellable: gio::Cancellable::new(),
                monitor: RefCell::new(None),
                listing: Cell::new(false),
                left: RefCell::new(BTreeSet::new()),
                deletions,
                undiscovered: RefCell::new(VecDeque::new()),
                discovering: Cell::new(false),
                waiting: RefCell::new(VecDeque::new()),
                reading: Cell::new(false),
                reading_task: RefCell::new(None),
                decoding: RefCell::new(None),
            }),
        }
    }

    /// The recordings, newest first: the list box's model.
    #[must_use]
    pub fn store(&self) -> gio::ListStore {
        self.shared.store.clone()
    }

    /// The directories.
    #[must_use]
    pub fn places(&self) -> &Places {
        &self.shared.places
    }

    /// The recordings, newest first.
    #[must_use]
    pub fn recordings(&self) -> Vec<Recording> {
        self.shared
            .store
            .iter::<Recording>()
            .filter_map(Result::ok)
            .collect()
    }

    /// Lists the recordings directory, watches it for recordings moved in
    /// and out, and discovers each recording's duration: once, as the
    /// window opens. The directory is made where it is not there yet, and
    /// one that cannot be made is said and an empty list.
    pub fn load(&self) {
        // GStreamer reads its registry as it starts: on a worker thread,
        // after the window's first frame, so that the first recording or
        // playback finds it started (the rulebook, R12.4).
        glib::spawn_future_local(async {
            let starting = || gstreamer::init().map_err(Error::Started);
            started(gio::spawn_blocking(starting).await);
        });
        let directory = gio::File::for_path(self.shared.places.recordings());
        let list = self.clone();
        glib::spawn_future_local(async move {
            listing_ended(list.watched(&directory).await);
        });
    }

    /// Watches `directory` for recordings moved in and out, and lists it:
    /// made first where it is not there yet, since a monitor of a directory
    /// that is not there sees it made but not what is then put in it, for
    /// as long as GLib takes to look for it again (seconds) -- the window
    /// of a person's first recording. One that cannot be made is said, and
    /// nothing is listed.
    async fn watched(&self, directory: &gio::File) -> Result<(), glib::Error> {
        let made = self.shared.places.recordings().to_owned();
        let making = move || std::fs::create_dir_all(made).map_err(Error::Directory);
        if let Err(error) = joined(gio::spawn_blocking(making).await) {
            atomos_desktop_kit::journal::failed(
                atomos_journal::Priority::Error,
                "the recordings could not be watched",
                &error,
            );
            return Ok(());
        }
        let monitor = directory.monitor_directory(
            gio::FileMonitorFlags::WATCH_MOVES,
            Some(&self.shared.cancellable),
        )?;
        // The monitor holds the list until the list closes, which drops
        // the monitor.
        let list = self.clone();
        monitor.connect_changed(move |_, file, _, event| list.changed(file, event));
        self.shared.monitor.replace(Some(monitor));
        self.listed(directory).await
    }

    /// Lists `directory` in batches, each recording placed as it comes,
    /// but for one the monitor saw leave meanwhile -- what a batch says is
    /// what the directory held as it was read, and the monitor's word of a
    /// file that left since may come first, at its higher priority -- one
    /// listed meanwhile, as the recorder's kept recording is, and one whose
    /// deletion is pending.
    async fn listed(&self, directory: &gio::File) -> Result<(), glib::Error> {
        self.shared.listing.set(true);
        let listed = self.enumerated(directory).await;
        self.shared.listing.set(false);
        self.shared.left.borrow_mut().clear();
        listed
    }

    /// [`Self::listed`]'s reading of `directory`.
    async fn enumerated(&self, directory: &gio::File) -> Result<(), glib::Error> {
        let enumerator = directory
            .enumerate_children_future(
                ATTRIBUTES,
                gio::FileQueryInfoFlags::NOFOLLOW_SYMLINKS,
                glib::Priority::LOW,
            )
            .await?;
        loop {
            let infos = enumerator
                .next_files_future(BATCH, glib::Priority::LOW)
                .await?;
            if infos.is_empty() || self.shared.cancellable.is_cancelled() {
                return Ok(());
            }
            for info in &infos {
                self.arrived(&self.shared.places.recordings().join(info.name()), info);
            }
        }
    }

    /// What the monitor saw: a recording moved in is listed, one moved out
    /// is not.
    fn changed(&self, file: &gio::File, event: gio::FileMonitorEvent) {
        let Some(path) = file.path() else { return };
        match event {
            // Made again after it left: a listing that reads it lists it.
            gio::FileMonitorEvent::Created => {
                self.shared.left.borrow_mut().remove(&path);
            }
            gio::FileMonitorEvent::MovedIn if self.find(&path).is_none() => {
                self.shared.left.borrow_mut().remove(&path);
                let list = self.clone();
                glib::spawn_future_local(async move {
                    if let Ok(info) = gio::File::for_path(&path)
                        .query_info_future(
                            ATTRIBUTES,
                            gio::FileQueryInfoFlags::NOFOLLOW_SYMLINKS,
                            glib::Priority::LOW,
                        )
                        .await
                    {
                        list.arrived(&path, &info);
                    }
                });
            }
            // Gone, by a move or a deletion elsewhere -- or by a recording
            // cancelled that a listing caught while it was being written.
            gio::FileMonitorEvent::MovedOut | gio::FileMonitorEvent::Deleted => {
                match self.find(&path) {
                    Some(index) => self.shared.store.remove(index),
                    None if self.shared.listing.get() => {
                        self.shared.left.borrow_mut().insert(path);
                    }
                    None => {}
                }
            }
            _ => {}
        }
    }

    /// Lists the file at `path` that the directory says is there -- read
    /// by a listing, or moved in -- as `info` describes it: a recording,
    /// but not one listed already, one the monitor saw leave since, or one
    /// whose deletion is pending.
    fn arrived(&self, path: &Path, info: &gio::FileInfo) {
        if is_listed(info)
            && !self.shared.left.borrow().contains(path)
            && !self.deleting(path)
            && self.find(path).is_none()
        {
            self.add(&recording(path, info));
        }
    }

    /// Whether the recording at `path` is one whose deletion is pending.
    fn deleting(&self, path: &Path) -> bool {
        self.shared
            .deletions
            .borrow()
            .pending()
            .any(|recording| recording.path() == path)
    }

    /// The place of the recording at `path`, if it is listed.
    fn find(&self, path: &Path) -> Option<u32> {
        self.shared.store.find_with_equal_func(|item| {
            item.downcast_ref::<Recording>()
                .is_some_and(|recording| recording.path() == path)
        })
    }

    /// Lists `recording` in its place by time -- a new one, or one an undo
    /// puts back -- and discovers its duration where it has none yet.
    pub fn add(&self, recording: &Recording) {
        let at = listing::place(
            self.recordings().iter().map(Recording::modified),
            recording.modified(),
        );
        self.insert(at, recording);
    }

    /// Lists `recording` at `index`, and discovers its duration where it
    /// has none yet.
    fn insert(&self, index: u32, recording: &Recording) {
        self.shared.store.insert(index, recording);
        if recording.duration() == 0 {
            self.discover(recording);
        }
    }

    /// Takes `recording` off the list; whether it was listed.
    #[must_use = "a recording that was not listed is not deleted either"]
    pub fn remove(&self, recording: &Recording) -> bool {
        let Some(index) = self.shared.store.find(recording) else {
            return false;
        };
        self.shared.store.remove(index);
        true
    }

    /// Asks for `recording`'s duration, which it is given once it is
    /// discovered; one at a time, in the order asked.
    fn discover(&self, recording: &Recording) {
        self.shared
            .undiscovered
            .borrow_mut()
            .push_back(recording.clone());
        self.next_discovery();
    }

    /// Discovers the next duration asked for, unless one is discovered: by
    /// `GStreamer`'s discoverer, synchronously, on a thread of its own.
    /// (Its asynchronous form deadlocks in `gst_discoverer_stop` when the
    /// list closes while it discovers.) A file it cannot read keeps no
    /// duration.
    fn next_discovery(&self) {
        if self.shared.discovering.get() {
            return;
        }
        let Some(recording) = self.shared.undiscovered.borrow_mut().pop_front() else {
            return;
        };
        self.shared.discovering.set(true);
        let list = self.clone();
        glib::spawn_future_local(async move {
            let uri = recording.uri();
            let asked = uri.clone();
            match joined(gio::spawn_blocking(move || duration_of(&asked)).await) {
                Ok(duration) => recording.set_duration(duration),
                // Renamed while it was read, it is read again under its
                // new name: the read looked for the file it had left (the
                // window renames a recording just kept, as its duration is
                // discovered; flakemends2's capture of 2026-12-24).
                Err(_) if recording.uri() != uri => {
                    list.shared
                        .undiscovered
                        .borrow_mut()
                        .push_back(recording.clone());
                }
                // A file that is no recording is listed too, as upstream
                // lists it, with no duration.
                Err(error) => atomos_desktop_kit::journal::failed(
                    atomos_journal::Priority::Notice,
                    &format!(
                        "the duration of {} was not found",
                        recording.path().display()
                    ),
                    &error,
                ),
            }
            list.shared.discovering.set(false);
            list.next_discovery();
        });
    }

    /// Reads `recording`'s waveform, where nobody has asked yet: from its
    /// cache where the cache is of its file, or else decoded (`cached`).
    /// One waveform is read at a time, in the order they were asked for.
    pub fn read_peaks(&self, recording: &Recording) {
        if !recording.begin_reading() {
            return;
        }
        self.shared
            .waiting
            .borrow_mut()
            .push_back(recording.clone());
        self.next_reading();
    }

    /// Starts reading the next waveform asked for, unless one is read.
    fn next_reading(&self) {
        if self.shared.reading.get() {
            return;
        }
        let Some(recording) = self.shared.waiting.borrow_mut().pop_front() else {
            return;
        };
        self.shared.reading.set(true);
        let list = self.clone();
        let task = glib::spawn_future_local(async move {
            let cache = list.shared.places.cache_of(&recording.file_name());
            let loaded = gio::File::for_path(&cache)
                .load_contents_future()
                .await
                .map(|(bytes, _)| bytes);
            match cached(loaded, recording.origin()) {
                Ok(Some(cached)) => list.read(&recording, cached.peaks()),
                Ok(None) => list.decode(&recording),
                Err(error) => {
                    atomos_desktop_kit::journal::failed(
                        atomos_journal::Priority::Warning,
                        &unread(&cache),
                        &error,
                    );
                    list.decode(&recording);
                }
            }
        });
        self.shared.reading_task.replace(Some(task));
    }

    /// Gives `recording` its `peaks`, and goes on with the next.
    fn read(&self, recording: &Recording, peaks: Vec<f32>) {
        recording.set_peaks(peaks);
        self.shared.reading.set(false);
        self.next_reading();
    }

    /// Decodes `recording` as fast as the decoder runs, its level measured
    /// every tenth of a second, and keeps the peaks in its cache. A file
    /// that cannot be decoded has no peaks, and is still listed and played.
    fn decode(&self, recording: &Recording) {
        match self.decoder(recording) {
            Ok(decoding) => {
                self.shared.decoding.replace(Some(decoding));
            }
            Err(error) => {
                atomos_desktop_kit::journal::failed(
                    atomos_journal::Priority::Warning,
                    &format!(
                        "the waveform of {} could not be decoded",
                        recording.path().display()
                    ),
                    &error,
                );
                self.read(recording, Vec::new());
            }
        }
    }

    /// The decoding of `recording`, playing, until it ends: at the end of
    /// the stream, a failure or the list's close. Every way it cannot be
    /// made or started is one error.
    fn decoder(&self, recording: &Recording) -> Result<Decoding, glib::Error> {
        gstreamer::init()?;
        let refused = |what: &str| glib::Error::new(gstreamer::CoreError::Failed, what);
        // A URI GIO writes escapes every quote and backslash: quoted, it is
        // one value of the description.
        let pipeline = gstreamer::parse::launch(&format!(
            "uridecodebin uri=\"{}\" ! {DECODER}",
            recording.uri()
        ))?;
        // A pipeline always has a bus; GStreamer's type still allows none.
        let bus = pipeline.bus().ok_or_else(|| refused("no bus"))?;
        let measured = RefCell::new(Vec::new());
        let list = self.clone();
        let decoded = recording.clone();
        // A signal watch, unlike a bus watch, cannot be refused: one more
        // only counts up. It is in the main context, as the list is.
        bus.add_signal_watch();
        let handler = bus.connect_closure(
            "message",
            false,
            glib::closure_local!(move |_: gstreamer::Bus, message: &gstreamer::Message| {
                list.decoded(&decoded, message, &measured);
            }),
        );
        let decoding = Decoding {
            pipeline,
            bus,
            handler,
        };
        if let Err(source) = decoding.pipeline.set_state(gstreamer::State::Playing) {
            decoding.stop();
            return Err(refused(&source.to_string()));
        }
        Ok(decoding)
    }

    /// What the decoder's bus says: a level is a peak, the end gives the
    /// recording its peaks, a failure gives it none.
    fn decoded(
        &self,
        recording: &Recording,
        message: &gstreamer::Message,
        measured: &RefCell<Vec<f32>>,
    ) {
        use gstreamer::MessageView;
        match message.view() {
            MessageView::Element(element)
                if measured.borrow().len() < LONGEST
                    && element
                        .structure()
                        .is_some_and(|structure| structure.has_name("level")) =>
            {
                let peak = element
                    .structure()
                    .and_then(|structure| structure.get::<glib::ValueArray>("peak").ok())
                    .and_then(|peaks| peaks.first().and_then(|first| first.get::<f64>().ok()))
                    .map_or(0.0, amplitude);
                measured.borrow_mut().push(peak);
            }
            MessageView::Eos(_) => {
                self.stop_decoding();
                let peaks = measured.take();
                self.keep(recording, &peaks);
                self.read(recording, peaks);
            }
            MessageView::Error(failure) => {
                atomos_desktop_kit::journal::failed(
                    atomos_journal::Priority::Warning,
                    &format!(
                        "the waveform of {} could not be decoded",
                        recording.path().display()
                    ),
                    &failure.error(),
                );
                self.stop_decoding();
                self.read(recording, Vec::new());
            }
            _ => {}
        }
    }

    /// Stops the decoder.
    fn stop_decoding(&self) {
        if let Some(decoding) = self.shared.decoding.take() {
            decoding.stop();
        }
    }

    /// Writes `recording`'s cache of `peaks`, on a thread of its own; a
    /// cache that cannot be written is decoded again next time.
    pub fn keep(&self, recording: &Recording, peaks: &[f32]) {
        let Ok(cache) = Cache::new(recording.origin(), peaks) else {
            return;
        };
        let path = self.shared.places.cache_of(&recording.file_name());
        let directory = self.shared.places.cache().to_owned();
        // Its directory made where it is missing, and the cache replaced
        // whole, so that a reader never sees half of one.
        let writing = move || {
            std::fs::create_dir_all(&directory)
                .and_then(|()| {
                    replace(
                        &path,
                        Attributes::masked(0o666),
                        Existing::Replaced,
                        |mut file| file.write_all(&cache.bytes()),
                    )
                })
                .map_err(Error::Cache)
        };
        // Its turn taken now: a rename or deletion asked after finds it.
        let written = in_turn(writing);
        glib::spawn_future_local(async move {
            if let Err(error) = joined(written.await) {
                atomos_desktop_kit::journal::failed(
                    atomos_journal::Priority::Warning,
                    "a waveform's cache could not be written",
                    &error,
                );
            }
        });
    }

    /// The recording the recorder kept at `path`, with its `peaks`, kept
    /// in its cache too, once its file is read; listed where it is not
    /// `discarded` -- a recording cancelled is listed only if its
    /// deletion is undone, by [`add`](Self::add).
    ///
    /// # Errors
    ///
    /// What GIO says where the kept file cannot be read.
    pub async fn kept(
        &self,
        path: &Path,
        peaks: Vec<f32>,
        discarded: bool,
    ) -> Result<Recording, glib::Error> {
        let info = gio::File::for_path(path)
            .query_info_future(
                ATTRIBUTES,
                gio::FileQueryInfoFlags::NOFOLLOW_SYMLINKS,
                glib::Priority::DEFAULT,
            )
            .await?;
        let recording = recording(path, &info);
        self.keep(&recording, &peaks);
        recording.set_peaks(peaks);
        // A listing that read the directory while the file was being
        // written listed it already: that entry gives way to this one.
        if let Some(index) = self.find(path) {
            self.shared.store.remove(index);
        }
        if !discarded {
            self.insert(0, &recording);
        }
        Ok(recording)
    }

    /// Renames `recording`'s file to `file`, and its cache with it.
    ///
    /// # Errors
    ///
    /// What GIO says where the file cannot be renamed: `EXISTS` where the
    /// name is taken.
    pub async fn rename(&self, recording: &Recording, file: &str) -> Result<(), glib::Error> {
        let old = self.shared.places.cache_of(&recording.file_name());
        gio::File::for_path(recording.path())
            .set_display_name_future(file, glib::Priority::DEFAULT)
            .await?;
        recording.moved_to(&recording.path().with_file_name(file));
        let new = self.shared.places.cache_of(&recording.file_name());
        // A cache that cannot move is decoded again. It moves over a cache
        // a former recording of the new name left: the name is this
        // recording's now.
        let moving = move || {
            moved(Name::path(&old), Name::path(&new), Existing::Replaced).map_err(Error::Cache)
        };
        tidied(
            "a waveform's cache could not be moved",
            joined(in_turn(moving).await),
        );
        Ok(())
    }

    /// Whether a file of the folder other than `recording`'s is shown as
    /// `name` -- another format's, or one whose deletion is still pending
    /// -- read on a worker thread; one that panicked read nothing, and the
    /// rename itself refuses a file of the same name.
    pub async fn taken(&self, name: &str, recording: &Recording) -> bool {
        let folder = self.shared.places.recordings().to_owned();
        let files = gio::spawn_blocking(move || crate::places::files(&folder))
            .await
            .unwrap_or_default();
        naming::taken(name, &recording.file_name(), &files)
    }

    /// Deletes `recording`'s file -- into the person's trash, or for good
    /// where its file system has none -- and its cache.
    ///
    /// # Errors
    ///
    /// What GIO says where the file can be neither trashed nor deleted.
    pub async fn delete(&self, recording: &Recording) -> Result<(), glib::Error> {
        let file = gio::File::for_path(recording.path());
        match file.trash_future(glib::Priority::DEFAULT).await {
            Err(error) if error.matches(gio::IOErrorEnum::NotSupported) => {
                file.delete_future(glib::Priority::DEFAULT).await?;
            }
            other => other?,
        }
        let cache = self.shared.places.cache_of(&recording.file_name());
        let removing = move || std::fs::remove_file(cache).map_err(Error::Cache);
        tidied(
            "a waveform's cache could not be deleted",
            joined(in_turn(removing).await),
        );
        Ok(())
    }

    /// Copies `recording` to `destination`, over what is there: the person
    /// chose to replace it in the file dialog.
    ///
    /// # Errors
    ///
    /// What GIO says where it cannot be copied.
    pub async fn export(
        &self,
        recording: &Recording,
        destination: &gio::File,
    ) -> Result<(), glib::Error> {
        let (copied, _progress) = gio::File::for_path(recording.path()).copy_future(
            destination,
            gio::FileCopyFlags::OVERWRITE,
            glib::Priority::DEFAULT,
        );
        copied.await
    }

    /// Stops the list's work: the listing, the monitor, the discoveries and
    /// the decoder.
    pub fn close(&self) {
        self.shared.cancellable.cancel();
        if let Some(monitor) = self.shared.monitor.take() {
            monitor.cancel();
        }
        self.shared.undiscovered.borrow_mut().clear();
        self.shared.waiting.borrow_mut().clear();
        if let Some(task) = self.shared.reading_task.take() {
            task.abort();
        }
        self.stop_decoding();
    }
}

/// Whether the file `info` describes is a recording the list shows: a
/// regular file of sound, not hidden (the model's [`listing::listed`]).
fn is_listed(info: &gio::FileInfo) -> bool {
    listing::listed(
        &info.name().to_string_lossy(),
        info.file_type() == gio::FileType::Regular,
        info.content_type().as_deref(),
    )
}

/// The recording at `path`, as `info` lists it.
fn recording(path: &Path, info: &gio::FileInfo) -> Recording {
    // Read from the attributes, not as a date: a time past the calendar's
    // last day still sorts, and has no age.
    let modified = i64::try_from(
        info.attribute_uint64("time::modified")
            .saturating_mul(1_000_000)
            .saturating_add(u64::from(info.attribute_uint32("time::modified-usec"))),
    )
    .unwrap_or(i64::MAX);
    let origin = Origin {
        size: u64::try_from(info.size()).unwrap_or(0),
        modified,
    };
    Recording::new(path, origin, info.content_type().as_deref())
}

/// The cache of the file `origin` describes, from the cache file as it was
/// `loaded`: the cache, where it is of that file; none, where there is no
/// cache file -- none yet, or none can be, as a file stands where the
/// caches' directory belongs, which the cache's write then says -- or its
/// cache is of the file as it was before it changed, each decoded anew as
/// a matter of course; and the error of a cache file that is there and
/// could not be read or is no cache, decoded anew too and said, since
/// something damaged it or stands in its way.
fn cached(
    loaded: Result<impl AsRef<[u8]>, glib::Error>,
    origin: Origin,
) -> Result<Option<Cache>, Error> {
    let bytes = match loaded {
        Ok(bytes) => bytes,
        Err(error)
            if error.matches(gio::IOErrorEnum::NotFound)
                || error.matches(gio::IOErrorEnum::NotDirectory) =>
        {
            return Ok(None);
        }
        Err(error) => return Err(Error::CacheUnread(error)),
    };
    let cache = peaks::read(bytes.as_ref()).map_err(Error::CacheMalformed)?;
    Ok(Some(cache).filter(|cache| cache.origin() == origin))
}

/// What the journal says before why the cache file at `cache` was not
/// read ([`cached`]). A recording's cache is looked at once a window, as
/// its row first asks, and the waveform decoded anew is written over it:
/// a damaged cache is said once, and a cache that stays unreadable once a
/// window for each recording a person opens.
fn unread(cache: &Path) -> String {
    format!(
        "the waveform cache {} could not be read, and the waveform is decoded anew",
        cache.display()
    )
}

/// The duration of the recording at `uri`, in nanoseconds, as `GStreamer`'s
/// discoverer finds it within its bound.
fn duration_of(uri: &str) -> Result<u64, Error> {
    gstreamer::init().map_err(Error::Started)?;
    let bound = gstreamer::ClockTime::from_seconds(DISCOVERING);
    let discoverer = gstreamer_pbutils::Discoverer::new(bound).map_err(Error::Discovery)?;
    let info = discoverer.discover_uri(uri).map_err(Error::Discovery)?;
    info.duration()
        .map(gstreamer::ClockTime::nseconds)
        .ok_or(Error::Unmeasured)
}

/// A worker thread's result, its panic an error (the rulebook, R12.2).
fn joined<T>(result: Result<Result<T, Error>, Box<dyn std::any::Any + Send>>) -> Result<T, Error> {
    result.unwrap_or(Err(Error::Panicked))
}

/// Whether the recordings were listed: where they were not, the journal
/// says why -- but for a directory gone meanwhile, which is an empty list,
/// and a listing the window's close cancelled.
fn listing_ended(result: Result<(), glib::Error>) -> bool {
    match result {
        Ok(()) => true,
        Err(error)
            if error.matches(gio::IOErrorEnum::NotFound)
                || error.matches(gio::IOErrorEnum::Cancelled) =>
        {
            false
        }
        Err(error) => {
            atomos_desktop_kit::journal::failed(
                atomos_journal::Priority::Error,
                "the recordings could not be listed",
                &error,
            );
            false
        }
    }
}

/// Whether `GStreamer` started on its worker thread; where it did not, the
/// journal says why, and each recording, playback or file read that needs
/// it fails and says so.
fn started(result: Result<Result<(), Error>, Box<dyn std::any::Any + Send>>) -> bool {
    match joined(result) {
        Ok(()) => true,
        Err(error) => {
            atomos_desktop_kit::journal::failed(
                atomos_journal::Priority::Error,
                "GStreamer could not start",
                &error,
            );
            false
        }
    }
}

thread_local! {
    /// The changes to the waveforms' caches -- written, moved, deleted --
    /// one at a time, in the order they were asked, in every list of the
    /// process: the caches are keyed by a file's name alone, which a list
    /// of another folder shares. Handed to GIO's pool each by itself, a
    /// rename asked as its recording was kept moved the cache before it
    /// was written, found none, and the cache was then written under the
    /// old name (flakemends2, 2026-12-25).
    static CACHES: Serial = const { Serial::new() };
}

/// Runs `change` to a cache on a worker thread once every change asked
/// before it has ended; its turn is taken as it is called.
fn in_turn(
    change: impl FnOnce() -> Result<(), Error> + Send + 'static,
) -> impl std::future::Future<Output = Result<Result<(), Error>, atomos_desktop_kit::worker::Panic>>
{
    CACHES.with(|caches| caches.run(change))
}

/// Journals what a cache's move or deletion could not do; a cache that is
/// not there has nothing to tidy.
fn tidied(what: &str, result: Result<(), Error>) {
    match result {
        Err(Error::Cache(error)) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => {
            atomos_desktop_kit::journal::failed(atomos_journal::Priority::Warning, what, &error);
        }
        Ok(()) => {}
    }
}

#[cfg(test)]
mod tests {
    use atomos_sound_recorder_model::deletions::Deletions;
    use atomos_sound_recorder_model::peaks::{self, Cache, Origin};
    use gio::prelude::*;

    use super::{Error, RecordingList, cached, joined, listing_ended, started, unread};
    use crate::places::Places;
    use crate::recording::Recording;

    #[test]
    fn a_worker_s_panic_is_an_error_and_its_value_comes_through() {
        let panicked: Result<Result<u64, Error>, Box<dyn std::any::Any + Send>> =
            Err(Box::new("a test panics"));
        assert!(matches!(joined(panicked), Err(Error::Panicked)));
        assert!(matches!(joined(Ok(Ok(7_u64))), Ok(7)));
        assert!(matches!(
            joined::<u64>(Ok(Err(Error::Unmeasured))),
            Err(Error::Unmeasured)
        ));
    }

    #[test]
    fn a_gstreamer_that_did_not_start_is_said_so() {
        assert!(started(Ok(Ok(()))));
        assert!(!started(Err(Box::new("a test panics"))));
        let refused = glib::Error::new(glib::FileError::Failed, "a test refuses");
        assert!(!started(Ok(Err(Error::Started(refused)))));
    }

    #[test]
    fn a_listing_that_failed_is_said_but_for_a_directory_gone_or_a_close() {
        assert!(listing_ended(Ok(())));
        for quiet in [gio::IOErrorEnum::NotFound, gio::IOErrorEnum::Cancelled] {
            assert!(!listing_ended(Err(glib::Error::new(quiet, "a test's"))));
        }
        let refused = glib::Error::new(gio::IOErrorEnum::PermissionDenied, "a test refuses");
        assert!(!listing_ended(Err(refused)));
    }

    /// The file a test's cache is of: 1000 bytes, changed at 5 us.
    const ORIGIN: Origin = Origin {
        size: 1000,
        modified: 5,
    };

    /// A test's cache of three peaks, of [`ORIGIN`].
    fn three() -> Cache {
        Cache::new(ORIGIN, &[0.0, 0.5, 1.0])
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
    }

    /// Requirement: a waveform is read from its cache only where the cache
    /// is of the recording's file, and otherwise decoded (the module's
    /// doc). Partitions of what the cache file holds, oracle the format's
    /// own reading (`peaks::read`): of this file, of the file before it
    /// changed, none yet, and none that can be -- a file where the caches'
    /// directory belongs, one cause the cache's write says, and not twice.
    #[test]
    fn a_cache_of_the_file_is_read_and_one_of_another_or_none_is_decoded_in_silence() {
        let written = three().bytes();
        assert_eq!(cached(Ok(&written), ORIGIN).ok(), Some(Some(three())));
        let changed = Origin {
            size: ORIGIN.size + 1,
            ..ORIGIN
        };
        assert!(matches!(cached(Ok(&written), changed), Ok(None)));
        let absent = glib::Error::new(gio::IOErrorEnum::NotFound, "no cache yet");
        assert!(matches!(cached(Err::<&[u8], _>(absent), ORIGIN), Ok(None)));
        // As GIO reads it: a file where the caches' directory belongs.
        let root = tempfile::tempdir().expect("a directory");
        let directory = root.path().join("cache");
        std::fs::write(&directory, b"a file where the caches go").expect("the file");
        let loaded = gio::File::for_path(directory.join("Kept.ogg.waveform"))
            .load_contents(gio::Cancellable::NONE)
            .map(|(bytes, _)| bytes);
        assert!(
            matches!(&loaded, Err(error) if error.matches(gio::IOErrorEnum::NotDirectory)),
            "GIO reads no file under a file as not a directory"
        );
        assert!(matches!(cached(loaded, ORIGIN), Ok(None)));
    }

    /// Requirement: a cache that is there and cannot be read or is no
    /// cache is decoded anew and said (diagnostics: no failure in
    /// silence). Partitions of the failures, each against the journal's
    /// line the specification gives: what was not read, then why.
    #[test]
    fn a_cache_that_cannot_be_read_or_is_damaged_is_said_with_its_reason() {
        let path = std::path::Path::new("/cache/Kept.ogg.waveform");
        let what = unread(path);
        assert_eq!(
            what,
            "the waveform cache /cache/Kept.ogg.waveform could not be read, and the waveform is \
             decoded anew"
        );
        let refused = glib::Error::new(gio::IOErrorEnum::PermissionDenied, "a test refuses");
        let error = cached(Err::<&[u8], _>(refused), ORIGIN)
            .err()
            .unwrap_or_else(|| panic!("an unreadable cache is an error"));
        assert!(matches!(&error, Error::CacheUnread(error)
            if error.matches(gio::IOErrorEnum::PermissionDenied)));
        assert_eq!(
            atomos_desktop_kit::journal::failure(&what, &error),
            format!("{what}: a test refuses")
        );
        // Cut short past its magic: damaged on its disk, or written by
        // another program (the list replaces a cache whole).
        let written = three().bytes();
        let error = cached(Ok(&written[..20]), ORIGIN)
            .err()
            .unwrap_or_else(|| panic!("a damaged cache is an error"));
        assert!(matches!(
            error,
            Error::CacheMalformed(peaks::Error::Truncated)
        ));
        assert_eq!(
            atomos_desktop_kit::journal::failure(&what, &error),
            format!("{what}: the waveform cache ends early")
        );
    }

    /// Requirement as above, through GIO's own reading as the list reads:
    /// a directory where the cache file belongs stands in its way, and is
    /// a cache unread, which the journal says (its line's form is held by
    /// the test above).
    #[test]
    fn a_directory_in_the_place_of_a_cache_is_said_as_gio_reads_it() {
        let root = tempfile::tempdir().expect("a directory");
        let cache = root.path().join("Kept.ogg.waveform");
        std::fs::create_dir(&cache).expect("the directory in the cache's place");
        let loaded = gio::File::for_path(&cache)
            .load_contents(gio::Cancellable::NONE)
            .map(|(bytes, _)| bytes);
        let error = cached(loaded, ORIGIN)
            .err()
            .unwrap_or_else(|| panic!("a directory is no cache"));
        assert!(
            matches!(&error, Error::CacheUnread(error)
                if error.matches(gio::IOErrorEnum::IsDirectory)),
            "a directory is a cache GIO refuses as one: {}",
            atomos_error::said(&error)
        );
    }

    /// Requirement: a cache moves with its recording's rename (the
    /// module's doc), also where the rename is asked before the cache is
    /// written -- as the window renames a recording just kept, its cache
    /// written on a worker meanwhile (flakemends2: the Sound Recorder's
    /// `a_recording_is_paused_resumed_kept_and_named` waited 30 s for the
    /// cache of the new name, in 1 of 6 rounds of the flakes stage's row 1
    /// and in four coverage runs). The changes before them are held at a
    /// gate until the rename's file has its new name, so that the write and
    /// the move are both asked and neither has run.
    #[test]
    fn a_rename_asked_before_its_cache_is_written_takes_the_cache_with_it() {
        let root = tempfile::tempdir().expect("a directory");
        let list = RecordingList::new(
            Places::new(root.path().join("recordings"), root.path().join("cache")),
            std::rc::Rc::default(),
        );
        let directory = list.places().recordings().to_owned();
        std::fs::create_dir_all(&directory).expect("the recordings directory");
        let path = directory.join("Recording 1.opus");
        std::fs::write(&path, [0_u8; 16]).expect("the kept file");
        let recording = Recording::new(&path, ORIGIN, Some("audio/x-opus+ogg"));
        let context = glib::MainContext::new();
        context
            .with_thread_default(|| {
                let (open, gate) = std::sync::mpsc::channel::<()>();
                let held = super::in_turn(move || {
                    gate.recv().expect("the gate opened");
                    Ok(())
                });
                list.keep(&recording, &[0.0, 0.5, 1.0]);
                let renamed = std::rc::Rc::new(std::cell::Cell::new(None));
                let answered = std::rc::Rc::clone(&renamed);
                let renaming = list.clone();
                let moved = recording.clone();
                context.spawn_local(async move {
                    answered.set(Some(renaming.rename(&moved, "Meeting.opus").await.is_ok()));
                });
                let named = directory.join("Meeting.opus");
                atomos_desktop_testkit::wait::until_undrained_on(
                    &context,
                    "the file has its new name",
                    || named.exists(),
                );
                atomos_desktop_testkit::wait::drained_on(&context);
                assert_eq!(renamed.get(), None, "the rename waits for its cache's move");
                open.send(()).expect("the gate waits");
                atomos_desktop_testkit::wait::until_undrained_on(
                    &context,
                    "the rename ends",
                    || renamed.get().is_some(),
                );
                assert_eq!(renamed.get(), Some(true));
                assert!(
                    atomos_desktop_testkit::wait::completed_on(&context, "the gate", held)
                        .is_ok_and(|held| held.is_ok())
                );
            })
            .expect("the context is this thread's");
        let places = list.places();
        assert_eq!(
            std::fs::read(places.cache_of("Meeting.opus"))
                .ok()
                .map(|bytes| peaks::read(&bytes).ok()),
            Some(Some(three())),
            "the cache, written, then moved to the new name"
        );
        assert!(
            !places.cache_of("Recording 1.opus").exists(),
            "no cache left under the old name"
        );
        list.close();
    }

    /// Requirement: every listed recording of sound has its duration (the
    /// module's doc), also one renamed while its duration is discovered: the
    /// discoverer, asked for the file under its old name, found none
    /// (flakemends2: "the duration of .../Meeting.opus was not found: ...
    /// Resource not found", in the coverage capture of the Sound Recorder's
    /// `a_recording_is_paused_resumed_kept_and_named`). Here the old name
    /// was never there, so that its read fails whenever it runs; the rename
    /// comes once the read was asked. The file is half a second of 16-bit
    /// mono PCM at 8,000 Hz in a RIFF WAVE file, written out by its header.
    #[test]
    fn a_recording_renamed_while_its_duration_is_discovered_is_measured_under_its_new_name() {
        let root = tempfile::tempdir().expect("a directory");
        let list = RecordingList::new(
            Places::new(root.path().join("recordings"), root.path().join("cache")),
            std::rc::Rc::default(),
        );
        let directory = list.places().recordings().to_owned();
        std::fs::create_dir_all(&directory).expect("the recordings directory");
        let samples: u32 = 4000;
        let data = samples * 2;
        let mut wave = Vec::new();
        wave.extend_from_slice(b"RIFF");
        wave.extend_from_slice(&(36 + data).to_le_bytes());
        wave.extend_from_slice(b"WAVEfmt ");
        wave.extend_from_slice(&16_u32.to_le_bytes());
        // PCM, one channel, 8,000 Hz, 16,000 bytes a second, 2 a frame, 16 bits.
        wave.extend_from_slice(&1_u16.to_le_bytes());
        wave.extend_from_slice(&1_u16.to_le_bytes());
        wave.extend_from_slice(&8000_u32.to_le_bytes());
        wave.extend_from_slice(&16000_u32.to_le_bytes());
        wave.extend_from_slice(&2_u16.to_le_bytes());
        wave.extend_from_slice(&16_u16.to_le_bytes());
        wave.extend_from_slice(b"data");
        wave.extend_from_slice(&data.to_le_bytes());
        wave.resize(wave.len() + data as usize, 0);
        let renamed = directory.join("Meeting.wav");
        std::fs::write(&renamed, &wave).expect("the recording");
        let recording = Recording::new(
            &directory.join("Recording 1.wav"),
            ORIGIN,
            Some("audio/x-wav"),
        );
        let context = glib::MainContext::new();
        context
            .with_thread_default(|| {
                list.discover(&recording);
                assert!(
                    context.iteration(false),
                    "the discovery's task ran its first turn: the read is asked"
                );
                recording.moved_to(&renamed);
                atomos_desktop_testkit::wait::until_undrained_on(
                    &context,
                    "its duration is found",
                    || recording.duration() > 0,
                );
            })
            .expect("the context is this thread's");
        assert_eq!(
            recording.duration(),
            500_000_000,
            "half a second, in nanoseconds"
        );
        list.close();
    }

    #[test]
    fn a_file_seen_leaving_while_the_directory_is_listed_is_not_listed_after() {
        let root = tempfile::tempdir().expect("a directory");
        let list = RecordingList::new(
            Places::new(root.path().join("recordings"), root.path().join("cache")),
            std::rc::Rc::default(),
        );
        let directory = list.places().recordings().to_owned();
        std::fs::create_dir_all(&directory).expect("the recordings directory");
        // Files of sound, as a listing lists only those: an Ogg page of
        // Opus by its magic (`OggS`, and `OpusHead` at 28), since an empty
        // file is guessed `application/x-zerosize` whatever its name.
        let mut opus = [0u8; 36];
        opus[..4].copy_from_slice(b"OggS");
        opus[28..].copy_from_slice(b"OpusHead");
        for name in ["Gone.opus", "Kept.opus", "Made again.opus"] {
            std::fs::write(directory.join(name), opus).expect("a file");
        }
        let file = |name: &str| gio::File::for_path(directory.join(name));
        // Not being listed: a file that left unlisted is no matter.
        list.changed(&file("Gone.opus"), gio::FileMonitorEvent::Deleted);
        assert!(list.shared.left.borrow().is_empty());
        list.shared.listing.set(true);
        list.changed(&file("Gone.opus"), gio::FileMonitorEvent::Deleted);
        list.changed(&file("Made again.opus"), gio::FileMonitorEvent::MovedOut);
        list.changed(&file("Made again.opus"), gio::FileMonitorEvent::Created);
        assert_eq!(
            list.shared.left.borrow().iter().collect::<Vec<_>>(),
            [&directory.join("Gone.opus")]
        );
        // What a listing read that left meanwhile is not listed, nor what
        // is listed already.
        let context = glib::MainContext::default();
        context.block_on(async {
            list.changed(&file("Gone.opus"), gio::FileMonitorEvent::MovedOut);
            let info = gio::FileInfo::new();
            info.set_attribute_uint64("time::modified", 1);
            list.add(&super::recording(&directory.join("Kept.opus"), &info));
            list.listed(&gio::File::for_path(&directory))
                .await
                .expect("listed");
        });
        let mut names: Vec<String> = list.recordings().iter().map(Recording::name).collect();
        names.sort();
        assert_eq!(names, ["Kept", "Made again"]);
        assert!(!list.shared.listing.get());
        assert!(list.shared.left.borrow().is_empty());
        list.close();
    }

    #[test]
    fn a_recording_whose_deletion_is_pending_is_listed_by_neither_a_listing_nor_a_move_in() {
        let root = tempfile::tempdir().expect("a directory");
        let deletions = std::rc::Rc::new(std::cell::RefCell::new(Deletions::new()));
        let list = RecordingList::new(
            Places::new(root.path().join("recordings"), root.path().join("cache")),
            deletions.clone(),
        );
        let directory = list.places().recordings().to_owned();
        std::fs::create_dir_all(&directory).expect("the recordings directory");
        // Files of sound, as a listing lists only those (above).
        let mut opus = [0u8; 36];
        opus[..4].copy_from_slice(b"OggS");
        opus[28..].copy_from_slice(b"OpusHead");
        for name in ["Cancelled.opus", "Kept.opus"] {
            std::fs::write(directory.join(name), opus).expect("a file");
        }
        let path = directory.join("Cancelled.opus");
        let info = gio::File::for_path(&path)
            .query_info(
                super::ATTRIBUTES,
                gio::FileQueryInfoFlags::NOFOLLOW_SYMLINKS,
                gio::Cancellable::NONE,
            )
            .expect("its information");
        let cancelled = super::recording(&path, &info);
        // Kept, then cancelled: its deletion pending while the directory
        // is read, and while the monitor hears it moved in again.
        let number = deletions.borrow_mut().defer(cancelled.clone());
        // A context of the test's own, as the other tests of the list run
        // the default one on threads of their own.
        let context = glib::MainContext::new();
        let listed = || {
            context
                .with_thread_default(|| {
                    context.block_on(list.listed(&gio::File::for_path(&directory)))
                })
                .expect("the context")
                .expect("listed");
        };
        listed();
        let names = |list: &RecordingList| -> Vec<String> {
            let mut names: Vec<String> = list.recordings().iter().map(Recording::name).collect();
            names.sort();
            names
        };
        assert_eq!(names(&list), ["Kept"]);
        list.arrived(&path, &info);
        assert_eq!(names(&list), ["Kept"]);
        // Undone, the directory's word lists it again.
        assert_eq!(deletions.borrow_mut().undo(number), Some(cancelled));
        listed();
        assert_eq!(names(&list), ["Cancelled", "Kept"]);
        list.close();
    }
}
