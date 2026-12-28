// SPDX-License-Identifier: GPL-3.0-or-later

//! The window: the empty page, the list of recordings or the recorder, the
//! toasts that take a deletion back, and the one place a failure is said
//! (upstream's `Window`, `src/window.ts`, and `data/ui/window.ui`).
//!
//! The window holds the view models -- the [`Recorder`], the [`Player`]
//! and the [`RecordingList`] -- and the commands of the recorder, its
//! `recorder.*` actions, on its class, so that the header bar's Record
//! button and the keys reach them from anywhere in it. Which page shows and
//! whether the header bar does are its properties, `page` and
//! `header-shown`, which the template binds.
//!
//! What upstream did not:
//!
//! - every deletion is undone by its own toast, two of one name included,
//!   and those still pending when the window closes are carried out with
//!   the application held until they are done (#97, #119);
//! - a recording in progress when the window closes is finished, its end
//!   of stream waited for, before the window goes;
//! - suspend is held off while a recording runs (#109), and only then;
//! - a failure reaches the journal whole and the person as a toast;
//! - Space and Delete have one meaning each, which the window carries out
//!   itself ([`Window::play_pause`], [`Window::delete_pressed`]) rather than
//!   GTK trying each action that shares the key (the rulebook, R7.3), and
//!   neither takes a key typed into a text field, nor does Record's `R`
//!   ([`Window::record_pressed`]);
//! - a recording deleted while it is made is undone by a toast as any
//!   other, where upstream asked first (the design's §2.8);
//! - it records from the microphone the preferences choose, or from the
//!   default with a toast where that one is not connected, into the folder
//!   they choose, which the list follows when it changes;
//! - Record is disabled where no microphone is connected or no sound
//!   server answers, the reason said in a banner under the header bar and
//!   in Record's tooltip, and enabled again as one is plugged in (#33:
//!   upstream recorded an empty file);
//! - the recordings are searched by name (R23.4): a search bar under the
//!   header bar, opened by its toggle, `Ctrl+F` or typing, and a status
//!   page where nothing matches;
//! - a row being renamed leaves the others to be opened, which ends its
//!   rename as Escape does (D1).

mod imp;

use adw::prelude::*;
use adw::subclass::prelude::*;
use atomos_desktop_kit::inhibit::{Inhibitor, Reason};
use atomos_desktop_kit::label;
use atomos_desktop_kit::search::Search;
use atomos_gettext::Message;
use atomos_journal::{Journal, Priority};
use atomos_microphones::Microphones;
use atomos_microphones::choice::Unavailable;
use atomos_sound_recorder_model::recorder::Command;
use atomos_sound_recorder_model::text::Text;
use atomos_sound_recorder_model::{listing, naming};

use crate::devices::Devices;
use crate::messages::{self, translated};
use crate::places::Places;
use crate::player::Player;
use crate::recorder::{Encoding, Recorder, Status};
use crate::recording::Recording;
use crate::recording_list::RecordingList;
use crate::row::Row;
use crate::settings;

glib::wrapper! {
    /// The window.
    pub struct Window(ObjectSubclass<imp::Window>)
        @extends adw::ApplicationWindow, gtk::ApplicationWindow, gtk::Window, gtk::Widget,
        @implements gio::ActionGroup, gio::ActionMap, gtk::Accessible, gtk::Buildable,
            gtk::ConstraintTarget, gtk::Native, gtk::Root, gtk::ShortcutManager;
}

impl Window {
    /// A window of `application`, with `settings`, keeping its recordings
    /// in `places` and recording from and playing on `devices`. Its list is
    /// empty until it is [`load`]ed.
    ///
    /// [`load`]: Self::load
    #[must_use]
    pub fn new(
        application: &adw::Application,
        settings: &gio::Settings,
        places: &Places,
        devices: Devices,
    ) -> Self {
        let recorder = Recorder::new();
        let player = Player::new(devices);
        let window: Self = glib::Object::builder()
            .property("application", application)
            .property("settings", settings)
            .property("recorder", &recorder)
            .property("player", &player)
            .build();
        settings::bind(settings, &window);
        window.imp().devices.set(devices);
        window.imp().filter.set_filter_func(glib::clone!(
            #[weak]
            window,
            #[upgrade_or]
            true,
            move |item| {
                item.downcast_ref::<Recording>()
                    .is_none_or(|recording| window.found(recording))
            }
        ));
        window.listed(RecordingList::new(
            places.clone(),
            window.imp().deletions.clone(),
        ));
        window.imp().recorder_page.show(&recorder);
        window.watch();
        window
    }

    /// Lists the recordings and looks for the microphones: after the first
    /// frame, as nothing but the settings is read before it (the rulebook,
    /// R12.4).
    pub fn load(&self) {
        self.recordings().load();
        self.microphones().start((self.devices().server)());
    }

    /// Makes `list` the window's, the recordings the search finds the list
    /// box's rows.
    fn listed(&self, list: RecordingList) {
        let store = list.store();
        self.imp().recordings.replace(list);
        let found = gtk::FilterListModel::new(Some(store.clone()), Some(self.imp().filter.clone()));
        self.imp().list.bind_model(
            Some(&found),
            glib::clone!(
                #[weak(rename_to = window)]
                self,
                #[upgrade_or_else]
                || gtk::ListBoxRow::new().upcast(),
                move |item| window.row_for(item)
            ),
        );
        store.connect_items_changed(glib::clone!(
            #[weak(rename_to = window)]
            self,
            move |_, _, _, _| {
                window.named();
                window.show_page();
            }
        ));
        self.named();
        self.show_page();
    }

    /// Follows the name of each recording listed, once, whether its row
    /// shows or the search hides it: a name renamed into the search, or
    /// out of it, is searched anew. A recording no longer listed is let
    /// go.
    fn named(&self) {
        let recordings = self.recordings().recordings();
        let (mut kept, gone): (Vec<_>, Vec<_>) = self
            .imp()
            .named
            .take()
            .into_iter()
            .partition(|(recording, _)| recordings.contains(recording));
        for (recording, handler) in gone {
            recording.disconnect(handler);
        }
        for recording in recordings {
            if kept.iter().all(|(named, _)| *named != recording) {
                let handler = recording.connect_name_notify(glib::clone!(
                    #[weak(rename_to = window)]
                    self,
                    move |_| window.searched()
                ));
                kept.push((recording, handler));
            }
        }
        self.imp().named.replace(kept);
    }

    /// Follows the folder the settings choose: where it changed, the list
    /// is the new folder's, the recordings in the old one staying where
    /// they are, and a recording playing from it stopped. A deletion still
    /// pending is carried out or undone in the old folder.
    pub fn relocate(&self) {
        let folder = settings::recordings_folder(&self.settings());
        let old = self.recordings();
        if old.places().recordings() == folder {
            return;
        }
        self.player().stop();
        old.close();
        let list = RecordingList::new(
            Places::new(folder, old.places().cache().to_owned()),
            self.imp().deletions.clone(),
        );
        self.listed(list.clone());
        list.load();
    }

    /// The microphones the preferences offer.
    #[must_use]
    pub fn microphones(&self) -> Microphones {
        self.imp().microphones.clone()
    }

    /// The devices it records from and plays on.
    #[must_use]
    pub fn devices(&self) -> Devices {
        self.imp().devices.get()
    }

    /// The list of recordings.
    #[must_use]
    pub fn recordings(&self) -> RecordingList {
        self.imp().recordings.borrow().clone()
    }

    /// The rows of the list, in order.
    #[must_use]
    pub fn rows(&self) -> Vec<Row> {
        self.imp()
            .list
            .observe_children()
            .iter::<glib::Object>()
            .filter_map(|child| child.ok()?.downcast::<Row>().ok())
            .collect()
    }

    /// R, [`keys::RECORD`]: starts a recording where Record is enabled;
    /// whether it did, so that a key nothing takes goes on to the focused
    /// widget. An `r` typed into a text field -- a name, a search -- is the
    /// field's.
    ///
    /// [`keys::RECORD`]: crate::keys::RECORD
    #[must_use]
    pub fn record_pressed(&self) -> bool {
        if self.typing() {
            return false;
        }
        let allowed = self.recorder().allows(Command::Start) && self.unavailable().is_none();
        if allowed {
            self.command(Command::Start);
        }
        allowed
    }

    /// Space, [`keys::PLAY_PAUSE`]: pauses or resumes the recording in
    /// progress, or else plays or pauses the recording the focus is in;
    /// whether it did, so that a key nothing takes goes on to the focused
    /// widget. A space typed into a text field -- a name, a search -- is
    /// the field's.
    ///
    /// [`keys::PLAY_PAUSE`]: crate::keys::PLAY_PAUSE
    #[must_use]
    pub fn play_pause(&self) -> bool {
        if self.typing() {
            return false;
        }
        let recorder = self.recorder();
        let command = [Command::Pause, Command::Resume]
            .into_iter()
            .find(|command| recorder.allows(*command));
        if let Some(command) = command {
            self.command(command);
            return true;
        }
        self.focused_row().is_some_and(|row| {
            row.act(if row.playing() {
                "recording.pause"
            } else {
                "recording.play"
            })
        })
    }

    /// Delete, [`keys::DELETE`]: deletes the recording in progress, or
    /// else the recording the focus is in, either undone by its toast;
    /// whether it did, so that a key nothing takes goes on to the focused
    /// widget. Delete in a text field is the field's.
    ///
    /// [`keys::DELETE`]: crate::keys::DELETE
    #[must_use]
    pub fn delete_pressed(&self) -> bool {
        if self.typing() {
            return false;
        }
        if self.recorder().allows(Command::Cancel) {
            self.command(Command::Cancel);
            return true;
        }
        self.focused_row()
            .is_some_and(|row| row.act("recording.delete"))
    }

    /// Whether the focus is in a text field, which takes every key typed.
    fn typing(&self) -> bool {
        GtkWindowExt::focus(self).is_some_and(|focus| focus.is::<gtk::Editable>())
    }

    /// The row the focus is in, where it is in one.
    fn focused_row(&self) -> Option<Row> {
        std::iter::successors(GtkWindowExt::focus(self), gtk::Widget::parent)
            .find_map(|widget| widget.downcast::<Row>().ok())
    }

    /// The toast overlay, where failures and deletions are said.
    #[must_use]
    pub fn toasts(&self) -> adw::ToastOverlay {
        self.imp().toasts.get()
    }

    /// Says a failure: to the journal whole, by `journalled` -- the
    /// function of [`crate::journal`] that says its message --, after
    /// `what`, and to the person as a toast of `message` (the rulebook,
    /// R13.2). The one boundary of the window.
    pub fn fail(
        &self,
        message: Message,
        journalled: fn(&mut dyn Journal, Priority, String),
        what: &str,
        error: &(dyn std::error::Error + 'static),
    ) {
        journalled(
            &mut atomos_journal::Process,
            Priority::Error,
            format!("{what}: {}", atomos_desktop_kit::journal::said(error)),
        );
        let toast = adw::Toast::builder()
            .title(translated(message))
            .use_markup(false)
            .build();
        self.imp().toasts.add_toast(toast);
    }

    /// The row of `item`, a recording: bound to the window's width, and
    /// deleted through the window; an empty row for any other object,
    /// which the list's model never holds.
    #[must_use]
    pub fn row_for(&self, item: &glib::Object) -> gtk::Widget {
        let Some(recording) = item.downcast_ref::<Recording>() else {
            return gtk::ListBoxRow::new().upcast();
        };
        let row = Row::new(recording, &self.recordings(), &self.player());
        self.bind_property("narrow", &row, "narrow")
            .sync_create()
            .build();
        row.connect_deleted(glib::clone!(
            #[weak(rename_to = window)]
            self,
            move |row| window.delete(&row.recording())
        ));
        row.upcast()
    }

    /// Opens the search and puts the focus in it, where there are
    /// recordings to search: `win.search`, `Ctrl+F`.
    pub fn search(&self) {
        let imp = self.imp();
        if self.searchable() {
            imp.search_bar.set_search_mode(true);
            imp.search_entry.grab_focus();
        }
    }

    /// Whether there is something to search: recordings, and none being
    /// made.
    fn searchable(&self) -> bool {
        !self.recorder().state().is_active() && !self.recordings().recordings().is_empty()
    }

    /// Whether `recording` is one the search finds: every one where
    /// nothing is searched.
    fn found(&self, recording: &Recording) -> bool {
        let imp = self.imp();
        !imp.search_bar.is_search_mode()
            || listing::found(&recording.name(), &imp.search_entry.text())
    }

    /// Follows the search: the rows it finds shown, and the page.
    fn searched(&self) {
        self.imp().filter.changed(gtk::FilterChange::Different);
        self.show_page();
    }

    /// Follows the view models: the recorder's status, what it kept and
    /// how it failed, the player's failures, the list's length, the
    /// search, and the folder the settings choose.
    fn watch(&self) {
        let imp = self.imp();
        self.connect_narrow_notify(Self::show_page);
        Search::new(
            &imp.search_entry,
            glib::clone!(
                #[weak(rename_to = window)]
                self,
                move |_: &str| window.searched()
            ),
        );
        imp.search_bar
            .connect_search_mode_enabled_notify(glib::clone!(
                #[weak(rename_to = window)]
                self,
                move |_| window.searched()
            ));
        self.settings().connect_changed(
            Some(settings::keys::RECORDINGS_FOLDER),
            glib::clone!(
                #[weak(rename_to = window)]
                self,
                move |_, _| window.relocate()
            ),
        );
        let recorder = self.recorder();
        recorder.connect_status_notify(glib::clone!(
            #[weak(rename_to = window)]
            self,
            move |recorder| window.recorder_moved(recorder.status())
        ));
        recorder.connect_kept(glib::clone!(
            #[weak(rename_to = window)]
            self,
            move |recorder| window.kept(recorder)
        ));
        recorder.connect_failed(glib::clone!(
            #[weak(rename_to = window)]
            self,
            move |recorder| {
                if let Some(error) = recorder.take_failure() {
                    window.fail(
                        messages::RECORDING_FAILED,
                        crate::journal::recording_failed,
                        "a recording failed",
                        &error,
                    );
                }
            }
        ));
        self.player().connect_playing_notify(glib::clone!(
            #[weak(rename_to = window)]
            self,
            move |player| window.played(player.playing())
        ));
        self.player().connect_failed(glib::clone!(
            #[weak(rename_to = window)]
            self,
            move |player| {
                if let Some(error) = player.take_failure() {
                    window.fail(
                        messages::PLAYBACK_FAILED,
                        crate::journal::playback_failed,
                        "a recording could not be played",
                        &error,
                    );
                }
            }
        ));
        self.microphones().connect_changed(glib::clone!(
            #[weak(rename_to = window)]
            self,
            move |_| window.enabled()
        ));
        self.recorder_moved(recorder.status());
    }

    /// Why no recording can be made, where none can: no microphone is
    /// connected, no sound server answers, or a device cannot be read and
    /// no microphone was read before it.
    #[must_use]
    pub fn unavailable(&self) -> Option<Unavailable> {
        self.microphones().unavailable()
    }

    /// Enables each of the recorder's actions its state allows -- Record
    /// only where a recording can be made -- and says why Record is
    /// disabled where the microphones are the reason: in the banner, and
    /// in each Record button's tooltip, the icon's own "Record" given back
    /// where it is enabled again.
    fn enabled(&self) {
        let recorder = self.recorder();
        let unavailable = self.unavailable();
        for command in Command::ALL {
            let allowed =
                recorder.allows(command) && (command != Command::Start || unavailable.is_none());
            self.action_set_enabled(&format!("recorder.{}", command.word()), allowed);
        }
        let imp = self.imp();
        let reason = unavailable.map(|unavailable| {
            translated(match unavailable {
                Unavailable::NoMicrophone => messages::NO_MICROPHONE,
                Unavailable::NoSoundServer => messages::NO_SOUND_SERVER,
                Unavailable::UnreadableDevice => messages::UNREADABLE_DEVICE,
            })
        });
        let record = imp
            .record_tooltip
            .get_or_init(|| imp.record_icon_button.tooltip_text())
            .clone();
        imp.record_button.set_tooltip_text(reason.as_deref());
        imp.record_icon_button
            .set_tooltip_text(reason.as_deref().or(record.as_deref()));
        imp.microphone_banner
            .set_title(reason.as_deref().unwrap_or_default());
        imp.microphone_banner.set_revealed(reason.is_some());
    }

    /// Carries out `command`, one of the recorder's actions.
    fn command(&self, command: Command) {
        let recorder = self.recorder();
        match command {
            Command::Start => self.start(),
            Command::Pause => recorder.pause(),
            Command::Resume => recorder.resume(),
            Command::Stop => recorder.stop(),
            Command::Cancel => recorder.cancel(),
        }
    }

    /// Follows the recorder to `status`: the page and the header bar, the
    /// actions' enabled states, and the session's end and the machine's
    /// sleep held off while it records (action states and a call, the
    /// rulebook R4.5 and R23.15).
    fn recorder_moved(&self, status: Status) {
        let recorder = self.recorder();
        self.enabled();
        let imp = self.imp();
        let active = recorder.state().is_active();
        if !active {
            imp.inhibition.replace(None);
        } else if imp.inhibition.borrow().is_none()
            && let Some(application) = self.application()
        {
            imp.inhibition.replace(Some(Inhibitor::hold(
                &application,
                Some(self),
                Reason::Writing,
                &translated(messages::RECORDING_RUNS),
            )));
        }
        self.set_header_shown(!active);
        self.show_page();
        if status == Status::Idle && imp.closing.get() {
            self.close();
        }
    }

    /// Holds the screen's blanking and the machine's sleep off while a
    /// recording plays, and lets them go as it stops or pauses (R23.15).
    fn played(&self, playing: bool) {
        let imp = self.imp();
        if !playing {
            imp.playback.replace(None);
        } else if let Some(application) = self.application() {
            // The player tells a change only: it plays from not playing.
            imp.playback.replace(Some(Inhibitor::hold(
                &application,
                Some(self),
                Reason::Playing,
                &translated(messages::PLAYBACK_RUNS),
            )));
        }
    }

    /// Shows the page the state asks for: the recorder while a recording
    /// runs, else the list, the empty page where there is no recording, or
    /// the search's status page where it finds none; and the search, only
    /// where there are recordings and none is being made.
    fn show_page(&self) {
        let imp = self.imp();
        let active = self.recorder().state().is_active();
        let recordings = self.recordings().recordings();
        let searchable = self.searchable();
        // At the compact width the toggle would cut the window's title
        // (R23.7); typing and Ctrl+F search there.
        imp.search_button
            .set_visible(!recordings.is_empty() && !self.narrow());
        if recordings.is_empty() {
            imp.search_bar.set_search_mode(false);
        }
        imp.search_bar
            .set_key_capture_widget(searchable.then_some(self.upcast_ref::<gtk::Widget>()));
        self.action_set_enabled("win.search", searchable);
        let page = if active {
            "recorder"
        } else if recordings.is_empty() {
            "empty"
        } else if !recordings.iter().any(|recording| self.found(recording)) {
            "no-results"
        } else {
            "recordings"
        };
        self.set_page(page);
    }

    /// Starts a recording in the profile, quality and channels the settings
    /// choose, from the microphone they choose -- or from the default, said
    /// in a toast, where that one is not connected -- after stopping
    /// playback, leaving a rename (upstream's `onRecorderStarted`) and
    /// closing the search.
    fn start(&self) {
        self.player().stop();
        for row in self.rows() {
            row.set_editing(false);
        }
        // The new recording is listed whatever its name, its row opened.
        self.imp().search_bar.set_search_mode(false);
        let (chosen, description) = settings::microphone(&self.settings());
        let captured = self.microphones().capture(&chosen);
        if captured.missing {
            let toast = adw::Toast::builder()
                .title(atomos_microphones::choice::missing(
                    &description,
                    messages::translated,
                ))
                .use_markup(false)
                .build();
            self.imp().toasts.add_toast(toast);
        }
        let encoding = Encoding {
            profile: self.audio_profile().into(),
            quality: self.audio_quality().into(),
            channels: self.audio_channel().resolved(captured.channels),
        };
        self.recorder().start(
            self.devices(),
            captured.device,
            self.recordings().places().recordings(),
            encoding,
            &translated(naming::RECORDING),
        );
    }

    /// Lists the recording the recorder kept, and opens its row to name it
    /// (upstream's `onRecorderStopped`); a recording deleted while it was
    /// made is deleted as a row is, undone by its toast. One made in a
    /// folder the settings have left since is kept there, unlisted.
    fn kept(&self, recorder: &Recorder) {
        let Some(kept) = recorder.take_kept() else {
            return;
        };
        let list = self.recordings();
        let here = kept.path.parent() == Some(list.places().recordings());
        glib::spawn_future_local(glib::clone!(
            #[weak(rename_to = window)]
            self,
            async move {
                let discarded = kept.discarded;
                match list.kept(&kept.path, kept.peaks, discarded || !here).await {
                    Ok(recording) if discarded => window.deferred(&recording),
                    Ok(recording) => {
                        let rows = window.rows();
                        if let Some(row) = rows.iter().find(|row| row.recording() == recording) {
                            row.set_editing(true);
                        }
                    }
                    Err(error) => window.fail(
                        messages::RECORDING_FAILED,
                        crate::journal::recording_failed,
                        "a recording that was kept could not be read",
                        &error,
                    ),
                }
            }
        ));
    }

    /// Opens or closes `row`, the one open row closed first (upstream's
    /// `rowActivated`); a row being renamed stays open, and another row
    /// opened ends its rename, as Escape does (D1: upstream let nothing
    /// else be done until the name was confirmed).
    fn activated(&self, row: &Row) {
        if row.editing() && row.expanded() {
            return;
        }
        for other in self.rows() {
            if &other != row {
                other.set_editing(false);
                other.set_expanded(false);
            }
        }
        row.set_expanded(!row.expanded());
    }

    /// Takes `recording` off the list, its file kept until its toast is
    /// dismissed; the toast's Undo puts it back.
    fn delete(&self, recording: &Recording) {
        let player = self.player();
        if player.recording().as_ref() == Some(recording) {
            player.stop();
        }
        if self.recordings().remove(recording) {
            self.deferred(recording);
        }
    }

    /// Defers the deletion of `recording`, which is not listed: carried
    /// out when its toast is dismissed, and undone, the recording listed
    /// in its place by time, by the toast's Undo.
    fn deferred(&self, recording: &Recording) {
        let number = self.imp().deletions.borrow_mut().defer(recording.clone());
        let toast = adw::Toast::builder()
            .title(messages::text(&Text::with(
                messages::DELETED,
                &[&recording.name()],
            )))
            .use_markup(false)
            .action_name("win.undo")
            .action_target(&number.to_variant())
            .build();
        label::set_toast_button(&toast, messages::UNDO, translated);
        toast.connect_dismissed(glib::clone!(
            #[weak(rename_to = window)]
            self,
            move |_| window.confirm(number)
        ));
        self.imp().toasts.add_toast(toast);
    }

    /// Puts deletion `number`'s recording back in its place by time,
    /// where it is in the folder listed: one of a folder the settings have
    /// left since stays there, unlisted.
    fn undo(&self, number: u64) {
        let undone = self.imp().deletions.borrow_mut().undo(number);
        let list = self.recordings();
        if let Some(recording) = undone
            && recording.path().parent() == Some(list.places().recordings())
        {
            list.add(&recording);
        }
    }

    /// Deletes deletion `number`'s recording, where it is still pending.
    fn confirm(&self, number: u64) {
        let confirmed = self.imp().deletions.borrow_mut().confirm(number);
        if let Some(recording) = confirmed {
            self.delete_files(vec![recording], None);
        }
    }

    /// Deletes `recordings`' files, holding `guard` -- the application,
    /// where the window is closing -- until they are gone.
    fn delete_files(&self, recordings: Vec<Recording>, guard: Option<gio::ApplicationHoldGuard>) {
        let list = self.recordings();
        let window = self.downgrade();
        glib::spawn_future_local(async move {
            for recording in recordings {
                if let Err(error) = list.delete(&recording).await {
                    match window.upgrade() {
                        Some(window) => window.fail(
                            messages::DELETE_FAILED,
                            crate::journal::file_not_changed,
                            "a recording could not be deleted",
                            &error,
                        ),
                        None => crate::journal::file_not_changed(
                            &mut atomos_journal::Process,
                            Priority::Error,
                            format_args!(
                                "a recording could not be deleted: {}",
                                atomos_desktop_kit::journal::said(&error)
                            ),
                        ),
                    }
                }
            }
            drop(guard);
        });
    }

    /// Whether the window may close now: not while a recording runs, which
    /// is stopped and closes the window once it is finished; and as it
    /// closes, every pending deletion is carried out with the application
    /// held, and the list and the player stop.
    fn closing(&self) -> glib::Propagation {
        let recorder = self.recorder();
        if recorder.state().is_active() {
            self.imp().closing.set(true);
            recorder.stop();
            return glib::Propagation::Stop;
        }
        let pending: Vec<Recording> = self.imp().deletions.borrow_mut().drain();
        if !pending.is_empty() {
            let guard = self.application().map(|application| application.hold());
            self.delete_files(pending, guard);
        }
        self.recordings().close();
        self.player().stop();
        glib::Propagation::Proceed
    }
}
