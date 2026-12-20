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
//!   GTK trying each action that shares the key (the rulebook, R7.3);
//! - its size and whether it is maximised are remembered ([`remembered`]).

mod imp;

use adw::prelude::*;
use adw::subclass::prelude::*;
use atomos_desktop_kit::{journal, window_state};
use atomos_gettext::Message;
use atomos_journal::Priority;
use atomos_sound_recorder_model::naming;
use atomos_sound_recorder_model::recorder::Command;
use atomos_sound_recorder_model::text::Text;

use crate::devices::Devices;
use crate::messages::{self, translated};
use crate::places::Places;
use crate::player::Player;
use crate::recorder::{Recorder, Status};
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
        let list = RecordingList::new(places.clone());
        window.imp().recordings.replace(list.clone());
        window.imp().devices.set(devices);
        window.imp().list.bind_model(
            Some(&list.store()),
            glib::clone!(
                #[weak]
                window,
                #[upgrade_or_else]
                || gtk::ListBoxRow::new().upcast(),
                move |item| window.row_for(item)
            ),
        );
        window.imp().recorder_page.show(&recorder);
        window.watch();
        window
    }

    /// Lists the recordings: after the first frame, as nothing but the
    /// settings is read before it (the rulebook, R12.4).
    pub fn load(&self) {
        self.recordings().load();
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

    /// Space, [`keys::PLAY_PAUSE`]: pauses or resumes the recording in
    /// progress, or else plays or pauses the recording the focus is in;
    /// whether it did, so that a key nothing takes goes on to the focused
    /// widget -- a space typed into a name.
    ///
    /// [`keys::PLAY_PAUSE`]: crate::keys::PLAY_PAUSE
    #[must_use]
    pub fn play_pause(&self) -> bool {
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

    /// Delete, [`keys::DELETE`]: asks before the recording in progress is
    /// deleted, or else deletes the recording the focus is in; whether it
    /// did, so that a key nothing takes goes on to the focused widget.
    ///
    /// [`keys::DELETE`]: crate::keys::DELETE
    #[must_use]
    pub fn delete_pressed(&self) -> bool {
        if self.recorder().allows(Command::Cancel) {
            self.command(Command::Cancel);
            return true;
        }
        self.focused_row()
            .is_some_and(|row| row.act("recording.delete"))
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

    /// Says a failure: to the journal whole, after `what`, and to the
    /// person as a toast of `message` (the rulebook, R13.2). The one
    /// boundary of the window.
    pub fn fail(&self, message: Message, what: &str, error: &dyn std::error::Error) {
        journal::failed(Priority::Error, what, error);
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

    /// Follows the view models: the recorder's status, what it kept and
    /// how it failed, the player's failures, and the list's length.
    fn watch(&self) {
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
                    window.fail(messages::RECORDING_FAILED, "a recording failed", &error);
                }
            }
        ));
        self.player().connect_failed(glib::clone!(
            #[weak(rename_to = window)]
            self,
            move |player| {
                if let Some(error) = player.take_failure() {
                    window.fail(
                        messages::PLAYBACK_FAILED,
                        "a recording could not be played",
                        &error,
                    );
                }
            }
        ));
        self.recordings()
            .store()
            .connect_items_changed(glib::clone!(
                #[weak(rename_to = window)]
                self,
                move |_, _, _, _| window.show_page()
            ));
        self.recorder_moved(recorder.status());
    }

    /// Carries out `command`, one of the recorder's actions.
    fn command(&self, command: Command) {
        let recorder = self.recorder();
        match command {
            Command::Start => self.start(),
            Command::Pause => recorder.pause(),
            Command::Resume => recorder.resume(),
            Command::Stop => recorder.stop(),
            Command::Cancel => self.cancel(),
        }
    }

    /// Follows the recorder to `status`: the page and the header bar, the
    /// actions' enabled states, and suspend held off while it records
    /// (action states and a call, the rulebook R4.5).
    fn recorder_moved(&self, status: Status) {
        let recorder = self.recorder();
        for command in Command::ALL {
            self.action_set_enabled(
                &format!("recorder.{}", command.word()),
                recorder.allows(command),
            );
        }
        let imp = self.imp();
        let active = recorder.state().is_active();
        if active && imp.inhibition.get().is_none() {
            let cookie = self.application().map_or(0, |application| {
                application.inhibit(
                    Some(self),
                    gtk::ApplicationInhibitFlags::SUSPEND,
                    Some(&translated(messages::RECORDING_RUNS)),
                )
            });
            // Asked once a recording: a refusal, 0, holds nothing, and is
            // not released either.
            imp.inhibition.set(Some(cookie));
        }
        if !active && let Some(cookie) = imp.inhibition.take().and_then(std::num::NonZeroU32::new) {
            self.application()
                .iter()
                .for_each(|application| application.uninhibit(cookie.get()));
        }
        self.set_header_shown(!active);
        self.show_page();
        if status == Status::Idle && imp.closing.get() {
            self.close();
        }
    }

    /// Shows the page the state asks for: the recorder while a recording
    /// runs, else the list, or the empty page where there is none.
    fn show_page(&self) {
        let page = if self.recorder().state().is_active() {
            "recorder"
        } else if self.recordings().store().n_items() == 0 {
            "empty"
        } else {
            "recordings"
        };
        self.set_page(page);
    }

    /// Starts a recording in the profile and channels the settings choose,
    /// after stopping playback and leaving a rename (upstream's
    /// `onRecorderStarted`).
    fn start(&self) {
        self.player().stop();
        for row in self.rows() {
            row.set_editing(false);
        }
        let encoded = (self.audio_profile().into(), self.audio_channel().into());
        let devices = self.imp().devices.get();
        self.recorder().start(
            devices,
            self.recordings().places().recordings(),
            encoded,
            &translated(naming::RECORDING),
        );
    }

    /// Asks before a recording in progress is deleted, paused meanwhile:
    /// Resume goes on recording, Delete deletes it (upstream's `onCancel`).
    fn cancel(&self) {
        let recorder = self.recorder();
        recorder.pause();
        let dialog = adw::AlertDialog::new(
            Some(&translated(messages::DELETE_QUESTION)),
            Some(&translated(messages::DELETE_EXPLANATION)),
        );
        dialog.add_responses(&[
            ("close", &translated(messages::RESUME)),
            ("delete", &translated(messages::DELETE)),
        ]);
        dialog.set_response_appearance("delete", adw::ResponseAppearance::Destructive);
        dialog.set_default_response(Some("close"));
        dialog.set_close_response("close");
        dialog.connect_response(None, move |_, response| {
            if response == "delete" {
                recorder.cancel();
            } else {
                recorder.resume();
            }
        });
        dialog.present(Some(self));
    }

    /// Lists the recording the recorder kept, and opens its row to name it
    /// (upstream's `onRecorderStopped`).
    fn kept(&self, recorder: &Recorder) {
        let Some(kept) = recorder.take_kept() else {
            return;
        };
        let list = self.recordings();
        glib::spawn_future_local(glib::clone!(
            #[weak(rename_to = window)]
            self,
            async move {
                match list.kept(&kept.path, kept.peaks).await {
                    Ok(recording) => {
                        let rows = window.rows();
                        if let Some(row) = rows.iter().find(|row| row.recording() == recording) {
                            row.set_editing(true);
                        }
                    }
                    Err(error) => window.fail(
                        messages::RECORDING_FAILED,
                        "a recording that was kept could not be read",
                        &error,
                    ),
                }
            }
        ));
    }

    /// Opens or closes `row`, the one open row closed first; nothing while
    /// a row is renamed (upstream's `rowActivated`).
    fn activated(&self, row: &Row) {
        let open = self.rows().into_iter().find(Row::expanded);
        if (row.editing() && row.expanded()) || open.as_ref().is_some_and(Row::editing) {
            return;
        }
        if let Some(open) = open.filter(|open| open != row) {
            open.set_expanded(false);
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
        if !self.recordings().remove(recording) {
            return;
        }
        let number = self.imp().deletions.borrow_mut().defer(recording.clone());
        let toast = adw::Toast::builder()
            .title(messages::text(&Text::with(
                messages::DELETED,
                &[&recording.name()],
            )))
            .use_markup(false)
            .button_label(translated(messages::UNDO))
            .action_name("win.undo")
            .action_target(&number.to_variant())
            .build();
        toast.connect_dismissed(glib::clone!(
            #[weak(rename_to = window)]
            self,
            move |_| window.confirm(number)
        ));
        self.imp().toasts.add_toast(toast);
    }

    /// Puts deletion `number`'s recording back in its place by time.
    fn undo(&self, number: u64) {
        let undone = self.imp().deletions.borrow_mut().undo(number);
        if let Some(recording) = undone {
            self.recordings().add(&recording);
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
                            "a recording could not be deleted",
                            &error,
                        ),
                        None => journal::failed(
                            Priority::Error,
                            "a recording could not be deleted",
                            &error,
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

/// Gives `window` the size and maximised state it had when it last closed,
/// and has them written when it closes (the kit's `window_state`, the
/// rulebook's R23.13). A schema without their keys is said in the journal,
/// and the window keeps its template's size.
pub fn remembered(window: &impl IsA<gtk::Window>, settings: &gio::Settings) {
    if let Err(error) = window_state::remember(window, settings) {
        journal::failed(
            Priority::Error,
            "the window's size cannot be remembered",
            &error,
        );
    }
}
