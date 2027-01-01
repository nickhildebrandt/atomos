// SPDX-License-Identifier: GPL-3.0-or-later

//! One row of the list: a recording's name, age and duration, and, when
//! the row is opened, its waveform and the buttons that play, seek, delete,
//! rename and export it (upstream's `Row`, `src/row.ts`, and
//! `data/ui/row.ui`).
//!
//! Its commands are its `recording.*` actions, installed on its class, so
//! that their keys act on the row the focus is in. Playing, pausing and
//! seeking are the shared [`Player`]'s; renaming, exporting and reading the
//! waveform the [`RecordingList`]'s; deleting is the window's, which the
//! row asks by its `deleted` signal. A failure goes to the window's one
//! boundary ([`crate::window::Window::fail`]).
//!
//! What upstream did not: the seek back seeks (it did nothing), a name
//! that cannot be a file's is refused with the reason, which the entry's
//! tooltip and its `Invalid` state say (upstream turned the entry red), the
//! waveform moves on the frame clock while the recording plays, and the
//! waveform is read only when the row is first opened. And the port's D
//! items: a row being renamed can still be played, exported and deleted
//! (D1; upstream disabled all but the confirmation); a name is
//! typed without its file's extension, which the rename keeps (D3); the
//! position is shown beside the duration while the recording is loaded
//! (D4); and the age is counted in calendar days (D5).

mod imp;

use atomos_desktop_kit::{calendar, label, numbers};
use atomos_journal::message::sound_recorder::SOUND_RECORDER_FILE_NOT_CHANGED;
use atomos_sound_recorder_model::clock;
use atomos_sound_recorder_model::naming;
use atomos_sound_recorder_model::playback::{Direction, STEP};
use atomos_sound_recorder_model::text::Text;
use atomos_time_notation::age::Detail;
use gtk::prelude::*;
use gtk::subclass::prelude::*;

use crate::messages::{self, translated};
use crate::player::Player;
use crate::recording::{PeaksState, Recording};
use crate::recording_list::RecordingList;

/// Every action of a row.
const ACTIONS: [&str; 8] = [
    "recording.play",
    "recording.pause",
    "recording.seek-backward",
    "recording.seek-forward",
    "recording.rename",
    "recording.save",
    "recording.delete",
    "recording.export",
];

glib::wrapper! {
    /// A row of the list.
    pub struct Row(ObjectSubclass<imp::Row>)
        @extends gtk::ListBoxRow, gtk::Widget,
        @implements gtk::Accessible, gtk::Actionable, gtk::Buildable, gtk::ConstraintTarget;
}

impl Row {
    /// The row of `recording`, which `list` keeps and `player` plays.
    #[must_use]
    pub fn new(recording: &Recording, list: &RecordingList, player: &Player) -> Self {
        let row: Self = glib::Object::builder()
            .property("recording", recording)
            .property("player", player)
            .build();
        row.imp().list.replace(list.clone());
        row.bind(recording, player);
        row
    }

    /// Calls `handler` when the row's recording is to be deleted.
    pub fn connect_deleted<F: Fn(&Self) + 'static>(&self, handler: F) -> glib::SignalHandlerId {
        self.connect_closure(
            "deleted",
            false,
            glib::closure_local!(move |row: &Self| handler(row)),
        )
    }

    /// Holds `handler`, connected on `source`, as long as the row lives:
    /// a row the list box makes anew -- the search changed -- leaves no
    /// handler behind on an object that outlives it.
    pub fn hold(&self, source: &impl IsA<glib::Object>, handler: glib::SignalHandlerId) {
        self.imp()
            .held
            .borrow_mut()
            .push((source.clone().upcast(), handler));
    }

    /// Binds the row's labels, stacks and waveform to `recording`, and
    /// follows `player`.
    fn bind(&self, recording: &Recording, player: &Player) {
        let imp = self.imp();
        recording
            .bind_property("name", &*imp.name, "label")
            .sync_create()
            .build();
        recording
            .bind_property("name", &*imp.entry, "text")
            .sync_create()
            .build();
        recording
            .bind_property("duration", &*imp.duration, "label")
            .transform_to(|_, duration: u64| Some(clock::markup(duration, numbers::radix())))
            .sync_create()
            .build();
        recording
            .bind_property("duration", &*imp.waveform, "duration")
            .sync_create()
            .build();
        recording
            .bind_property("peaks-state", &*imp.waveform_stack, "visible-child-name")
            .transform_to(|_, state: PeaksState| {
                Some(if state == PeaksState::Read {
                    "wave"
                } else {
                    "loading"
                })
            })
            .sync_create()
            .build();
        self.bind_property("expanded", &*imp.revealer, "reveal-child")
            .sync_create()
            .build();
        self.bind_property("editing", &*imp.main_stack, "visible-child-name")
            .transform_to(|_, editing: bool| Some(if editing { "edit" } else { "display" }))
            .sync_create()
            .build();
        self.bind_property("editing", &*imp.right_stack, "visible-child-name")
            .transform_to(|_, editing: bool| Some(if editing { "save" } else { "options" }))
            .sync_create()
            .build();
        self.bind_property("narrow", &*imp.options_stack, "visible-child-name")
            .transform_to(|_, narrow: bool| Some(if narrow { "menu" } else { "buttons" }))
            .sync_create()
            .build();
        self.bind_property("playing", &*imp.playback_stack, "visible-child-name")
            .transform_to(|_, playing: bool| Some(if playing { "pause" } else { "play" }))
            .sync_create()
            .build();
        imp.date.set_label(&age(recording.modified()));
        let read = recording.connect_peaks_state_notify(glib::clone!(
            #[weak(rename_to = row)]
            self,
            move |recording| row.peaks_read(recording)
        ));
        self.hold(recording, read);
        self.peaks_read(recording);
        let playing = player.connect_playing_notify(glib::clone!(
            #[weak(rename_to = row)]
            self,
            move |player| row.follow(player)
        ));
        self.hold(player, playing);
        let held = player.connect_recording_notify(glib::clone!(
            #[weak(rename_to = row)]
            self,
            move |player| row.follow(player)
        ));
        self.hold(player, held);
        self.connect_expanded_notify(|row| {
            if row.expanded() {
                row.imp().list.borrow().read_peaks(&row.recording());
            }
        });
        self.connect_editing_notify(Self::edited);
        self.follow(player);
    }

    /// Gives the waveform the recording's peaks once they are read: a
    /// list of numbers, which no property carries (the rulebook, R4.5).
    fn peaks_read(&self, recording: &Recording) {
        if recording.peaks_state() == PeaksState::Read {
            self.imp().waveform.set_peaks(recording.peaks());
        }
    }

    /// Follows the player: whether this row's recording plays, which
    /// actions that allows, the focus on the button that undoes the press,
    /// and the waveform moved on the frame clock while it plays (the
    /// rulebook, R4.5: action states, a call, and a value read per frame
    /// from a source that notifies nobody).
    fn follow(&self, player: &Player) {
        let recording = self.recording();
        let loaded = player.recording().as_ref() == Some(&recording);
        let playing = loaded && player.playing();
        let was = self.playing();
        self.set_playing(playing);
        self.enable();
        let imp = self.imp();
        if playing && imp.tick.borrow().is_none() {
            let tick = imp.waveform.add_tick_callback(glib::clone!(
                #[weak(rename_to = row)]
                self,
                #[upgrade_or]
                glib::ControlFlow::Break,
                move |_, _| {
                    row.show_position();
                    glib::ControlFlow::Continue
                }
            ));
            imp.tick.replace(Some(tick));
        }
        if !playing && let Some(tick) = imp.tick.take() {
            tick.remove();
        }
        self.show_position();
        if playing != was && self.expanded() {
            if playing {
                imp.pause_button.grab_focus();
            } else {
                imp.play_button.grab_focus();
            }
        }
    }

    /// Moves the waveform to where the player is, and shows the position
    /// beside the duration while the player holds the recording (D4).
    fn show_position(&self) {
        let recording = self.recording();
        let duration = recording.duration();
        let player = self.player();
        let position = player.position_of(&recording);
        let label = &self.imp().position;
        let loaded = player.recording().as_ref() == Some(&recording);
        label.set_visible(loaded);
        let markup = format!("{} /", clock::markup(position, numbers::radix()));
        if loaded && label.label() != markup {
            label.set_label(&markup);
        }
        #[expect(
            clippy::cast_precision_loss,
            reason = "a fraction of a recording, for a waveform a few hundred pixels wide"
        )]
        let fraction = if duration == 0 {
            0.0
        } else {
            position as f64 / duration as f64
        };
        self.imp().waveform.set_position(fraction.clamp(0.0, 1.0));
    }

    /// Enables the actions the row's state allows: play or pause as the
    /// recording plays, confirming in the edit mode, renaming and seeking
    /// outside it -- their keys are letters a name is typed in -- and
    /// every other one always (D1). An action's enabled state is no
    /// property a binding reaches (the rulebook, R4.5).
    fn enable(&self) {
        for action in ACTIONS {
            self.action_set_enabled(action, self.allows(action));
        }
    }

    /// Whether the row's state allows `action`, one of its own.
    fn allows(&self, action: &str) -> bool {
        match action {
            "recording.play" => !self.playing(),
            "recording.pause" => self.playing(),
            "recording.save" => self.editing(),
            // Their keys, F2, `b` and `n`, are the name's while it is typed.
            "recording.rename" | "recording.seek-backward" | "recording.seek-forward" => {
                !self.editing()
            }
            _ => true,
        }
    }

    /// Carries out `action`, one of the row's own, where its state allows
    /// it, as its key would; whether it did.
    #[must_use]
    pub fn act(&self, action: &str) -> bool {
        self.allows(action) && WidgetExt::activate_action(self, action, None).is_ok()
    }

    /// Follows the edit mode: the row opens and its entry takes the focus,
    /// or the row takes it back, and the actions follow (calls, R4.5).
    fn edited(&self) {
        self.enable();
        let imp = self.imp();
        if self.editing() {
            if !self.expanded() {
                self.activate();
            }
            imp.entry.grab_focus();
        } else {
            self.refuse(None);
            self.grab_focus();
        }
    }

    /// Says why the typed name is refused, in the entry's tooltip and its
    /// invalid state; or, with nothing, that it is not.
    fn refuse(&self, why: Option<&Text>) {
        let entry = &self.imp().entry;
        if let Some(text) = why {
            let said = messages::text(text);
            entry.add_css_class("error");
            entry.set_tooltip_text(Some(&said));
            entry.update_state(&[gtk::accessible::State::Invalid(
                gtk::AccessibleInvalidState::True,
            )]);
            entry.update_property(&[gtk::accessible::Property::Description(&said)]);
        } else {
            entry.remove_css_class("error");
            entry.set_tooltip_text(None);
            entry.reset_state(gtk::AccessibleState::Invalid);
            entry.reset_property(gtk::AccessibleProperty::Description);
        }
    }

    /// Plays the recording.
    fn play(&self) {
        self.player().play(&self.recording());
    }

    /// Pauses it.
    fn pause(&self) {
        self.player().pause();
    }

    /// Seeks it by the seek step.
    fn seek(&self, direction: Direction) {
        self.player().step(&self.recording(), direction, STEP);
    }

    /// Confirms the typed name: refused with its reason where it cannot be
    /// a file's, the recording's file renamed to it with the file's
    /// extension where it can (D3), and the edit mode left where it is the
    /// name the recording has.
    fn save(&self) {
        let typed = self.imp().entry.text().to_string();
        let recording = self.recording();
        if typed == recording.name() {
            self.set_editing(false);
            return;
        }
        let file = match naming::file_name(&typed, recording.extension().as_deref()) {
            Ok(file) => file,
            Err(refusal) => {
                self.refuse(Some(&refusal.text()));
                return;
            }
        };
        let list = self.imp().list.borrow().clone();
        glib::spawn_future_local(glib::clone!(
            #[weak(rename_to = row)]
            self,
            async move {
                // Another file shown by the name -- another format's, or
                // one whose deletion is pending -- would show two
                // recordings by it.
                if list.taken(&typed, &recording).await {
                    row.refuse(Some(&Text::of(messages::NAME_TAKEN)));
                    return;
                }
                // A name taken meanwhile is one of the file system's
                // refusals.
                match list.rename(&recording, &file).await {
                    Ok(()) => row.set_editing(false),
                    Err(error) => {
                        atomos_journal::say(
                            atomos_journal::Priority::Warning,
                            &SOUND_RECORDER_FILE_NOT_CHANGED,
                            format_args!(
                                "a recording could not be renamed: {}",
                                atomos_desktop_kit::journal::said(&error)
                            ),
                        );
                        row.refuse(Some(&Text::of(messages::RENAME_FAILED)));
                    }
                }
            }
        ));
    }

    /// Asks where to export the recording, and copies it there.
    fn export(&self) {
        let dialog = gtk::FileDialog::builder()
            .title(translated(messages::EXPORT_TITLE))
            .initial_name(self.recording().file_name())
            .modal(true)
            .build();
        label::set_accept_label(&dialog, messages::EXPORT, translated);
        let window = self.root().and_downcast::<gtk::Window>();
        glib::spawn_future_local(glib::clone!(
            #[weak(rename_to = row)]
            self,
            async move {
                let chosen = dialog.save_future(window.as_ref()).await;
                row.export_to(chosen).await;
            }
        ));
    }

    /// Copies the recording to the file `chosen` in the export dialog; a
    /// dialog dismissed copies nothing, and a copy that fails is the
    /// window's to say.
    pub async fn export_to(&self, chosen: Result<gio::File, glib::Error>) {
        let Ok(destination) = chosen else { return };
        let list = self.imp().list.borrow().clone();
        if let Err(error) = list.export(&self.recording(), &destination).await
            && let Some(window) = self.root().and_downcast::<crate::window::Window>()
        {
            window.fail(
                messages::EXPORT_FAILED,
                &SOUND_RECORDER_FILE_NOT_CHANGED,
                "a recording could not be exported",
                &error,
            );
        }
    }
}

/// What a row says of a recording modified at `modified`, microseconds
/// since 1970: its age by the desktop's one scheme (roadmap M22.352) --
/// the time of day where it is of today, "Yesterday", the weekday within
/// the week, then its date --, counted in calendar days of the machine's
/// zone (D5); nothing for a moment that is no instant.
fn age(modified: i64) -> String {
    age_at(
        modified,
        jiff::Timestamp::now(),
        &jiff::tz::TimeZone::system(),
    )
}

/// [`age`] as it is seen at `now` in `zone`.
fn age_at(modified: i64, now: jiff::Timestamp, zone: &jiff::tz::TimeZone) -> String {
    jiff::Timestamp::from_microsecond(modified).map_or_default(|then| {
        calendar::aged(
            then,
            now,
            zone,
            Detail::Day,
            calendar::TWELVE_HOURS_BY_DEFAULT,
        )
    })
}

#[cfg(test)]
mod tests {
    use jiff::tz::TimeZone;
    use jiff::{SignedDuration, Timestamp};

    use super::age_at;

    /// 2026-12-21 15:30 UTC, a Monday.
    const NOW: Timestamp = Timestamp::constant(1_797_867_000, 0);

    /// 2026-12-21 01:30 UTC, the same Monday: in Kiritimati (UTC+14) its
    /// 15:30, the day before [`NOW`]'s Tuesday there.
    const EARLY: Timestamp = Timestamp::constant(1_797_816_600, 0);

    #[test]
    fn a_recording_is_dated_by_how_long_ago_it_was_modified() {
        let at = |days: i64| (NOW - SignedDuration::from_hours(24 * days)).as_microsecond();
        let utc = TimeZone::UTC;
        assert_eq!(age_at(at(0), NOW, &utc), "15\u{2236}30");
        assert_eq!(age_at(at(1), NOW, &utc), "Yesterday");
        assert_eq!(age_at(at(3), NOW, &utc), "Friday");
        assert_eq!(age_at(at(30), NOW, &utc), "November 21");
        assert_eq!(age_at(at(400), NOW, &utc), "November 16 2025");
        // The days are the zone's: 15:30 UTC on Monday is already Tuesday,
        // 05:30, in Kiritimati (UTC+14), where Monday's 01:30 UTC was
        // Monday's 15:30, yesterday.
        let kiritimati = TimeZone::fixed(jiff::tz::offset(14));
        let early = EARLY.as_microsecond();
        assert_eq!(age_at(early, NOW, &utc), "01\u{2236}30");
        assert_eq!(age_at(early, NOW, &kiritimati), "Yesterday");
        assert_eq!(age_at(at(0), NOW, &kiritimati), "05\u{2236}30");
        assert_eq!(age_at(i64::MAX, NOW, &utc), "");
    }
}
