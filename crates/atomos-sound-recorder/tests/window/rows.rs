// SPDX-License-Identifier: GPL-3.0-or-later

//! A row's commands: play, pause and seek, the waveform by keyboard and by
//! drag, rename and its refusals, a row used while it is renamed, export,
//! and delete with its undo: into the trash, or for good where GIO keeps
//! none; a row renamed and a deletion's toast as a person sees them.

use std::path::{Path, PathBuf};

use adw::prelude::*;
use atomos_desktop_kit::inhibit::Reason;
use atomos_desktop_kit::operations::Operations;
use atomos_desktop_testkit::harness::Test;
use atomos_desktop_testkit::session::{self, Services};
use atomos_desktop_testkit::{accessibility, picture};
use atomos_desktop_vocabulary::acts;
use atomos_sound_recorder::application;
use atomos_sound_recorder::keys;
use atomos_sound_recorder::messages::{self, translated};
use atomos_sound_recorder::places::Places;
use atomos_sound_recorder::row::Row;
use atomos_sound_recorder::waveform::Waveform;
use atomos_sound_recorder::window::Window;

use super::{
    DAY, act, chmod, drained, drawn_and_named, file, golden, made, names, part, places, row, said,
    scratch, three, toasted, until, window,
};

/// The tests of this module.
pub(crate) fn rows_tests() -> Vec<Test> {
    vec![
        Test::new("a_row_plays_pauses_and_seeks", played),
        Test::new(
            "playing_holds_the_screen_and_sleep_off_and_the_window_closes_unasked",
            played_inhibited,
        ),
        Test::new("a_played_recording_ends_and_stops", played_to_the_end),
        Test::new("the_waveform_seeks_by_keyboard_and_drag", waveform_moved),
        Test::new("a_name_that_cannot_be_a_file_s_is_refused", refused),
        Test::new("a_rename_is_left_by_escape", escaped),
        Test::new(
            "a_row_being_renamed_shows_its_name_in_an_entry",
            renaming_drawn,
        ),
        Test::new(
            "a_row_being_renamed_plays_and_is_deleted",
            renamed_and_played,
        ),
        Test::new("a_deletion_is_undone_by_its_toast", undone),
        Test::new("a_deletion_s_toast_offers_undo", deletion_drawn),
        Test::new(
            "deletions_undone_in_any_order_go_back_in_their_places",
            undone_in_turn,
        ),
        Test::new(
            "a_cache_that_cannot_move_stays_and_the_rename_goes_on",
            renamed_uncached,
        ),
        Test::new(
            "a_deletion_moves_the_recording_to_the_trash_when_its_toast_goes",
            deleted,
        ),
        Test::new(
            "a_recording_where_no_trash_is_kept_is_deleted_for_good",
            deleted_for_good,
        ),
        Test::new(
            "the_deletions_pending_are_carried_out_as_the_window_closes",
            closed_with_deletions,
        ),
        Test::new("a_recording_is_exported", exported),
    ]
}

/// Two deletions undone in the order they were made, not the reverse, put
/// each recording back in its place by time, not at the index it left.
fn undone_in_turn() {
    let root = scratch("undone-in-turn-");
    let places = places(root.path());
    three(&places);
    let window = window(&places);
    act(&row(&window, "Interview"), "recording.delete", None);
    act(&row(&window, "Recording 1"), "recording.delete", None);
    assert_eq!(names(&window), ["Lecture"]);
    act(&window, "win.undo", Some(&0_u64.to_variant()));
    act(&window, "win.undo", Some(&1_u64.to_variant()));
    assert_eq!(names(&window), ["Interview", "Lecture", "Recording 1"]);
    window.destroy();
}

/// A cache that cannot move to the new name stays where it is, and is
/// decoded again later; the recording is renamed all the same.
fn renamed_uncached() {
    let (root, window, row) = opened("Lecture");
    let places = places(root.path());
    until("the cache is written", || {
        places.cache_of("Lecture.ogg").exists()
    });
    chmod(places.cache(), 0o555);
    typed(&row, "Talk");
    until("the rename ends", || !row.editing());
    chmod(places.cache(), 0o755);
    assert!(file(&places, "Talk").exists(), "the extension is kept");
    assert!(places.cache_of("Lecture.ogg").exists(), "the cache stays");
    assert!(!places.cache_of("Talk.ogg").exists());
    window.destroy();
}

/// The window with the three recordings, the row named `name` open and its
/// waveform read.
pub(crate) fn opened(name: &str) -> (tempfile::TempDir, Window, Row) {
    opened_in(scratch("rows-"), name)
}

/// [`opened`], with the recordings and their caches in `root`.
fn opened_in(root: tempfile::TempDir, name: &str) -> (tempfile::TempDir, Window, Row) {
    let places = places(root.path());
    three(&places);
    let window = window(&places);
    let row = row(&window, name);
    row.activate();
    until("the waveform is read", || {
        !row.recording().peaks().is_empty()
    });
    (root, window, row)
}

/// The recording's position the player reports.
fn position(row: &Row) -> u64 {
    row.player().position_of(&row.recording())
}

/// Space plays and pauses; the seek keys move ten seconds, clamped to the
/// recording; a paused recording keeps its place.
fn played() {
    let (_root, window, row) = opened("Lecture");
    act(&row, "recording.play", None);
    until("it plays", || row.playing());
    act(&row, "recording.pause", None);
    until("it pauses", || !row.playing());
    act(&row, "recording.seek-forward", None);
    until("it is at its end", || {
        position(&row) == row.recording().duration()
    });
    act(&row, "recording.seek-backward", None);
    until("it is at its start", || position(&row) == 0);
    // Another row's play takes the player over.
    let other = super::row(&window, "Interview");
    act(&other, "recording.play", None);
    until("the other plays", || other.playing());
    assert!(!row.playing());
    act(&other, "recording.pause", None);
    window.destroy();
}

/// While a recording plays, the session holds the screen's blanking and the
/// machine's sleep off for the Sound Recorder; a pause lets go. Closing the
/// window while it plays asks nothing -- an app that only plays just closes
/// -- and lets go too.
fn played_inhibited() {
    let (_root, window, row) = opened("Lecture");
    let services = Services::get().unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    services.forget();
    let held = session::Inhibition {
        application: application::PROGRAM.identifier.word().to_owned(),
        why: translated(messages::PLAYBACK_RUNS),
        flags: Reason::Playing.flags().bits(),
    };
    act(&row, "recording.play", None);
    until("it plays", || row.playing());
    until("the session holds the playback's inhibition", || {
        services.held() == [held.clone()]
    });
    act(&row, "recording.pause", None);
    until("it pauses", || !row.playing());
    until("the session lets it go", || services.held().is_empty());
    // A window that has left its application holds nothing as it plays:
    // the inhibitor is the application's, and GTK asks the session for it
    // at once, so a hold would be seen as the playing is.
    let application = window.application();
    window.set_application(None::<&gtk::Application>);
    let inhibited = services.inhibited().len();
    act(&row, "recording.play", None);
    until("it plays without its application", || row.playing());
    assert_eq!(services.inhibited().len(), inhibited, "held off the app");
    act(&row, "recording.pause", None);
    until("it pauses", || !row.playing());
    window.set_application(application.as_ref());
    act(&row, "recording.play", None);
    until("the session holds it again", || {
        services.held() == [held.clone()]
    });
    window.close();
    assert!(
        !window.is_visible(),
        "asked before closing a playing window"
    );
    let application = super::registered();
    assert!(Operations::of(&application).is_some_and(|operations| operations.asking().is_none()));
    until("the session lets it go with the window", || {
        services.held().is_empty()
    });
}

/// A recording played to its end stops, and is at its start again.
fn played_to_the_end() {
    let (_root, window, row) = opened("Recording 1");
    act(&row, "recording.play", None);
    until("it plays", || row.playing());
    until("it ends", || !row.playing());
    assert_eq!(position(&row), 0);
    window.destroy();
}

/// Emits a key press on each key controller of `widget`, as GTK does.
fn key_pressed(widget: &impl IsA<gtk::Widget>, key: gtk::gdk::Key) -> bool {
    let controllers = widget.as_ref().observe_controllers();
    let mut handled = false;
    for position in 0..controllers.n_items() {
        let controller = controllers
            .item(position)
            .and_downcast::<gtk::EventControllerKey>();
        if let Some(controller) = controller.filter(|_| !handled) {
            handled = controller.emit_by_name::<bool>(
                "key-pressed",
                &[&key, &0_u32, &gtk::gdk::ModifierType::empty()],
            );
        }
    }
    drained();
    handled
}

/// The waveform's keys: Right and Left by five seconds, End and Home to the
/// ends, any other passed on; its value said to a screen reader; a drag
/// pauses and seeks where it ends.
fn waveform_moved() {
    let (_root, window, row) = opened("Lecture");
    let waveform = part::<Waveform>(&row, "waveform");
    let duration = row.recording().duration();
    assert!(key_pressed(&waveform, gtk::gdk::Key::End));
    until("it is at its end", || position(&row) == duration);
    assert!(key_pressed(&waveform, gtk::gdk::Key::Home));
    until("it is at its start", || position(&row) == 0);
    assert!(key_pressed(&waveform, gtk::gdk::Key::Right));
    until("it moved on", || position(&row) > 0);
    assert!(key_pressed(&waveform, gtk::gdk::Key::Left));
    until("it moved back", || position(&row) == 0);
    assert!(!key_pressed(&waveform, gtk::gdk::Key::a));
    let tree = atomos_desktop_testkit::accessibility::tree(&waveform);
    assert!(
        tree.starts_with("Slider AtomosSoundRecorderWaveform [named]"),
        "{tree}"
    );
    act(&row, "recording.play", None);
    until("it plays", || row.playing());
    let drag = waveform
        .observe_controllers()
        .into_iter()
        .filter_map(Result::ok)
        .find_map(|controller| controller.downcast::<gtk::GestureDrag>().ok())
        .unwrap_or_else(|| panic!("no drag"));
    drag.emit_by_name::<()>("drag-begin", &[&10.0_f64, &10.0_f64]);
    drained();
    until("the press pauses", || !row.playing());
    drag.emit_by_name::<()>("drag-update", &[&-1000.0_f64, &0.0_f64]);
    drag.emit_by_name::<()>("drag-end", &[&-1000.0_f64, &0.0_f64]);
    drained();
    assert!(waveform.position() > 0.99, "{}", waveform.position());
    until("it is sought to the end", || position(&row) == duration);
    window.destroy();
}

/// The entry of a row in its edit mode, its name being typed.
fn typed(row: &Row, name: &str) -> gtk::Entry {
    act(row, "recording.rename", None);
    assert!(row.editing());
    let entry = part::<gtk::Entry>(row, "entry");
    entry.set_text(name);
    entry.emit_activate();
    drained();
    entry
}

/// An empty name, one with a slash, a dot name, one too long and one taken
/// -- by a listed recording, or one whose deletion is pending -- are
/// refused with their reason, as is a rename the folder refuses; the same
/// name leaves the edit mode.
fn refused() {
    let (_root, window, row) = opened("Lecture");
    for (name, reason) in [
        ("", "The name cannot be empty"),
        ("a/b", "The name cannot contain \u{201c}/\u{201d}"),
        (
            "..",
            "The name cannot be \u{201c}.\u{201d} or \u{201c}..\u{201d}",
        ),
        (&"x".repeat(300), "The name is too long"),
    ] {
        let entry = typed(&row, name);
        assert!(row.editing(), "{name:?}");
        assert!(entry.has_css_class("error"));
        assert_eq!(entry.tooltip_text().as_deref(), Some(reason), "{name:?}");
    }
    let entry = typed(&row, "Interview");
    until("the taken name is refused", || {
        entry
            .tooltip_text()
            .is_some_and(|said| said.contains("already exists"))
    });
    assert!(row.editing());
    assert_eq!(names(&window), ["Interview", "Lecture", "Recording 1"]);
    typed(&row, "Lecture");
    assert!(!row.editing(), "its own name leaves the edit mode");
    assert!(!entry.has_css_class("error"));
    // The name of a recording whose deletion is pending is taken too:
    // undone, it would be listed twice.
    let pending = super::row(&window, "Recording 1");
    act(&pending, "recording.delete", None);
    until("the deletion is pending", || {
        names(&window) == ["Interview", "Lecture"]
    });
    let entry = typed(&row, "Recording 1");
    until("the pending one's name is refused", || {
        entry
            .tooltip_text()
            .is_some_and(|said| said.contains("already exists"))
    });
    assert!(row.editing());
    // A folder that refuses the rename: said, the name kept.
    let folder = window.recordings().places().recordings().to_owned();
    chmod(&folder, 0o555);
    entry.set_text("Talk");
    entry.emit_activate();
    until("the refused rename is said", || {
        entry
            .tooltip_text()
            .is_some_and(|said| said.contains("could not be renamed"))
    });
    chmod(&folder, 0o755);
    assert!(row.editing());
    assert_eq!(row.recording().name(), "Lecture");
    window.destroy();
}

/// Rename, as F2 asks it: the open row's name in an entry, ready to be
/// typed over, as a person sees it.
fn renaming_drawn() {
    let (_root, window, row) = opened("Lecture");
    act(&row, "recording.rename", None);
    assert!(row.editing());
    let entry = part::<gtk::Entry>(&row, "entry");
    assert_eq!(entry.text(), "Lecture");
    drawn_and_named(&window, "rename");
    window.destroy();
}

/// Escape leaves the edit mode without renaming.
fn escaped() {
    let (_root, window, row) = opened("Lecture");
    act(&row, "recording.rename", None);
    let entry = part::<gtk::Entry>(&row, "entry");
    entry.set_text("Other");
    let keys = entry
        .observe_controllers()
        .into_iter()
        .filter_map(Result::ok)
        .filter_map(|controller| controller.downcast::<gtk::EventControllerKey>().ok())
        .collect::<Vec<_>>();
    let pressed = |key: gtk::gdk::Key| {
        keys.iter().any(|controller| {
            controller.emit_by_name::<bool>(
                "key-pressed",
                &[&key, &0_u32, &gtk::gdk::ModifierType::empty()],
            )
        })
    };
    assert!(!pressed(gtk::gdk::Key::b), "a letter is typed");
    assert!(pressed(gtk::gdk::Key::Escape));
    drained();
    assert!(!row.editing());
    assert_eq!(names(&window), ["Interview", "Lecture", "Recording 1"]);
    window.destroy();
}

/// A row being renamed is played, shows its position while the player
/// holds it, and is deleted, without its name confirmed (D1, D4); its
/// keys are the name's: Space and Delete are typed, and the seek letters
/// and F2 do nothing.
fn renamed_and_played() {
    let (root, window, row) = opened("Lecture");
    let places = places(root.path());
    let position = part::<gtk::Label>(&row, "position");
    assert!(!position.is_visible(), "no position before it plays");
    act(&row, "recording.rename", None);
    let entry = part::<gtk::Entry>(&row, "entry");
    entry.grab_focus();
    assert!(!window.play_pause(), "a space is the name's");
    assert!(!window.delete_pressed(), "so is Delete");
    for action in [
        "recording.seek-forward",
        "recording.seek-backward",
        "recording.rename",
    ] {
        assert!(!row.act(action), "{action}");
    }
    assert!(row.act("recording.play"));
    until("it plays", || row.playing());
    until("the position shows", || {
        position.is_visible() && position.label().ends_with(" /")
    });
    assert!(row.editing(), "the name is still being typed");
    act(&row, "recording.pause", None);
    until("it pauses", || !row.playing());
    assert!(position.is_visible(), "a paused recording keeps its place");
    entry.set_text("Talk");
    entry.emit_activate();
    until("the rename ends", || !row.editing());
    assert!(file(&places, "Talk").exists());
    window.player().stop();
    drained();
    assert!(!position.is_visible());
    act(&row, "recording.rename", None);
    act(&row, "recording.delete", None);
    assert_eq!(names(&window), ["Interview", "Recording 1"]);
    window.destroy();
}

/// The toast of a deletion names it, and its Undo puts the recording back
/// where it was, its file untouched.
fn undone() {
    let (root, window, row) = opened("Lecture");
    act(&row, "recording.play", None);
    act(&row, "recording.delete", None);
    assert_eq!(names(&window), ["Interview", "Recording 1"]);
    assert!(window.player().recording().is_none(), "its playback stops");
    toasted(&window, "\u{201c}Lecture\u{201d} moved to trash");
    act(&window, "win.undo", Some(&0_u64.to_variant()));
    assert_eq!(names(&window), ["Interview", "Lecture", "Recording 1"]);
    assert!(file(&places(root.path()), "Lecture").exists());
    // An undo of a deletion that is not pending changes nothing.
    act(&window, "win.undo", Some(&7_u64.to_variant()));
    assert_eq!(names(&window).len(), 3);
    window.destroy();
}

/// A deletion: the recording gone from the list, and the toast at the
/// bottom of the window naming it, with Undo, as a person sees it.
fn deletion_drawn() {
    let root = scratch("deletion-drawn-");
    let places = places(root.path());
    three(&places);
    let window = window(&places);
    act(&row(&window, "Lecture"), "recording.delete", None);
    assert_eq!(names(&window), ["Interview", "Recording 1"]);
    toasted(&window, "\u{201c}Lecture\u{201d} moved to trash");
    // The picture and the tree, not the names: the toast's close button is
    // libadwaita's own, unnamed in its 1.7.
    picture::presented(&window).unwrap_or_else(|error| panic!("{}", said(&error)));
    drained();
    let drawn = picture::rendered(&window).unwrap_or_else(|error| panic!("{}", said(&error)));
    picture::compare(&drawn, &golden("deleted", "window.png"))
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    let tree = accessibility::tree(&window);
    accessibility::compare(&tree, &golden("deleted", "tree.txt"))
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    act(&window, "win.undo", Some(&0_u64.to_variant()));
    assert_eq!(names(&window), ["Interview", "Lecture", "Recording 1"]);
    window.destroy();
}

/// A deletion's toast dismissed moves the file to the person's trash, with
/// the information file that says where it was, and deletes its cache.
fn deleted() {
    let (root, window, row) = opened("Lecture");
    let places = places(root.path());
    let original = file(&places, "Lecture");
    let sound = std::fs::read(&original).unwrap_or_else(|error| panic!("{}", said(&error)));
    carried_out(&window, &row, &places);
    let trashed = in_the_trash(&original).unwrap_or_else(|| {
        panic!(
            "no information file in the trash names {}",
            original.display()
        )
    });
    assert_eq!(
        std::fs::read(&trashed).unwrap_or_else(|error| panic!("{}", said(&error))),
        sound,
        "the trash holds the recording itself"
    );
    window.destroy();
}

/// Where GIO keeps no trash -- it answers `NOT_SUPPORTED` there -- a
/// deletion's toast dismissed deletes the file for good, and its cache.
fn deleted_for_good() {
    let root = without_a_trash("untrashable-");
    // GIO itself says it keeps no trash here.
    let probe = root.path().join("probe");
    std::fs::write(&probe, b"").unwrap_or_else(|error| panic!("{}", said(&error)));
    let answer = gio::File::for_path(&probe).trash(gio::Cancellable::NONE);
    assert!(
        answer
            .as_ref()
            .is_err_and(|error| error.matches(gio::IOErrorEnum::NotSupported)),
        "GIO keeps a trash for {}: {answer:?}",
        root.path().display()
    );
    std::fs::remove_file(&probe).unwrap_or_else(|error| panic!("{}", said(&error)));
    let (root, window, row) = opened_in(root, "Lecture");
    carried_out(&window, &row, &places(root.path()));
    window.destroy();
}

/// Deletes `row`'s recording, its cache written first, and dismisses the
/// toast, which carries the deletion out: until the file and its cache in
/// `places` are gone.
fn carried_out(window: &Window, row: &Row, places: &Places) {
    let name = row.recording().file_name();
    until("the cache is written", || places.cache_of(&name).exists());
    act(row, "recording.delete", None);
    let toasts = window.toasts();
    toasted(window, "moved to trash");
    // The overlay dismisses its toasts as it goes.
    window.set_content(None::<&gtk::Widget>);
    drop(toasts);
    let path = places.recordings().join(&name);
    until("the file is deleted", || !path.exists());
    until("its cache is deleted", || !places.cache_of(&name).exists());
}

/// A directory of the test's own where GIO keeps no trash: in the
/// system's shared memory, a mount GIO counts as the system's own on every
/// Linux machine (CONTRIBUTING.md section 5d, rule 31) -- unless the
/// system's temporary directory, and with it the harness's home, lies
/// there too: then GIO takes the home trash, and the test's first
/// assertion says so.
fn without_a_trash(prefix: &str) -> tempfile::TempDir {
    tempfile::Builder::new()
        .prefix(prefix)
        .tempdir_in("/dev/shm")
        .unwrap_or_else(|error| panic!("{}", said(&error)))
}

/// The file the person's trash holds for what was at `original`: the one
/// whose information file names that path (the freedesktop.org Trash
/// Specification 1.0), escaped as a URI's path is.
fn in_the_trash(original: &Path) -> Option<PathBuf> {
    let trash = glib::user_data_dir().join("Trash");
    let named = format!(
        "Path={}",
        glib::Uri::escape_string(original.to_str()?, Some("/"), false)
    );
    std::fs::read_dir(trash.join("info"))
        .ok()?
        .flatten()
        .find_map(|entry| {
            let information = entry.path();
            let text = std::fs::read_to_string(&information).ok()?;
            let name = information.file_stem()?;
            text.lines()
                .any(|line| line == named)
                .then(|| trash.join("files").join(name))
        })
}

/// Deletions still pending when the window closes are carried out.
fn closed_with_deletions() {
    let root = scratch("closed-");
    let places = places(root.path());
    made(&places, "One", 5, DAY);
    made(&places, "Two", 5, DAY * 2);
    let window = window(&places);
    for name in ["One", "Two"] {
        act(&row(&window, name), "recording.delete", None);
    }
    window.close();
    until("the files are deleted", || {
        std::fs::read_dir(places.recordings()).map_or(0, Iterator::count) == 0
    });
}

/// Save As copies the recording over what the person chose, with the
/// extension of its format; a dismissed dialog copies nothing; a copy that
/// fails is said. Its button, its menu's entry, its dialog and its
/// shortcut say the catalogue's word (R23.6).
fn exported() {
    let (_root, window, row) = opened("Lecture");
    let button = super::descendants(row.upcast_ref())
        .into_iter()
        .filter_map(|widget| widget.downcast::<gtk::Button>().ok())
        .find(|button| button.action_name().as_deref() == Some("recording.export"))
        .unwrap_or_else(|| panic!("no Save As button"));
    assert_eq!(
        button.tooltip_text().as_deref(),
        Some(acts::SAVE_AS.name.identifier)
    );
    let shortcut = keys::TABLE
        .iter()
        .find(|shortcut| shortcut.action == Some("recording.export"))
        .unwrap_or_else(|| panic!("no Save As row"));
    assert_eq!(shortcut.title.message(), acts::SAVE_AS.name);
    assert_eq!(shortcut.keys, acts::SAVE_AS.keys);
    act(&row, "recording.export", None);
    // The file dialog, GTK's own without a portal: dismissed, it exports
    // nothing.
    let dialog = gtk::Window::list_toplevels()
        .into_iter()
        .filter_map(|toplevel| toplevel.downcast::<gtk::Window>().ok())
        .find(|toplevel| toplevel.transient_for().as_ref() == Some(window.upcast_ref()))
        .unwrap_or_else(|| panic!("no file dialog"));
    assert_eq!(dialog.title().as_deref(), Some("Save As"));
    dialog.close();
    drained();
    let destination = scratch("exported-");
    let chosen = destination.path().join("Lecture.ogg");
    std::fs::write(&chosen, b"replaced").unwrap_or_else(|error| panic!("{}", said(&error)));
    let context = glib::MainContext::default();
    context.block_on(row.export_to(Ok(gio::File::for_path(&chosen))));
    let copied = std::fs::read(&chosen).unwrap_or_else(|error| panic!("{}", said(&error)));
    assert_eq!(
        copied,
        std::fs::read(row.recording().path()).unwrap_or_else(|error| panic!("{}", said(&error)))
    );
    context.block_on(row.export_to(Err(glib::Error::new(
        gtk::DialogError::Dismissed,
        "dismissed",
    ))));
    context.block_on(row.export_to(Ok(gio::File::for_path(
        destination.path().join("missing/Lecture.ogg"),
    ))));
    toasted(&window, "could not be exported");
    window.destroy();
}
