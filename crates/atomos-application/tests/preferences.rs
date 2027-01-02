// SPDX-License-Identifier: Apache-2.0

//! A program's preferences bound to a window of the library's runtime, on
//! its loop, with the person's file and the image's settings file in a
//! directory of the test's own: a switch bound to a setting and written
//! through to the file; another writer's change shown in the one row that
//! reads it; a change refused, the value kept and told; a locked setting's
//! binding refusing the write with its holder, and its note with the
//! person's dormant value; a change that waits for the directory's lock
//! written off the first frame's path; and what cannot be read or
//! watched, told.

use std::io::Write as _;
use std::os::unix::fs::OpenOptionsExt as _;
use std::path::PathBuf;
use std::sync::Arc;

use atomos_application::preferences::{Bound, Failure, Note, Program, Unfollowed};
use atomos_gettext::Message;
use atomos_monotonic::{Deadline, Monotonic};
use atomos_preferences::{Change, FILE, Places};
use atomos_preferences_model::image_file::{self, Entry, Holder, Image, Layer};
use atomos_preferences_model::{
    Applies, Constant, DecidedBy, Definition, Dormant, Evidence, Kind, Person, Preference, Source,
    Travels, Unread, Unresolved, Value, Word,
};
use atomos_testkit::timeout::Timeout;
use atomos_view::time::MainLoop;
use atomos_view::{Binding, Lock, NodeElement, Phase, Property, Runtime, StateContext};

/// The program the tests bind.
const IDENTIFIER: &str = "de.ts13.atomos.Bound";

/// A person's setting of `kind`, beginning at `initial`, bounded by the
/// project's list `offer` where it names one.
const fn person(
    name: &'static str,
    kind: Kind,
    initial: Constant,
    offer: Option<&'static str>,
) -> Definition {
    Definition {
        name,
        kind,
        summary: Message::new("A setting of the test's"),
        decided_by: DecidedBy::Person(Person {
            initial,
            source: Evidence::gnome("50"),
            travels: Travels::Yes,
            private: false,
            executes: false,
            command_only: None,
            offer,
        }),
        applies: Applies::Live,
    }
}

/// The program's settings.
static DEFINITIONS: [Definition; 4] = [
    person("dark", Kind::Boolean, Constant::Boolean(false), None),
    person(
        "volume",
        Kind::Integer {
            minimum: 0,
            maximum: 10,
        },
        Constant::Integer(5),
        None,
    ),
    person(
        "clock",
        Kind::Choice {
            choices: &["12h", "24h"],
        },
        Constant::Choice("24h"),
        None,
    ),
    person(
        "layout",
        Kind::Text { length: 8 },
        Constant::Text("us"),
        Some("keyboards"),
    ),
];

/// The dark appearance.
const DARK: Preference<bool> = Preference::new(&DEFINITIONS[0]);
/// A volume from 0 to 10.
const VOLUME: Preference<i64> = Preference::new(&DEFINITIONS[1]);
/// The clock, 12 or 24 hours.
const CLOCK: Preference<Word> = Preference::new(&DEFINITIONS[2]);
/// The keyboard's layout, among those the project offers.
const LAYOUT: Preference<String> = Preference::new(&DEFINITIONS[3]);

/// A row of the window.
struct Row;

impl atomos_view::Kind for Row {
    const WORD: &'static str = "row";
}

/// A column of rows.
struct Column;

impl atomos_view::Kind for Column {
    const WORD: &'static str = "column";
}

/// What a row shows.
struct Shown;

impl Property for Shown {
    type Value = String;
    const WORD: &'static str = "shown";
    const PHASE: Phase = Phase::Layout;
}

/// The window: the preferences it binds, and its controls' bindings.
struct Window {
    preferences: Bound<Window>,
    dark: Result<Binding<bool>, Unresolved>,
    volume: Result<Binding<i64>, Unresolved>,
    clock: Result<Binding<Word>, Unresolved>,
    layout: Result<Binding<String>, Unresolved>,
}

/// A window that binds nothing.
struct Alone {
    preferences: Bound<Alone>,
}

/// A home and an image of the test's own.
struct World {
    directory: tempfile::TempDir,
    places: Places,
}

impl World {
    /// A home with nothing set, and an image without a settings file.
    fn new() -> Self {
        let directory =
            tempfile::tempdir().unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        let places = Places::at(
            directory.path().join("config"),
            directory.path().join("image"),
        );
        Self { directory, places }
    }

    /// The program's directory.
    fn program_directory(&self) -> PathBuf {
        self.directory.path().join("config").join(IDENTIFIER)
    }

    /// The image's settings file written of `entries`, the locks held by
    /// the Example Office.
    fn imaged(&self, entries: &[(&str, Entry)]) {
        let mut image = Image::new(holder(), &DEFINITIONS);
        for (name, entry) in entries {
            image
                .set(name, entry.clone())
                .unwrap_or_else(|fault| panic!("{name}: {}", atomos_error::said(&fault)));
        }
        let bytes = image_file::write(&image)
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        let directory = self.directory.path().join("image");
        std::fs::create_dir_all(&directory)
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        std::fs::write(directory.join(IDENTIFIER), bytes)
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    }

    /// The program opened.
    fn program(&self) -> Program {
        Program::open(
            IDENTIFIER,
            &DEFINITIONS,
            &self.places,
            Box::new(atomos_journal::Recording::default()),
        )
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
        .program
    }

    /// The program's directory locked, as another writer holds it while it
    /// writes: held until dropped.
    fn lock(&self) -> impl Sized {
        let directory = std::fs::File::open(self.program_directory())
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        atomos_syscall_process::locked::Locked::exclusive(directory)
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
    }

    /// Another writer of the same file: the same program in another
    /// process, or the person's command.
    fn other(&self) -> atomos_preferences::Preferences {
        atomos_preferences::Preferences::open(
            IDENTIFIER,
            &DEFINITIONS,
            &self.places,
            Box::new(atomos_journal::Recording::default()),
        )
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
        .preferences
    }

    /// A window of `program` on a loop of its own, shown, its preferences
    /// followed.
    fn window(program: &Program) -> (MainLoop<Window>, atomos_application::preferences::Followed) {
        let runtime = Runtime::new(|signals| {
            let preferences = Bound::new(program, signals);
            Window {
                dark: preferences.bind(signals, DARK),
                volume: preferences.bind(signals, VOLUME),
                clock: preferences.bind(signals, CLOCK),
                layout: preferences.bind(signals, LAYOUT),
                preferences,
            }
        });
        let mut main_loop = MainLoop::new(runtime, Arc::new(Monotonic))
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        let bound = main_loop.runtime().state().preferences.clone();
        let followed = bound
            .follow(&main_loop)
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        main_loop
            .mount(bound, root)
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        (main_loop, followed)
    }
}

/// The Example Office, who holds the project's locks.
fn holder() -> Holder {
    Holder::of(Some("Example Office"), &[]).unwrap_or_else(|| panic!("a holder"))
}

/// A binding bound.
fn bound<T>(binding: &Result<Binding<T>, Unresolved>) -> Binding<T> {
    *binding
        .as_ref()
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(error)))
}

/// The window's root: its preferences kept, a row for the dark setting and
/// one for the volume, each reading its binding alone.
fn root(
    view: &mut StateContext<'_, Window, Bound<Window>>,
) -> Result<NodeElement, atomos_view::Error> {
    Bound::keep(view);
    let dark = view.select(|window: &Window| window.dark);
    let volume = view.select(|window: &Window| window.volume);
    Ok(NodeElement::new(Column)
        .child(view.scope(dark.map_err(atomos_view_refusal)?, dark_row))
        .child(view.scope(volume.map_err(atomos_view_refusal)?, volume_row)))
}

/// A binding the window has not: no row of it.
fn atomos_view_refusal(_: Unresolved) -> atomos_view::Error {
    panic!("every setting of the test's is bound")
}

/// The dark setting's row.
fn dark_row(
    view: &mut StateContext<'_, Window, Binding<bool>>,
) -> Result<NodeElement, atomos_view::Error> {
    let binding = *view.props();
    let dark = *view.read(binding)?;
    Ok(NodeElement::new(Row).set(Shown, format!("dark {dark}")))
}

/// The volume's row.
fn volume_row(
    view: &mut StateContext<'_, Window, Binding<i64>>,
) -> Result<NodeElement, atomos_view::Error> {
    let binding = *view.props();
    let volume = *view.read(binding)?;
    Ok(NodeElement::new(Row).set(Shown, format!("volume {volume}")))
}

/// Turns of the loop until `done` holds of it, each waiting for the
/// answer's bound at most: the flushes they made, in order.
fn until(
    main_loop: &mut MainLoop<Window>,
    done: impl Fn(&MainLoop<Window>) -> bool,
) -> Vec<atomos_view::Flushed> {
    let bound = Deadline::after(&Monotonic, Timeout::Answer.duration());
    let mut flushed = Vec::new();
    while !done(main_loop) {
        assert!(!bound.passed(), "not within the answer's bound");
        let turned = main_loop
            .turn(Some(bound.left()))
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        flushed.extend(turned.flushed);
    }
    flushed
}

/// The value a binding of the window shows.
fn shown<T: Clone + 'static>(main_loop: &MainLoop<Window>, binding: Binding<T>) -> T {
    main_loop
        .runtime()
        .read(binding)
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
        .clone()
}

/// The volume a window shows.
fn volume_shown(main_loop: &MainLoop<Window>) -> i64 {
    let binding = bound(&main_loop.runtime().state().volume);
    shown(main_loop, binding)
}

/// What the window's preferences last told.
fn failure(main_loop: &MainLoop<Window>) -> Option<Failure> {
    let signal = main_loop.runtime().state().preferences.failure();
    main_loop
        .runtime()
        .read(signal)
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
        .clone()
}

/// `value` written through `binding` by a control's handler.
fn write<T: 'static>(
    main_loop: &mut MainLoop<Window>,
    binding: Binding<T>,
    value: T,
) -> Result<(), atomos_view::Error> {
    main_loop
        .handle(|window| window.set(binding, value))
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
}

/// One turn that waits for nothing.
fn look(main_loop: &mut MainLoop<Window>) -> Option<atomos_view::Flushed> {
    main_loop
        .turn(Some(std::time::Duration::ZERO))
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
        .flushed
}

/// A switch bound to a setting: its write is in force at once, written to
/// the person's file, where another reader finds it, and the flush runs
/// the switch's row alone.
///
/// Verifies: R4.3, REQ-PREFERENCES-14. Technique: scenario. Oracle: specification.
#[test]
fn a_switch_bound_to_a_setting_writes_it_to_the_person_s_file() {
    let world = World::new();
    let (mut main_loop, followed) = World::window(&world.program());
    assert!(format!("{followed:?}").starts_with("Followed { window: 0, windows: 1"));
    let dark = bound(&main_loop.runtime().state().dark);
    assert!(!shown(&main_loop, dark));
    assert_eq!(main_loop.runtime().lock(dark).ok(), Some(Lock::Writable));
    assert_eq!(write(&mut main_loop, dark, true), Ok(()));
    let flushed = look(&mut main_loop).unwrap_or_else(|| panic!("the write flushed"));
    assert_eq!(flushed.reruns.len(), 1, "{:?}", flushed.reruns);
    assert!(flushed.reruns[0].view.ends_with("dark_row"));
    assert!(shown(&main_loop, dark));
    assert_eq!(
        world.other().get(DARK.setting()),
        Ok((true, Source::Person))
    );
    assert_eq!(failure(&main_loop), None);
}

/// Another writer's change of one key reaches the window by the watch: the
/// key's signal is written, and only its row runs again; the other rows
/// keep what they show.
///
/// Verifies: R4.3, REQ-PREFERENCES-14. Technique: scenario on the window's loop. Oracle: specification.
#[test]
fn a_key_s_external_change_updates_its_one_row() {
    let world = World::new();
    let (mut main_loop, _followed) = World::window(&world.program());
    let (dark, volume) = {
        let window = main_loop.runtime().state();
        (bound(&window.dark), bound(&window.volume))
    };
    let mut other = world.other();
    assert_eq!(other.set(VOLUME, 8).ok(), Some(Change::Written));
    let flushed = until(&mut main_loop, |main_loop| shown(main_loop, volume) == 8);
    let reruns: Vec<&str> = flushed
        .iter()
        .flat_map(|flushed| flushed.reruns.iter().map(|rerun| rerun.view))
        .collect();
    assert_eq!(reruns.len(), 1, "{reruns:?}");
    assert!(reruns[0].ends_with("volume_row"));
    assert!(!shown(&main_loop, dark));
    assert_eq!(failure(&main_loop), None);
}

/// A control's write the watch's word finds still in its signal, its effect
/// yet to run, stays: another key's change written in the same turn takes
/// nothing of it, and both are in the file after.
///
/// Verifies: R4.3, REQ-PREFERENCES-14. Technique: scenario, a write and another writer's change in one turn. Oracle: specification.
#[test]
fn a_control_s_write_outlasts_another_key_s_change_in_the_same_turn() {
    let world = World::new();
    let (mut main_loop, _followed) = World::window(&world.program());
    let (dark, volume) = {
        let window = main_loop.runtime().state();
        (bound(&window.dark), bound(&window.volume))
    };
    assert_eq!(write(&mut main_loop, dark, true), Ok(()));
    let mut other = world.other();
    assert_eq!(other.set(VOLUME, 8).ok(), Some(Change::Written));
    until(&mut main_loop, |main_loop| shown(main_loop, volume) == 8);
    assert!(shown(&main_loop, dark));
    let other = world.other();
    assert_eq!(other.get(DARK.setting()), Ok((true, Source::Person)));
    assert_eq!(other.get(VOLUME.setting()), Ok((8, Source::Person)));
    assert_eq!(failure(&main_loop), None);
}

/// A value the setting does not take is refused: the value in force is
/// kept in the signal and told; where the image does not offer it, the
/// same.
///
/// Verifies: R4.3, REQ-PREFERENCES-9. Technique: decision table, value {within, outside the kind, outside the offer}. Oracle: specification.
#[test]
fn a_refused_write_is_told_and_the_value_kept() {
    let world = World::new();
    world.imaged(&[(
        "layout",
        Entry {
            layer: Some(Layer::Preset(Value::Text("us".into()))),
            offer: Some(vec![Value::Text("us".into()), Value::Text("de".into())]),
        },
    )]);
    let (mut main_loop, _followed) = World::window(&world.program());
    let (volume, layout) = {
        let window = main_loop.runtime().state();
        (bound(&window.volume), bound(&window.layout))
    };
    assert_eq!(write(&mut main_loop, volume, 11), Ok(()));
    look(&mut main_loop);
    assert_eq!(shown(&main_loop, volume), 5);
    assert_eq!(
        failure(&main_loop),
        Some(Failure::Refused { setting: "volume" })
    );
    assert_eq!(write(&mut main_loop, layout, "fr".to_owned()), Ok(()));
    look(&mut main_loop);
    assert_eq!(shown(&main_loop, layout), "us");
    assert_eq!(
        failure(&main_loop),
        Some(Failure::NotOffered { setting: "layout" })
    );
    assert_eq!(write(&mut main_loop, layout, "de".to_owned()), Ok(()));
    look(&mut main_loop);
    assert_eq!(
        world.other().get(LAYOUT.setting()).map(|(value, _)| value),
        Ok("de".to_owned())
    );
}

/// A locked setting's binding refuses the write with its holder, its value
/// the lock's; its note says the holder, the key and the person's own
/// value kept dormant, none where she set none; and with the lock gone,
/// her value is in force again (Anna's 12-hour clock).
///
/// Verifies: R8.5, R4.3, REQ-PREFERENCES-9. Technique: decision table, lock {none, set} x her value {none, set}. Oracle: decision 0410 point 3.
#[test]
fn a_locked_setting_refuses_the_write_and_its_note_says_her_kept_value() {
    let twelve = Word("12h".into());
    for (locked, hers) in [(true, true), (true, false), (false, true), (false, false)] {
        let world = World::new();
        if hers {
            assert_eq!(
                world.other().set(CLOCK, twelve.clone()).ok(),
                Some(Change::Written)
            );
        }
        if locked {
            world.imaged(&[(
                "clock",
                Entry {
                    layer: Some(Layer::Locked(Value::Choice("24h".into()))),
                    offer: None,
                },
            )]);
        }
        let program = world.program();
        let (mut main_loop, _followed) = World::window(&program);
        let clock = bound(&main_loop.runtime().state().clock);
        let expected = if hers && !locked { "12h" } else { "24h" };
        assert_eq!(
            shown(&main_loop, clock),
            Word(expected.into()),
            "{locked} {hers}"
        );
        let note = program.note(&DEFINITIONS[2]);
        if locked {
            let reason = "Set by Example Office";
            assert_eq!(
                main_loop.runtime().lock(clock).ok(),
                Some(Lock::Locked {
                    reason: reason.into()
                })
            );
            assert_eq!(
                write(&mut main_loop, clock, twelve.clone()),
                Err(atomos_view::Error::Locked {
                    reason: reason.into()
                })
            );
            assert_eq!(
                note,
                Some(Note {
                    holder: Some(holder()),
                    setting: "clock",
                    dormant: hers.then(|| Dormant {
                        value: Value::Choice("12h".into()),
                        why: Unread::UnderLock,
                    }),
                })
            );
        } else {
            assert_eq!(main_loop.runtime().lock(clock).ok(), Some(Lock::Writable));
            assert_eq!(note, None);
        }
    }
}

/// A value of hers the project no longer offers is dormant, out of force:
/// the setting's note says it and why, with no holder, the setting not
/// locked.
///
/// Verifies: R8.5, REQ-PREFERENCES-9. Technique: scenario. Oracle: decision 0410 point 3.
#[test]
fn a_value_outside_the_offer_is_said_in_the_note() {
    let world = World::new();
    let offer = |values: &[&str]| Entry {
        layer: None,
        offer: Some(
            values
                .iter()
                .map(|value| Value::Text((*value).into()))
                .collect(),
        ),
    };
    world.imaged(&[("layout", offer(&["us", "fr"]))]);
    assert_eq!(
        world.other().set(LAYOUT, "fr".to_owned()).ok(),
        Some(Change::Written)
    );
    world.imaged(&[("layout", offer(&["us", "de"]))]);
    let program = world.program();
    let (main_loop, _followed) = World::window(&program);
    let layout = bound(&main_loop.runtime().state().layout);
    assert_eq!(main_loop.runtime().lock(layout).ok(), Some(Lock::Writable));
    assert_eq!(
        program.note(&DEFINITIONS[3]),
        Some(Note {
            holder: None,
            setting: "layout",
            dormant: Some(Dormant {
                value: Value::Text("fr".into()),
                why: Unread::OutsideOffer,
            }),
        })
    );
}

/// The person's value taken away: the preset or the initial value in force
/// again, shown by the window once it refreshes.
///
/// Verifies: REQ-PREFERENCES-14. Technique: scenario. Oracle: specification.
#[test]
fn a_reset_shows_the_initial_value_again() {
    let world = World::new();
    let program = world.program();
    let (mut main_loop, _followed) = World::window(&program);
    let volume = bound(&main_loop.runtime().state().volume);
    assert_eq!(write(&mut main_loop, volume, 9), Ok(()));
    look(&mut main_loop);
    assert_eq!(program.reset(VOLUME).ok(), Some(Change::Written));
    let refreshed = main_loop
        .handle(|window| window.preferences.clone().refresh(window))
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert_eq!(refreshed, Ok(()));
    assert_eq!(shown(&main_loop, volume), 5);
}

/// A control that writes the value already in force -- the person's value
/// taken away, the window not yet told -- writes nothing to the file: the
/// setting keeps no value of hers.
///
/// Verifies: REQ-PREFERENCES-14. Technique: state-transition. Oracle: specification.
#[test]
fn a_control_writing_the_value_in_force_writes_nothing() {
    let world = World::new();
    let program = world.program();
    let (mut main_loop, _followed) = World::window(&program);
    let volume = bound(&main_loop.runtime().state().volume);
    assert_eq!(write(&mut main_loop, volume, 9), Ok(()));
    look(&mut main_loop);
    assert_eq!(program.reset(VOLUME).ok(), Some(Change::Written));
    assert_eq!(write(&mut main_loop, volume, 5), Ok(()));
    look(&mut main_loop);
    assert_eq!(
        world.other().get(VOLUME.setting()),
        Ok((5, Source::InitialValue))
    );
    assert_eq!(failure(&main_loop), None);
}

/// A change another holds the directory's lock against waits, in force,
/// and is written by a work of the window's loop once the lock is free; a
/// second change while the work waits begins no other, and the one work
/// writes both.
///
/// Verifies: REQ-PREFERENCES-14, R12.3. Technique: scenario. Oracle: specification.
#[test]
fn a_change_waits_off_the_first_frame_s_path_for_the_lock() {
    let world = World::new();
    let (mut main_loop, _followed) = World::window(&world.program());
    let (dark, volume) = {
        let window = main_loop.runtime().state();
        (bound(&window.dark), bound(&window.volume))
    };
    let held = world.lock();
    assert_eq!(write(&mut main_loop, dark, true), Ok(()));
    look(&mut main_loop);
    assert!(shown(&main_loop, dark), "in force at once");
    // The wait begins in this turn's input; the volume's change finds it
    // running.
    assert_eq!(write(&mut main_loop, volume, 7), Ok(()));
    look(&mut main_loop);
    assert_eq!(shown(&main_loop, volume), 7);
    assert!(!world.program_directory().join(FILE).exists());
    drop(held);
    until(&mut main_loop, |_| {
        world.program_directory().join(FILE).exists()
    });
    let other = world.other();
    assert_eq!(other.get(DARK.setting()), Ok((true, Source::Person)));
    assert_eq!(other.get(VOLUME.setting()), Ok((7, Source::Person)));
    assert_eq!(failure(&main_loop), None);
    // The first wait ended: a change held back again begins a second.
    let held = world.lock();
    assert_eq!(write(&mut main_loop, dark, false), Ok(()));
    look(&mut main_loop);
    drop(held);
    until(&mut main_loop, |_| {
        world.other().get(DARK.setting()) == Ok((false, Source::Person))
    });
    assert_eq!(main_loop.tally().works_started, 2);
}

/// Two changes a handler makes while another holds the lock begin one wait,
/// not two: the one work writes both once the lock is free.
///
/// Verifies: REQ-PREFERENCES-14, R12.3. Technique: scenario, two settings written in one handler. Oracle: specification.
#[test]
fn two_changes_of_one_handler_wait_for_the_lock_once() {
    let world = World::new();
    let (mut main_loop, _followed) = World::window(&world.program());
    let (dark, volume) = {
        let window = main_loop.runtime().state();
        (bound(&window.dark), bound(&window.volume))
    };
    let held = world.lock();
    let written = main_loop
        .handle(|window| {
            window.set(dark, true)?;
            window.set(volume, 7)
        })
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert_eq!(written, Ok(()));
    look(&mut main_loop);
    look(&mut main_loop);
    assert_eq!(main_loop.tally().works_started, 1);
    drop(held);
    until(&mut main_loop, |_| {
        world.program_directory().join(FILE).exists()
    });
    let other = world.other();
    assert_eq!(other.get(DARK.setting()), Ok((true, Source::Person)));
    assert_eq!(other.get(VOLUME.setting()), Ok((7, Source::Person)));
    assert_eq!(main_loop.tally().works_started, 1);
}

/// Two windows of one program follow its one watch: a word of it reads the
/// file once and tells both -- a file set aside by both, another writer's
/// change shown by both --; the window that held the watch dropping its
/// `Followed`, the watch moves to the other's loop, which alone hears the
/// next change, and the first is told no more.
///
/// Verifies: R4.3, REQ-PREFERENCES-14. Technique: scenario, two windows of one program. Oracle: specification.
#[test]
fn two_windows_of_one_program_are_told_by_its_one_watch() {
    let world = World::new();
    let program = world.program();
    let (mut first, first_followed) = World::window(&program);
    let (mut second, second_followed) = World::window(&program);
    assert!(format!("{second_followed:?}").starts_with("Followed { window: 1, windows: 2"));
    assert!(format!("{program:?}").contains("following: 2, host: Some(0)"));
    std::fs::write(world.program_directory().join(FILE), b"no preferences")
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    for main_loop in [&mut first, &mut second] {
        until(main_loop, |main_loop| {
            matches!(failure(main_loop), Some(Failure::SetAside(_)))
        });
    }
    let mut other = world.other();
    assert_eq!(other.set(VOLUME, 8).ok(), Some(Change::Written));
    until(&mut first, |main_loop| volume_shown(main_loop) == 8);
    until(&mut second, |main_loop| volume_shown(main_loop) == 8);
    drop(first_followed);
    assert!(format!("{program:?}").contains("following: 1, host: Some(1)"));
    assert_eq!(other.set(VOLUME, 9).ok(), Some(Change::Written));
    until(&mut second, |main_loop| volume_shown(main_loop) == 9);
    look(&mut first);
    assert_eq!(volume_shown(&first), 8, "a window that stopped following");
    drop(second_followed);
    assert!(format!("{program:?}").contains("following: 0, host: None"));
}

/// The window whose loop holds the watch is closed -- its loop ends before
/// its `Followed` is dropped, a change another wrote not yet heard there
/// --: the watch moves to the other window's loop, which alone, turned by
/// itself, shows that change, read again as the watch moved, then hears
/// the next and a file set aside; the closed window follows no more.
///
/// Verifies: R4.3, REQ-PREFERENCES-14. Technique: state-transition, the host's loop ended. Oracle: specification.
#[test]
fn a_closed_window_s_watch_moves_to_the_other_window() {
    let world = World::new();
    let program = world.program();
    let (first, first_followed) = World::window(&program);
    let (mut second, _second_followed) = World::window(&program);
    let mut other = world.other();
    assert_eq!(other.set(VOLUME, 9).ok(), Some(Change::Written));
    drop(first);
    assert!(format!("{program:?}").contains("following: 2, host: Some(1)"));
    until(&mut second, |main_loop| volume_shown(main_loop) == 9);
    assert_eq!(other.set(VOLUME, 8).ok(), Some(Change::Written));
    until(&mut second, |main_loop| volume_shown(main_loop) == 8);
    assert!(format!("{program:?}").contains("following: 1, host: Some(1)"));
    std::fs::write(world.program_directory().join(FILE), b"no preferences")
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    until(&mut second, |main_loop| {
        matches!(failure(main_loop), Some(Failure::SetAside(_)))
    });
    drop(first_followed);
    assert!(format!("{program:?}").contains("following: 1, host: Some(1)"));
}

/// The watch cannot move: the program's directory is no directory when its
/// host stops following. The other window is told its file is watched no
/// more -- until, the directory back, a window follows again: then the
/// word is over, and the change another wrote while none watched is
/// shown.
///
/// Verifies: REQ-PREFERENCES-14. Technique: fault-injection. Oracle: specification.
#[test]
fn a_watch_no_window_can_take_is_told() {
    let world = World::new();
    let program = world.program();
    let (_first, first_followed) = World::window(&program);
    let (mut second, _second_followed) = World::window(&program);
    std::fs::remove_dir(world.program_directory())
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    std::fs::write(world.program_directory(), b"a file")
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    drop(first_followed);
    until(&mut second, |main_loop| {
        failure(main_loop) == Some(Failure::Unwatched)
    });
    assert!(format!("{program:?}").contains("following: 1, host: None"));
    std::fs::remove_file(world.program_directory())
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    std::fs::create_dir(world.program_directory())
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert_eq!(world.other().set(VOLUME, 7).ok(), Some(Change::Written));
    let (mut third, _third_followed) = World::window(&program);
    assert!(format!("{program:?}").contains("following: 2, host: Some(1)"));
    until(&mut second, |main_loop| {
        failure(main_loop).is_none() && volume_shown(main_loop) == 7
    });
    until(&mut third, |main_loop| volume_shown(main_loop) == 7);
}

/// A window whose loop is gone takes no watch: the watch's host stopping,
/// the one window left cannot hold it and follows no more; a window that
/// follows next makes its own loop the watch's, shows the change another
/// wrote while none watched, read again as it took the watch, and hears
/// the next.
///
/// Verifies: REQ-PREFERENCES-14. Technique: state-transition, the windows' loops ended in turn. Oracle: specification.
#[test]
fn a_window_whose_loop_is_gone_takes_no_watch() {
    let world = World::new();
    let program = world.program();
    let (_first, first_followed) = World::window(&program);
    let (second, _second_followed) = World::window(&program);
    drop(second);
    drop(first_followed);
    assert!(format!("{program:?}").contains("following: 0, host: None"));
    assert_eq!(world.other().set(VOLUME, 7).ok(), Some(Change::Written));
    let (mut third, third_followed) = World::window(&program);
    until(&mut third, |main_loop| volume_shown(main_loop) == 7);
    assert!(format!("{third_followed:?}").starts_with("Followed { window: 2, windows: 1"));
    assert!(format!("{program:?}").contains("following: 1, host: Some(2)"));
    let mut other = world.other();
    assert_eq!(other.set(VOLUME, 8).ok(), Some(Change::Written));
    until(&mut third, |main_loop| volume_shown(main_loop) == 8);
}

/// A window whose loop does not follow the file waits for no lock: its
/// change stays in force, and is written with the next once the lock is
/// free.
///
/// Verifies: REQ-PREFERENCES-14. Technique: scenario. Oracle: specification.
#[test]
fn an_unfollowed_window_writes_a_waiting_change_with_the_next() {
    let world = World::new();
    let program = world.program();
    let runtime = Runtime::new(|signals| {
        let preferences = Bound::new(&program, signals);
        Window {
            dark: preferences.bind(signals, DARK),
            volume: preferences.bind(signals, VOLUME),
            clock: preferences.bind(signals, CLOCK),
            layout: preferences.bind(signals, LAYOUT),
            preferences,
        }
    });
    let mut main_loop = MainLoop::new(runtime, Arc::new(Monotonic))
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let preferences = main_loop.runtime().state().preferences.clone();
    main_loop
        .mount(preferences, root)
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let (dark, volume) = {
        let window = main_loop.runtime().state();
        (bound(&window.dark), bound(&window.volume))
    };
    std::fs::create_dir_all(world.program_directory())
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let held = world.lock();
    assert_eq!(write(&mut main_loop, dark, true), Ok(()));
    look(&mut main_loop);
    assert!(shown(&main_loop, dark));
    assert!(!world.program_directory().join(FILE).exists());
    drop(held);
    assert_eq!(write(&mut main_loop, volume, 7), Ok(()));
    look(&mut main_loop);
    let other = world.other();
    assert_eq!(other.get(DARK.setting()), Ok((true, Source::Person)));
    assert_eq!(other.get(VOLUME.setting()), Ok((7, Source::Person)));
}

/// A lock that cannot even be waited for: the program's directory is no
/// directory any more when the wait begins. The change stays in force and
/// the failure is told.
///
/// Verifies: REQ-PREFERENCES-14. Technique: fault-injection. Oracle: specification.
#[test]
fn a_lock_that_cannot_be_waited_for_is_told() {
    let world = World::new();
    let (mut main_loop, followed) = World::window(&world.program());
    let dark = bound(&main_loop.runtime().state().dark);
    let held = world.lock();
    assert_eq!(write(&mut main_loop, dark, true), Ok(()));
    // The flush runs the effect, which finds the lock held; the wait
    // begins at the next turn's input, by when the directory is a file.
    look(&mut main_loop);
    drop(followed);
    std::fs::remove_dir(world.program_directory())
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    std::fs::write(world.program_directory(), b"a file")
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    until(&mut main_loop, |main_loop| failure(main_loop).is_some());
    assert_eq!(failure(&main_loop), Some(Failure::Unwritten));
    assert!(shown(&main_loop, dark));
    drop(held);
}

/// A change the file cannot take at once -- the program's directory is no
/// directory -- stays in force, shown, and the failure is told.
///
/// Verifies: REQ-PREFERENCES-14. Technique: fault-injection. Oracle: specification.
#[test]
fn a_change_the_file_cannot_take_stays_in_force_and_is_told() {
    let world = World::new();
    let (mut main_loop, followed) = World::window(&world.program());
    let dark = bound(&main_loop.runtime().state().dark);
    drop(followed);
    std::fs::remove_dir(world.program_directory())
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    std::fs::write(world.program_directory(), b"a file")
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert_eq!(write(&mut main_loop, dark, true), Ok(()));
    look(&mut main_loop);
    assert!(shown(&main_loop, dark));
    assert_eq!(failure(&main_loop), Some(Failure::Unwritten));
}

/// A file another made no file of preferences is set aside and told; one
/// that cannot be read again is told, and the window keeps what it shows.
///
/// Verifies: REQ-PREFERENCES-14. Technique: fault-injection. Oracle: specification.
#[test]
fn a_file_set_aside_or_unread_is_told() {
    let world = World::new();
    let (mut main_loop, _followed) = World::window(&world.program());
    let file = world.program_directory().join(FILE);
    std::fs::write(&file, b"no preferences")
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    until(&mut main_loop, |main_loop| {
        matches!(failure(main_loop), Some(Failure::SetAside(_)))
    });
    // A file no reader may open, made in the file's place.
    if let Err(error) = std::fs::remove_file(&file)
        && error.kind() != std::io::ErrorKind::NotFound
    {
        panic!("{}", atomos_error::said(&error));
    }
    let mut unread = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o000)
        .open(&file)
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    unread
        .write_all(b"unread")
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    drop(unread);
    until(&mut main_loop, |main_loop| {
        failure(main_loop) == Some(Failure::Unread)
    });
}

/// A program whose directory cannot be made is not followed, said.
///
/// Verifies: REQ-PREFERENCES-14. Technique: fault-injection. Oracle: specification.
#[test]
fn a_directory_that_cannot_be_made_is_not_followed() {
    let world = World::new();
    let program = world.program();
    std::fs::write(world.directory.path().join("config"), b"a file")
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let runtime = Runtime::new(|signals| Alone {
        preferences: Bound::new(&program, signals),
    });
    let main_loop = MainLoop::new(runtime, Arc::new(Monotonic))
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let refused = main_loop.runtime().state().preferences.follow(&main_loop);
    assert!(matches!(refused, Err(Unfollowed::Watch(_))));
    assert_eq!(
        refused.err().as_ref().map(ToString::to_string),
        Some("the person's preferences cannot be watched".to_owned())
    );
    assert!(format!("{program:?}").starts_with("Program { preferences: Preferences"));
    let preferences = main_loop.runtime().state().preferences.clone();
    assert_eq!(preferences, main_loop.runtime().state().preferences);
    let another = Runtime::new(|signals| Bound::<Alone>::new(&program, signals));
    assert_ne!(&preferences, another.state());
    let stale = Unfollowed::Loop(atomos_event_loop::Error::Stale);
    assert_eq!(
        stale.to_string(),
        "the window's loop did not take the watch of the preferences in"
    );
    assert!(
        format!("{:?}", main_loop.runtime().state().preferences).starts_with("Bound { settings: 0")
    );
}
