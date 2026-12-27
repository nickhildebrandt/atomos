// SPDX-License-Identifier: GPL-3.0-or-later

//! The application run as the program runs it -- its command line, its
//! window on the system's clock, the actions of a ringing alarm's
//! notification -- and the system's clock itself, which every other test
//! replaces with a fixed one.

use std::cell::{Cell, RefCell};
use std::path::Path;
use std::rc::Rc;
use std::time::Duration;

use adw::prelude::*;
use atomos_clocks::application::{self, PROGRAM};
use atomos_clocks::clock::{self, Clock};
use atomos_clocks::window::Window;
use atomos_clocks_model::TimeZone;
use atomos_clocks_model::locale::Words;
use atomos_desktop_testkit::harness::Test;
use atomos_desktop_testkit::journal::{self, Sought};
use atomos_desktop_testkit::wait::ran_for;
use atomos_desktop_testkit::window_state;
use atomos_journal::Priority;

use crate::{
    SECOND, TENTH, bus_drained, clock as fixed, fresh_settings, registered, said, serve, test,
    until_undrained,
};

/// A moment of the clocks' tests: a tenth of a second.
const MOMENT: Duration = TENTH;

/// The tests of the application before anything gave it its settings.
pub(crate) fn unlaunched_tests() -> Vec<Test> {
    vec![test(
        "before_the_command_line_nothing_opens",
        before_the_command_line,
    )]
}

/// The tests of the application and the system's clock.
pub(crate) fn application_tests() -> Vec<Test> {
    vec![
        test("the_application_runs_with_the_system_s_clock", runs),
        test(
            "the_main_window_opens_at_the_size_the_last_one_closed_at",
            reopened,
        ),
        test("a_clock_that_cannot_start_opens_no_window", no_clock),
        test("resources_that_do_not_register_are_said", unregistered),
        test(
            "refused_translations_leave_the_messages_english",
            translations,
        ),
        test("the_command_line_says_the_version", version),
        test("the_command_line_without_settings_fails", without_settings),
        test(
            "the_system_s_clock_ticks_each_second_when_asked",
            system_ticks,
        ),
        test("the_system_s_clock_meets_a_deadline", system_deadline),
        test("a_clock_the_kernel_refuses_a_timer_says_so", system_refused),
        test("the_system_s_clock_rereads_its_zone", system_zone),
        test(
            "a_fixed_clock_meets_its_deadlines_in_order",
            fixed_deadlines,
        ),
        test("a_new_zone_is_said_and_ticked", zone_changed),
    ]
}

/// The application, without the windows the tests before left open: the
/// tests share one, and these count its windows.
fn alone() -> adw::Application {
    let application = registered();
    for window in application.windows() {
        window.destroy();
    }
    bus_drained();
    application
}

/// The windows of the application.
fn windows(application: &adw::Application) -> Vec<Window> {
    application
        .windows()
        .into_iter()
        .filter_map(|window| window.downcast::<Window>().ok())
        .collect()
}

/// Before the command line is read, an activation opens no window, and
/// the actions of an alarm's notification find none to act in.
fn before_the_command_line() {
    let application = application::application();
    // An identifier of its own: the target's application, which a launch
    // would have given its settings, holds the program's on the bus.
    application.set_application_id(Some("de.ts13.atomos.Clocks.Unlaunched"));
    application
        .register(gio::Cancellable::NONE)
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    assert_eq!(application.windows().len(), 0);
    application.activate();
    application.activate_action("stop-alarm", Some(&"nothing".to_variant()));
    application.activate_action("snooze-alarm", Some(&"nothing".to_variant()));
    bus_drained();
    assert_eq!(application.windows().len(), 0);
    // Not finalised while it is registered, as a program's application is
    // not either.
    std::mem::forget(application);
}

/// What a run saw of its window.
#[derive(Debug, Default)]
struct Seen {
    /// The window's face, and whether its clock moved.
    face: Option<String>,
    /// The windows after a second activation.
    windows: usize,
}

/// The program's run: the window on the system's clock, the same window
/// for a second activation, and the alarm's actions in it; `app.quit`,
/// Ctrl+Q's, closes the window -- which hides it, and writes its size --
/// and ends the run.
fn runs() {
    fresh_settings();
    let application = alone();
    let seen = Rc::new(RefCell::new(Seen::default()));
    let held = seen.clone();
    let body = RefCell::new(Some(move |application: &adw::Application| {
        let window = windows(application)
            .into_iter()
            .next()
            .unwrap_or_else(|| panic!("no window"));
        held.borrow_mut().face = Some(window.panel().word().to_owned());
        application.activate();
        bus_drained();
        held.borrow_mut().windows = windows(application).len();
        application.activate_action("stop-alarm", Some(&"nothing".to_variant()));
        application.activate_action("snooze-alarm", Some(&"nothing".to_variant()));
        bus_drained();
        application.activate_action("quit", None);
    }));
    let handler = application.connect_window_added(move |application, _| {
        if let Some(body) = body.borrow_mut().take() {
            let application = application.clone();
            glib::idle_add_local_once(move || body(&application));
        }
    });
    let code = application.run_with_args(&["atomos-clocks"]);
    application.disconnect(handler);
    assert_eq!(code, glib::ExitCode::SUCCESS);
    let seen = seen.borrow();
    assert_eq!(seen.face.as_deref(), Some("world"));
    assert_eq!(seen.windows, 1, "a second activation shows the same window");
    assert!(
        application
            .windows()
            .iter()
            .all(|window| !window.is_visible()),
        "quitting closed the window"
    );
    let settings = gio::Settings::new(atomos_clocks::settings::SCHEMA.word());
    assert_eq!(
        settings.int(atomos_desktop_kit::window_state::WIDTH),
        870,
        "the closed window's size is written"
    );
    for window in application.windows() {
        window.destroy();
    }
    bus_drained();
}

/// A clock the kernel refuses opens no window, and says why.
fn no_clock() {
    let application = alone();
    let refused = atomos_system_clock::Error::Timer(std::io::Error::other("refused"));
    application::opened(&application, &fresh_settings(), Err(refused.into()));
    assert_eq!(windows(&application).len(), 0);
    application::opened(&application, &fresh_settings(), Ok(fixed()));
    let opened = windows(&application);
    assert_eq!(opened.len(), 1);
    assert!(opened[0].is_visible());
    opened[0].destroy();
    bus_drained();
}

/// Icons and sounds that do not register leave the window without them,
/// which the journal says.
fn unregistered() {
    application::started(Err(glib::Error::new(
        gio::ResourceError::Internal,
        "no bundle",
    )));
    let failure = journal::awaited(Sought::Failure(
        "the icons and sounds could not be registered",
    ));
    assert_eq!(failure.priority, Priority::Error);
    application::started(Ok(()));
}

/// A directory the C library cannot take leaves the messages as written.
fn translations() {
    PROGRAM.translate_from(Path::new("in\0valid"));
    assert_eq!(
        atomos_clocks::messages::translated(atomos_clocks::messages::CLOCKS),
        "Clocks"
    );
    PROGRAM.translate_from(Path::new(atomos_desktop_kit::program::LOCALE_DIRECTORY));
}

/// The main window opens at the size the last one closed at, which the
/// kit keeps in the settings (R23.13).
fn reopened() {
    let application = alone();
    let settings = fresh_settings();
    let clock = fixed();
    assert_eq!(
        window_state::reopened(&application, &settings, || {
            serve(&clock);
            Window::new(&application, &settings, &clock, None).upcast()
        }),
        Vec::<String>::new()
    );
    bus_drained();
}

/// The program, run with `arguments` and the environment's settings.
fn program(arguments: &[&str], schemas: Option<&Path>) -> std::process::Output {
    let run = atomos_testkit::run::Run::new(env!("CARGO_BIN_EXE_atomos-clocks"))
        .args(arguments)
        .env_remove("DISPLAY")
        .env_remove("WAYLAND_DISPLAY");
    match schemas {
        Some(schemas) => run.env("GSETTINGS_SCHEMA_DIR", schemas),
        None => run,
    }
    .output()
    .unwrap_or_else(|error| panic!("{}", said(&error)))
}

/// `--version` says the program and its version, and opens nothing.
fn version() {
    let output = program(&["--version"], None);
    assert_eq!(output.status.code(), Some(0), "{output:?}");
    let said = String::from_utf8_lossy(&output.stdout);
    assert!(said.starts_with("atomos-clocks "), "{said}");
    assert_eq!(said.lines().count(), 1, "{said}");
}

/// The program without its schema says so and fails, before any window.
fn without_settings() {
    let empty = crate::scratch("schemas-");
    let output = program(&[], Some(empty.path()));
    assert_eq!(output.status.code(), Some(1));
    assert_eq!(output.stdout, b"");
    assert!(
        String::from_utf8_lossy(&output.stderr).contains(atomos_clocks::settings::SCHEMA.word()),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
}

/// The system's clock, its words English.
fn system() -> Clock {
    Clock::system(Words::english()).unwrap_or_else(|error| panic!("{}", said(&error)))
}

/// The system's clock ticks at the next second while seconds are asked
/// for, and no faster.
fn system_ticks() {
    let clock = system();
    let ticks = Rc::new(Cell::new(0_u32));
    let counted = ticks.clone();
    clock.connect_tick(move |_| counted.set(counted.get() + 1));
    clock.set_seconds(true);
    clock.set_seconds(true);
    assert!(clock.seconds());
    until_undrained("two ticks of seconds", || ticks.get() >= 2);
    clock.set_seconds(false);
    assert!(!clock.seconds());
    let now = clock.timestamp();
    assert!(now.as_second() > crate::START, "the system's time is now");
    assert!(clock.boot().expect("the time since boot") > Duration::ZERO);
    // A system clock is not moved by a test.
    let (boot, far) = (
        clock.boot().expect("the time since boot"),
        Duration::from_secs(crate::START.unsigned_abs()),
    );
    clock.advance(far);
    assert!(
        clock
            .boot()
            .expect("the time since boot")
            .saturating_sub(boot)
            < far
    );
    drop(clock);
    bus_drained();
}

/// Without a descriptor to spare, the kernel refuses a timer: the system's
/// clock is not made, and a deadline of one made before is refused. Only a
/// fixed clock's time since boot can be withheld.
fn system_refused() {
    use atomos_syscall_process::limit::{Resource, getrlimit, setrlimit};
    let clock =
        clock::Clock::system(Words::english()).unwrap_or_else(|error| panic!("{}", said(&error)));
    clock.withhold_boot(true);
    assert!(clock.boot().is_some());
    let limit = getrlimit(Resource::Nofile).expect("the limit");
    let mut none = limit;
    none.current = Some(0);
    setrlimit(Resource::Nofile, none).unwrap_or_else(|error| panic!("{}", said(&error)));
    let made = clock::Clock::system(Words::english());
    let scheduled = clock.schedule(
        clock.boot().expect("the time since boot") + MOMENT,
        Box::new(|| ()),
    );
    setrlimit(Resource::Nofile, limit).unwrap_or_else(|error| panic!("{}", said(&error)));
    assert!(
        matches!(
            made,
            Err(clock::Unstarted::Timer(atomos_system_clock::Error::Timer(
                _
            )))
        ),
        "{:?}",
        made.map(|_| ())
    );
    assert!(
        matches!(scheduled, Err(atomos_system_clock::Error::Timer(_))),
        "{:?}",
        scheduled.map(|_| ())
    );
}

/// A deadline of the system's clock calls its closure once its time since
/// boot has come; a dropped one never does.
fn system_deadline() {
    let clock = system();
    let met = Rc::new(Cell::new(false));
    let noted = met.clone();
    let soon = clock.boot().expect("the time since boot") + MOMENT;
    let schedule = clock
        .schedule(soon, Box::new(move || noted.set(true)))
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    until_undrained("the deadline", || met.get());
    drop(schedule);
    let never = Rc::new(Cell::new(false));
    let noted = never.clone();
    let dropped = clock
        .schedule(
            clock.boot().expect("the time since boot") + MOMENT,
            Box::new(move || noted.set(true)),
        )
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    drop(dropped);
    // A window twice the deadline's: the dropped deadline is not met in it.
    ran_for(MOMENT * 2);
    assert!(!never.get());
}

/// Rereading the zone of the system's clock reads the machine's, which a
/// test does not change: the zone stays, and no change is said.
fn system_zone() {
    let clock = system();
    let changes = Rc::new(Cell::new(0_u32));
    let counted = changes.clone();
    clock.connect_zone_changed(move |_| counted.set(counted.get() + 1));
    clock.set_zone(TimeZone::fixed(atomos_clocks_model_offset()));
    assert_eq!(changes.get(), 1);
    clock.reread_zone();
    until_undrained("the machine's zone read back", || changes.get() == 2);
    assert_eq!(
        clock.zone(),
        TimeZone::try_system().unwrap_or(TimeZone::UTC),
        "the machine's zone again"
    );
}

/// An offset no machine of the tests is at: 13 hours and 45 minutes.
fn atomos_clocks_model_offset() -> jiff::tz::Offset {
    jiff::tz::Offset::from_seconds(13 * 3600 + 45 * 60).unwrap_or(jiff::tz::Offset::UTC)
}

/// A fixed clock moved on meets every deadline it passed, the earliest
/// first, then ticks; a dropped schedule is met by none.
fn fixed_deadlines() {
    let clock = fixed();
    let order = Rc::new(RefCell::new(Vec::new()));
    let at =
        |seconds: u64| clock.boot().expect("the time since boot") + Duration::from_secs(seconds);
    let noted = |name: &'static str| {
        let order = order.clone();
        Box::new(move || order.borrow_mut().push(name)) as Box<dyn Fn()>
    };
    let late = clock
        .schedule(at(3), noted("late"))
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    let early = clock
        .schedule(at(1), noted("early"))
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    let dropped = clock
        .schedule(at(2), noted("dropped"))
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    drop(dropped);
    let ticks = Rc::new(Cell::new(0_u32));
    let counted = ticks.clone();
    clock.connect_tick(move |_| counted.set(counted.get() + 1));
    clock.advance(SECOND * 5);
    assert_eq!(*order.borrow(), ["early", "late"]);
    assert_eq!(ticks.get(), 1);
    assert_eq!(clock.timestamp().as_second(), crate::START + 5);
    drop((early, late));
    // A schedule outliving its clock is dropped quietly.
    let other = fixed();
    let orphan = other
        .schedule(other.boot().expect("the time since boot"), noted("orphan"))
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    drop(other);
    drop(orphan);
}

/// A new zone is said and ticked; the same zone again is not; the clock
/// format switched ticks too.
fn zone_changed() {
    let clock = fixed();
    let said_zones = Rc::new(Cell::new(0_u32));
    let ticks = Rc::new(Cell::new(0_u32));
    let (zones, counted) = (said_zones.clone(), ticks.clone());
    clock.connect_zone_changed(move |_| zones.set(zones.get() + 1));
    clock.connect_tick(move |_| counted.set(counted.get() + 1));
    let tokyo = TimeZone::get("Asia/Tokyo").unwrap_or_else(|error| panic!("{}", said(&error)));
    clock.set_zone(tokyo.clone());
    clock.set_zone(tokyo);
    assert_eq!((said_zones.get(), ticks.get()), (1, 1));
    assert_eq!(clock.now().time_zone().iana_name(), Some("Asia/Tokyo"));
    clock.set_twelve_hour(true);
    clock.set_twelve_hour(true);
    assert_eq!(ticks.get(), 2);
    assert_eq!(
        clock.format(),
        atomos_clocks_model::clock_face::Format::Twelve
    );
    clock.set_seconds(true);
    assert!(
        clock.seconds(),
        "a fixed clock takes seconds, and ticks when moved"
    );
}
