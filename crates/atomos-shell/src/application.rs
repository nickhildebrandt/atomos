// SPDX-License-Identifier: GPL-3.0-or-later

//! The program: `atomos-shell <role>`, one component per process, each
//! started by a system unit of its own in the person's session slice
//! (`atomos-shell-<role>.service`), never by the compositor (decision
//! D-20261222-2030): it connects to the compositor's socket that
//! `WAYLAND_DISPLAY` names twice, for the private protocol
//! ([`connection`]) and for GTK, and the compositor grants both the role
//! of the unit the process runs in.
//!
//! The application is not unique (`NON_UNIQUE`): the three components run
//! side by side under one identifier, `de.ts13.atomos.DesktopShell`, and none
//! answers another's start. Each makes its one undecorated window, which
//! the compositor places by the component's role. Without the socket --
//! the window tests on the harness's headless display -- a component
//! still builds its window, and its state is fed by the test.

use std::cell::{Cell, RefCell};
use std::ops::ControlFlow;
use std::path::Path;
use std::rc::Rc;

use adw::prelude::*;
use atomos_arguments::Invocation;
use atomos_desktop_kit::program::LOCALE_DIRECTORY;
use atomos_desktop_kit::translation;
use atomos_journal::message::shell::SHELL_COMPOSITOR_CONNECTION_LOST;
use atomos_journal::notify::{Supervisor, Systemd};
use atomos_journal::{Journal, Priority};
use atomos_namespace::{ReverseDomainName, Standard};
use atomos_shell_interface::declaration;
use atomos_shell_model::calendar;
use atomos_shell_model::text;

use crate::calendar::Calendar;
use crate::close_dialog::CloseDialog;
use crate::command_line::COMMAND_LINE;
use crate::connection::{self, Shell};
use crate::handed::Handed;
use crate::launcher_entry;
use crate::messages::DOMAIN;
use crate::overview::Overview;
use crate::panel::Panel;
use crate::providers;
use crate::quick_settings;
use crate::role::Role;
use crate::state::{Installed, State};
use crate::switcher::Switcher;
use crate::wall_clock::{self, WallClock};

/// The shell's application identifier.
pub const IDENTIFIER: ReverseDomainName = atomos_namespace::name!("DesktopShell");

/// The shell's stylesheet: gnome-shell's look, ported (rules R10.1).
pub const STYLESHEET: &str = include_str!("../data/style.css");

/// The desktop's interface settings, which the clock's format is read from.
const INTERFACE: ReverseDomainName =
    ReverseDomainName::standard(Standard::Gnome, "org.gnome.desktop.interface");

/// The desktop's interface settings' key of whether the system area shows
/// the battery's charge beside its icon (`status/system.js`).
const BATTERY_PERCENTAGE: &str = "show-battery-percentage";

/// The desktop's calendar settings: whether weeks are numbered.
const CALENDAR: ReverseDomainName =
    ReverseDomainName::standard(Standard::Gnome, "org.gnome.desktop.calendar");

/// Set once the component failed ([`failed`]): the program then ends
/// failed, whatever ended it.
static FAILED: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// Runs the program with the process's arguments; its exit code.
#[must_use]
pub fn run() -> glib::ExitCode {
    // The command line is read before anything starts: a component started
    // with one that names no role ends at once and says so in GNU's words,
    // having opened no display, font or bus -- its unit starting it again
    // and again costs the journal those lines each time, and nothing more.
    match atomos_output::invoked(
        &COMMAND_LINE,
        &atomos_version::Identity::of(COMMAND_LINE.root.name),
    ) {
        ControlFlow::Continue(invocation) => invoked(&invocation),
        ControlFlow::Break(ended) => glib::ExitCode::from(ended),
    }
}

/// Runs the component `invocation` names; its exit code. An invocation
/// that names no one role -- which the tree's reading never gives -- ends
/// with the usage status before anything opens.
fn invoked(invocation: &Invocation) -> glib::ExitCode {
    let Some(role) = invocation
        .operand::<Role>(0)
        .ok()
        .and_then(|roles| roles.first().copied())
    else {
        return glib::ExitCode::from(COMMAND_LINE.usage);
    };
    // The person's settings the unit handed it, judged before they are
    // read.
    let handed = Handed::judged();
    translation::bind_or_warn(DOMAIN, Path::new(LOCALE_DIRECTORY));
    // The private protocol's connection, its own beside GTK's to the same
    // socket: the compositor grants both the role of the unit the process
    // runs in.
    match connection::connected() {
        Err(error) => {
            crate::journal::component_not_started(
                &mut atomos_journal::Process,
                Priority::Error,
                atomos_desktop_kit::journal::said(&error),
            );
            glib::ExitCode::FAILURE
        }
        // GApplication is given the program's name alone: the role is read.
        Ok(socket) => ended(component(role, socket, handed).run_with_args(&["atomos-shell"])),
    }
}

/// The application of the component `role`, connected to the compositor
/// on `socket`, on the person's settings as it was `handed` them: started
/// as the application is activated.
fn component(
    role: Role,
    socket: std::os::unix::net::UnixStream,
    handed: Handed,
) -> adw::Application {
    let application = application();
    let socket = RefCell::new(Some(socket));
    application.connect_activate(move |application| {
        // The windows hold the state: the program needs no handle.
        let _state = start(
            application,
            role,
            socket.take(),
            Path::new(declaration::INSTALLED),
            handed,
        );
    });
    application
}

/// What the process ends with once its application `ran`: a failure where
/// the component ended failed (`failed`) -- its connection ended, or
/// something it cannot run without refused --, which its unit starts it
/// again after; else what the application said.
#[must_use]
pub fn ended(ran: glib::ExitCode) -> glib::ExitCode {
    // Ordering: Relaxed -- the flag is set and read on the application's main thread alone,
    // and publishes no other data.
    if FAILED.load(std::sync::atomic::Ordering::Relaxed) {
        glib::ExitCode::FAILURE
    } else {
        ran
    }
}

/// The shell's application, styled at its startup; a component is
/// [`start`]ed in it.
#[must_use]
pub fn application() -> adw::Application {
    let application = adw::Application::builder()
        .application_id(IDENTIFIER.word())
        .flags(gio::ApplicationFlags::NON_UNIQUE)
        .build();
    application.connect_startup(|_| styled());
    application
}

/// The shell's own icons in the displays' icon themes, where their
/// resource was `registered`; where it was not, the journal is told, GTK
/// draws its own image of an icon it does not find, and the shell goes on.
pub fn own_icons(registered: Result<(), glib::Error>) {
    match registered {
        Ok(()) => crate::resources::icons(),
        Err(error) => atomos_journal::desktop::resources_not_registered(
            &mut atomos_journal::Process,
            Priority::Warning,
            format_args!(
                "the shell's own icons could not be loaded: {}",
                atomos_desktop_kit::journal::said(&error)
            ),
        ),
    }
}

/// The shell's stylesheet on every display open, above libadwaita's, and
/// the dark style, as gnome-shell's is; beneath it the kit's label
/// colours, which a live item is marked with as its app's row is (decision
/// 0267); and the shell's own icons in the displays' icon themes.
pub fn styled() {
    own_icons(crate::resources::register());
    adw::StyleManager::default().set_color_scheme(adw::ColorScheme::ForceDark);
    let provider = gtk::CssProvider::new();
    provider.load_from_string(&format!(
        "{}\n{STYLESHEET}",
        atomos_desktop_kit::colour::STYLESHEET
    ));
    for display in gtk::gdk::DisplayManager::get().list_displays() {
        gtk::style_context_add_provider_for_display(
            &display,
            &provider,
            gtk::STYLE_PROVIDER_PRIORITY_APPLICATION,
        );
    }
}

/// Starts the component `role` of `application`: its state, its
/// connection to the compositor where it has a socket, and its window; the
/// providers it reaches are those whose entries lie beneath `installed`
/// ([`declaration::INSTALLED`], or a test's directory); its settings the
/// person's as it was `handed` them ([`Handed`]).
#[must_use = "the component's state, which a test feeds; its windows hold it as well"]
pub fn start(
    application: &adw::Application,
    role: Role,
    socket: Option<std::os::unix::net::UnixStream>,
    installed: &Path,
    handed: Handed,
) -> State {
    let state = State::new();
    if let Some(socket) = socket {
        connect(application, &state, socket);
    }
    match role {
        Role::Panel => {
            let interface = handed.settings(INTERFACE).ok();
            let clock = WallClock::system(wall_clock::format_of(interface.as_ref()));
            // The providers and the menu's owners are reached once the
            // bar's first frame is committed (R12.4): what each reads --
            // every app's entry, the buses' answers -- came before that
            // frame at a session's start (block barbeside's trace).
            let drawn = glib::clone!(
                #[weak]
                state,
                #[to_owned]
                installed,
                move || {
                    reach_providers(&state, Role::Panel, &installed);
                    reach_quick_settings(&state);
                }
            );
            panel(
                application,
                &state,
                interface,
                clock,
                handed,
                (
                    &mut atomos_journal::Process,
                    Systemd::of_the_process(),
                    drawn,
                ),
            );
        }
        Role::Overview => {
            let overview = Overview::new(application, &state);
            // The apps are read after the first frame (R12.4) -- which
            // nobody sees, held ready (`Overview::hold_ready`), and which the
            // compositor asks for only once the session's first picture is
            // revealed: the frame after the read, answered while it is
            // hidden, draws the dock's apps unseen --, and again whenever
            // one is installed or removed.
            glib::idle_add_local_once(glib::clone!(
                #[weak]
                state,
                move || read_apps(&state)
            ));
            gio::AppInfoMonitor::get().connect_changed(glib::clone!(
                #[weak]
                state,
                move |_| read_apps(&state)
            ));
            listen_to_launchers(&state);
            reach_providers(&state, Role::Overview, installed);
            // Drawn whole now, unseen, and held ready for the first press
            // of Super (`Overview::hold_ready`).
            overview.hold_ready();
        }
        Role::Switcher => {
            let switcher = Switcher::new(application, &state);
            switcher.set_visible(false);
        }
        Role::CloseDialog => {
            let dialog = CloseDialog::new(application, &state);
            // The apps are read after the first frame (R12.4), for the name
            // the dialog says, and again whenever one is installed or
            // removed.
            glib::idle_add_local_once(glib::clone!(
                #[weak]
                state,
                move || read_apps(&state)
            ));
            gio::AppInfoMonitor::get().connect_changed(glib::clone!(
                #[weak]
                state,
                move |_| read_apps(&state)
            ));
            dialog.set_visible(false);
        }
    }
    state
}

/// The panel of `application` on `state`, with the system's `clock`
/// following the desktop's `interface` settings, its calendar's as it was
/// `handed` them, `systemd` told it is ready once its first frame is
/// committed and `drawn` run after (`ready_once_drawn`); a clock the
/// kernel refused ends the component, said to `journal`, and `systemd` is
/// told nothing.
pub fn panel(
    application: &adw::Application,
    state: &State,
    interface: Option<gio::Settings>,
    clock: Result<WallClock, atomos_system_clock::Error>,
    handed: Handed,
    (journal, systemd, drawn): (
        &mut dyn Journal,
        impl Supervisor + 'static,
        impl FnOnce() + 'static,
    ),
) {
    match clock {
        Ok(clock) => {
            if let Some(interface) = &interface {
                interface
                    .bind(
                        BATTERY_PERCENTAGE,
                        &state.quick_settings(),
                        "show-percentage",
                    )
                    .get_only()
                    .build();
            }
            follow_format(&clock, interface);
            let calendar = calendar_of(&clock, handed.settings(CALENDAR).ok().as_ref());
            let panel = Panel::new(application, state, &clock, &calendar);
            ready_once_drawn(&panel, systemd, drawn);
            panel.present();
        }
        Err(error) => {
            crate::journal::component_not_started(
                journal,
                Priority::Error,
                format_args!(
                    "the clock could not be started: {}",
                    atomos_desktop_kit::journal::said(&error)
                ),
            );
            failed(application);
        }
    }
}

/// Tells `systemd` that the panel is ready (`READY=1`) once its first
/// frame is committed: as the first paint of its window's frame clock
/// ended -- GTK commits the frame's surface in it --, the display flushed
/// first, so that the compositor holds the commit before systemd hears the
/// word. Its unit waits for it (`Type=notify`), and the parts that start
/// after the bar wait for its unit: the bar's first frame is drawn without
/// them beside it (block barbeside). Told once, whatever the window does
/// after; `drawn`, what waits for the first frame, runs once after the
/// word.
fn ready_once_drawn(
    panel: &Panel,
    systemd: impl Supervisor + 'static,
    drawn: impl FnOnce() + 'static,
) {
    let told = Rc::new(RefCell::new(Some((systemd, drawn))));
    panel.connect_realize(move |window| {
        let _watched = ready_after_first_paint(window.upcast_ref(), &told);
    });
}

/// Watches the frame clock of `window`, just realized, for the end of its
/// first paint, there to tell what `told` holds ([`told_once`]); `None`
/// where the window has no clock yet, unrealized.
fn ready_after_first_paint<S, D>(
    window: &gtk::Widget,
    told: &Rc<RefCell<Option<(S, D)>>>,
) -> Option<()>
where
    S: Supervisor + 'static,
    D: FnOnce() + 'static,
{
    let clock = window.frame_clock()?;
    let told = Rc::clone(told);
    let display = WidgetExt::display(window);
    let painted: Rc<Cell<Option<glib::SignalHandlerId>>> = Rc::default();
    let handler = Rc::clone(&painted);
    painted.set(Some(clock.connect_after_paint(move |clock| {
        let _told = told_once(clock, &display, &handler, &told);
    })));
    Some(())
}

/// A paint of the panel's window ended: the display flushed and the
/// paint's `handler` disconnected from `clock`, whatever `told` holds;
/// then, the first time, `READY=1` told to the supervisor `told` holds and
/// what waits for the first frame run; `None` where either was taken
/// already.
fn told_once<S: Supervisor, D: FnOnce()>(
    clock: &gtk::gdk::FrameClock,
    display: &gtk::gdk::Display,
    handler: &Cell<Option<glib::SignalHandlerId>>,
    told: &RefCell<Option<(S, D)>>,
) -> Option<()> {
    display.flush();
    clock.disconnect(handler.take()?);
    let (mut systemd, drawn) = told.borrow_mut().take()?;
    systemd.tell("READY=1");
    drawn();
    Some(())
}

/// The connection to the compositor on `socket`: each group applied to
/// `state`, each request of `state` sent; an ended connection ends the
/// component, said to the journal.
fn connect(application: &adw::Application, state: &State, socket: std::os::unix::net::UnixStream) {
    let told = Box::new(glib::clone!(
        #[weak]
        state,
        move |desktop: &_, changes| state.apply(desktop, changes)
    ));
    let lost = Box::new(glib::clone!(
        #[weak]
        application,
        move |error: &connection::Error| {
            atomos_journal::say(
                Priority::Error,
                &SHELL_COMPOSITOR_CONNECTION_LOST,
                format_args!(
                    "the compositor's connection ended: {}",
                    atomos_desktop_kit::journal::said(error)
                ),
            );
            failed(&application);
        }
    ));
    match Shell::connect(socket, told, lost) {
        Ok(shell) => {
            let shell = Rc::new(shell);
            state.set_sink(Box::new(move |request| shell.request(request)));
        }
        Err(error) => {
            crate::journal::component_not_started(
                &mut atomos_journal::Process,
                Priority::Error,
                format_args!(
                    "the compositor's connection could not be made: {}",
                    atomos_desktop_kit::journal::said(&error)
                ),
            );
            failed(application);
        }
    }
}

/// Ends the component failed: every end a component comes to by itself
/// is a failure -- its connection ended, as GDK ends the process where its
/// own connection ends first (`_exit(1)`), or something it cannot run
/// without refused --, which its unit starts it again after its waits
/// (`Restart=on-failure`). At a logout its unit is stopped before
/// any connection ends (the compositor's `STOPPING=1`).
fn failed(application: &adw::Application) {
    // Ordering: Relaxed -- the flag is set and read on the application's main thread alone,
    // and publishes no other data.
    FAILED.store(true, std::sync::atomic::Ordering::Relaxed);
    application.quit();
}

/// The clock follows the desktop's clock settings.
fn follow_format(clock: &WallClock, interface: Option<gio::Settings>) {
    if let Some(interface) = interface {
        interface.connect_changed(
            None,
            glib::clone!(
                #[weak]
                clock,
                move |settings, _| clock.set_format(wall_clock::format_of(Some(settings)))
            ),
        );
        // The settings live as long as the clock: their handler with them.
        clock.keep_settings(interface);
    }
}

/// The date menu's calendar, from the clock's day, the locale's first day
/// of the week and days off, and the week numbers of the desktop's calendar
/// `settings`, where they could be read.
#[must_use]
pub fn calendar_of(clock: &WallClock, settings: Option<&gio::Settings>) -> Calendar {
    let start = atomos_desktop_kit::calendar::first_weekday();
    let days_off = calendar::days_off(&translation::message(DOMAIN, &text::DAYS_OFF));
    let calendar = Calendar::new(clock.date(), start, days_off);
    if let Some(settings) = settings {
        settings
            .bind("show-weekdate", &calendar, "show-weeks")
            .get_only()
            .build();
    }
    calendar
}

/// The apps installed, read into `state`.
pub fn read_apps(state: &State) {
    let installed: Vec<Installed> = gio::AppInfo::all()
        .iter()
        .filter(|info| info.should_show())
        .filter_map(Installed::of)
        .collect();
    state.set_apps(installed);
}

/// The providers the image declares beneath `installed` (decision 0262),
/// reached on the session bus once it is: followed by the top bar, asked by
/// the overview's search; a bus that cannot be reached is said to the
/// journal.
fn reach_providers(state: &State, role: Role, installed: &Path) {
    let installed = installed.to_path_buf();
    glib::spawn_future_local(glib::clone!(
        #[weak]
        state,
        async move {
            providers_on(
                &state,
                role,
                &installed,
                gio::bus_get_future(gio::BusType::Session).await,
                &mut atomos_journal::Process,
            );
        }
    ));
}

/// The providers declared beneath `installed`, reached on `bus` by the
/// component `role`: the top bar follows them, the overview asks them; a
/// bus that could not be reached is said to `journal`, and nothing is
/// provided.
pub fn providers_on(
    state: &State,
    role: Role,
    installed: &Path,
    bus: Result<gio::DBusConnection, glib::Error>,
    journal: &mut dyn Journal,
) {
    match bus {
        Ok(bus) => {
            let declared = providers::declared(installed);
            match role {
                Role::Panel => state.provided().follow(&bus, declared),
                Role::Overview | Role::Switcher | Role::CloseDialog => {
                    state.provided().reach_on(&bus, declared);
                }
            }
        }
        Err(error) => crate::journal::bus_not_reached(
            journal,
            Priority::Warning,
            format_args!(
                "the session bus could not be reached for the providers: {}",
                atomos_desktop_kit::journal::said(&error)
            ),
        ),
    }
}

/// The quick settings' owners, reached on the buses once they are
/// ([`quick_settings_on`]).
fn reach_quick_settings(state: &State) {
    glib::spawn_future_local(glib::clone!(
        #[weak]
        state,
        async move {
            quick_settings_on(
                &state,
                gio::bus_get_future(gio::BusType::Session).await,
                &mut atomos_journal::Process,
            );
        }
    ));
}

/// The quick settings follow their owners on `session` -- the settings
/// daemon, the notification daemon, the session manager --; the top bar
/// asks for the shell's name on `session`, which the notification daemon
/// answers alone. The shell reaches no other bus. A session bus that could
/// not be reached is said to `journal`, and nothing of the menu's owners
/// is shown.
pub fn quick_settings_on(
    state: &State,
    session: Result<gio::DBusConnection, glib::Error>,
    journal: &mut dyn Journal,
) {
    match session {
        Ok(session) => {
            quick_settings::own_shell_name(&session);
            state.quick_settings().follow(&session);
        }
        Err(error) => crate::journal::bus_not_reached(
            journal,
            Priority::Warning,
            format_args!(
                "the session bus could not be reached for the quick settings: {}",
                atomos_desktop_kit::journal::said(&error)
            ),
        ),
    }
}

/// The dock listens to the launcher entries on the session bus, once it is
/// reached; a bus that cannot be reached is said to the journal.
fn listen_to_launchers(state: &State) {
    glib::spawn_future_local(glib::clone!(
        #[weak]
        state,
        async move {
            listen_on(
                &state,
                gio::bus_get_future(gio::BusType::Session).await,
                &mut atomos_journal::Process,
            );
        }
    ));
}

/// The dock listens to the launcher entries on `bus`, and to their senders
/// leaving it, and apps are started over it; a bus that could not be
/// reached is said to `journal`, and the dock shows no progress and starts
/// no app.
pub fn listen_on(
    state: &State,
    bus: Result<gio::DBusConnection, glib::Error>,
    journal: &mut dyn Journal,
) {
    match bus {
        Ok(bus) => {
            state.set_bus(&bus);
            state.set_listening(launcher_entry::listen(&bus, state));
        }
        Err(error) => crate::journal::bus_not_reached(
            journal,
            Priority::Warning,
            format_args!(
                "the session bus could not be reached for the dock's progress: {}",
                atomos_desktop_kit::journal::said(&error)
            ),
        ),
    }
}

#[cfg(test)]
mod tests {
    use atomos_arguments::Invocation;

    use super::{ended, invoked};
    use crate::command_line::COMMAND_LINE;

    /// Verifies: REQ-ARG-16. Technique: boundary -- an invocation of no
    /// role, which only a hand-made invocation is. Oracle: specification
    /// (the tree's usage status; nothing opened before it).
    #[test]
    fn an_invocation_of_no_role_ends_with_the_usage_status() {
        let invocation = Invocation {
            path: vec![COMMAND_LINE.root],
            given: Vec::new(),
            operands: Vec::new(),
            assigned: Vec::new(),
        };
        assert_eq!(invoked(&invocation), glib::ExitCode::from(2));
    }

    #[test]
    fn a_component_that_did_not_fail_ends_as_its_application_said() {
        // No component of this process failed (the window tests', which
        // end one failed, run in a process of their own): what the
        // application ran to -- GApplication's own refusal among it -- is
        // the process's end.
        assert_eq!(ended(glib::ExitCode::SUCCESS), glib::ExitCode::SUCCESS);
        assert_eq!(ended(glib::ExitCode::FAILURE), glib::ExitCode::FAILURE);
    }
}
