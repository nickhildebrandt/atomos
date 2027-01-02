// SPDX-License-Identifier: GPL-3.0-or-later

//! The keyboard's focus is gained by the person's act alone (the
//! rulebook's R22.88; roadmap M22.7): by an activation token made for it
//! and used before the person's next press, handed before, with or after
//! the window shows; as a dialog of the focused window's own client; by a
//! click or a key of the person's; as the next window after the focused
//! one went -- and never for showing. A window shown on no ground shows
//! beneath the focused one and wants the person's attention; going full
//! screen gains it nothing; behind the lock nothing is focused. A property
//! over random acts of several clients and of the person holds every
//! change of the focus to the one ground of its step. The shell's request
//! for an app by its name raises a window of that app alone -- of a client
//! whose process ran in the app's unit as it connected --, and the shell is
//! told each window's app so: a window that sets another app's ID gains
//! nothing by it.

mod common;

use atomos_compositor::desktop::Ground;
use atomos_wayland_protocols::desktop_shell::client::atomos_desktop_shell_v1;
use atomos_wayland_protocols::role::ShellRole;
use atomos_wayland_protocols::xdg_activation::client::xdg_activation_v1;
use atomos_wayland_server::Resource as _;
use proptest::prelude::*;

use common::lock::{lock_client, lock_screen, unlock};
use common::world::{Guest, Held, Window, World, keys, told_shell};

/// The keys and the button the tests press.
const KEY_A: u32 = 30;
const KEY_TAB: u32 = 15;
const KEY_LEFTALT: u32 = 56;
const BTN_LEFT: u32 = 0x110;

/// The windows' colour, ARGB.
const RED: u32 = 0xffff_0000;

/// The size of the property's windows, which none of them changes: a full
/// screen asked for is configured, and the property's clients draw no
/// buffer of it.
const SIZE: (i32, i32) = (60, 40);

/// A window of `world`'s client titled `title`, `width` x `height`, handed a
/// launcher's token before it shows where `launched`, then mapped and
/// drawn.
fn titled_window(
    world: &mut World,
    title: &str,
    (width, height): (i32, i32),
    launched: bool,
) -> Window {
    let window = world.window();
    window.toplevel.set_title(common::wire(title));
    if launched {
        world.launch(&window.surface);
    }
    world.show(&window.surface, width, height, RED);
    window
}

/// The window management's record of the window titled `title`: titles
/// tell the windows of several clients apart, whose protocol ids may be
/// alike.
fn window_titled<'a>(world: &'a World, title: &str) -> &'a atomos_compositor::desktop::Window {
    world
        .session
        .desktop()
        .windows()
        .iter()
        .find(|window| {
            window.location.is_some() && window.toplevel.title().is_some_and(|its| its == title)
        })
        .unwrap_or_else(|| panic!("no window titled {title}"))
}

/// The title of the window with the focus, where one has it.
fn focused(world: &World) -> Option<String> {
    let active = world.session.desktop().active()?;
    world
        .session
        .desktop()
        .windows()
        .iter()
        .find(|window| window.toplevel.wl_surface().id() == *active)
        .and_then(|window| window.toplevel.title().map(String::from))
}

/// The place in the stack of the window titled `title`, from the bottom.
fn stacked(world: &World, title: &str) -> usize {
    world
        .session
        .desktop()
        .windows()
        .iter()
        .position(|window| window.toplevel.title().is_some_and(|its| its == title))
        .unwrap_or_else(|| panic!("no window titled {title}"))
}

/// A second client of `world`, its seat and keyboard bound, nothing heard.
fn seated_guest(world: &mut World) -> Guest {
    let mut guest = world.guest();
    world.as_guest(&mut guest, |world| {
        let _seat = world.seat();
        world.told.take_heard();
    });
    guest
}

/// A token of the launcher's handed back for the window of `surface` by
/// `world`'s client, as an app hands back the token it was started with.
fn token_handed(
    world: &mut World,
    token: &str,
    surface: &wayland_client::protocol::wl_surface::WlSurface,
) {
    let activation: xdg_activation_v1::XdgActivationV1 = world.bind("xdg_activation_v1", 1);
    activation.activate(common::wire(token), surface);
    world.pump();
    world.pump();
}

/// Verifies: R22.88. Technique: scenario. Oracle: specification.
///
/// A token makes its window focused whenever it is handed: before the
/// window shows, which it is focused as; or after, which raises it. Each
/// focus is the token's.
#[test]
fn a_token_handed_before_or_after_its_window_shows_focuses_it() {
    let mut world = World::new(60_000);
    let _seat = world.seat();
    let before = titled_window(&mut world, "before", (200, 160), true);
    assert_eq!(focused(&world).as_deref(), Some("before"));
    assert_eq!(world.session.desktop().focus_ground(), Some(Ground::Token));
    assert!(!window_titled(&world, "before").attention);
    // Shown with none, it waits beneath; its token, handed after it showed,
    // raises and focuses it.
    let after = titled_window(&mut world, "after", (100, 80), false);
    assert_eq!(focused(&world).as_deref(), Some("before"));
    assert!(window_titled(&world, "after").attention);
    assert!(stacked(&world, "after") < stacked(&world, "before"));
    let token = world.launch_token().expect("the launcher's token");
    token_handed(&mut world, &token, &after.surface);
    assert_eq!(focused(&world).as_deref(), Some("after"));
    assert_eq!(world.session.desktop().focus_ground(), Some(Ground::Token));
    assert!(!window_titled(&world, "after").attention);
    assert!(stacked(&world, "after") > stacked(&world, "before"));
    drop(before);
}

/// Verifies: R22.88. Technique: state-transition. Oracle: specification
/// (R22.88: a token is used before the person's next press).
///
/// A token the person's next press came after focuses nothing, whether its
/// window shows after the press or showed before, and whether the press
/// reached a client or none: the window wants the person's attention, and
/// the keys go on where the person typed them.
#[test]
fn a_token_the_person_s_next_press_came_after_focuses_nothing() {
    let mut world = World::new(60_000);
    let _seat = world.seat();
    let typed_into = titled_window(&mut world, "typed into", (200, 160), true);
    // A token held back while the person types, then handed as the
    // window shows.
    let token = world.launch_token().expect("the launcher's token");
    world.tap(KEY_A);
    let late = world.window();
    late.toplevel.set_title(common::wire("late"));
    token_handed(&mut world, &token, &late.surface);
    world.show(&late.surface, 100, 80, RED);
    assert_eq!(focused(&world).as_deref(), Some("typed into"));
    assert!(window_titled(&world, "late").attention);
    // Handed for a window shown already, after the person's press: the
    // same.
    let token = world.launch_token().expect("the launcher's token");
    world.tap(KEY_A);
    world.told.take_heard();
    token_handed(&mut world, &token, &late.surface);
    assert_eq!(focused(&world).as_deref(), Some("typed into"));
    assert!(window_titled(&world, "late").attention);
    // A press no client hears -- a click on the bare background, far from
    // the two windows centred on the screen -- is the person's next press
    // all the same.
    let token = world.launch_token().expect("the launcher's token");
    world.point(5.0, 700.0);
    world.button(BTN_LEFT, true);
    world.button(BTN_LEFT, false);
    world.told.take_heard();
    token_handed(&mut world, &token, &late.surface);
    assert_eq!(focused(&world).as_deref(), Some("typed into"));
    assert!(window_titled(&world, "late").attention);
    // Handed late for the window that has the focus: it keeps it, and
    // wants nothing.
    let token = world.launch_token().expect("the launcher's token");
    world.point(5.0, 700.0);
    world.button(BTN_LEFT, true);
    world.button(BTN_LEFT, false);
    token_handed(&mut world, &token, &typed_into.surface);
    assert_eq!(focused(&world).as_deref(), Some("typed into"));
    assert!(!window_titled(&world, "typed into").attention);
    world.told.take_heard();
    world.tap(KEY_A);
    assert_eq!(keys(&mut world), ["key 30 pressed", "key 30 released"]);
    assert_eq!(world.session.desktop().focus_ground(), Some(Ground::Token));
}

/// Verifies: R22.88. Technique: partition (a dialog of the window with the
/// focus; of a window of its client without it). Oracle: specification.
///
/// A dialog of the focused window, of its own client, takes the focus as
/// it shows; a dialog of a window that has not the focus does not.
#[test]
fn a_dialog_of_the_focused_window_takes_the_focus_and_one_of_another_does_not() {
    let mut world = World::new(60_000);
    let _seat = world.seat();
    let unfocused = titled_window(&mut world, "parent unfocused", (200, 160), true);
    let parent = titled_window(&mut world, "parent", (200, 160), true);
    let dialog = world.window();
    dialog.toplevel.set_title(common::wire("dialog"));
    dialog.toplevel.set_parent(Some(&parent.toplevel));
    world.show(&dialog.surface, 80, 60, RED);
    assert_eq!(focused(&world).as_deref(), Some("dialog"));
    assert_eq!(world.session.desktop().focus_ground(), Some(Ground::Dialog));
    let stray = world.window();
    stray.toplevel.set_title(common::wire("stray"));
    stray.toplevel.set_parent(Some(&unfocused.toplevel));
    world.show(&stray.surface, 80, 60, RED);
    assert_eq!(focused(&world).as_deref(), Some("dialog"));
    assert!(window_titled(&world, "stray").attention);
}

/// Verifies: R22.88. Technique: scenario. Oracle: specification.
///
/// A window of another client, shown without the focus, gains no key by
/// going full screen: the keys stay with the window the person typed into.
#[test]
fn a_window_gains_no_key_by_going_full_screen() {
    let mut world = World::new(60_000);
    let _seat = world.seat();
    let _typed_into = titled_window(&mut world, "typed into", (200, 160), true);
    let mut guest = seated_guest(&mut world);
    world.as_guest(&mut guest, |world| {
        let window = titled_window(world, "full screen", (100, 80), false);
        window.toplevel.set_fullscreen(None);
        window.surface.commit();
        world.pump();
        world.until(
            |told| told.configure.is_some(),
            "the full screen's configure",
        );
    });
    world.pump();
    assert!(window_titled(&world, "full screen").fullscreen);
    assert_eq!(focused(&world).as_deref(), Some("typed into"));
    world.told.take_heard();
    world.tap(KEY_A);
    assert_eq!(keys(&mut world), ["key 30 pressed", "key 30 released"]);
    world.as_guest(&mut guest, |world| {
        assert_eq!(keys(world), Vec::<String>::new());
    });
}

/// Verifies: R22.88, R22.61. Technique: state-transition. Oracle:
/// specification.
///
/// Behind the lock nothing is focused, a token's window neither, nor one
/// a component of the shell asks for: it wants the person's attention, and the unlock gives the keyboard back to the
/// window the person had.
#[test]
fn behind_the_lock_no_window_is_focused_and_the_unlock_gives_back_the_person_s() {
    let mut world = World::new(60_000);
    let _seat = world.seat();
    let _typed_into = titled_window(&mut world, "typed into", (200, 160), true);
    let token = world.launch_token().expect("the launcher's token");
    let mut locker = lock_client(&mut world);
    let _surface = lock_screen(&mut world, &mut locker);
    let behind = world.window();
    behind.toplevel.set_title(common::wire("behind"));
    token_handed(&mut world, &token, &behind.surface);
    world.show(&behind.surface, 100, 80, RED);
    assert_eq!(focused(&world).as_deref(), Some("typed into"));
    assert!(window_titled(&world, "behind").attention);
    // A component of the shell's asking for it behind the lock: the same.
    let id = window_titled(&world, "behind").toplevel.wl_surface().id();
    world.session.desktop_mut().focus(&id, Ground::Shell);
    assert_eq!(focused(&world).as_deref(), Some("typed into"));
    assert!(window_titled(&world, "behind").attention);
    unlock(&mut world, &mut locker);
    assert_eq!(focused(&world).as_deref(), Some("typed into"));
    assert!(window_titled(&world, "behind").attention);
}

/// The app the person asks for by its name in the breakers of a window's
/// app: Files.
const FILES: &str = "de.ts13.atomos.Files";

/// A window titled `title`, `width` x `height`, of `guest`'s client, which
/// sets Files' app ID and shows it with no token, as a program in the
/// background opens one: beneath the focused window, wanting the person's
/// attention. Each such window the tests show is larger than those shown
/// before, so that none lies wholly beneath another and its frame is drawn.
fn claiming_files(world: &mut World, guest: &mut Guest, title: &str, (width, height): (i32, i32)) {
    world.as_guest(guest, |world| {
        let window = world.window();
        window.toplevel.set_app_id(common::wire(FILES));
        window.toplevel.set_title(common::wire(title));
        world.show(&window.surface, width, height, RED);
    });
}

/// A component of the shell -- the overview's, whose dock and search ask
/// for an app by its name -- bound to `atomos_desktop_shell_v1`, and what
/// it was told on binding.
fn the_dock(
    world: &mut World,
) -> (
    Guest,
    atomos_desktop_shell_v1::AtomosDesktopShellV1,
    Vec<String>,
) {
    let mut overview = world.shell(ShellRole::Overview);
    let shell = world.as_guest(&mut overview, |world| {
        world.bind::<atomos_desktop_shell_v1::AtomosDesktopShellV1>("atomos_desktop_shell_v1", 1)
    });
    let told = told_shell(world, &mut overview);
    (overview, shell, told)
}

/// The component of `dock` asks for Files by its name, as its dock and its
/// search ask for an app that runs, and is told what changed.
fn files_asked_for(
    world: &mut World,
    (dock, shell): (&mut Guest, &atomos_desktop_shell_v1::AtomosDesktopShellV1),
) -> Vec<String> {
    world.as_guest(dock, |_| {
        shell.activate_application(common::wire(FILES));
    });
    told_shell(world, dock)
}

/// The app the window titled `title` was last told to be of, in `told`,
/// the lines a component heard: what the dock and the search take as the
/// app running.
fn told_app(told: &[String], title: &str) -> String {
    let titled = format!(" {title:?} ");
    let line = told
        .iter()
        .rev()
        .find(|line| line.starts_with("window ") && line.contains(&titled))
        .unwrap_or_else(|| panic!("no window titled {title} told: {told:?}"));
    // `window <number> "<app>" "<title>" <workspace>`.
    let app = line
        .splitn(3, ' ')
        .nth(2)
        .and_then(|after_number| after_number.split_once(&titled))
        .map_or_else(|| panic!("no app in {line}"), |(app, _)| app);
    app.trim_matches('"').to_owned()
}

/// The programs in the background that set Files' app ID, a window each,
/// one of each kind of unit that is not Files': another app's, a terminal's
/// shell -- a program started from a terminal --, a unit in the apps' slice
/// that is no app's own, and none of the person's manager at all; their
/// windows' titles, and their clients and processes, held while the test
/// runs.
fn foreign_programs(world: &mut World) -> (Vec<&'static str>, Vec<Guest>, Vec<Held>) {
    let terminal = format!("app-atomos-console-shell-{}.service", "0f".repeat(16));
    let units = [
        ("of another app", Some("app-org.example.Background.service")),
        ("of a terminal", Some(terminal.as_str())),
        ("of no app", Some("background.service")),
        ("of nowhere", None),
    ];
    let (mut titles, mut guests, mut held) = (Vec::new(), Vec::new(), Vec::new());
    for (at, (title, unit)) in (1..).zip(units) {
        let mut guest = match unit {
            Some(unit) => {
                let (guest, process) = world.placed_guest(unit);
                held.push(process);
                guest
            }
            None => world.guest(),
        };
        claiming_files(world, &mut guest, title, (60 + 40 * at, 40 + 30 * at));
        titles.push(title);
        guests.push(guest);
    }
    (titles, guests, held)
}

/// Verifies: R22.88. Technique: partition (the unit of a window's program:
/// another app's, a terminal's shell, no app's, none of the person's
/// manager). Oracle: specification.
///
/// A window that sets Files' app ID, of a program in any unit but Files',
/// is not raised when the dock asks for Files: the window the person typed
/// into keeps the focus, and each such window still wants the person's
/// attention, where it was.
#[test]
fn a_window_that_sets_an_app_s_id_is_not_raised_from_the_dock() {
    let mut world = World::new(60_000);
    let _seat = world.seat();
    let _typed_into = titled_window(&mut world, "typed into", (40, 30), true);
    let (titles, _guests, _held) = foreign_programs(&mut world);
    let stack: Vec<usize> = titles.iter().map(|title| stacked(&world, title)).collect();
    let (mut dock, shell, _told) = the_dock(&mut world);
    let _told = files_asked_for(&mut world, (&mut dock, &shell));
    assert_eq!(focused(&world).as_deref(), Some("typed into"));
    for (title, place) in titles.iter().zip(stack) {
        assert!(window_titled(&world, title).attention, "{title}");
        assert_eq!(stacked(&world, title), place, "{title}");
    }
}

/// Verifies: R22.88. Technique: partition (as the dock's breaker). Oracle:
/// specification.
///
/// The shell is told a window's app as the unit its client's process ran
/// in as it connected names it: a window that sets Files' app ID is told as
/// its own unit's app, or as of no app, never as Files' -- so the dock and
/// the search, which take an app as running by the windows told, find
/// Files not running.
#[test]
fn a_window_that_sets_an_app_s_id_does_not_count_as_that_app_running() {
    let mut world = World::new(60_000);
    let _seat = world.seat();
    let _typed_into = titled_window(&mut world, "typed into", (40, 30), true);
    let (titles, _guests, _held) = foreign_programs(&mut world);
    let (_dock, _shell, told) = the_dock(&mut world);
    let apps: Vec<String> = titles.iter().map(|title| told_app(&told, title)).collect();
    assert_eq!(apps, ["org.example.Background", "", "", ""], "{told:?}");
    assert!(
        !told
            .iter()
            .any(|line| line.starts_with("window ") && line.contains(&format!("{FILES:?}"))),
        "{told:?}"
    );
}

/// Verifies: R22.88. Technique: scenario. Oracle: specification.
///
/// The search finds Files not running beside a window that sets its app
/// ID, so the shell starts it: Files' own window shows, focused by the
/// launcher's token, and is told as Files'. Asked for by its name after the
/// person used the other window last, Files' own window is raised, never
/// the other.
#[test]
fn a_window_that_sets_an_app_s_id_is_not_raised_from_the_search_and_the_app_starts() {
    let mut world = World::new(60_000);
    let _seat = world.seat();
    let _typed_into = titled_window(&mut world, "typed into", (40, 30), true);
    let mut background = world.guest();
    claiming_files(&mut world, &mut background, "background", (100, 70));
    let (mut dock, shell, told) = the_dock(&mut world);
    assert_eq!(told_app(&told, "background"), "");
    // Files is not running, so the shell starts it, in its own unit.
    let (mut files, _files_process) = world.app_guest(FILES);
    world.as_guest(&mut files, |world| {
        let window = world.window();
        window.toplevel.set_title(common::wire("Files"));
        world.launch(&window.surface);
        world.show(&window.surface, 140, 100, RED);
    });
    assert_eq!(focused(&world).as_deref(), Some("Files"));
    let told = told_shell(&mut world, &mut dock);
    assert_eq!(told_app(&told, "Files"), FILES, "{told:?}");
    // The person used the other window, then the one typed into.
    for title in ["background", "typed into"] {
        let id = window_titled(&world, title).toplevel.wl_surface().id();
        world.session.desktop_mut().focus(&id, Ground::Input);
        assert_eq!(focused(&world).as_deref(), Some(title));
    }
    let _told = files_asked_for(&mut world, (&mut dock, &shell));
    assert_eq!(focused(&world).as_deref(), Some("Files"));
}

/// Verifies: R22.88. Technique: scenario. Oracle: specification.
///
/// Files' own client shows a window and goes, its process ended, and a
/// client connects whose process the kernel names by a pidfd of that same
/// process -- ended before its unit was read, its number now read in Files'
/// unit, as a process that took the number there would be. Its window,
/// which sets Files' app ID, is of no app: told so, and not raised for
/// Files' name.
#[test]
fn a_client_gone_lends_its_app_to_none_that_takes_its_process_s_number() {
    let mut world = World::new(60_000);
    let _seat = world.seat();
    let _typed_into = titled_window(&mut world, "typed into", (40, 30), true);
    let (process, [first, taken]) = world.placed_connections(&atomos_app_id::app_unit(FILES));
    let mut files = world.guest_by(first);
    world.as_guest(&mut files, |world| {
        let window = world.window();
        window.toplevel.set_title(common::wire("Files"));
        world.show(&window.surface, 100, 70, RED);
    });
    let (mut dock, shell, told) = the_dock(&mut world);
    assert_eq!(told_app(&told, "Files"), FILES, "{told:?}");
    let _told = files_asked_for(&mut world, (&mut dock, &shell));
    assert_eq!(focused(&world).as_deref(), Some("Files"));
    // Files goes, its process ended: its number is free for any process.
    drop(files);
    process.end();
    world.until_session(
        |session| {
            session
                .desktop()
                .windows()
                .iter()
                .all(|window| window.toplevel.title().is_none_or(|title| title != "Files"))
        },
        "Files' window gone",
    );
    assert_eq!(focused(&world).as_deref(), Some("typed into"));
    let mut stranger = world.guest_by(taken);
    claiming_files(&mut world, &mut stranger, "stranger", (140, 100));
    let told = told_shell(&mut world, &mut dock);
    assert_eq!(told_app(&told, "stranger"), "", "{told:?}");
    let _told = files_asked_for(&mut world, (&mut dock, &shell));
    assert_eq!(focused(&world).as_deref(), Some("typed into"));
    assert!(window_titled(&world, "stranger").attention);
}

/// The key that ends a switch with no choice: `KEY_ESC`.
const KEY_ESC: u32 = 1;

/// The Console's and Settings' app IDs, which the programs of the breakers
/// claim.
const CONSOLE: &str = "de.ts13.atomos.Console";
const SETTINGS: &str = "de.ts13.atomos.Settings";

/// The unit of the shell numbered `shell` a terminal started, as the
/// Console's host names one: what a program started from it runs in.
fn terminal(shell: u32) -> String {
    format!("{}{shell:032x}.service", atomos_peer::unit::TERMINAL_PREFIX)
}

/// A window titled `title`, `width` x `height`, of `guest`'s client, which
/// sets the app ID `claimed` unless it is empty and shows it with no token:
/// beneath the focused window, wanting the person's attention.
fn titled_by(
    world: &mut World,
    guest: &mut Guest,
    (title, claimed): (&str, &str),
    (width, height): (i32, i32),
) -> Window {
    world.as_guest(guest, |world| {
        let window = world.window();
        if !claimed.is_empty() {
            window.toplevel.set_app_id(common::wire(claimed));
        }
        window.toplevel.set_title(common::wire(title));
        world.show(&window.surface, width, height, RED);
        window
    })
}

/// The number and the program of the window titled `title` as it was last
/// told, in `told`: `window <number> "<app>" "<title>" <workspace>
/// [attention] [program <program>]`, no program told being 0.
fn told_window(told: &[String], title: &str) -> (u32, u32) {
    let titled = format!(" {title:?} ");
    let line = told
        .iter()
        .rev()
        .find(|line| line.starts_with("window ") && line.contains(&titled))
        .unwrap_or_else(|| panic!("no window titled {title} told: {told:?}"));
    let number = line
        .split(' ')
        .nth(1)
        .and_then(|number| number.parse().ok())
        .unwrap_or_else(|| panic!("no number in {line}"));
    let program = line.rsplit_once(" program ").map_or(0, |(_, program)| {
        program
            .parse()
            .unwrap_or_else(|_| panic!("no program in {line}"))
    });
    (number, program)
}

/// The switcher's applications while the person switches, each its
/// windows' titles.
fn switched(world: &World) -> Vec<Vec<String>> {
    let view = world.session.desktop().switcher().expect("a switch");
    view.applications
        .iter()
        .map(|windows| {
            windows
                .iter()
                .map(|window| common::desktop::title_of(world, window).unwrap_or_default())
                .collect()
        })
        .collect()
}

/// The switcher's applications as Alt+Tab shows them, the switch then
/// ended by Escape: nothing raised.
fn switched_by_alt_tab(world: &mut World) -> Vec<Vec<String>> {
    world.key(KEY_LEFTALT, true);
    world.tap(KEY_TAB);
    let switched = switched(world);
    world.tap(KEY_ESC);
    world.key(KEY_LEFTALT, false);
    switched
}

/// The person turns to the window titled `title`.
fn turned_to(world: &mut World, title: &str) {
    let id = window_titled(world, title).toplevel.wl_surface().id();
    world.session.desktop_mut().focus(&id, Ground::Input);
    assert_eq!(focused(world).as_deref(), Some(title));
}

/// Verifies: R22.88. Technique: scenario. Oracle: specification.
///
/// A program started from a terminal -- its process in the terminal's
/// shell's unit, no app's -- is told the dock as a program of no app, is an
/// application of its own in Alt-Tab, and is raised by the dock by its
/// window's number and asked to close by it. (Force Quit, by the same
/// number: `a_program_of_a_terminal_ends_alone_and_its_shell_stays`.)
#[test]
fn a_program_from_the_terminal_is_in_the_dock_and_in_alt_tab_and_is_raised_and_closed() {
    let mut world = World::new(60_000);
    let _seat = world.seat();
    let _typed_into = titled_window(&mut world, "typed into", (40, 30), true);
    let (mut vim, _process) = world.placed_guest(&terminal(7));
    let _vim = titled_by(&mut world, &mut vim, ("vim", ""), (100, 70));
    let (mut dock, shell, told) = the_dock(&mut world);
    assert_eq!(told_app(&told, "vim"), "", "{told:?}");
    let (number, program) = told_window(&told, "vim");
    assert_ne!(program, 0, "{told:?}");
    // Alt+Tab: an application of its own, raised as the person lets go.
    world.key(KEY_LEFTALT, true);
    world.tap(KEY_TAB);
    assert_eq!(switched(&world), [["typed into"], ["vim"]]);
    world.key(KEY_LEFTALT, false);
    assert_eq!(focused(&world).as_deref(), Some("vim"));
    // The dock's row raises it by its window's number.
    turned_to(&mut world, "typed into");
    world.as_guest(&mut dock, |_| shell.activate_window(number));
    let _told = told_shell(&mut world, &mut dock);
    assert_eq!(focused(&world).as_deref(), Some("vim"));
    // And asks it to close by it.
    let asked = vim.told.closed;
    world.as_guest(&mut dock, |_| shell.close_window(number));
    let _told = told_shell(&mut world, &mut dock);
    world.as_guest(&mut vim, |world| {
        world.until(|told| told.closed > asked, "the window asked to close");
    });
}

/// Verifies: R22.88. Technique: scenario (programs started from a terminal
/// that claim the Console's ID and Settings', beside the apps' own
/// windows). Oracle: specification.
///
/// A window that claims the Console's ID or Settings' is told the dock as a
/// program of no app, beside the app's own, which is told as the app's; it
/// is an application of its own in Alt-Tab; and asked for by its app's
/// name, the app's own window is raised, never the claimant, though the
/// person used it last.
#[test]
fn a_program_that_claims_the_console_s_or_settings_id_stands_beside_it_and_is_never_raised_for_it()
{
    let mut world = World::new(60_000);
    let _seat = world.seat();
    let (mut console, _console) = world.app_guest(CONSOLE);
    let _own = titled_by(&mut world, &mut console, ("Console", CONSOLE), (60, 40));
    let (mut settings, _settings) = world.app_guest(SETTINGS);
    let _own = titled_by(&mut world, &mut settings, ("Settings", SETTINGS), (80, 60));
    let _typed_into = titled_window(&mut world, "typed into", (40, 30), true);
    let (mut claiming, _claiming) = world.placed_guest(&terminal(1));
    let _claims = titled_by(
        &mut world,
        &mut claiming,
        ("fake Console", CONSOLE),
        (100, 80),
    );
    let _claims = titled_by(
        &mut world,
        &mut claiming,
        ("fake Settings", SETTINGS),
        (120, 100),
    );
    let (mut dock, shell, told) = the_dock(&mut world);
    let apps: Vec<(String, u32)> = ["Console", "Settings", "fake Console", "fake Settings"]
        .iter()
        .map(|title| (told_app(&told, title), told_window(&told, title).1))
        .collect();
    let program = apps[2].1;
    assert_ne!(program, 0, "{told:?}");
    assert_eq!(
        apps,
        [
            (CONSOLE.to_owned(), 0),
            (SETTINGS.to_owned(), 0),
            (String::new(), program),
            (String::new(), program),
        ]
    );
    let mut switched = switched_by_alt_tab(&mut world);
    switched.sort();
    assert_eq!(
        switched,
        [
            vec!["Console"],
            vec!["Settings"],
            vec!["fake Console", "fake Settings"],
            vec!["typed into"],
        ]
    );
    for (app, claimant) in [(CONSOLE, "fake Console"), (SETTINGS, "fake Settings")] {
        turned_to(&mut world, claimant);
        turned_to(&mut world, "typed into");
        world.as_guest(&mut dock, |_| shell.activate_application(common::wire(app)));
        let _told = told_shell(&mut world, &mut dock);
        let raised = focused(&world).unwrap_or_default();
        assert_eq!(told_app(&told, &raised), app);
    }
}

/// Verifies: R22.88. Technique: partition (two windows of one connection,
/// one of a second connection of the same process, one of another process
/// in the same terminal's unit). Oracle: specification.
///
/// The windows of one process are one program, whichever of its
/// connections shows them: told the dock with one number, and one
/// application in Alt-Tab. Another process's, though it ran in the same
/// terminal, is another program.
#[test]
fn two_windows_of_one_process_stand_together_and_another_process_s_apart() {
    let mut world = World::new(60_000);
    let _seat = world.seat();
    let _typed_into = titled_window(&mut world, "typed into", (40, 30), true);
    let (_process, [first, second]) = world.placed_connections(&terminal(3));
    let mut one = world.guest_by(first);
    let mut again = world.guest_by(second);
    let (mut other, _other) = world.placed_guest(&terminal(3));
    let _shown = [
        titled_by(&mut world, &mut one, ("first", ""), (60, 40)),
        titled_by(&mut world, &mut other, ("another's", ""), (80, 60)),
        titled_by(&mut world, &mut one, ("second", ""), (100, 80)),
        titled_by(&mut world, &mut again, ("third", ""), (120, 100)),
    ];
    let (_dock, _shell, told) = the_dock(&mut world);
    let programs: Vec<u32> = ["first", "second", "third", "another's"]
        .iter()
        .map(|title| told_window(&told, title).1)
        .collect();
    assert_ne!(programs[0], 0, "{told:?}");
    assert_eq!(programs[..3], [programs[0]; 3], "{told:?}");
    assert!(programs[3] != 0 && programs[3] != programs[0], "{told:?}");
    let mut switched = switched_by_alt_tab(&mut world);
    for windows in &mut switched {
        windows.sort();
    }
    switched.sort();
    assert_eq!(
        switched,
        [
            vec!["another's"],
            vec!["first", "second", "third"],
            vec!["typed into"],
        ]
    );
}

/// Verifies: R22.88. Technique: scenario (mutter#1822: the process that
/// connected forks and ends, its fork holding the connection). Oracle:
/// specification.
///
/// A process that forks after connecting keeps its one number: the
/// connecting process ended, a window its fork shows on the connection is
/// of the same program as the one shown before.
#[test]
fn a_process_that_forks_after_connecting_keeps_its_one_number() {
    let mut world = World::new(60_000);
    let _seat = world.seat();
    let _typed_into = titled_window(&mut world, "typed into", (40, 30), true);
    let (process, [connection]) = world.placed_connections(&terminal(5));
    let mut forking = world.guest_by(connection);
    let _parent_s = titled_by(&mut world, &mut forking, ("parent's", ""), (60, 40));
    // The process that connected ends; the connection lives on, held by the
    // test as by its fork.
    process.end();
    let _fork_s = titled_by(&mut world, &mut forking, ("fork's", ""), (80, 60));
    let (_dock, _shell, told) = the_dock(&mut world);
    let (parent_s, fork_s) = (
        told_window(&told, "parent's").1,
        told_window(&told, "fork's").1,
    );
    assert!(parent_s != 0 && fork_s == parent_s, "{told:?}");
    assert_eq!(
        switched_by_alt_tab(&mut world)
            .iter()
            .map(Vec::len)
            .collect::<Vec<_>>(),
        [1, 2]
    );
}

/// Verifies: R22.88. Technique: state-transition (a program shown, gone,
/// another shown). Oracle: specification.
///
/// A number is never given again within a session: a program gone, the
/// next is given another program number and another window number, so
/// that a late request to raise the gone program's window raises nothing
/// -- the window the person typed into keeps the focus, and the next
/// program's window still wants the person's attention.
#[test]
fn a_number_is_never_given_again_and_a_late_raise_of_a_gone_program_raises_nothing() {
    let mut world = World::new(60_000);
    let _seat = world.seat();
    let _typed_into = titled_window(&mut world, "typed into", (40, 30), true);
    let (mut dock, shell, _told) = the_dock(&mut world);
    let (mut gone, gone_process) = world.placed_guest(&terminal(9));
    let _gone = titled_by(&mut world, &mut gone, ("gone", ""), (60, 40));
    let told = told_shell(&mut world, &mut dock);
    let (gone_number, gone_program) = told_window(&told, "gone");
    drop(gone);
    gone_process.end();
    world.until_session(
        |session| {
            session
                .desktop()
                .windows()
                .iter()
                .all(|window| window.toplevel.title().is_none_or(|title| title != "gone"))
        },
        "the gone program's window gone",
    );
    let (mut next, _next) = world.placed_guest(&terminal(9));
    let _next = titled_by(&mut world, &mut next, ("next", ""), (80, 60));
    let told = told_shell(&mut world, &mut dock);
    let (next_number, next_program) = told_window(&told, "next");
    assert!(gone_program != 0 && next_program > gone_program, "{told:?}");
    assert!(next_number > gone_number, "{told:?}");
    world.as_guest(&mut dock, |_| shell.activate_window(gone_number));
    let _told = told_shell(&mut world, &mut dock);
    assert_eq!(focused(&world).as_deref(), Some("typed into"));
    assert!(window_titled(&world, "next").attention);
}

/// What a step of the property does.
#[derive(Debug, Clone)]
enum FocusStep {
    /// The client numbered `client` maps a window: launched with a token
    /// where `launched`, a dialog of its newest window where `dialog`.
    Map {
        client: usize,
        launched: bool,
        dialog: bool,
    },
    /// The window numbered `window` among those open closes.
    Close { window: usize },
    /// The person clicks the middle of the window numbered `window`.
    Click { window: usize },
    /// The person types a key.
    Key,
    /// The person switches to the next window by Alt+Tab.
    Switch,
    /// The window numbered `window` goes full screen.
    FullScreen { window: usize },
}

/// Any act, of one of three clients.
fn any_focus_step() -> impl Strategy<Value = FocusStep> {
    prop_oneof![
        (0_usize..3, any::<bool>(), any::<bool>()).prop_map(|(client, launched, dialog)| {
            FocusStep::Map {
                client,
                launched,
                dialog,
            }
        }),
        (0_usize..8).prop_map(|window| FocusStep::Close { window }),
        (0_usize..8).prop_map(|window| FocusStep::Click { window }),
        Just(FocusStep::Key),
        Just(FocusStep::Switch),
        (0_usize..8).prop_map(|window| FocusStep::FullScreen { window }),
    ]
}

/// A window the property opened: its client's number, its window, its
/// title.
struct Opened {
    client: usize,
    window: Window,
    title: String,
}

/// The world's client is client 0; `guests[n - 1]` client `n`. Runs `act`
/// as client `client`.
fn as_client<T>(
    world: &mut World,
    guests: &mut [Guest],
    client: usize,
    act: impl FnOnce(&mut World) -> T,
) -> T {
    match client.checked_sub(1) {
        None => act(world),
        Some(guest) => world.as_guest(&mut guests[guest], act),
    }
}

/// The title of the window the person's click at `x`, `y` lands on: the
/// topmost application's window shown there.
fn under(world: &World, x: i32, y: i32) -> Option<String> {
    let desktop = world.session.desktop();
    desktop
        .windows()
        .iter()
        .rev()
        .filter(|window| window.part.is_none() && !window.minimised)
        .find(|window| {
            window.location.is_some_and(|at| {
                (at.x..at.x + SIZE.0).contains(&x) && (at.y..at.y + SIZE.1).contains(&y)
            })
        })
        .and_then(|window| window.toplevel.title().map(String::from))
}

/// The clients' windows and what is known of the focus before a step.
struct Property {
    world: World,
    guests: Vec<Guest>,
    opened: Vec<Opened>,
    made: usize,
}

/// The focus before a step: its window's title and its ground.
type Before = (Option<String>, Option<Ground>);

impl Property {
    /// Client `client` maps a window, launched with a token where
    /// `launched`, a dialog of its newest where `dialog`: focused by the
    /// token, or as a dialog of the focused window, or not at all, wanting
    /// the person's attention then.
    fn map(&mut self, (client, launched, dialog): (usize, bool, bool), before: &Before) {
        self.made += 1;
        let title = format!("window {}", self.made);
        let parent = dialog
            .then(|| self.opened.iter().rev().find(|open| open.client == client))
            .flatten();
        let parent_title = parent.map(|open| open.title.clone());
        let parent_toplevel = parent.map(|open| open.window.toplevel.clone());
        let window = as_client(&mut self.world, &mut self.guests, client, |world| {
            let window = world.window();
            window.toplevel.set_title(common::wire(&title));
            window.toplevel.set_parent(parent_toplevel.as_ref());
            if launched {
                world.launch(&window.surface);
            }
            world.show(&window.surface, SIZE.0, SIZE.1, RED);
            window
        });
        self.world.pump();
        let expected = if launched {
            Some(Ground::Token)
        } else if parent_title.is_some() && parent_title == before.0 {
            Some(Ground::Dialog)
        } else {
            None
        };
        if let Some(ground) = expected {
            assert_eq!(focused(&self.world), Some(title.clone()));
            assert_eq!(self.world.session.desktop().focus_ground(), Some(ground));
        } else {
            assert_eq!(focused(&self.world), before.0, "a map alone");
            assert_eq!(self.world.session.desktop().focus_ground(), before.1);
            assert!(window_titled(&self.world, &title).attention);
        }
        self.opened.push(Opened {
            client,
            window,
            title,
        });
    }

    /// The window numbered `window` among those open closes: the focus
    /// handed on where it had it, kept where it had not.
    fn close(&mut self, window: usize, before: &Before) {
        if self.opened.is_empty() {
            return;
        }
        let open = self.opened.remove(window % self.opened.len());
        as_client(&mut self.world, &mut self.guests, open.client, |world| {
            open.window.toplevel.destroy();
            open.window.xdg_surface.destroy();
            open.window.surface.destroy();
            world.pump();
        });
        self.world.until_session(
            |session| {
                !session
                    .desktop()
                    .windows()
                    .iter()
                    .any(|held| held.toplevel.title().is_some_and(|its| its == *open.title))
            },
            "the window gone",
        );
        if before.0.as_deref() == Some(open.title.as_str()) {
            let ground = self.world.session.desktop().focus_ground();
            assert!(
                ground == Some(Ground::Succession) || ground.is_none(),
                "{ground:?}"
            );
        } else {
            assert_eq!(focused(&self.world), before.0);
        }
    }

    /// The person clicks the middle of the window numbered `window`: the
    /// window under the click takes the focus.
    fn click(&mut self, window: usize) {
        if self.opened.is_empty() {
            return;
        }
        let at = window_titled(&self.world, &self.opened[window % self.opened.len()].title)
            .location
            .expect("shown");
        let (x, y) = (at.x + SIZE.0 / 2, at.y + SIZE.1 / 2);
        let clicked = under(&self.world, x, y);
        self.world.point(f64::from(x), f64::from(y));
        self.world.button(BTN_LEFT, true);
        self.world.button(BTN_LEFT, false);
        self.world.pump();
        assert_eq!(focused(&self.world), clicked);
        assert_eq!(
            self.world.session.desktop().focus_ground(),
            Some(Ground::Input)
        );
    }

    /// The window numbered `window` goes full screen: the focus stays.
    fn full_screen(&mut self, window: usize, before: &Before) {
        if self.opened.is_empty() {
            return;
        }
        let open = &self.opened[window % self.opened.len()];
        as_client(&mut self.world, &mut self.guests, open.client, |world| {
            open.window.toplevel.set_fullscreen(None);
            world.pump();
        });
        self.world.pump();
        assert_eq!(focused(&self.world), before.0);
        assert_eq!(self.world.session.desktop().focus_ground(), before.1);
    }
}

/// Applies `acts` to a desktop of three clients, and holds every change of
/// the focus to the ground of its step: a map focuses its window by a
/// token or as a dialog of the focused window alone, and changes nothing
/// else; a close of the focused window hands it on, of another changes
/// nothing; a click focuses the window under it; a key, and full screen,
/// change nothing.
fn focus_follows_the_person(acts: &[FocusStep]) {
    let mut world = World::new(60_000);
    let _seat = world.seat();
    let guests = vec![seated_guest(&mut world), seated_guest(&mut world)];
    let mut property = Property {
        world,
        guests,
        opened: Vec::new(),
        made: 0,
    };
    for act in acts {
        let before = (
            focused(&property.world),
            property.world.session.desktop().focus_ground(),
        );
        match act.clone() {
            FocusStep::Map {
                client,
                launched,
                dialog,
            } => property.map((client, launched, dialog), &before),
            FocusStep::Close { window } => property.close(window, &before),
            FocusStep::Click { window } => property.click(window),
            FocusStep::Key => {
                property.world.tap(KEY_A);
                assert_eq!(focused(&property.world), before.0, "{act:?}");
                assert_eq!(property.world.session.desktop().focus_ground(), before.1);
            }
            FocusStep::Switch => {
                property.world.key(KEY_LEFTALT, true);
                property.world.tap(KEY_TAB);
                property.world.key(KEY_LEFTALT, false);
                property.world.pump();
                if focused(&property.world) != before.0 {
                    assert_eq!(
                        property.world.session.desktop().focus_ground(),
                        Some(Ground::Input)
                    );
                }
            }
            FocusStep::FullScreen { window } => property.full_screen(window, &before),
        }
        // The window with the focus never wants the person's attention.
        if let Some(title) = focused(&property.world) {
            assert!(!window_titled(&property.world, &title).attention, "{title}");
        }
    }
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]
    /// Verifies: R22.88. Technique: property. Oracle: specification (each
    /// step's ground).
    #[test]
    fn every_change_of_the_focus_has_the_ground_of_its_step(
        acts in proptest::collection::vec(any_focus_step(), 1..14),
    ) {
        focus_follows_the_person(&acts);
    }
}

/// The part of a process held still that clients connect as
/// ([`common::world::Held`]): nothing in a run of the tests.
#[test]
fn a_held_process_connects_when_it_is_one() {
    common::world::hold_where_asked();
}
