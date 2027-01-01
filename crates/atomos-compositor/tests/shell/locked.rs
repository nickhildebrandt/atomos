// SPDX-License-Identifier: GPL-3.0-or-later

//! The shell's components behind the lock (roadmap M22.819,
//! D-20261231-2118-6): while the session is locked -- by a lock client, by
//! the session itself, or by a lock whose client died -- they are told
//! nothing of the desktop: no window shown or gone, no title, no focus; at
//! the unlock, the desktop as it stands then, once.

use atomos_wayland_protocols::desktop_shell::client::atomos_desktop_shell_v1::AtomosDesktopShellV1;
use atomos_wayland_protocols::role::ShellRole;
use atomos_wayland_server::ClientId;

use super::common::{
    self,
    desktop::active_title,
    lock::{Locker, lock_client, lock_screen, unlock},
    world::{Guest, Window, World, told_shell},
};
use super::{bound_component, fold, told_until_known, view};

/// The roles shown `atomos_desktop_shell_v1`: every one the lock withholds
/// from.
const ROLES: [ShellRole; 4] = [
    ShellRole::Panel,
    ShellRole::Overview,
    ShellRole::Switcher,
    ShellRole::CloseDialog,
];

/// A component of the shell bound to `atomos_desktop_shell_v1`: its
/// connection, its binding, and every line it was told.
struct BoundComponent {
    guest: Guest,
    _shell: AtomosDesktopShellV1,
    told: Vec<String>,
}

impl BoundComponent {
    /// A component in `role`, bound, and what it was told on binding.
    fn bound(world: &mut World, role: ShellRole) -> Self {
        let (guest, shell, told) = bound_component(world, role);
        Self {
            guest,
            _shell: shell,
            told,
        }
    }

    /// What it is told over some turns of the session, none where it is
    /// told nothing.
    fn told_over_turns(&mut self, world: &mut World) -> Vec<String> {
        (0..4)
            .flat_map(|_| told_shell(world, &mut self.guest))
            .collect()
    }

    /// What it is told from here until it knows the desktop as it stands
    /// -- the lines of that, after which it is told nothing more, and no
    /// room of its connection is awaited.
    fn comes_to_know(&mut self, world: &mut World) -> Vec<String> {
        let from = self.told.len();
        told_until_known(world, &mut self.guest, &mut self.told);
        assert_eq!(fold(&self.told), view(world));
        assert_eq!(self.told_over_turns(world), Vec::<String>::new());
        awaits_no_room(world);
        self.told[from..].to_vec()
    }
}

/// A window titled `title`, launched by the person -- focused as it shows.
fn launched(world: &mut World, title: &str, pixel: u32) -> Window {
    let window = world.window();
    window.toplevel.set_title(common::wire(title));
    world.launch(&window.surface);
    world.show(&window.surface, 100, 80, pixel);
    window
}

/// `window` titled `title` anew.
fn retitled(world: &mut World, window: &Window, title: &str) {
    window.toplevel.set_title(common::wire(title));
    window.surface.commit();
    world.pump();
}

/// The session locked by a lock client whose lock screen is shown.
fn locked_by_a_client(world: &mut World) -> Locker {
    let mut locker = lock_client(world);
    let _surface = lock_screen(world, &mut locker);
    locker
}

/// Every one of `components` told nothing over some turns, and no room of
/// a connection awaited: the session is locked.
fn told_nothing(world: &mut World, components: &mut [BoundComponent]) {
    assert!(world.session.desktop().is_locked());
    for component in components {
        assert_eq!(component.told_over_turns(world), Vec::<String>::new());
    }
    awaits_no_room(world);
}

/// No room of a component's connection is awaited: none has anything the
/// session tells it now.
fn awaits_no_room(world: &World) {
    assert_eq!(
        world.session.desktop().shell_waiting(),
        Vec::<ClientId>::new()
    );
}

/// How many of `lines` hold `needle`.
fn count(lines: &[String], needle: &str) -> usize {
    lines.iter().filter(|line| line.contains(needle)).count()
}

/// Verifies: R22.36. Technique: state-transition. Oracle: specification.
///
/// Behind the lock a window's title changed twice, a window shown, one
/// shown and gone again, and the focused window closed -- the focus moving
/// to the next -- reach none of the four roles' components, and no room of
/// their connections is awaited; at the unlock each is told the desktop as
/// it stands, as the desktop's own interface reads it, each window and the
/// focus once, the title between and the window gone again never, and then
/// nothing more.
#[test]
fn behind_the_lock_no_title_or_focus_reaches_the_shell_and_the_unlock_tells_the_state_once() {
    let mut world = World::new(60_000);
    let _seat = world.seat();
    let first = launched(&mut world, "Inbox", 0xffff_0000);
    let second = launched(&mut world, "Draft", 0xff00_ff00);
    let mut components: Vec<BoundComponent> = ROLES
        .into_iter()
        .map(|role| BoundComponent::bound(&mut world, role))
        .collect();
    for component in &mut components {
        let _known = component.comes_to_know(&mut world);
    }
    assert_eq!(active_title(&world).as_deref(), Some("Draft"));
    let mut locker = locked_by_a_client(&mut world);
    told_nothing(&mut world, &mut components);

    retitled(&mut world, &first, "Inbox: from the bank");
    told_nothing(&mut world, &mut components);
    retitled(&mut world, &first, "Inbox: the code is 4711");
    let secret = world.window();
    secret.toplevel.set_title(common::wire("Secret"));
    world.show(&secret.surface, 60, 40, 0xff00_00ff);
    let fleeting = world.window();
    fleeting.toplevel.set_title(common::wire("Fleeting"));
    world.show(&fleeting.surface, 50, 30, 0xff00_00ff);
    fleeting.toplevel.destroy();
    fleeting.surface.destroy();
    second.toplevel.destroy();
    second.surface.destroy();
    world.pump();
    // The focus moved behind the lock, to the next window.
    assert_eq!(
        active_title(&world).as_deref(),
        Some("Inbox: the code is 4711")
    );
    told_nothing(&mut world, &mut components);

    unlock(&mut world, &mut locker);
    for component in &mut components {
        let after = component.comes_to_know(&mut world);
        assert_eq!(count(&after, "\"Inbox: the code is 4711\""), 1, "{after:?}");
        assert_eq!(count(&after, "\"Secret\""), 1, "{after:?}");
        assert_eq!(count(&after, "closed "), 1, "{after:?}");
        assert_eq!(count(&after, "\"Fleeting\""), 0, "{after:?}");
        let focus = after.iter().filter(|line| line.starts_with("focus "));
        assert_eq!(focus.count(), 1, "{after:?}");
        assert_eq!(count(&component.told, "from the bank"), 0);
    }
}

/// Verifies: R22.36. Technique: state-transition. Oracle: specification.
///
/// A component that binds behind the lock -- one started again while the
/// session is locked -- is told nothing until the unlock, and then the
/// whole desktop as it stands, closed by one `done`, as the desktop's own
/// interface reads it.
#[test]
fn a_component_bound_behind_the_lock_is_told_the_desktop_only_at_the_unlock() {
    let mut world = World::new(60_000);
    let _seat = world.seat();
    let _window = launched(&mut world, "Inbox", 0xffff_0000);
    let mut locker = locked_by_a_client(&mut world);
    let mut panel = BoundComponent::bound(&mut world, ShellRole::Panel);
    assert_eq!(panel.told, Vec::<String>::new());
    told_nothing(&mut world, std::slice::from_mut(&mut panel));

    unlock(&mut world, &mut locker);
    let after = panel.comes_to_know(&mut world);
    assert_eq!(count(&after, "done"), 1, "{after:?}");
    assert_eq!(count(&after, "\"Inbox\""), 1, "{after:?}");
}

/// Verifies: R22.36. Technique: state-transition. Oracle: specification.
///
/// Every way the session is locked withholds alike, one lock after another:
/// the session's own lock until its own unlock; then a lock client's lock
/// whose client dies -- the session left locked, held by no lock -- until a
/// lock client started again unlocks it. Each unlock tells the title
/// changed behind it once.
#[test]
fn the_session_s_own_lock_and_a_lock_whose_client_died_withhold_alike() {
    let mut world = World::new(60_000);
    let _seat = world.seat();
    let window = launched(&mut world, "Inbox", 0xffff_0000);
    let mut panel = BoundComponent::bound(&mut world, ShellRole::Panel);
    let _known = panel.comes_to_know(&mut world);

    world.session.desktop_mut().lock_now();
    world.pump();
    retitled(&mut world, &window, "Held");
    told_nothing(&mut world, std::slice::from_mut(&mut panel));
    world.session.desktop_mut().unlock_now();
    assert!(!world.session.desktop().is_locked());
    let after = panel.comes_to_know(&mut world);
    assert_eq!(count(&after, "\"Held\""), 1, "{after:?}");

    drop(locked_by_a_client(&mut world));
    retitled(&mut world, &window, "Abandoned");
    told_nothing(&mut world, std::slice::from_mut(&mut panel));
    let mut again = locked_by_a_client(&mut world);
    told_nothing(&mut world, std::slice::from_mut(&mut panel));
    unlock(&mut world, &mut again);
    let after = panel.comes_to_know(&mut world);
    assert_eq!(count(&after, "\"Abandoned\""), 1, "{after:?}");
}
