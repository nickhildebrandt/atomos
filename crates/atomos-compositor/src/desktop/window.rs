// SPDX-License-Identifier: GPL-3.0-or-later

//! A window and what the window manager does with it: Mutter's
//! `MetaWindow` state cut to what the desktop uses -- its place, whether it
//! is maximised, tiled to a half, full screen or minimised, its workspace
//! -- and the operations on it (`window.c`'s `meta_window_maximize`,
//! `meta_window_tile`, `meta_window_make_fullscreen`, `meta_window_minimize`,
//! `meta_window_change_workspace`, and the shell's `WorkspaceTracker`).
//!
//! A change of size is asked of the client by a configure; the window moves
//! to its new place when the client acknowledges that configure and commits
//! its new size, so that it never shows its old size at its new place, as
//! Mutter moves a Wayland window with the commit that answers it. A window
//! maximised, tiled or made full screen keeps the place and size it had
//! floating, and is given them back when it floats again.
//!
//! A maximised window fills the work area; a tiled one its left or right
//! half, told as tiled on that side and at the top and bottom (xdg-shell
//! version 2); a full-screen one the output, above the top bar. The work
//! area is the output less the top bar.

use atomos_app_id::AppId;
use atomos_wayland::access;
use atomos_wayland::compositor::with_state;
use atomos_wayland::geometry::{Logical, Point, Rectangle, Size};
use atomos_wayland::shell::Untold;
use atomos_wayland::xdg::{ToplevelConfigure, ToplevelSurface};
use atomos_wayland_protocols::role::ShellRole;
use atomos_wayland_protocols::wayland::server::wl_surface::WlSurface;
use atomos_wayland_protocols::xdg_shell::server::xdg_toplevel;
use atomos_wayland_server::Resource;
use atomos_wayland_server::{ClientId, ObjectId};

use super::occlusion::{ShownAgain, Suspension};
use super::overview::Overview;
use super::place;
use super::responsiveness::Awaited;
use super::restore::{Restoring, Settled};
use super::shell::{ShellChange, ShellSurface, WindowNumber, next_number};
use super::workspace::Workspaces;
use super::{Changed, Desktop, termination};
use crate::restoration::{Identity, Record};

/// A side of the work area a window is tiled to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Side {
    /// The left half.
    Left,
    /// The right half.
    Right,
}

/// How a window is laid out, full screen aside.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Mode {
    /// Its own size, where it was put.
    #[default]
    Floating,
    /// The work area.
    Maximised,
    /// A half of the work area.
    Tiled(Side),
}

/// An application's window first shown, for the frame that presents it
/// ([`Desktop::take_first_shown`]): its surface, whose client is the
/// application's process, and the application's ID as the window gave it.
#[derive(Debug)]
pub struct FirstShown {
    /// The toplevel's surface.
    pub surface: WlSurface,
    /// The ID its client gave the toplevel, where it gave one.
    pub app_id: Option<String>,
}

/// One window: its toplevel, where its window geometry's corner is on the
/// output once it is mapped, and what the window manager holds of it.
#[derive(Debug)]
#[expect(
    clippy::struct_excessive_bools,
    reason = "facts of a window each independent of the others -- a window full screen may be minimised, displaced and wanting attention at once -- so no state of one enum stands for them"
)]
pub struct Window {
    /// The toplevel.
    pub toplevel: ToplevelSurface,
    /// Its place, once mapped.
    pub location: Option<Point<Logical>>,
    /// Its number for the shell, from its first showing; 0 before.
    pub number: WindowNumber,
    /// The number of its workspace.
    pub workspace: usize,
    /// The number of the workspace it was put on: the one shown as it
    /// first showed, the one given back, or the one the person moved it to.
    /// Kept as its layout's (`restore`): where workspaces are taken away
    /// below it, it follows its window only while that is where it was put,
    /// so that a window given back to a workspace not yet there -- shown
    /// on the last one, as the windows of the last start come back in any
    /// order -- keeps it.
    pub put_on: usize,
    /// How it is laid out.
    pub mode: Mode,
    /// Whether it fills the output.
    pub fullscreen: bool,
    /// Whether it is hidden until activated.
    pub minimised: bool,
    /// Its place and size while it floated, kept while it does not.
    pub floating: Option<Rectangle<Logical>>,
    /// The part of the shell it plays, if it is one of the shell's own.
    pub part: Option<ShellSurface>,
    /// A configure sent, and the place the window takes once its client
    /// acknowledges it and commits.
    pub pending: Option<(ToplevelConfigure, Point<Logical>)>,
    /// What the shell was last told of it.
    pub told: Option<ShellChange>,
    /// Whether it is suspended, or on its way to it, for nobody sees it
    /// ([`Desktop::update_occlusion`]).
    pub suspension: Suspension,
    /// How it is shown when seen again after it was told it is suspended:
    /// as it was, or only as it draws after it is told it is not -- its
    /// client's role the greeter's or the lock's -- and withheld till then.
    pub shown_again: ShownAgain,
    /// What the overview shows with it: its application's icon and its
    /// title, the shell's surfaces, once the shell set them.
    pub caption: Option<super::overview::Caption>,
    /// What it is known by across starts, and its slot of it, from its
    /// first configure ([`crate::restoration`]).
    pub slot: Option<(Identity, usize)>,
    /// The layout it is given back as it first shows, where one was kept.
    pub restoring: Option<Restoring>,
    /// What its layout was last kept from.
    pub settled: Option<Settled>,
    /// Whether it was given back on the home display in place of its own,
    /// which is not shown: its layout is kept as it was, on its own
    /// display, until the person moves, resizes or lays it out anew.
    pub displaced: bool,
    /// Whether it wants the person's attention: shown, or asked to be
    /// raised, on no ground of the focus's ([`super::Ground`]), and not
    /// focused since.
    pub attention: bool,
    /// The token handed back for it before it showed, judged as it shows.
    pub granted: Option<super::Granted>,
    /// The app it is of: the app whose unit its client's process ran in as
    /// it connected (`termination::app_of`), never the ID its toplevel
    /// sets; none for a client of no app's unit. Its name raises it, the
    /// shell is told it as the window's app, and the switcher groups it so.
    pub app: Option<AppId>,
    /// What made it, where it is of no app: the windows of one maker are of
    /// one program ([`Window::program`]).
    pub maker: Option<Maker>,
    /// The program it is of, where it is of no app, from its first showing:
    /// a number given to its maker, from 1, which no other maker is ever
    /// given while the compositor runs; 0 for a window of an app, of the
    /// shell, or of no maker, and before it shows.
    pub program: u32,
    /// The surface of the window it is attached to, a modal dialog of it
    /// (the desktop's `dialog` module); none for a window of its own.
    pub attached_to: Option<ObjectId>,
    /// Whether a modal dialog is attached to it, which it is darkened for
    /// (the desktop's `dialog` module).
    pub blocked: bool,
    /// Whether `wm_capabilities` withholds from it what an attached dialog
    /// may not ask, as it was last told (the desktop's `dialog` module).
    pub withheld: bool,
}

/// What made a window of no app, as its windows are grouped as one program
/// by: never anything its client says.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Maker {
    /// The process the kernel named as its client connected, by its pidfd's
    /// inode in the pidfd file system, which the kernel gives no other
    /// process while the machine runs: whichever of its connections, and
    /// though it ended while a process it forked holds the connection.
    Process(u64),
    /// Its client alone, where the pidfd names its process by no number of
    /// its own: a kernel without the pidfd file system (before Linux 6.9).
    Client(ClientId),
}

/// The magic number of the pidfd file system (`PIDFS_MAGIC`,
/// `include/uapi/linux/magic.h`).
const PIDFS_MAGIC: i64 = 0x5049_4446;

impl Window {
    /// A window of `toplevel`, not yet shown, of a client of `role`, of the
    /// app `app`, made by `maker`: the part of the shell it plays, if any,
    /// and how it is shown again are its role's.
    pub(super) const fn new(
        toplevel: ToplevelSurface,
        role: Option<ShellRole>,
        app: Option<AppId>,
        maker: Option<Maker>,
    ) -> Self {
        let part = match role {
            Some(role) => ShellSurface::of(role),
            None => None,
        };
        Self {
            toplevel,
            location: None,
            number: WindowNumber(0),
            workspace: 0,
            put_on: 0,
            mode: Mode::Floating,
            fullscreen: false,
            minimised: false,
            floating: None,
            part,
            pending: None,
            told: None,
            suspension: Suspension::Active,
            shown_again: ShownAgain::of(role),
            caption: None,
            slot: None,
            restoring: None,
            settled: None,
            displaced: false,
            attention: false,
            granted: None,
            app,
            maker,
            program: 0,
            attached_to: None,
            blocked: false,
            withheld: false,
        }
    }

    /// Whether it is left out of every frame, told it is suspended, until
    /// it commits a buffer after it is told it is not
    /// ([`ShownAgain::Withheld`]).
    #[must_use]
    pub const fn is_withheld(&self) -> bool {
        matches!(self.shown_again, ShownAgain::Withheld)
    }

    /// Whether it is an application's window shown on its workspace:
    /// mapped, not minimised, not one of the shell's.
    pub(super) const fn is_shown_on(&self, workspace: usize) -> bool {
        self.location.is_some()
            && !self.minimised
            && self.part.is_none()
            && self.workspace == workspace
    }
}

/// What the window manager holds beyond the windows: the workspaces, the
/// overview, and what the shell is told.
#[derive(Debug, Default)]
pub(super) struct Management {
    pub(super) workspaces: Workspaces,
    pub(super) overview: Overview,
    /// The changes the shell has not taken yet.
    pub(super) changes: Vec<ShellChange>,
    /// The workspaces the shell was last told.
    pub(super) told_workspaces: Option<ShellChange>,
    /// Where the desktop was along the workspaces when the shell was last
    /// told, in 256ths of a workspace.
    pub(super) told_position: Option<i32>,
    /// How far the overview was open when the shell was last told, in
    /// 256ths of the way.
    pub(super) told_progress: Option<i32>,
    /// Where the desktop is along the workspaces (`super::slide`).
    pub(super) slide: super::slide::Slide,
    /// The desktop's own swipe under way, where one is.
    pub(super) swipe: Option<super::slide::Swipe>,
    /// The focus the shell was last told.
    pub(super) told_focus: Option<ShellChange>,
    /// The window the close dialog was last recorded over, where one was.
    pub(super) told_close_dialog: Option<WindowNumber>,
    /// The last window number given.
    pub(super) numbered: u32,
    /// The last program number given ([`Window::program`]).
    pub(super) programs: u32,
    /// The switcher's popup, while it chooses or fades out.
    pub(super) switcher: Option<super::switcher::Popup>,
    /// The predicted presentation time of the frame being drawn, in
    /// microseconds of `CLOCK_MONOTONIC`: what animations are drawn at.
    pub(super) frame_us: i64,
    /// Where a window dragged to an edge would go, shown while it is.
    pub(super) snap: Option<Snap>,
    /// Whether changes are recorded for the shell: while a component is
    /// bound to take them.
    pub(super) recording: bool,
    /// Each client and bound a window was said past, since the first
    /// component bound: said once a client and bound, not at each of its
    /// windows' changes -- at most two a client, and only of clients that
    /// hold a window told or refused ([`atomos_wayland::shell::ShellState::holds`]).
    pub(super) untold_said: Vec<(ClientId, Untold)>,
    /// The work area the windows were last laid out for; the output's
    /// before any bar was shown.
    pub(super) work: Option<Rectangle<Logical>>,
    /// Whether the person asked for reduced motion: every animation of the
    /// shell's takes no time (`enable-animations` off).
    pub(super) reduced_motion: bool,
    /// The layouts windows are given back ([`crate::restoration`]).
    pub(super) record: Record,
    /// Whether the record changed since it was last taken.
    pub(super) record_changed: bool,
    /// Whether what the person sees is kept as it changes
    /// ([`super::restore`]).
    pub(super) seeing: super::restore::Seeing,
}

/// What dropping a dragged window would make of it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Snap {
    /// Maximised: dropped at the top edge.
    Maximise,
    /// Tiled to a side: dropped at that edge.
    Tile(Side),
}

impl Desktop {
    /// The primary output's rectangle: where the shell's parts and the
    /// overview are.
    pub(super) fn output_rect(&self) -> Rectangle<Logical> {
        self.areas().first().copied().unwrap_or_default()
    }

    /// The work area of the output whose rectangle is `output`: the
    /// primary's less the top bar ([`Desktop::work_area`]), any other's
    /// whole, as Mutter's work area of a monitor without struts is.
    pub(super) fn work_area_in(&self, output: Rectangle<Logical>) -> Rectangle<Logical> {
        if output == self.output_rect() {
            self.work_area()
        } else {
            output
        }
    }

    /// Whether the window at `index` is a kiosk's program's own: a kiosk's
    /// window without a parent, full screen on the primary output wherever
    /// the monitors go, as GNOME Kiosk keeps its window.
    fn is_kiosk_program(&self, index: usize) -> bool {
        self.is_kiosk() && self.windows[index].toplevel.parent().is_none()
    }

    /// The rectangle of the output the window at `index` is on: the one
    /// its middle is on, or nearest, as Mutter finds a window's monitor;
    /// the pointer's output for a window not placed yet; the primary for a
    /// kiosk's program ([`Desktop::is_kiosk_program`]).
    pub(super) fn output_of(&self, index: usize) -> Rectangle<Logical> {
        if self.is_kiosk_program(index) {
            return self.output_rect();
        }
        let window = &self.windows[index];
        let size = self.geometry(window.toplevel.wl_surface()).size;
        let rect = window
            .location
            .map(|at| Rectangle::new(at, size))
            .or(window.floating);
        rect.map_or_else(|| self.home(), |rect| self.output_under(rect))
    }

    /// The rectangle of the output the middle of `rect` is on, or nearest.
    pub(super) fn output_under(&self, rect: Rectangle<Logical>) -> Rectangle<Logical> {
        self.area_at((
            f64::from(rect.location.x) + f64::from(rect.size.width) / 2.0,
            f64::from(rect.location.y) + f64::from(rect.size.height) / 2.0,
        ))
    }

    /// The height of the top bar shown, where one is.
    fn shown_bar(&self) -> Option<i32> {
        self.windows
            .iter()
            .filter(|window| window.part == Some(ShellSurface::Panel) && window.location.is_some())
            .map(|window| self.geometry(window.toplevel.wl_surface()).size.height)
            .max()
    }

    /// The work area of the primary output: the output less the top bar's
    /// room from the output's top edge -- the height of the bar shown, or of
    /// the bar last shown while it is away (the desktop's `bar` module).
    #[must_use]
    pub fn work_area(&self) -> Rectangle<Logical> {
        let output = self.output_rect();
        let panel = self
            .shown_bar()
            .unwrap_or_else(|| self.kept_bar())
            .clamp(0, output.size.height);
        Rectangle::new(
            Point::new(output.location.x, output.location.y.saturating_add(panel)),
            Size::new(output.size.width, output.size.height - panel),
        )
    }

    /// The workspaces.
    #[must_use]
    pub const fn workspaces(&self) -> Workspaces {
        self.management.workspaces
    }

    /// Where a dragged window would go if dropped now.
    #[must_use]
    pub const fn snap(&self) -> Option<Snap> {
        self.management.snap
    }

    /// The role of `toplevel`'s client: the role it was inserted with
    /// (`atomos_wayland::access::role_of`), never what it says of itself;
    /// none for a public or a sandboxed client.
    pub(super) fn role_of(toplevel: &ToplevelSurface) -> Option<ShellRole> {
        access::role_of(&toplevel.wl_surface().client()?)
    }

    /// The app a window of `toplevel` is of, by where its client's process
    /// ran as it connected ([`termination::app_of`]), and, of no app and no
    /// part of the shell, what made it: the process the kernel named as its
    /// client connected ([`Maker`]); none where it named none -- a
    /// connection the compositor made itself --, so that the window stands
    /// alone.
    pub(super) fn app_and_maker(
        toplevel: &ToplevelSurface,
        role: Option<ShellRole>,
    ) -> (Option<AppId>, Option<Maker>) {
        let Some(client) = toplevel.wl_surface().client() else {
            return (None, None);
        };
        let Some(access) = client.get_data::<access::ClientAccess>() else {
            return (None, None);
        };
        let app = termination::app_of(access.placed());
        if app.is_some() || role.and_then(ShellSurface::of).is_some() {
            return (app, None);
        }
        let maker = access.process().map(|process| {
            atomos_syscall::fs::fstatfs(process)
                .ok()
                .filter(|system| system.f_type == PIDFS_MAGIC)
                .and_then(|_| atomos_syscall::fs::fstat(process).ok())
                .map_or_else(
                    || Maker::Client(client.id()),
                    |own| Maker::Process(own.st_ino),
                )
        });
        (None, maker)
    }

    /// The program the window at `index`, shown the first time, is of: that
    /// of a window of its maker still held, else the next number, never
    /// given before; 0 for a window of no maker, and once every number is
    /// given (four thousand million makers).
    fn program_of(&mut self, index: usize) -> u32 {
        let Some(maker) = self.windows[index].maker.clone() else {
            return 0;
        };
        if let Some(program) = self
            .windows
            .iter()
            .find(|window| window.program != 0 && window.maker.as_ref() == Some(&maker))
            .map(|window| window.program)
        {
            return program;
        }
        match self.management.programs.checked_add(1) {
            Some(next) => {
                self.management.programs = next;
                next
            }
            None => 0,
        }
    }

    /// The first configure of a window: the size of the output it opens on
    /// -- the pointer's, or the primary's for a part of the shell -- as its
    /// bounds, and for a part of the shell the size its part gives it; a
    /// kiosk's window without a parent is full screen on the primary
    /// output, its size. It is told it is activated once it is shown and
    /// focused, as Mutter tells a window that has the focus, not one that
    /// will.
    pub(super) fn configure_first(&mut self, index: usize) {
        let output = self.output_rect().size;
        // The parent a window names is known at its first commit, not when
        // it was made: the protected dialog's window under its question is
        // its badge.
        if let Some(client) = self.windows[index].toplevel.wl_surface().client()
            && let Some(role) = access::role_of(&client)
        {
            let has_parent = self.windows[index].toplevel.parent().is_some();
            self.windows[index].part = ShellSurface::of_window(role, has_parent);
        }
        let part = self.windows[index].part;
        let kiosk = self.is_kiosk_program(index);
        self.windows[index].fullscreen |= kiosk;
        let bounds = if part.is_some() || kiosk {
            output
        } else {
            self.home().size
        };
        let toplevel = &self.windows[index].toplevel;
        toplevel.with_pending(|pending| {
            pending.bounds = Some(bounds);
            pending.size = match part {
                Some(ShellSurface::Panel) => Some(Size::new(output.width, 0)),
                Some(ShellSurface::Badge) => Some(self.top_bar_region().size),
                Some(ShellSurface::Overview) => Some(output),
                _ if kiosk => Some(output),
                _ => pending.size,
            };
            // No request of its client's changed its states before: a
            // kiosk's answers none.
            if kiosk {
                pending.states.push(xdg_toplevel::State::Fullscreen);
            }
        });
        // An application's window whose layout was kept is told it at once,
        // so that its first frame is drawn at it.
        self.pend_restored(index);
        let _serial = self.windows[index].toplevel.send_configure();
    }

    /// The top bar at `index`, first shown at `size`, configured anew
    /// across the output's whole width at the height it drew itself, where
    /// it drew itself narrower: the first configure leaves the height to
    /// the client (xdg-shell's 0), and GTK takes a configured size only
    /// where both its sides are given, so a GTK bar first draws at its own
    /// natural width (`gdk/wayland/gdktoplevel-wayland.c`, GTK 4.18.6: a
    /// configure of a 0 side is no size).
    fn panel_across(&self, index: usize, size: Size<Logical>) {
        let width = self.output_rect().size.width;
        if size.width == width {
            return;
        }
        let toplevel = &self.windows[index].toplevel;
        toplevel.with_pending(|pending| pending.size = Some(Size::new(width, size.height)));
        let _serial = toplevel.send_configure();
    }

    /// The window at `index`, whose surface is `id`, was first shown: it is
    /// numbered, put on the workspace shown, placed, and, an application's,
    /// focused where a ground of the focus's holds ([`Desktop::focus_shown`]);
    /// one that covers most of the work area is maximised.
    pub(super) fn window_mapped(&mut self, index: usize, id: &ObjectId) {
        // An application's window waits for the bar the session awaits, so
        // that it is placed in the work area as it stays (`bar`).
        if self.windows[index].part.is_none() && self.held_for_the_bar(id) {
            return;
        }
        // Shown again, a window keeps its number: what the shell was told
        // of it closed, and is told again; its untaken changes replace each
        // other however often its client shows and hides it.
        let surface = self.windows[index].toplevel.wl_surface().clone();
        if self.windows[index].number.0 == 0 {
            let number = next_number(self.management.numbered, |number| {
                self.windows.iter().any(|window| window.number == number)
            });
            self.management.numbered = number.0;
            self.windows[index].number = number;
            self.windows[index].program = self.program_of(index);
            // An application's window, shown the first time: the frame
            // that presents it says so (the start suites, roadmap M22.32).
            if self.windows[index].part.is_none() {
                self.first_shown.push(FirstShown {
                    surface: surface.clone(),
                    app_id: self.windows[index].toplevel.app_id().map(String::from),
                });
            }
        }
        let size = self.geometry(&surface).size;
        if let Some(part) = self.windows[index].part {
            let was_prompting = self.is_prompting();
            if part == ShellSurface::Panel {
                self.panel_across(index, size);
            }
            self.windows[index].location = Some(self.part_place(part, size));
            self.changed = Changed::Places;
            self.follow_work_area();
            if part == ShellSurface::CloseDialog {
                self.close_dialog_mapped(&surface);
            }
            if part == ShellSurface::Overview {
                self.overview_component_shown();
            }
            if part.is_prompt() {
                // It takes the keyboard as its first frame is presented.
                self.prompt_shown(part, was_prompting);
            } else {
                // The overview's component shows its window as it starts
                // and keeps it (`ready`); shown after the overview opened,
                // the keyboard, which went where it could then, goes to it
                // now, and what was held for it follows once a frame has
                // read its picture (`ready`).
                self.focus_keyboard();
            }
            return;
        }
        if let Some(restoring) = self.windows[index].restoring.take() {
            self.map_restored(index, id, restoring, size);
            self.returned(id);
            return;
        }
        let workspace = self.management.workspaces.active();
        self.windows[index].workspace = workspace;
        self.windows[index].put_on = workspace;
        let parent = self.windows[index].toplevel.parent().and_then(|parent| {
            let at = self.windows[self.index_of(&parent.id())?].location?;
            Some(Rectangle::new(at, self.geometry(&parent).size))
        });
        // On its parent's output, and else on the one the pointer is on, as
        // Mutter places a dialog over its parent and a new window on the
        // current monitor.
        let output = match parent {
            Some(parent) => self.output_under(parent),
            None if self.is_kiosk() => self.output_rect(),
            None => self.home(),
        };
        let work = self.work_area_in(output);
        let others = self.others_shown(index, workspace);
        let at = place::place(size, work, parent, &others);
        self.windows[index].location = Some(at);
        if let Some(rect) = self.laid_out_rect(index) {
            // Asked to be maximised, tiled or full screen before it showed:
            // it shows so, and floats where it was placed.
            self.windows[index].floating = Some(Rectangle::new(at, size));
            self.windows[index].location = Some(rect.location);
            if self.is_kiosk_program(index) && rect.size != size {
                // The primary changed after the program was configured,
                // which no layout reached before it showed: configured
                // anew to fill the primary as it is now.
                self.lay_out(index);
            }
        }
        self.changed = Changed::Places;
        if parent.is_none()
            && !self.is_kiosk()
            && place::maximised_at_first(size, work)
            && self.can_maximise(index)
        {
            // Floating again, it is given back no more than four fifths of
            // the work area ([`place::floating_size`]).
            self.windows[index].floating = Some(Rectangle::new(at, size));
            self.windows[index].mode = Mode::Maximised;
            self.lay_out(index);
        }
        self.tell_window(index);
        // A dialog of a window the person asked to close from the overview:
        // its client asks something before it goes, the answer to the
        // person's act.
        let answering = self.windows[index]
            .toplevel
            .parent()
            .is_some_and(|parent| self.dialog_shown(&parent.id()));
        // Focused on a ground alone, never for showing (R22.88).
        self.focus_shown(index, id, answering.then_some(super::Ground::Input));
        self.settle_workspaces();
        self.lay_out_overview();
        self.returned(id);
    }

    /// Where a part of the shell `size` large goes.
    fn part_place(&self, part: ShellSurface, size: Size<Logical>) -> Point<Logical> {
        let output = self.output_rect();
        let centred_x = output
            .location
            .x
            .saturating_add((output.size.width - size.width) / 2);
        match part {
            ShellSurface::Panel | ShellSurface::Overview => output.location,
            ShellSurface::Switcher => Point::new(
                centred_x,
                output
                    .location
                    .y
                    .saturating_add((output.size.height - size.height) / 2),
            ),
            ShellSurface::Notifications => Point::new(centred_x, self.work_area().location.y),
            ShellSurface::CloseDialog => self.close_dialog_place(size),
            ShellSurface::Prompt | ShellSurface::Badge => self.prompt_place(part, size),
        }
    }

    /// The window at `index` committed, a buffer where it `drew`: a part of
    /// the shell is placed again for its size; a window whose client
    /// acknowledged the configure that moves it takes its new place; and
    /// a window withheld that drew is shown again where it may be
    /// ([`Desktop::committed_drawn`]).
    pub(super) fn window_committed(&mut self, index: usize, drew: bool) {
        if drew {
            self.committed_drawn(index);
        }
        let surface = self.windows[index].toplevel.wl_surface().clone();
        if let Some(part) = self.windows[index].part {
            let place = self.part_place(part, self.geometry(&surface).size);
            if self.windows[index].location != Some(place) {
                self.windows[index].location = Some(place);
                self.changed = Changed::Places;
            }
            self.follow_work_area();
            return;
        }
        if let Some((configure, at)) = &self.windows[index].pending
            && self.windows[index]
                .toplevel
                .acknowledged()
                .is_some_and(|acknowledged| same_layout(&acknowledged, configure))
        {
            let at = *at;
            self.windows[index].location = Some(at);
            self.windows[index].pending = None;
            self.changed = Changed::Places;
        }
        self.resized(index);
        self.tell_window(index);
        // Its size may have changed, and its slot with it.
        self.lay_out_overview();
    }

    /// Whether the window at `index` may be maximised: no modal dialog
    /// attached to its parent ([`super::dialog`]), and no largest size of
    /// its own smaller than the work area (`meta_window_can_maximize`).
    pub(super) fn can_maximise(&self, index: usize) -> bool {
        if self.windows[index].attached_to.is_some() {
            return false;
        }
        let largest = with_state(self.windows[index].toplevel.wl_surface(), |state| {
            state.max_size
        })
        .unwrap_or_default();
        let work = self.work_area_in(self.output_of(index)).size;
        (largest.width == 0 || largest.width >= work.width)
            && (largest.height == 0 || largest.height >= work.height)
    }

    /// Whether the window at `index` may be tiled to a half: no smallest
    /// width of its own wider than the half (`meta_window_can_tile_side_by_side`).
    pub(super) fn can_tile(&self, index: usize) -> bool {
        let smallest = with_state(self.windows[index].toplevel.wl_surface(), |state| {
            state.min_size
        })
        .unwrap_or_default();
        smallest.width <= self.work_area_in(self.output_of(index)).size.width / 2
            && self.can_maximise(index)
    }

    /// The window of `window` laid out as `mode` at the person's word -- a
    /// key of the compositor's, a drag to an edge or away from one --, as
    /// [`Self::set_mode`] lays it out; where it was laid out anew, its
    /// client is asked whether it answers the configure
    /// (`want_configured_answer`). Whether it was laid out anew.
    pub fn arrange(&mut self, window: &ObjectId, mode: Mode) -> bool {
        let laid_out = self.laid_out_as(window, mode);
        if let Some(index) = laid_out {
            self.want_configured_answer(index);
        }
        laid_out.is_some()
    }

    /// The window of `window` laid out as `mode`, kept full screen if it
    /// is; a window that cannot be so is left. Whether it was laid out anew.
    /// Its client is asked nothing here: a request of its own to be
    /// maximised or restored is no word of the person's the compositor
    /// can see ([`Self::arrange`] is).
    pub fn set_mode(&mut self, window: &ObjectId, mode: Mode) -> bool {
        self.laid_out_as(window, mode).is_some()
    }

    /// The window of `window` laid out as `mode`, kept full screen if it
    /// is: its index, where it was laid out anew; a window that cannot be
    /// so, or is so already, is left.
    fn laid_out_as(&mut self, window: &ObjectId, mode: Mode) -> Option<usize> {
        let index = self.index_of(window)?;
        let allowed = match mode {
            Mode::Floating => true,
            Mode::Maximised => self.can_maximise(index),
            Mode::Tiled(_) => self.can_tile(index),
        };
        if !allowed || self.windows[index].part.is_some() || self.windows[index].mode == mode {
            return None;
        }
        self.keep_floating(index);
        self.windows[index].mode = mode;
        self.windows[index].displaced = false;
        self.lay_out(index);
        Some(index)
    }

    /// The window of `window` made full screen, or not, as its client
    /// asks; a modal dialog attached to its parent is not (the desktop's
    /// `dialog` module). Whether it was laid out anew.
    pub fn set_fullscreen(&mut self, window: &ObjectId, fullscreen: bool) -> bool {
        let Some(index) = self.index_of(window) else {
            return false;
        };
        if self.windows[index].part.is_some()
            || self.windows[index].attached_to.is_some()
            || self.windows[index].fullscreen == fullscreen
        {
            return false;
        }
        self.keep_floating(index);
        self.windows[index].fullscreen = fullscreen;
        self.windows[index].displaced = false;
        self.lay_out(index);
        true
    }

    /// The window of `window` minimised, the modal dialogs attached to it
    /// with it: hidden until it is activated, the focus going to the window
    /// used before it where it or one of its dialogs had it. A dialog
    /// attached to its parent is not minimised on its own (the desktop's
    /// `dialog` module).
    pub fn minimise(&mut self, window: &ObjectId) {
        let Some(index) = self.index_of(window) else {
            return;
        };
        if self.windows[index].part.is_some()
            || self.windows[index].attached_to.is_some()
            || self.windows[index].minimised
            || self.windows[index].location.is_none()
        {
            return;
        }
        self.windows[index].minimised = true;
        self.end_grabs_of(window);
        self.changed = Changed::Places;
        self.pointer.stale = true;
        self.follow_parents();
        if let Some(active) = self.active.clone()
            && self
                .index_of(&active)
                .is_some_and(|at| self.windows[at].minimised)
        {
            self.focus_next_on_workspace(&active);
        }
    }

    /// Keeps the floating place and size of the window at `index`, where
    /// it floats now.
    fn keep_floating(&mut self, index: usize) {
        let window = &self.windows[index];
        if window.mode == Mode::Floating
            && !window.fullscreen
            && let Some(at) = window.location
        {
            let size = self.geometry(window.toplevel.wl_surface()).size;
            self.windows[index].floating = Some(Rectangle::new(at, size));
        }
    }

    /// The rectangle the window at `index` is laid out in, where it is not
    /// floating.
    pub(super) fn laid_out_rect(&self, index: usize) -> Option<Rectangle<Logical>> {
        let window = &self.windows[index];
        let output = self.output_of(index);
        if window.fullscreen {
            return Some(output);
        }
        let work = self.work_area_in(output);
        let half = work.size.width / 2;
        match window.mode {
            Mode::Floating => None,
            Mode::Maximised => Some(work),
            Mode::Tiled(Side::Left) => Some(Rectangle::new(
                work.location,
                Size::new(half, work.size.height),
            )),
            Mode::Tiled(Side::Right) => Some(Rectangle::new(
                Point::new(work.location.x.saturating_add(half), work.location.y),
                Size::new(work.size.width - half, work.size.height),
            )),
        }
    }

    /// Tells the window at `index` the size and states of its layout, and
    /// where it goes once it takes them.
    pub(super) fn lay_out(&mut self, index: usize) {
        let target = self.laid_out_rect(index).or_else(|| {
            let window = &self.windows[index];
            let floating = window.floating?;
            // Back to floating: its old place and size, the size no larger
            // than four fifths of its output's work area, held to it.
            let work = self.work_area_in(self.output_of(index));
            let smallest = with_state(window.toplevel.wl_surface(), |state| state.min_size)
                .unwrap_or_default();
            let size = place::floating_size(floating.size, work, smallest);
            let at = place::hold(Rectangle::new(floating.location, size), work);
            Some(Rectangle::new(at, size))
        });
        let window = &mut self.windows[index];
        let toplevel = window.toplevel.clone();
        pend_layout(window, target.map(|target| target.size));
        if !toplevel.is_configure_sent() {
            return;
        }
        let _serial = toplevel.send_configure();
        let configure = toplevel.acknowledged();
        let mut sent = None;
        toplevel.with_pending(|pending| sent = Some(pending.clone()));
        if let (Some(target), Some(sent)) = (target, sent) {
            if configure
                .as_ref()
                .is_some_and(|configure| same_layout(configure, &sent))
            {
                // Already acknowledged as it is: nothing will be committed.
                window.location = Some(target.location);
            } else {
                window.pending = Some((sent, target.location));
            }
        }
        if target.is_none() {
            window.pending = None;
        }
        self.changed = Changed::Places;
        self.pointer.stale = true;
        self.follow_parents();
    }

    /// The windows laid out again where the work area changed since they
    /// were last laid out: a bar shown, drawn at another height, or gone.
    pub(super) fn follow_work_area(&mut self) {
        if let Some(height) = self.shown_bar() {
            self.bar_shown(height);
        }
        let work = self.work_area();
        let before = self.management.work.unwrap_or_else(|| self.output_rect());
        self.management.work = Some(work);
        if work != before {
            self.lay_out_all();
        }
    }

    /// The layouts of every window again, for a work area that changed.
    pub(super) fn lay_out_all(&mut self) {
        for index in 0..self.windows.len() {
            if self.windows[index].location.is_some()
                && self.windows[index].part.is_none()
                && self.laid_out_rect(index).is_some()
            {
                self.lay_out(index);
            }
        }
    }

    /// Shows the workspace numbered `index`, the last where there is no
    /// such workspace: the window used most recently on it is focused, or
    /// none; the workspaces are settled. The desktop slides there over the
    /// one duration (`super::slide`).
    pub fn show_workspace(&mut self, index: usize) {
        let duration_us = self.animated(atomos_motion::MICROSECONDS);
        self.show_workspace_within(index, duration_us);
    }

    /// Shows the workspace numbered `index` as [`Self::show_workspace`]
    /// does, the desktop sliding there in `duration_us`.
    pub(super) fn show_workspace_within(&mut self, index: usize, duration_us: i64) {
        let index = index.min(self.management.workspaces.last());
        if self.management.workspaces.active() == index {
            return;
        }
        self.management.workspaces.show(index);
        self.slide_within(index, duration_us);
        self.changed = Changed::Places;
        self.pointer.stale = true;
        let next = self.recent.iter().find(|id| {
            self.index_of(id)
                .is_some_and(|at| self.windows[at].is_shown_on(index))
        });
        match next.cloned() {
            Some(next) => self.focus(&next, super::Ground::Succession),
            None => self.unfocus(),
        }
        self.settle_workspaces();
        self.lay_out_overview();
    }

    /// Moves the window of `window` to the workspace numbered `index` and
    /// shows it there, focused (`move-to-workspace-*`): it stays where it
    /// is on the display while the desktop slides beneath it. On another
    /// display than the primary, it stays shown there as the primary's
    /// workspace changes (`Desktop::move_to_workspace`).
    pub fn carry_to_workspace(&mut self, window: &ObjectId, index: usize) {
        let shown = self.management.workspaces.active();
        self.move_to_workspace(window, index, true);
        let elsewhere = self.index_of(window).is_some_and(|at| {
            self.windows[at].location.is_some() && !self.is_on_primary(&self.windows[at])
        });
        if !elsewhere && self.management.workspaces.active() != shown {
            self.carry_along(window);
        }
    }

    /// Asks the client of the window of `window` to close it, and whether
    /// it answers: a client that does not close its window and does not
    /// answer either is shown as not responding (`liveness`), as mutter
    /// checks a window it was asked to close. Asked while the overview
    /// shows it, it departs from the overview's layout at once, without
    /// waiting for its client, and comes back where its client has not
    /// taken it away by the end of its fade.
    pub fn close(&mut self, window: &ObjectId) {
        if let Some(index) = self.index_of(window) {
            self.windows[index].toplevel.send_close();
            let surface = self.windows[index].toplevel.wl_surface().clone();
            self.want_answer_of(&surface, Awaited::Close);
            self.depart(window);
        }
    }

    /// The window with the focus.
    #[must_use]
    pub fn active_window(&self) -> Option<&Window> {
        self.index_of(self.active.as_ref()?)
            .map(|index| &self.windows[index])
    }

    /// Whether the overview's component of the shell has a window shown to
    /// take the keyboard, or is awaited to show it (`ready`): either way
    /// the overview's keys are the component's, never the compositor's.
    #[must_use]
    pub fn has_overview_component(&self) -> bool {
        self.overview_surface().is_some() || self.awaits_overview_component()
    }

    /// Moves the window of `window` to the workspace numbered `index`, the
    /// last where there is no such workspace, showing that workspace where
    /// `follow` says so; the focus stays on the workspace shown otherwise.
    /// A window on another display than the primary shows every workspace
    /// and is moved to none: followed, the workspace asked for is shown
    /// with it (`super::slide`).
    pub(super) fn move_to_workspace(&mut self, window: &ObjectId, index: usize, follow: bool) {
        // A modal dialog goes where its parent goes, and takes it along
        // ([`super::dialog`]).
        let Some(at) = self.index_of(window).map(|at| self.attached_root(at)) else {
            return;
        };
        let window = &self.windows[at].toplevel.wl_surface().id();
        let index = index.min(self.management.workspaces.last());
        let placed = &self.windows[at];
        if placed.part.is_none() && placed.location.is_some() && !self.is_on_primary(placed) {
            if follow {
                self.show_workspace(index);
                self.focus(window, super::Ground::Input);
            }
            return;
        }
        if self.windows[at].part.is_some() || self.windows[at].workspace == index {
            return;
        }
        self.windows[at].workspace = index;
        self.windows[at].put_on = index;
        self.windows[at].displaced = false;
        self.end_grabs_of(window);
        self.changed = Changed::Places;
        self.pointer.stale = true;
        self.follow_parents();
        let shown = self.management.workspaces.active();
        if follow {
            self.focus(window, super::Ground::Input);
        } else if let Some(active) = self.active.clone()
            && self
                .index_of(&active)
                .is_some_and(|active| self.windows[active].workspace != shown)
        {
            self.focus_next_on_workspace(&active);
        }
        // The focus may have raised it, and the stack moved beneath it.
        let at = self.index_of(window).unwrap_or(at);
        self.tell_window(at);
        self.settle_workspaces();
        self.lay_out_overview();
    }

    /// The workspaces settled as gnome-shell's tracker settles them, the
    /// windows renumbered with them; the shell is told what changed. A
    /// window on another display than the primary, shown on every
    /// workspace, holds none, as gnome-shell's tracker passes over a window
    /// on all workspaces. While the desktop slides between workspaces, or
    /// the fingers hold it, an empty one is added at the end where one is
    /// wanted, which moves no workspace, but none is taken away -- that
    /// would renumber those drawn moving --, and they are settled whole
    /// once it rests (`super::slide`).
    ///
    /// Each workspace is found occupied once: a window on one that a
    /// window of the primary display already holds is passed over. The
    /// workspaces are settled at every window mapped, and which display a
    /// window is on is read from its surfaces' geometry: read for every
    /// window, a flood of an application's windows is charged time
    /// quadratic in their number (the shell's test of two hundred
    /// windows).
    pub(super) fn settle_workspaces(&mut self) {
        let mut occupied: Vec<usize> = Vec::new();
        for window in &self.windows {
            if window.location.is_none()
                || window.part.is_some()
                || occupied.contains(&window.workspace)
            {
                continue;
            }
            if self.is_on_primary(window) {
                occupied.push(window.workspace);
            }
        }
        let mut settled = self.management.workspaces;
        let renumbering = settled.settle(occupied.iter().copied());
        if !renumbering.is_identity() && self.is_sliding() {
            self.management.workspaces.grow(occupied);
            self.tell_workspaces();
            return;
        }
        self.management.workspaces = settled;
        if !renumbering.is_identity() {
            // A window not shown takes the workspace shown when it is shown
            // again, and the shell's own stand on none.
            for index in 0..self.windows.len() {
                let window = &self.windows[index];
                if window.location.is_none() || window.part.is_some() {
                    continue;
                }
                let after = renumbering.of(window.workspace);
                if after != window.workspace {
                    if window.put_on == window.workspace {
                        self.windows[index].put_on = after;
                    }
                    self.windows[index].workspace = after;
                    self.tell_window(index);
                }
            }
        }
        if !renumbering.is_identity() {
            self.rest_at_active();
        }
        self.tell_workspaces();
    }

    /// Records for the shell the workspaces as they are, where they changed.
    fn tell_workspaces(&mut self) {
        let change = self.told_workspaces();
        if self.management.told_workspaces.as_ref() != Some(&change) {
            self.management.told_workspaces = Some(change.clone());
            self.record(change);
            self.changed = Changed::Places;
        }
        self.tell_position();
    }
}

/// Gives `window`'s toplevel the states of its layout, and `size`, as its
/// next configure: the states the window manager decides, activated and
/// resizing kept as they are.
pub(super) fn pend_layout(window: &Window, size: Option<Size<Logical>>) {
    let mut states: Vec<xdg_toplevel::State> = Vec::new();
    if window.fullscreen {
        states.push(xdg_toplevel::State::Fullscreen);
    }
    match window.mode {
        Mode::Floating => {}
        Mode::Maximised => states.push(xdg_toplevel::State::Maximized),
        Mode::Tiled(half) => states.extend([
            match half {
                Side::Left => xdg_toplevel::State::TiledLeft,
                Side::Right => xdg_toplevel::State::TiledRight,
            },
            xdg_toplevel::State::TiledTop,
            xdg_toplevel::State::TiledBottom,
        ]),
    }
    window.toplevel.with_pending(|pending| {
        // The states the window manager decides; activated, resizing and
        // suspended are kept as they are.
        pending.states.retain(|state| {
            matches!(
                state,
                xdg_toplevel::State::Activated
                    | xdg_toplevel::State::Resizing
                    | xdg_toplevel::State::Suspended
            )
        });
        pending.states.extend(states);
        pending.size = size;
    });
}

/// Whether `acknowledged` lays a window out as `sent` does: the same size
/// and the same states, whether it is activated, being resized or
/// suspended aside.
/// A window takes its new place once its client acknowledged a configure
/// that lays it out so, whichever of them it was.
fn same_layout(acknowledged: &ToplevelConfigure, sent: &ToplevelConfigure) -> bool {
    let layout = |configure: &ToplevelConfigure| -> Vec<xdg_toplevel::State> {
        configure
            .states
            .iter()
            .copied()
            .filter(|state| {
                !matches!(
                    state,
                    xdg_toplevel::State::Activated
                        | xdg_toplevel::State::Resizing
                        | xdg_toplevel::State::Suspended
                )
            })
            .collect()
    };
    acknowledged.size == sent.size && layout(acknowledged) == layout(sent)
}
