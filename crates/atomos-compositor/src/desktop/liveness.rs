// SPDX-License-Identifier: GPL-3.0-or-later

//! Follows `gnome-shell`: `js/ui/closeDialog.js`; the dialog shown by the shell's component, and
//! only once a ping went unanswered for the bound, never on a timer alone.
//!
//! Whether each client answers: a client whose main loop hangs is noticed,
//! and is never left frozen on the screen with the person only guessing.
//!
//! The compositor asks a client whether it is alive with xdg-shell's
//! `xdg_wm_base.ping`, which a client "must respond to ... with a pong
//! request" -- one a client's main loop sends between two of its frames,
//! so that a loop held for seconds is one that does not answer. It asks
//! only where the person or the desktop waits for the client, never on a
//! timer (the rulebook's R22.5, idle means silent): when it is sent a
//! press of a key or a button ([`Desktop::want_answer`]), is asked to close
//! a window, or -- a component of the shell -- when its surface is due to
//! show (the overview opened, the switcher's list shown, the close dialog
//! shown). It asks on the `xdg_wm_base` the client bound, whether or not a
//! window of it is shown: the shell's components show their windows only
//! once told, so that one whose loop hangs shows none to ask on. It never
//! asks on a window's mapping or on plain focus, which
//! gave mutter its false alarms while apps loaded (mutter MR !1182). A
//! client is asked at most once until it answers, so that input sent to a
//! hung client cannot push its deadline back; after
//! [`ANSWER_BOUND_US`] without the answer, it is unanswered
//! ([`Liveness::expire`]), and it is a client that answers again the moment
//! its pong comes, however late ([`Desktop::answered`]) -- mutter forgets
//! a ping once it timed out, and needs new input to notice an app came
//! back.
//!
//! What follows depends on who the client is, read from the access it was
//! inserted with, never from what it says:
//!
//! - **a component of the shell** -- a client the grant judged one of
//!   `atomos_programs::SHELL_PARTS` by its unit (`shell::grant`) -- is
//!   ended at once, as Force Quit ends an application
//!   ([`Desktop::end_client`]), through the pidfd the kernel named as it
//!   connected; its unit, which starts it again whenever it ends by itself
//!   and counts a `SIGKILL` as such an end (`Restart=on-failure`), starts
//!   it again with its backoff, as a component that crashed is (the
//!   rulebook's R22.38); meanwhile the compositor's own fallback serves, as
//!   without the component (decision 0232). A part of the session is never
//!   left frozen. The compositor runs as the person, as every part does, so
//!   the kernel lets it signal a part without a capability.
//! - **an application** is shown as not responding, as GNOME shows it: its
//!   windows darkened by [`DIMMED`], and the close dialog
//!   (`ShellRole::CloseDialog`, gnome-shell's `CloseDialog`) over the one
//!   with the focus, with Wait and Force Quit. Wait asks again, and the
//!   dialog comes back only once that question too went unanswered for the
//!   bound -- never on a timer alone, which showed gnome-shell's dialog
//!   over an app that had answered (gnome-shell#7110). Force Quit ends the
//!   app ([`Desktop::end_client`]), at the person's word alone
//!   ([`Desktop::force_quit`]). The dialog takes the keyboard only
//!   while its window has the focus, and covers only its window: another
//!   window keeps its keys (mutter#434, gnome-shell#5781).
//! - **any other privileged client** sent a key or a press -- the greeter,
//!   the launcher, the lock screen, and the banners' component, which no
//!   one starts yet -- is said to the journal, and nothing more is done to
//!   it here: it is asked again at its next input. Ending one is safe only
//!   where something starts it again, which the session's units will
//!   (00-sessioncompose): a lock screen ended with nothing to start it again
//!   would keep the person out for good.
//! - **a kiosk's program** is said to the journal and shown as it is: no
//!   one at a kiosk is there to wait for it or end it.
//!
//! Each missed answer, each answer that came late, each end and each choice
//! of the person is a line of the journal.

use std::collections::HashMap;
use std::hash::Hash;

use atomos_graphics::Colour;
use atomos_journal::Priority;
use atomos_journal::message::compositor::{
    COMPOSITOR_CLIENT_ENDED, COMPOSITOR_CLIENT_NOT_RESPONDING, COMPOSITOR_CLIENT_RESPONDING,
    COMPOSITOR_CLIENT_WAITED_FOR, COMPOSITOR_SHELL_PART_ENDED,
};
use atomos_syscall::process::pidfd_send_signal;
use atomos_syscall_process::Errno;
use atomos_syscall_process::process::Signal;
use atomos_wayland::access::{self, Access, ClientAccess};
use atomos_wayland::geometry::{Logical, Point, Rectangle, Size};
use atomos_wayland::naming::{ClientName, ForeignName};
use atomos_wayland_protocols::role::ShellRole;
use atomos_wayland_protocols::wayland::server::wl_surface::WlSurface;
use atomos_wayland_server::{Client, Resource as _};
use atomos_wayland_server::{ClientId, DisconnectReason};

use super::{Changed, Desktop, Placed, ShellSurface, WindowNumber, translucent};

/// How long a client has to answer a ping, in microseconds: 5 s, mutter's
/// `check-alive-timeout` (`org.gnome.mutter`, its default), after which
/// GNOME tells the person a window is not responding. A liveness bound
/// (CONTRIBUTING §5d rule 45): it ends a wait that would otherwise last as
/// long as the client's hang. A client answers from its main loop, between
/// two frames of milliseconds, so that load lengthens the answer by what
/// it lengthens a frame; only a main loop held for seconds reaches it.
pub const ANSWER_BOUND_US: i64 = 5_000_000;

/// How much darker a window of a client that does not answer is drawn: a
/// third of black over it, as gnome-shell's close dialog darkens its
/// window by a brightness of -0.3 (`js/ui/closeDialog.js`).
pub const DIMMED: f64 = 0.3;

/// Where a client's last ping stands.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Wait {
    /// Sent at this time, in microseconds of `CLOCK_MONOTONIC`, and not
    /// answered yet: the bound runs from it.
    Awaiting(i64),
    /// Sent at this time, and unanswered past the bound.
    Unanswered(i64),
}

/// How a client answered.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Answer {
    /// Within the bound.
    InTime,
    /// After the bound: it was unanswered, this long after the ping, in
    /// microseconds.
    Late(i64),
}

/// Each client's last ping, by its identity: the bookkeeping alone, which
/// the desktop sends the pings for and acts on.
#[derive(Debug)]
pub(super) struct Liveness<K> {
    waits: HashMap<K, Wait>,
}

impl<K> Default for Liveness<K> {
    fn default() -> Self {
        Self {
            waits: HashMap::new(),
        }
    }
}

impl<K: Eq + Hash + Clone> Liveness<K> {
    /// Whether `client` is to be pinged at `now_us`: where no ping of it is
    /// out, one is from now on, and the answer is true; where one is, its
    /// deadline stands, and the answer is false.
    pub(super) fn ping(&mut self, client: K, now_us: i64) -> bool {
        if self.waits.contains_key(&client) {
            return false;
        }
        self.waits.insert(client, Wait::Awaiting(now_us));
        true
    }

    /// `client` answered its last ping, at `now_us`: how, where a ping was
    /// out.
    pub(super) fn answered(&mut self, client: &K, now_us: i64) -> Option<Answer> {
        Some(match self.waits.remove(client)? {
            Wait::Awaiting(_) => Answer::InTime,
            Wait::Unanswered(sent_us) => Answer::Late(now_us.saturating_sub(sent_us)),
        })
    }

    /// The person chose to wait for `client`, at `now_us`: where it is
    /// unanswered, it is asked again from now, and the answer is true -- the
    /// caller sends the ping.
    pub(super) fn wait(&mut self, client: &K, now_us: i64) -> bool {
        match self.waits.get_mut(client) {
            Some(wait @ Wait::Unanswered(_)) => {
                *wait = Wait::Awaiting(now_us);
                true
            }
            Some(Wait::Awaiting(_)) | None => false,
        }
    }

    /// When the first ping out reaches the bound, where one is out.
    #[must_use]
    pub(super) fn deadline(&self) -> Option<i64> {
        self.waits
            .values()
            .filter_map(|wait| match wait {
                Wait::Awaiting(sent_us) => Some(sent_us.saturating_add(ANSWER_BOUND_US)),
                Wait::Unanswered(_) => None,
            })
            .min()
    }

    /// Every client whose ping went unanswered for the bound by `now_us`,
    /// unanswered from now on, oldest ping first.
    pub(super) fn expire(&mut self, now_us: i64) -> Vec<K> {
        let mut expired: Vec<(i64, K)> = Vec::new();
        for (client, wait) in &mut self.waits {
            if let Wait::Awaiting(sent_us) = *wait
                && now_us.saturating_sub(sent_us) >= ANSWER_BOUND_US
            {
                *wait = Wait::Unanswered(sent_us);
                expired.push((sent_us, client.clone()));
            }
        }
        expired.sort_by_key(|(sent_us, _)| *sent_us);
        expired.into_iter().map(|(_, client)| client).collect()
    }

    /// Whether `client` is unanswered: its last ping went past the bound.
    #[must_use]
    pub(super) fn is_unanswered(&self, client: &K) -> bool {
        matches!(self.waits.get(client), Some(Wait::Unanswered(_)))
    }

    /// Forgets every client `kept` does not keep: the ones gone.
    pub(super) fn retain(&mut self, mut kept: impl FnMut(&K) -> bool) {
        self.waits.retain(|client, _| kept(client));
    }
}

/// Who a client that does not answer is, as far as what follows goes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Kind {
    /// A component of the shell, in its role: one that is ended is started
    /// again by its unit.
    Part(ShellRole),
    /// Any other privileged client: the greeter, the launcher, the lock
    /// screen, the banners' component, which nothing starts again.
    Privileged(ShellRole),
    /// An application: a client of the public socket or of a sandbox's.
    Application,
}

/// Who `client` is, by the access it was inserted with.
fn kind_of(client: &Client) -> Kind {
    kind_of_access(&access::access_of(client))
}

/// Who a client of `access` is: a part of the shell only where its role is
/// one of `atomos_programs::SHELL_PARTS`, which only the grant gives a
/// connection, by the unit that runs its process -- never the greeter, the
/// lock screen or an application.
fn kind_of_access(access: &Access) -> Kind {
    match access {
        Access::Shell(role) if atomos_programs::SHELL_PARTS.contains(&role.word()) => {
            Kind::Part(*role)
        }
        Access::Shell(role) => Kind::Privileged(*role),
        Access::Public | Access::Sandboxed(_) => Kind::Application,
    }
}

impl Desktop {
    /// `client` is to be asked whether it answers, with the next pings sent
    /// ([`Self::send_pings`]): it was sent a press, or asked to close a
    /// window.
    pub(super) fn want_answer(&mut self, client: ClientId) {
        let new = Some(client).filter(|client| !self.unanswered.wanted.contains(client));
        self.unanswered.wanted.extend(new);
    }

    /// The client of `surface` is to be asked whether it answers
    /// ([`Self::want_answer`]).
    pub(super) fn want_answer_of(&mut self, surface: &WlSurface) {
        let client = surface.client().map(|client| client.id());
        let new = client.filter(|client| !self.unanswered.wanted.contains(client));
        self.unanswered.wanted.extend(new);
    }

    /// The component playing `part` is to be asked whether it answers: its
    /// surface is due to show. It is found by its connection's role, not by
    /// a window, which it shows only once told.
    pub(super) fn want_part_answer(&mut self, part: ShellSurface) {
        let clients: Vec<ClientId> = self
            .xdg
            .bound_clients()
            .filter(|client| access::role_of(client).and_then(ShellSurface::of) == Some(part))
            .map(|client| client.id())
            .collect();
        for client in clients {
            self.want_answer(client);
        }
    }

    /// Sends, at `now_us`, a ping to every client asked for since the last
    /// call that has no ping out, on the `xdg_wm_base` it bound, whether or
    /// not a window of it is shown. A client that bound none cannot be
    /// asked, and is not.
    pub fn send_pings(&mut self, now_us: i64) {
        for client in std::mem::take(&mut self.unanswered.wanted) {
            if self.unanswered.liveness.ping(client.clone(), now_us)
                && self.xdg.ping_client(&client).is_none()
            {
                self.unanswered.liveness.retain(|its| *its != client);
            }
        }
    }

    /// When the first ping out reaches the bound.
    #[must_use]
    pub fn answer_deadline(&self) -> Option<i64> {
        self.unanswered.liveness.deadline()
    }

    /// Marks, at `now_us`, every client whose ping went unanswered for the
    /// bound, and says each: an application is shown as not responding, a
    /// component of the shell is ended through the pidfd its connection
    /// carries.
    pub fn expire_pings(&mut self, now_us: i64) {
        let bound_ms = ANSWER_BOUND_US / 1000;
        self.forget_gone_clients();
        let expired: Vec<(ClientId, Client, String)> = self
            .unanswered
            .liveness
            .expire(now_us)
            .into_iter()
            .filter_map(|client| {
                let handle = self.connected(&client)?;
                Some((client.clone(), handle, self.named_client(&client)))
            })
            .collect();
        for (client, handle, named) in expired {
            match kind_of(&handle) {
                Kind::Part(role) => {
                    let ended = self.end_client(&handle);
                    self.said.push((
                        ended.priority(Priority::Warning),
                        &COMPOSITOR_SHELL_PART_ENDED,
                        format!(
                            "the desktop shell's {} did not answer a ping within {bound_ms} ms: {}",
                            role.word(),
                            ended.said()
                        ),
                    ));
                }
                Kind::Privileged(role) => {
                    self.said.push((
                        Priority::Warning,
                        &COMPOSITOR_CLIENT_NOT_RESPONDING,
                        format!(
                            "the {} did not answer a ping within {bound_ms} ms; it is asked \
                             again at its next input",
                            role.word()
                        ),
                    ));
                    self.unanswered.liveness.retain(|its| *its != client);
                }
                Kind::Application if self.is_kiosk() => self.said.push((
                    Priority::Warning,
                    &COMPOSITOR_CLIENT_NOT_RESPONDING,
                    format!(
                        "{named} did not answer a ping within {bound_ms} ms; a kiosk shows its \
                         program as it is"
                    ),
                )),
                Kind::Application => {
                    self.said.push((
                        Priority::Warning,
                        &COMPOSITOR_CLIENT_NOT_RESPONDING,
                        format!(
                            "{named} did not answer a ping within {bound_ms} ms: \
                             shown as not responding"
                        ),
                    ));
                    self.unanswered_changed();
                }
            }
        }
    }

    /// `client` answered its ping: where it had been unanswered, it is
    /// responding again, which is said and shown.
    pub(super) fn client_answered(&mut self, client: &ClientId) {
        let now_us = self.dispatched_us;
        let answer = self.unanswered.liveness.answered(client, now_us);
        if let Some(Answer::Late(after_us)) = answer {
            let named = self.named_client(client);
            self.said.push((
                Priority::Notice,
                &COMPOSITOR_CLIENT_RESPONDING,
                format!(
                    "{named} answers again, {} ms after its ping",
                    after_us / 1000
                ),
            ));
            self.unanswered_changed();
        }
    }

    /// Whether the client of the window `window` is shown as unanswered: a
    /// kiosk shows its program as it is, with no one to choose for it.
    pub(super) fn is_unanswered(&self, window: &super::Window) -> bool {
        !self.is_kiosk()
            && window
                .toplevel
                .wl_surface()
                .client()
                .is_some_and(|client| self.unanswered.liveness.is_unanswered(&client.id()))
    }

    /// The window the close dialog is shown over: the window with the
    /// focus, an application's, whose client is unanswered, while the
    /// overview is not shown and the session not locked.
    #[must_use]
    pub fn close_dialog_window(&self) -> Option<WindowNumber> {
        if self.management.overview.shown || self.is_locked() {
            return None;
        }
        let window = &self.windows[self.index_of(self.active.as_ref()?)?];
        (window.part.is_none() && window.number.0 != 0 && self.is_unanswered(window))
            .then_some(window.number)
    }

    /// The close dialog's window, `surface`, was shown: where a window is
    /// to be shown with the dialog, the dialog takes the keyboard that
    /// window would have, and its component is asked whether it answers --
    /// its surface just came to show. Its component shows the window only
    /// once told (`atomos-shell`'s `close_dialog`), so this is the moment
    /// in the person's sight.
    pub(super) fn close_dialog_mapped(&mut self, surface: &WlSurface) {
        if self.close_dialog_window().is_none() {
            return;
        }
        self.want_answer_of(surface);
        self.focus_keyboard();
    }

    /// The close dialog's surface, where it is shown: its component's
    /// window, mapped, while a window is shown with the dialog.
    pub(super) fn close_dialog_surface(&self) -> Option<WlSurface> {
        self.close_dialog_window()?;
        self.windows
            .iter()
            .find(|window| {
                window.part == Some(ShellSurface::CloseDialog) && window.location.is_some()
            })
            .map(|window| window.toplevel.wl_surface().clone())
    }

    /// Where the close dialog, `size` large, goes: centred over the window
    /// it is shown over, kept on the output; centred on the output while
    /// it is over none.
    pub(super) fn close_dialog_place(&self, size: Size<Logical>) -> Point<Logical> {
        let output = self.output_rect();
        let over = self
            .close_dialog_window()
            .and_then(|number| {
                let window = self
                    .windows
                    .iter()
                    .find(|window| window.number == number && window.part.is_none())?;
                Some(Rectangle::new(
                    window.location?,
                    self.geometry(window.toplevel.wl_surface()).size,
                ))
            })
            .unwrap_or(output);
        let along = |start: i32, length: i32, inner: i32, out_start: i32, out_length: i32| {
            let centred = start.saturating_add((length - inner) / 2);
            let last = out_start.saturating_add(out_length - inner).max(out_start);
            centred.clamp(out_start, last)
        };
        Point::new(
            along(
                over.location.x,
                over.size.width,
                size.width,
                output.location.x,
                output.size.width,
            ),
            along(
                over.location.y,
                over.size.height,
                size.height,
                output.location.y,
                output.size.height,
            ),
        )
    }

    /// What is drawn over `window`, whose client does not answer: a third
    /// of black ([`DIMMED`]), and, where it is the window with the focus,
    /// the close dialog directly above it.
    pub(super) fn place_unanswered(&self, window: &super::Window, placed: &mut Vec<Placed>) {
        let size = self.geometry(window.toplevel.wl_surface()).size;
        placed.extend(window.location.map(|at| Placed::Fill {
            rect: Rectangle::new(at, size),
            colour: dimming(),
        }));
        if self.close_dialog_window() != Some(window.number) {
            return;
        }
        if let Some(dialog) = self.windows.iter().find(|dialog| {
            dialog.part == Some(ShellSurface::CloseDialog) && dialog.location.is_some()
        }) {
            let root = dialog.toplevel.wl_surface();
            let at = self.close_dialog_place(self.geometry(root).size);
            placed.push(Placed::Surface {
                root: root.clone(),
                at,
                clip: None,
                shadow: false,
                into: None,
                opacity: 1.0,
            });
            self.place_popups_of(root, 1.0, placed);
        }
    }

    /// The person chose, in the close dialog, to wait for the window
    /// numbered `number`, at `now_us`: its client is asked again, and the
    /// dialog hidden until that question goes unanswered too. A number
    /// other than the dialog's is ignored.
    pub fn wait_for(&mut self, number: WindowNumber, now_us: i64) {
        let Some((client, named)) = self
            .dialog_window(number)
            .map(|(client, window)| (client, named(window)))
        else {
            return;
        };
        // Unanswered, as the dialog's window's client is: asked again.
        let _asked = self.unanswered.liveness.wait(&client, now_us);
        self.said.push((
            Priority::Info,
            &COMPOSITOR_CLIENT_WAITED_FOR,
            format!("the person waits for {named}: it is asked again"),
        ));
        let _serial = self.xdg.ping_client(&client);
        self.unanswered_changed();
    }

    /// The person chose, in the close dialog, to end the program of the
    /// window numbered `number`, through the pidfd its connection carries.
    /// A number other than the dialog's, or a client that answered
    /// meanwhile, is ignored: a program that answers is never ended so.
    pub fn force_quit(&mut self, number: WindowNumber) {
        let Some((handle, named)) = self
            .dialog_window(number)
            .and_then(|(_, window)| Some((window.toplevel.wl_surface().client()?, named(window))))
        else {
            return;
        };
        let ended = self.end_client(&handle);
        self.said.push((
            ended.priority(Priority::Notice),
            &COMPOSITOR_CLIENT_ENDED,
            format!("the person ended {named}: {}", ended.said()),
        ));
    }

    /// Ends `client`, which does not answer: the process the kernel named
    /// as it connected is sent `SIGKILL` through its pidfd, never by a bare
    /// process number, and the connection is closed, so that windows held by
    /// a process it forked go too (mutter#1822).
    fn end_client(&self, client: &Client) -> Ended {
        let signalled = client.get_data::<ClientAccess>().and_then(|data| {
            data.process()
                .map(|process| pidfd_send_signal(process, Signal::KILL))
        });
        let ended = Ended::of(signalled);
        // The xdg_wm_base it was asked on names the display, whether or not
        // a window of it is shown.
        self.xdg
            .wm_base_of(&client.id())
            .into_iter()
            .filter_map(|wm_base| wm_base.handle().upgrade())
            .for_each(|handle| {
                handle.kill_client(&client.id(), DisconnectReason::ConnectionClosed);
            });
        ended
    }

    /// The window numbered `number` and its client, where it is the window
    /// the close dialog was told and its client is still unanswered.
    fn dialog_window(&self, number: WindowNumber) -> Option<(ClientId, &super::Window)> {
        if number.0 == 0 || self.shell.told_close_dialog() != number.0 {
            return None;
        }
        let window = self
            .windows
            .iter()
            .find(|window| window.number == number && window.location.is_some())?;
        let client = window.toplevel.wl_surface().client()?.id();
        self.unanswered
            .liveness
            .is_unanswered(&client)
            .then_some((client, window))
    }

    /// Forgets the clients gone: disconnected, or with no `xdg_wm_base`
    /// left to ask them on.
    pub(super) fn forget_gone_clients(&mut self) {
        let clients: Vec<ClientId> = self.xdg.bound_clients().map(|client| client.id()).collect();
        self.unanswered
            .liveness
            .retain(|client| clients.contains(client));
    }

    /// The client of the identity `client`, where it is connected with an
    /// `xdg_wm_base` it could be asked on.
    fn connected(&self, client: &ClientId) -> Option<Client> {
        self.xdg.wm_base_of(client)?.client()
    }

    /// How a journal line names the client of the identity `client`: by a
    /// window of it ([`named`]), or, with none, by who named it as any
    /// line does ([`ClientName`]) -- a claim no window makes is the empty
    /// one --: `claimed="" (no window)`.
    fn named_client(&self, client: &ClientId) -> String {
        self.window_of_client(client).map_or_else(
            || {
                let access = self
                    .connected(client)
                    .map_or(Access::Public, |client| access::access_of(&client));
                format!("{} (no window)", ClientName::of(&access, None))
            },
            named,
        )
    }

    /// What a change of who answers changes: the frame, where windows are
    /// darkened, and the keyboard, which goes to the close dialog or back.
    fn unanswered_changed(&mut self) {
        self.changed = Changed::Places;
        self.pointer.stale = true;
        self.focus_keyboard();
    }

    /// A window of the client of the identity `client`, where one is held.
    pub(super) fn window_of_client(&self, client: &ClientId) -> Option<&super::Window> {
        self.windows.iter().find(|window| {
            window
                .toplevel
                .wl_surface()
                .client()
                .is_some_and(|its| its.id() == *client)
        })
    }
}

/// How a journal line names the client of `window`: by who named it
/// ([`ClientName`]) and the number of its window, and, for an app that
/// claims no application id, by its window's title too, quoted as any name
/// another gave is ([`ForeignName`]): `claimed="" titled "Notes" (window
/// 3)`.
fn named(window: &super::Window) -> String {
    let access = window
        .toplevel
        .wl_surface()
        .client()
        .map_or(Access::Public, |client| access::access_of(&client));
    let claimed = window
        .toplevel
        .app_id()
        .map(|app_id| app_id.as_str().to_owned())
        .filter(|app_id| !app_id.is_empty());
    let name = ClientName::of(&access, claimed.as_deref());
    let number = window.number.0;
    match (&name, window.toplevel.title()) {
        (ClientName::Claimed(_), Some(title)) if claimed.is_none() => format!(
            "{name} titled {} (window {number})",
            ForeignName::new(title.as_str())
        ),
        _ => format!("{name} (window {number})"),
    }
}

/// The colour a window of a client that does not answer is darkened with.
#[must_use]
pub fn dimming() -> Colour {
    translucent(Colour::BLACK, DIMMED)
}

/// What the desktop holds of the clients that do not answer.
#[derive(Debug, Default)]
pub(super) struct Unanswered {
    /// Each client's last ping.
    pub(super) liveness: Liveness<ClientId>,
    /// The clients to be asked with the next pings sent.
    pub(super) wanted: Vec<ClientId>,
}

/// How a client that does not answer was ended ([`Desktop::end_client`]).
#[derive(Debug)]
enum Ended {
    /// `SIGKILL` sent through its process's pidfd, and its connection
    /// closed.
    Signalled,
    /// Its connection closed; no process was named for it.
    Unnamed,
    /// Its connection closed; its process had ended already (`ESRCH`).
    Gone,
    /// Its connection closed; the signal was refused.
    Failed(Errno),
}

impl Ended {
    /// What the signal's answer, where one was sent, says of the end: a
    /// process already gone is no failure, any other refusal -- `EPERM` --
    /// is.
    fn of(signalled: Option<Result<(), Errno>>) -> Self {
        match signalled {
            Some(Ok(())) => Self::Signalled,
            Some(Err(Errno::SRCH)) => Self::Gone,
            Some(Err(error)) => Self::Failed(error),
            None => Self::Unnamed,
        }
    }

    /// How grave it is: `done` where it went as asked, an error where the
    /// process may be left running.
    const fn priority(&self, done: Priority) -> Priority {
        match self {
            Self::Signalled | Self::Unnamed | Self::Gone => done,
            Self::Failed(_) => Priority::Error,
        }
    }

    /// What was done, as a line says it.
    fn said(&self) -> String {
        match self {
            Self::Signalled => "SIGKILL sent through the pidfd of its process, and its \
                               connection closed"
                .to_owned(),
            Self::Unnamed => {
                "its connection closed; no process was named for it, so none is signalled"
                    .to_owned()
            }
            Self::Gone => "its connection closed; its process had ended already".to_owned(),
            Self::Failed(error) => format!(
                "its connection closed; SIGKILL could not be sent through the pidfd of its \
                 process: {}",
                atomos_error::said(error)
            ),
        }
    }
}

#[cfg(test)]
mod tests {
    use atomos_journal::Priority;
    use atomos_syscall_process::Errno;
    use atomos_wayland::access::Access;
    use atomos_wayland_protocols::role::ShellRole;
    use proptest::prelude::*;

    use super::{ANSWER_BOUND_US, Answer, Ended, Kind, Liveness, kind_of_access};

    /// Requirement: only a client the grant judged a part of the shell --
    /// one of `atomos_programs::SHELL_PARTS` -- is ever ended for not
    /// answering; the greeter, the lock screen and every other privileged
    /// role, and every application, never are. Technique: exhaustive over
    /// the roles and the accesses. Oracle: the list of the shell's parts,
    /// and its four parts written out.
    #[test]
    fn only_a_part_of_the_shell_is_ended_never_the_lock_screen_or_an_app() {
        for role in ShellRole::ALL {
            let part = atomos_programs::SHELL_PARTS.contains(&role.word());
            assert_eq!(
                kind_of_access(&Access::Shell(role)),
                if part {
                    Kind::Part(role)
                } else {
                    Kind::Privileged(role)
                },
                "{}",
                role.word()
            );
        }
        // The shell's four parts, written out (decision 0209, the
        // coordinator's ruling of 2026-12-25), apart from the list above.
        for role in [
            ShellRole::Panel,
            ShellRole::Overview,
            ShellRole::Switcher,
            ShellRole::CloseDialog,
        ] {
            assert_eq!(kind_of_access(&Access::Shell(role)), Kind::Part(role));
        }
        for role in [ShellRole::Lock, ShellRole::Greeter] {
            assert_eq!(kind_of_access(&Access::Shell(role)), Kind::Privileged(role));
        }
        assert_eq!(kind_of_access(&Access::Public), Kind::Application);
    }

    /// Requirement: a part whose process is already gone is no failure;
    /// any other refusal of the signal -- `EPERM` -- is an error the
    /// journal says. Technique: equivalence partitioning of the signal's
    /// answer. Oracle: `pidfd_send_signal(2)`'s errors.
    #[test]
    fn a_signal_refused_is_an_error_and_a_process_already_gone_is_not() {
        let done = Priority::Warning;
        let sent = Ended::of(Some(Ok(())));
        assert_eq!(sent.priority(done), done);
        assert!(sent.said().starts_with("SIGKILL sent"));
        let gone = Ended::of(Some(Err(Errno::SRCH)));
        assert_eq!(gone.priority(done), done);
        assert!(gone.said().ends_with("had ended already"));
        let refused = Ended::of(Some(Err(Errno::PERM)));
        assert_eq!(refused.priority(done), Priority::Error);
        assert!(
            refused.said().contains("could not be sent"),
            "{}",
            refused.said()
        );
        let unnamed = Ended::of(None);
        assert_eq!(unnamed.priority(done), done);
        assert!(unnamed.said().contains("no process was named"));
    }

    #[test]
    fn a_ping_is_awaited_until_the_bound_then_unanswered_until_its_answer() {
        // State transition (xdg-shell's ping and pong, the bound of 5 s):
        // none -> awaiting -> unanswered -> answered late -> none.
        let mut liveness = Liveness::default();
        assert!(liveness.ping("app", 1_000));
        assert_eq!(liveness.deadline(), Some(1_000 + ANSWER_BOUND_US));
        assert!(!liveness.is_unanswered(&"app"));
        // Boundary: one microsecond before the bound it is still awaited;
        // at the bound it is unanswered.
        assert_eq!(
            liveness.expire(1_000 + ANSWER_BOUND_US - 1),
            Vec::<&str>::new()
        );
        assert_eq!(liveness.expire(1_000 + ANSWER_BOUND_US), ["app"]);
        assert!(liveness.is_unanswered(&"app"));
        assert_eq!(liveness.deadline(), None);
        // Expired once: not again.
        assert_eq!(
            liveness.expire(1_000 + 3 * ANSWER_BOUND_US),
            Vec::<&str>::new()
        );
        assert_eq!(
            liveness.answered(&"app", 8_001_000),
            Some(Answer::Late(8_000_000))
        );
        assert!(!liveness.is_unanswered(&"app"));
        assert_eq!(liveness.answered(&"app", 8_002_000), None);
    }

    #[test]
    fn a_client_is_asked_once_until_it_answers_and_its_deadline_stands() {
        // A hung client sent more input is not asked again: the first
        // ping's deadline stands, so that input cannot push it back.
        let mut liveness = Liveness::default();
        assert!(liveness.ping("app", 0));
        assert!(!liveness.ping("app", 4_000_000));
        assert_eq!(liveness.deadline(), Some(ANSWER_BOUND_US));
        assert_eq!(liveness.expire(ANSWER_BOUND_US), ["app"]);
        // Unanswered, it is not asked again either: only the person's wait
        // asks again.
        assert!(!liveness.ping("app", 6_000_000));
        assert!(liveness.is_unanswered(&"app"));
    }

    #[test]
    fn an_answer_within_the_bound_is_in_time_and_never_unanswered() {
        // Breaker of the bound: a client answering late, but before the
        // bound, is never marked.
        let mut liveness = Liveness::default();
        assert!(liveness.ping("slow", 0));
        assert_eq!(
            liveness.answered(&"slow", ANSWER_BOUND_US - 1),
            Some(Answer::InTime)
        );
        assert_eq!(liveness.expire(10 * ANSWER_BOUND_US), Vec::<&str>::new());
        assert!(!liveness.is_unanswered(&"slow"));
        // Asked again afterwards, the bound runs from the new ping.
        assert!(liveness.ping("slow", 20_000_000));
        assert_eq!(liveness.deadline(), Some(20_000_000 + ANSWER_BOUND_US));
    }

    #[test]
    fn waiting_asks_an_unanswered_client_again_for_a_whole_bound() {
        // State transition of the person's Wait: unanswered -> awaiting from
        // the wait; a client awaited or not asked is not waited for.
        let mut liveness = Liveness::default();
        assert!(!liveness.wait(&"app", 0));
        assert!(liveness.ping("app", 0));
        assert!(!liveness.wait(&"app", 1));
        assert_eq!(liveness.expire(ANSWER_BOUND_US), ["app"]);
        assert!(liveness.wait(&"app", 7_000_000));
        assert!(!liveness.is_unanswered(&"app"));
        assert_eq!(liveness.deadline(), Some(7_000_000 + ANSWER_BOUND_US));
        assert_eq!(
            liveness.expire(7_000_000 + ANSWER_BOUND_US - 1),
            Vec::<&str>::new()
        );
        assert_eq!(liveness.expire(7_000_000 + ANSWER_BOUND_US), ["app"]);
    }

    #[test]
    fn clients_expire_oldest_ping_first_and_the_gone_are_forgotten() {
        let mut liveness = Liveness::default();
        assert!(liveness.ping("second", 2));
        assert!(liveness.ping("first", 1));
        assert!(liveness.ping("third", 3));
        assert_eq!(liveness.deadline(), Some(1 + ANSWER_BOUND_US));
        assert_eq!(
            liveness.expire(3 + ANSWER_BOUND_US),
            ["first", "second", "third"]
        );
        liveness.retain(|client| *client != "second");
        assert!(liveness.is_unanswered(&"first"));
        assert!(!liveness.is_unanswered(&"second"));
        assert_eq!(liveness.answered(&"second", 10), None);
    }

    /// An event of the bookkeeping, as a property test drives it.
    #[derive(Debug, Clone)]
    enum Event {
        Ping,
        Answer,
        Wait,
        Expire,
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        #[test]
        fn unanswered_means_a_ping_went_unanswered_for_the_whole_bound(
            events in proptest::collection::vec(
                (prop_oneof![
                    Just(Event::Ping),
                    Just(Event::Answer),
                    Just(Event::Wait),
                    Just(Event::Expire),
                ], 0_i64..3_000_000),
                1..60,
            ),
        ) {
            // Invariant (the oracle, xdg-shell's ping and the bound): the
            // client is unanswered exactly when a ping was sent at least the
            // bound before, and no answer came after it -- tracked here by a
            // model of the last ping sent and whether it was answered.
            let mut liveness = Liveness::default();
            let mut now = 0_i64;
            // The model: when the ping out was sent, where one is.
            let mut out: Option<i64> = None;
            let mut marked = false;
            for (event, step) in events {
                now += step;
                match event {
                    Event::Ping => {
                        let sent = liveness.ping(0_u8, now);
                        prop_assert_eq!(sent, out.is_none());
                        if sent {
                            out = Some(now);
                        }
                    }
                    Event::Answer => {
                        let answer = liveness.answered(&0, now);
                        prop_assert_eq!(answer.is_some(), out.is_some());
                        if let Some(Answer::Late(after)) = answer {
                            prop_assert!(marked);
                            prop_assert!(after >= ANSWER_BOUND_US);
                        }
                        out = None;
                        marked = false;
                    }
                    Event::Wait => {
                        let again = liveness.wait(&0, now);
                        prop_assert_eq!(again, marked);
                        if again {
                            out = Some(now);
                            marked = false;
                        }
                    }
                    Event::Expire => {
                        let expired = liveness.expire(now);
                        let due = !marked && out.is_some_and(|sent| now - sent >= ANSWER_BOUND_US);
                        prop_assert_eq!(expired.len(), usize::from(due));
                        marked |= due;
                    }
                }
                prop_assert_eq!(liveness.is_unanswered(&0), marked);
                let deadline = out.filter(|_| !marked).map(|sent| sent + ANSWER_BOUND_US);
                prop_assert_eq!(liveness.deadline(), deadline);
            }
        }
    }
}
