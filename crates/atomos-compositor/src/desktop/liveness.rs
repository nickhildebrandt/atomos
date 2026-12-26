// SPDX-License-Identifier: GPL-3.0-or-later

//! Whether each client answers: a client whose main loop hangs is noticed,
//! and is never left frozen on the screen with the person only guessing.
//!
//! The compositor asks a client whether it is alive with xdg-shell's
//! `xdg_wm_base.ping`, which a client "must respond to ... with a pong
//! request" -- one a client's main loop sends between two of its frames,
//! so that a loop held for seconds is one that does not answer. It asks
//! only where the person or the desktop waits for the client, never on a
//! timer (the rulebook's R22.5, idle means silent): when it is sent a
//! press of a key or a button ([`Desktop::want_answer`]) or a frame of
//! scrolling, when a window of it the person laid out anew is configured
//! -- maximised, restored or tiled by a key or a drag, resized by the
//! pointer ([`Desktop::want_configured_answer`]) --, when it is asked to close a
//! window, or -- a component of the shell -- when its surface is due to
//! show (the overview opened, the switcher's list shown, the close dialog
//! shown). It asks on the `xdg_wm_base` the client bound, whether or not a
//! window of it is shown: the shell's components show their windows only
//! once told, so that one whose loop hangs shows none to ask on. It never
//! asks on a window's mapping, its first configure or plain focus, which
//! gave mutter its false alarms while apps loaded (mutter MR !1182). A
//! client is asked at most once until it answers, so that input sent to a
//! hung client cannot push its deadline back; a scroll or a resize, an event
//! for each of the device's reports, asks it at most once a refresh of the
//! output since its last answer ([`Liveness::is_due`]) -- none more once it
//! stops answering. After [`ANSWER_BOUND_US`] without the answer, it is
//! unanswered ([`Liveness::expire`]), and it is a client that answers again
//! the moment its pong comes, however late ([`Desktop::answered`]) -- mutter
//! forgets a ping once it timed out, and needs new input to notice an app
//! came back.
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
use atomos_syscall::process::pidfd_send_signal;
use atomos_syscall_process::Errno;
use atomos_syscall_process::process::Signal;
use atomos_wayland::access::{self, Access, ClientAccess};
use atomos_wayland::geometry::{Logical, Point, Rectangle, Size};
use atomos_wayland_protocols::role::ShellRole;
use atomos_wayland_protocols::wayland::server::wl_surface::WlSurface;
use wayland_server::backend::{ClientId, DisconnectReason};
use wayland_server::{Client, Resource as _};

use super::responsiveness::{Asked, Awaited, Awaits, Overdue, Record};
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
#[derive(Debug, Clone, PartialEq, Eq)]
struct Wait {
    /// When the bound runs from, in microseconds of `CLOCK_MONOTONIC`: the
    /// ping, or the person's last Wait.
    asked_us: i64,
    /// Whether it went past the bound unanswered.
    unanswered: bool,
    /// What is recorded of the answer the client owes, from its first ping
    /// on, until it answers or goes ([`Record`]): the person's Wait asks
    /// again, but the answer is owed all the same.
    record: Record,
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
/// the desktop sends the pings for and acts on -- and what is recorded of
/// each answer owed, read from the same waits ([`Record`]).
#[derive(Debug)]
pub(super) struct Liveness<K> {
    waits: HashMap<K, Wait>,
    /// When each client still connected last answered, in microseconds of
    /// `CLOCK_MONOTONIC`: what paces the asks of a scroll's or a resize's
    /// stream ([`Self::is_due`]).
    answered_us: HashMap<K, i64>,
    /// What was recorded of the answers owed since the last
    /// [`Self::take_overdue`].
    overdue: Vec<Overdue>,
}

impl<K> Default for Liveness<K> {
    fn default() -> Self {
        Self {
            waits: HashMap::new(),
            answered_us: HashMap::new(),
            overdue: Vec::new(),
        }
    }
}

impl<K: Eq + Hash + Clone> Liveness<K> {
    /// Whether `client`, `asked` for an answer, is to be pinged at
    /// `now_us`: where no ping of it is out, one is from now on, and the
    /// answer is true; where one is, its deadline stands, what it was asked
    /// for is added to its record, and the answer is false.
    pub(super) fn ping(&mut self, client: K, now_us: i64, asked: Asked) -> bool {
        if let Some(wait) = self.waits.get_mut(&client) {
            wait.record.add(asked);
            return false;
        }
        self.waits.insert(
            client,
            Wait {
                asked_us: now_us,
                unanswered: false,
                record: Record::new(now_us, asked),
            },
        );
        true
    }

    /// `client` answered its last ping, at `now_us`: how, where a ping was
    /// out; its record ends answered.
    pub(super) fn answered(&mut self, client: &K, now_us: i64) -> Option<Answer> {
        let wait = self.waits.remove(client)?;
        self.answered_us.insert(client.clone(), now_us);
        self.overdue.extend(wait.record.end(now_us, true));
        Some(if wait.unanswered {
            Answer::Late(now_us.saturating_sub(wait.asked_us))
        } else {
            Answer::InTime
        })
    }

    /// The person chose to wait for `client`, at `now_us`: where it is
    /// unanswered, it is asked again from now, and the answer is true -- the
    /// caller sends the ping. Its record goes on: the answer is owed from
    /// the first ping.
    pub(super) fn wait(&mut self, client: &K, now_us: i64) -> bool {
        match self.waits.get_mut(client) {
            Some(wait) if wait.unanswered => {
                wait.asked_us = now_us;
                wait.unanswered = false;
                true
            }
            Some(_) | None => false,
        }
    }

    /// Whether an ask of `client` paced by `period_us` -- one refresh of the
    /// output it is asked on -- is due at `now_us`: where a ping of it is
    /// out (the ask is added to its record, and asks nothing more), where it
    /// never answered, or where a whole period passed since its last
    /// answer. A stream of events at the device's rate -- a scroll's, a
    /// resize's -- so asks a client at most once a refresh, and the first
    /// event after the client's last answer a refresh ago asks at once.
    #[must_use]
    pub(super) fn is_due(&self, client: &K, now_us: i64, period_us: i64) -> bool {
        self.waits.contains_key(client)
            || self
                .answered_us
                .get(client)
                .is_none_or(|answered_us| now_us.saturating_sub(*answered_us) >= period_us)
    }

    /// When the first ping out reaches the bound, where one is out.
    #[must_use]
    pub(super) fn deadline(&self) -> Option<i64> {
        self.waits
            .values()
            .filter(|wait| !wait.unanswered)
            .map(|wait| wait.asked_us.saturating_add(ANSWER_BOUND_US))
            .min()
    }

    /// When the first answer owed reaches a quarter second unrecorded
    /// ([`UNANSWERED`](atomos_journal::message::UNANSWERED)), where one is
    /// owed ([`Record::due_us`]).
    #[must_use]
    pub(super) fn record_deadline(&self) -> Option<i64> {
        self.waits
            .values()
            .filter_map(|wait| wait.record.due_us())
            .min()
    }

    /// Records, at `now_us`, each answer owed that reached a quarter second
    /// ([`UNANSWERED`](atomos_journal::message::UNANSWERED)) unrecorded,
    /// once: the client has not answered yet.
    pub(super) fn sample(&mut self, now_us: i64) {
        let due = self
            .waits
            .values_mut()
            .filter_map(|wait| wait.record.sample(now_us));
        self.overdue.extend(due);
    }

    /// Every client whose ping went unanswered for the bound by `now_us`,
    /// unanswered from now on, oldest ping first.
    pub(super) fn expire(&mut self, now_us: i64) -> Vec<K> {
        let mut expired: Vec<(i64, K)> = Vec::new();
        for (client, wait) in &mut self.waits {
            if !wait.unanswered && now_us.saturating_sub(wait.asked_us) >= ANSWER_BOUND_US {
                wait.unanswered = true;
                wait.record.mark();
                expired.push((wait.asked_us, client.clone()));
            }
        }
        expired.sort_by_key(|(asked_us, _)| *asked_us);
        expired.into_iter().map(|(_, client)| client).collect()
    }

    /// Whether `client` is unanswered: its last ping went past the bound.
    #[must_use]
    pub(super) fn is_unanswered(&self, client: &K) -> bool {
        self.waits.get(client).is_some_and(|wait| wait.unanswered)
    }

    /// Forgets every client `kept` does not keep, at `now_us`: the ones
    /// gone, whose records end unanswered.
    pub(super) fn retain(&mut self, now_us: i64, mut kept: impl FnMut(&K) -> bool) {
        self.answered_us.retain(|client, _| kept(client));
        let gone: Vec<K> = self
            .waits
            .keys()
            .filter(|client| !kept(client))
            .cloned()
            .collect();
        for client in gone {
            let ended = self
                .waits
                .remove(&client)
                .and_then(|wait| wait.record.end(now_us, false));
            self.overdue.extend(ended);
        }
    }

    /// Lets `client` go unrecorded, to be asked again at its next input:
    /// one that could not be pinged, or a privileged client past the bound,
    /// whose record said it open already.
    pub(super) fn release(&mut self, client: &K) {
        self.waits.remove(client);
    }

    /// What was recorded of the answers owed since the last call, taken.
    pub(super) fn take_overdue(&mut self) -> Vec<Overdue> {
        std::mem::take(&mut self.overdue)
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
    /// ([`Self::send_pings`]): it was sent a press or a frame of scrolling,
    /// a window of it was configured as the person laid it out, it was
    /// asked to close a window, or its surface is due to show -- `awaited`,
    /// which its record names.
    pub(super) fn want_answer(&mut self, client: ClientId, awaited: Awaited) {
        self.unanswered.wanted.push(Wanted {
            client,
            awaited,
            period_us: 0,
        });
    }

    /// `client` is to be asked whether it answers, for `awaited` -- an
    /// event of a stream at the device's rate, a frame of scrolling or a
    /// size of a resize, at `point` --, at most once a refresh of the
    /// output `point` is on since its last answer ([`Liveness::is_due`]):
    /// the coordinator's ruling on livenessscroll's review (2026-12-26),
    /// so that a 1000 Hz wheel asks no more often than the screen draws,
    /// and a hang that begins mid-stream is still asked about within one
    /// refresh.
    pub(super) fn want_paced_answer(
        &mut self,
        client: ClientId,
        awaited: Awaited,
        point: (f64, f64),
    ) {
        let period_us = self.refresh_period_us_at(point);
        self.unanswered.wanted.push(Wanted {
            client,
            awaited,
            period_us,
        });
    }

    /// The window at `index` was configured anew as the person laid it out
    /// -- maximised, restored or tiled by a key or a drag, resized by the
    /// pointer --: its client is to be asked whether it answers
    /// ([`Awaited::Configure`]). The person lays out only a window shown,
    /// configured before: never on its first configure, sent as it maps, nor
    /// on a change of its activation, plain focus (mutter MR !1182): a
    /// client loading its first frame, or one merely focused, is no client
    /// the person waits for; nor on a client's own request to be
    /// maximised or made full screen, which may come as it loads.
    pub(super) fn want_configured_answer(&mut self, index: usize) {
        let surface = self.windows[index].toplevel.wl_surface();
        let client = surface.client().map(|client| client.id());
        let size = self.geometry(surface).size;
        let at = self.windows[index].location.unwrap_or_default();
        let period_us = self.refresh_period_us_at((
            f64::from(at.x) + f64::from(size.width) / 2.0,
            f64::from(at.y) + f64::from(size.height) / 2.0,
        ));
        self.unanswered.wanted.extend(client.map(|client| Wanted {
            client,
            awaited: Awaited::Configure,
            period_us,
        }));
    }

    /// The client of `surface` is to be asked whether it answers, for
    /// `awaited` ([`Self::want_answer`]).
    pub(super) fn want_answer_of(&mut self, surface: &WlSurface, awaited: Awaited) {
        let client = surface.client().map(|client| client.id());
        self.unanswered.wanted.extend(client.map(|client| Wanted {
            client,
            awaited,
            period_us: 0,
        }));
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
            self.want_answer(client, Awaited::Show);
        }
    }

    /// Sends, at `now_us`, a ping to every client asked for since the last
    /// call that has no ping out, once, on the `xdg_wm_base` it bound,
    /// whether or not a window of it is shown; one with a ping out -- sent
    /// now for an earlier want, or before -- has what it was asked for
    /// added to its record. An ask paced to a refresh that comes within a
    /// refresh of the client's last answer asks nothing
    /// (`Liveness::is_due`). A client that bound none cannot be asked,
    /// and is not.
    pub fn send_pings(&mut self, now_us: i64) {
        for wanted in std::mem::take(&mut self.unanswered.wanted) {
            let Wanted {
                client,
                awaited,
                period_us,
            } = wanted;
            if !self.unanswered.liveness.is_due(&client, now_us, period_us) {
                continue;
            }
            let asked = self.asked(&client, awaited);
            if self.unanswered.liveness.ping(client.clone(), now_us, asked)
                && self.xdg.ping_client(&client).is_none()
            {
                self.unanswered.liveness.release(&client);
            }
        }
    }

    /// What `client` is asked for, `awaited`, as its record holds it: with
    /// its application's identifier, read from a window of it, and whether a
    /// window of it is shown on the workspace shown.
    fn asked(&self, client: &ClientId, awaited: Awaited) -> Asked {
        let active = self.management.workspaces.active();
        let of_client = |window: &&super::Window| {
            window
                .toplevel
                .wl_surface()
                .client()
                .is_some_and(|its| its.id() == *client)
        };
        Asked {
            awaits: Awaits::default().with(awaited),
            visible: self
                .windows
                .iter()
                .filter(of_client)
                .any(|window| window.is_shown_on(active)),
            app_id: self
                .window_of_client(client)
                .and_then(|window| window.toplevel.app_id())
                .map(|app_id| app_id.as_str().to_owned())
                .filter(|app_id| !app_id.is_empty()),
        }
    }

    /// When the first ping out reaches the bound.
    #[must_use]
    pub fn answer_deadline(&self) -> Option<i64> {
        self.unanswered.liveness.deadline()
    }

    /// When the first answer owed reaches a quarter second unrecorded
    /// ([`UNANSWERED`](atomos_journal::message::UNANSWERED)), where one is
    /// owed: the deadline its ping armed, sampled at
    /// [`Self::expire_pings`].
    #[must_use]
    pub fn record_deadline(&self) -> Option<i64> {
        self.unanswered.liveness.record_deadline()
    }

    /// What was recorded of the answers owed since the last call, taken
    /// ([`Overdue`]).
    pub fn take_overdue(&mut self) -> Vec<Overdue> {
        self.unanswered.liveness.take_overdue()
    }

    /// Records, at `now_us`, the clients gone and the answers owed for a
    /// quarter second ([`UNANSWERED`](atomos_journal::message::UNANSWERED));
    /// then marks every client whose ping went unanswered for the bound,
    /// and says each: an application is shown as not responding, a
    /// component of the shell is ended through the pidfd its connection
    /// carries.
    pub fn expire_pings(&mut self, now_us: i64) {
        let bound_ms = ANSWER_BOUND_US / 1000;
        self.forget_gone_clients(now_us);
        self.unanswered.liveness.sample(now_us);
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
                        format!(
                            "the shell's {} did not answer a ping within {bound_ms} ms: {}",
                            role.word(),
                            ended.said()
                        ),
                    ));
                }
                Kind::Privileged(role) => {
                    self.said.push((
                        Priority::Warning,
                        format!(
                            "the {} did not answer a ping within {bound_ms} ms; it is asked \
                             again at its next input",
                            role.word()
                        ),
                    ));
                    self.unanswered.liveness.release(&client);
                }
                Kind::Application if self.is_kiosk() => self.said.push((
                    Priority::Warning,
                    format!(
                        "{named} did not answer a ping within {bound_ms} ms; a kiosk shows its \
                         program as it is"
                    ),
                )),
                Kind::Application => {
                    self.said.push((
                        Priority::Warning,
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
        self.want_answer_of(surface, Awaited::Show);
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
        placed.extend(window.location.map(|at| Placed::Shade {
            of: window.toplevel.wl_surface().clone(),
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
            .for_each(|handle| handle.kill_client(client.id(), DisconnectReason::ConnectionClosed));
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

    /// Forgets the clients gone at `now_us`: disconnected, or with no
    /// `xdg_wm_base` left to ask them on; an answer one owed is recorded as
    /// never given.
    pub(super) fn forget_gone_clients(&mut self, now_us: i64) {
        let clients: Vec<ClientId> = self.xdg.bound_clients().map(|client| client.id()).collect();
        self.unanswered
            .liveness
            .retain(now_us, |client| clients.contains(client));
    }

    /// The client of the identity `client`, where it is connected with an
    /// `xdg_wm_base` it could be asked on.
    fn connected(&self, client: &ClientId) -> Option<Client> {
        self.xdg.wm_base_of(client)?.client()
    }

    /// How a journal line names the client of the identity `client`: by a
    /// window of it ([`named`]), or as one with no window.
    fn named_client(&self, client: &ClientId) -> String {
        self.window_of_client(client)
            .map_or_else(|| "an app with no window".to_owned(), named)
    }

    /// What a change of who answers changes: the frame, where windows are
    /// darkened, and the keyboard, which goes to the close dialog or back.
    fn unanswered_changed(&mut self) {
        self.changed = Changed::Places;
        self.pointer.stale = true;
        self.focus_keyboard();
    }

    /// A window of the client of the identity `client`, where one is held.
    fn window_of_client(&self, client: &ClientId) -> Option<&super::Window> {
        self.windows.iter().find(|window| {
            window
                .toplevel
                .wl_surface()
                .client()
                .is_some_and(|its| its.id() == *client)
        })
    }
}

/// How a journal line names the client of `window`: by its application's
/// identifier and the number of its window, or by its window's title where
/// it set no identifier.
fn named(window: &super::Window) -> String {
    let name = window
        .toplevel
        .app_id()
        .map(|app_id| app_id.as_str().to_owned())
        .filter(|app_id| !app_id.is_empty())
        .or_else(|| {
            window
                .toplevel
                .title()
                .map(|title| format!("{:?}", title.as_str()))
        })
        .unwrap_or_else(|| "an app without a name".to_owned());
    format!("{name} (window {})", window.number.0)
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
    /// The clients to be asked with the next pings sent, each with what it
    /// is asked for, in the order wanted: a client wanted twice is pinged
    /// once ([`Liveness::ping`]).
    pub(super) wanted: Vec<Wanted>,
}

/// A client to be asked with the next pings sent.
#[derive(Debug)]
pub(super) struct Wanted {
    /// Who.
    client: ClientId,
    /// What for.
    awaited: Awaited,
    /// One refresh of the output it is asked on, in microseconds, where its
    /// asks are paced to it ([`Liveness::is_due`]); nought where each event
    /// asks.
    period_us: i64,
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

    use super::{
        ANSWER_BOUND_US, Answer, Asked, Awaited, Awaits, Ended, Kind, Liveness, kind_of_access,
    };
    use crate::desktop::responsiveness::Outcome;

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
        assert!(liveness.ping("app", 1_000, Asked::default()));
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
        assert!(liveness.ping("app", 0, Asked::default()));
        assert!(!liveness.ping("app", 4_000_000, Asked::default()));
        assert_eq!(liveness.deadline(), Some(ANSWER_BOUND_US));
        assert_eq!(liveness.expire(ANSWER_BOUND_US), ["app"]);
        // Unanswered, it is not asked again either: only the person's wait
        // asks again.
        assert!(!liveness.ping("app", 6_000_000, Asked::default()));
        assert!(liveness.is_unanswered(&"app"));
    }

    #[test]
    fn an_answer_within_the_bound_is_in_time_and_never_unanswered() {
        // Breaker of the bound: a client answering late, but before the
        // bound, is never marked.
        let mut liveness = Liveness::default();
        assert!(liveness.ping("slow", 0, Asked::default()));
        assert_eq!(
            liveness.answered(&"slow", ANSWER_BOUND_US - 1),
            Some(Answer::InTime)
        );
        assert_eq!(liveness.expire(10 * ANSWER_BOUND_US), Vec::<&str>::new());
        assert!(!liveness.is_unanswered(&"slow"));
        // Asked again afterwards, the bound runs from the new ping.
        assert!(liveness.ping("slow", 20_000_000, Asked::default()));
        assert_eq!(liveness.deadline(), Some(20_000_000 + ANSWER_BOUND_US));
    }

    #[test]
    fn waiting_asks_an_unanswered_client_again_for_a_whole_bound() {
        // State transition of the person's Wait: unanswered -> awaiting from
        // the wait; a client awaited or not asked is not waited for.
        let mut liveness = Liveness::default();
        assert!(!liveness.wait(&"app", 0));
        assert!(liveness.ping("app", 0, Asked::default()));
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
        assert!(liveness.ping("second", 2, Asked::default()));
        assert!(liveness.ping("first", 1, Asked::default()));
        assert!(liveness.ping("third", 3, Asked::default()));
        assert_eq!(liveness.deadline(), Some(1 + ANSWER_BOUND_US));
        assert_eq!(
            liveness.expire(3 + ANSWER_BOUND_US),
            ["first", "second", "third"]
        );
        liveness.retain(10, |client| *client != "second");
        assert!(liveness.is_unanswered(&"first"));
        assert!(!liveness.is_unanswered(&"second"));
        assert_eq!(liveness.answered(&"second", 10), None);
    }

    /// Verifies: R16.4, R22.5. Technique: boundary, state-transition. Oracle: specification.
    ///
    /// An ask paced to a refresh (the coordinator's ruling on
    /// livenessscroll's review, 2026-12-26): due for a client that never
    /// answered; due while a ping of it is out, where it adds to its record
    /// and pings nothing; after an answer, not a microsecond before a
    /// whole refresh, due at it; unpaced, due at once; and forgotten with
    /// the client.
    #[test]
    fn a_paced_ask_is_due_a_refresh_after_the_last_answer() {
        let refresh = 16_666;
        let mut liveness = Liveness::default();
        assert!(liveness.is_due(&"app", 0, refresh), "never answered");
        assert!(liveness.ping("app", 0, a_key()));
        assert!(liveness.is_due(&"app", 1, refresh), "a ping out");
        assert_eq!(liveness.answered(&"app", 2_000), Some(Answer::InTime));
        assert!(!liveness.is_due(&"app", 2_000, refresh));
        assert!(!liveness.is_due(&"app", 2_000 + refresh - 1, refresh));
        assert!(liveness.is_due(&"app", 2_000 + refresh, refresh));
        assert!(liveness.is_due(&"app", 2_000, 0), "unpaced");
        liveness.retain(3_000, |_| false);
        assert!(liveness.is_due(&"app", 3_000, refresh), "gone, forgotten");
    }

    /// What the record of a wait is asked for in these tests: a key.
    fn a_key() -> Asked {
        Asked {
            awaits: Awaits::default().with(Awaited::Press),
            visible: true,
            app_id: Some("org.example.App".to_owned()),
        }
    }

    /// Verifies: R16.4, R22.5. Technique: state-transition. Oracle: specification.
    ///
    /// One asker (the coordinator's ruling of 2026-12-26): what is
    /// recorded of an answer owed and what marks a client unanswered are
    /// read from one wait, counted from one ping -- recorded open at a
    /// quarter second, marked at the bound, and, the person's Wait asking
    /// again, the record goes on from the first ping: the answer, in time
    /// for the bound of the Wait, is owed eight seconds.
    #[test]
    fn a_wait_is_recorded_and_marked_from_its_one_ping() {
        let mut liveness = Liveness::default();
        assert!(liveness.ping("app", 1_000, a_key()));
        // Asked again while it owes the answer: no ping; added to the record.
        let closing = Asked {
            awaits: Awaits::default().with(Awaited::Close),
            visible: false,
            app_id: None,
        };
        assert!(!liveness.ping("app", 100_000, closing));
        assert_eq!(liveness.record_deadline(), Some(251_000));
        liveness.sample(250_999);
        assert_eq!(liveness.take_overdue(), []);
        liveness.sample(251_000);
        let open = liveness.take_overdue();
        assert_eq!(open.len(), 1, "{open:?}");
        assert_eq!(open[0].outcome, Outcome::Pending);
        assert_eq!(open[0].unanswered, std::time::Duration::from_millis(250));
        assert_eq!(open[0].awaits.to_string(), "press close");
        assert_eq!(open[0].app_id, "org.example.App");
        assert_eq!(liveness.record_deadline(), None, "recorded once");
        // Marked at the bound, from the same ping.
        assert_eq!(liveness.deadline(), Some(1_000 + ANSWER_BOUND_US));
        assert_eq!(liveness.expire(1_000 + ANSWER_BOUND_US), ["app"]);
        // The person waits: asked again, the bound from now, the record on.
        assert!(liveness.wait(&"app", 7_001_000));
        liveness.sample(7_001_000);
        assert_eq!(liveness.take_overdue(), []);
        assert_eq!(
            liveness.answered(&"app", 8_001_000),
            Some(Answer::InTime),
            "within the Wait's bound"
        );
        let late = liveness.take_overdue();
        assert_eq!(late.len(), 1, "{late:?}");
        assert_eq!(
            (late[0].outcome, late[0].unanswered),
            (Outcome::Late, std::time::Duration::from_secs(8))
        );
        assert_eq!(liveness.take_overdue(), [], "taken");
    }

    /// Verifies: R16.4. Technique: partition. Oracle: specification.
    ///
    /// How a wait ends: a client gone owing its answer is recorded as
    /// never answering -- but for one asked to close alone and gone before
    /// it was ever marked, which did as it was asked; marked first, the
    /// person's Wait after it or not, it is --; one let go to be asked
    /// again (a privileged client past the bound, or one that could not be
    /// pinged) is not recorded again.
    #[test]
    fn a_client_gone_owing_its_answer_is_recorded_as_never_answering() {
        let mut liveness = Liveness::default();
        let close = Asked {
            awaits: Awaits::default().with(Awaited::Close),
            visible: true,
            app_id: None,
        };
        assert!(liveness.ping("gone", 0, a_key()));
        assert!(liveness.ping("closed", 0, close.clone()));
        assert!(liveness.ping("released", 0, a_key()));
        liveness.release(&"released");
        liveness.retain(400_000, |client| *client == "kept");
        let gone = liveness.take_overdue();
        assert_eq!(gone.len(), 1, "{gone:?}");
        assert_eq!(
            (gone[0].outcome, gone[0].unanswered, gone[0].awaits),
            (
                Outcome::Never,
                std::time::Duration::from_millis(400),
                Awaits::default().with(Awaited::Press)
            )
        );
        // Asked to close alone, marked hung at the bound, and gone only as
        // it was ended: recorded.
        assert!(liveness.ping("hung", 0, close.clone()));
        assert_eq!(liveness.expire(ANSWER_BOUND_US), ["hung"]);
        liveness.retain(6_000_000, |_| false);
        let ended = liveness.take_overdue();
        assert_eq!(ended.len(), 1, "{ended:?}");
        assert_eq!(
            (ended[0].outcome, ended[0].awaits),
            (Outcome::Never, Awaits::default().with(Awaited::Close))
        );
        // Asked to close alone, marked, waited for by the person -- asked
        // again, unmarked now -- and gone at last: marked once, recorded.
        assert!(liveness.ping("saving", 0, close));
        assert_eq!(liveness.expire(ANSWER_BOUND_US), ["saving"]);
        assert!(liveness.wait(&"saving", 6_000_000));
        assert!(!liveness.is_unanswered(&"saving"));
        liveness.retain(12_000_000, |_| false);
        let waited = liveness.take_overdue();
        assert_eq!(waited.len(), 1, "{waited:?}");
        assert_eq!(
            (waited[0].outcome, waited[0].unanswered),
            (Outcome::Never, std::time::Duration::from_secs(12))
        );
        assert_eq!(liveness.answered(&"released", 500_000), None);
        assert_eq!(liveness.take_overdue(), []);
    }

    /// An event of the bookkeeping, as a property test drives it.
    #[derive(Debug, Clone)]
    enum Event {
        Ping,
        Answer,
        Wait,
        Expire,
    }

    /// An event of a wait's record, as a property test drives it.
    #[derive(Debug, Clone, Copy)]
    enum Turn {
        Ping,
        Answer,
        Wait,
        Expire,
        Sample,
        Gone,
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
                        let sent = liveness.ping(0_u8, now, Asked::default());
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

        /// Verifies: R16.4. Technique: property. Oracle: invariant.
        #[test]
        fn a_record_counts_from_the_first_ping_of_its_wait_and_ends_with_it(
            events in proptest::collection::vec(
                (prop_oneof![
                    Just(Turn::Ping),
                    Just(Turn::Answer),
                    Just(Turn::Wait),
                    Just(Turn::Expire),
                    Just(Turn::Sample),
                    Just(Turn::Gone),
                ], 0_i64..400_000),
                1..80,
            ),
        ) {
            // Invariant (the oracle, R16.4 on liveness's waits): a record is
            // said open once, a quarter second after the first ping of its
            // wait, and as the wait ends -- answered or gone -- where the
            // answer was owed a quarter second or more, however often the
            // client was asked or waited for meanwhile -- tracked here by a
            // model of the wait's first ping and whether it was said open.
            let quarter = 250_000_i64;
            let mut liveness = Liveness::default();
            let mut now = 0_i64;
            let mut first: Option<i64> = None;
            let mut said = false;
            for (event, step) in events {
                now += step;
                let ended = match event {
                    Turn::Ping => {
                        let sent = liveness.ping(0_u8, now, a_key());
                        if sent {
                            first = Some(now);
                            said = false;
                        }
                        false
                    }
                    Turn::Answer => liveness.answered(&0, now).is_some(),
                    Turn::Wait => {
                        let _asked = liveness.wait(&0, now);
                        false
                    }
                    Turn::Expire => {
                        let _expired = liveness.expire(now);
                        false
                    }
                    Turn::Sample => {
                        liveness.sample(now);
                        false
                    }
                    Turn::Gone => {
                        let owed = first.is_some();
                        liveness.retain(now, |_| false);
                        owed
                    }
                };
                let overdue = liveness.take_overdue();
                let expected = match (event, first) {
                    (Turn::Sample, Some(since)) if !said && now - since >= quarter => {
                        said = true;
                        vec![(Outcome::Pending, now - since)]
                    }
                    (Turn::Answer | Turn::Gone, Some(since)) if ended => {
                        first = None;
                        let outcome = if matches!(event, Turn::Answer) {
                            Outcome::Late
                        } else {
                            Outcome::Never
                        };
                        if now - since >= quarter {
                            vec![(outcome, now - since)]
                        } else {
                            vec![]
                        }
                    }
                    _ => vec![],
                };
                let got: Vec<(Outcome, i64)> = overdue
                    .iter()
                    .map(|said| {
                        (
                            said.outcome,
                            i64::try_from(said.unanswered.as_micros()).unwrap_or(i64::MAX),
                        )
                    })
                    .collect();
                prop_assert_eq!(got, expected);
                let due = first.filter(|_| !said).map(|since| since + quarter);
                prop_assert_eq!(liveness.record_deadline(), due);
            }
        }
    }
}
