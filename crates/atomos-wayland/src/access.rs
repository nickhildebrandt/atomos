// SPDX-License-Identifier: Apache-2.0

//! atomos's own.
//!
//! Who a client is, and which privileged globals it may see.
//!
//! A Wayland global is either public -- surfaces, buffers, windows, the
//! seat, every client needs them -- or privileged: a global that lets its
//! client lock the session, learn of other programs' windows, or speak for
//! other programs. The public socket advertises no privileged global (rules
//! R22.34, desktop-quality SE-16), and each privileged global is seen only
//! by the roles this module's one table, [`ROLES`], gives it to (SE-17):
//! the lock client gets the session lock and nothing else, the launcher
//! the security contexts, the clipboard history data-control and its own
//! global, and so on. There is no single "privileged" bit.
//!
//! A client's [`Access`] is fixed when the compositor inserts it, by the
//! [`ClientAccess`] it is inserted with, and never changes:
//!
//! - **[`Access::Public`]**: a client of the public socket.
//! - **[`Access::Shell`]**: a program in a role -- a component of the
//!   shell, or another program of the desktop's -- as the compositor judged
//!   it when it accepted the connection: a component by the system unit its
//!   process runs in, the component's own in the person's session slice,
//!   whose group no process of the person's can join (the compositor's
//!   `shell::grant`, decisions D-20261222-2030 and 0216). Nothing here goes
//!   by a program's path, its application id, its environment or a group
//!   its user could write (desktop-quality ST-3, as the owner's decision of
//!   2026-12-23 07:20, D-20261223-0720-3, placed the session in the
//!   person's slice). Or the protected dialog ([`ShellRole::Prompt`]), on
//!   one end of a socket pair the login daemon made for one live question
//!   and handed the compositor with the question's cookie (roadmap
//!   M22.227): no unit is granted its role.
//! - **[`Access::Sandboxed`]**: a client of a socket made through
//!   `wp_security_context_v1` (the [`crate::security_context`] module), the
//!   sandbox's metadata attached. It sees the public globals only, and may
//!   not make a security context of its own (no nesting).
//!
//! A global is hidden by `GlobalDispatch::can_view`, which every privileged
//! global answers by [`permits`]. The backend refuses a bind of a global
//! its client may not view as a bind of a global that does not exist --
//! `wl_display.invalid_object`, ending the client -- so a client that
//! guesses a global's name gains nothing (the protocol tests bind every
//! privileged global from every access by name).
//!
//! A client inserted with a [`atomos_wayland_server::ClientData`] of
//! another type is public: the least privilege is the default.

use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use std::sync::atomic::{AtomicU8, Ordering};
use std::sync::{Arc, Mutex};

use atomos_peer::Caller;
use atomos_wayland_protocols::role::ShellRole;
use atomos_wayland_server::Client;
use atomos_wayland_server::protocol::ProtocolError;
use atomos_wayland_server::{ClientData, ClientId, DisconnectReason};

use crate::clients::connections::Holder;
use crate::locking::locked;

/// A privileged global: one a public client never sees.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Privilege {
    /// `ext_session_lock_manager_v1`: locking the session.
    SessionLock,
    /// `wp_security_context_manager_v1`: making sockets whose clients are
    /// sandboxed.
    SecurityContext,
    /// `atomos_desktop_shell_v1`: being told every window's application, title and
    /// workspace, the focus, the overview and the switcher, and asking for
    /// windows to be raised, closed and moved (`crate::shell`).
    Shell,
    /// `ext_data_control_manager_v1`: being told whatever any program
    /// copies, whoever has the focus, and setting either selection
    /// (`crate::data_control`): the clipboard history's.
    DataControl,
    /// `atomos_clipboard_history_v1`: having a source of one's own stand
    /// in for a selection once its program has closed
    /// (`crate::clipboard_history`): the clipboard history's.
    ClipboardHistory,
}

/// Each role and the privileges it has: the one table every privileged
/// global is answered from. A role not named has none.
pub const ROLES: &[(ShellRole, &[Privilege])] = &[
    (ShellRole::Panel, &[Privilege::Shell]),
    (ShellRole::Overview, &[Privilege::Shell]),
    (ShellRole::Switcher, &[Privilege::Shell]),
    (ShellRole::CloseDialog, &[Privilege::Shell]),
    (
        ShellRole::ClipboardHistory,
        &[Privilege::DataControl, Privilege::ClipboardHistory],
    ),
    (ShellRole::Notifications, &[]),
    (ShellRole::Lock, &[Privilege::SessionLock]),
    (ShellRole::Greeter, &[]),
    (ShellRole::Launcher, &[Privilege::SecurityContext]),
    // The protected dialog draws two windows and reads its own keys: it
    // needs no privileged global, and holds none (roadmap M22.227).
    (ShellRole::Prompt, &[]),
];

/// The privileges `role` has, as [`ROLES`] gives them.
#[must_use]
pub fn privileges(role: ShellRole) -> &'static [Privilege] {
    ROLES
        .iter()
        .find(|(held, _)| *held == role)
        .map_or(&[], |(_, privileges)| privileges)
}

/// What a sandbox said of the app whose socket it made: each field as
/// `wp_security_context_v1` set it, or `None` where it was not set.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct SandboxIdentity {
    /// The sandbox engine, reverse-DNS: `de.ts13.atomos.sandbox`.
    pub engine: Option<String>,
    /// The app's id, as its sandbox names it.
    pub app_id: Option<String>,
    /// The running instance of the app.
    pub instance_id: Option<String>,
}

/// Who a client is: how it reached the compositor.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum Access {
    /// A client of the public socket.
    Public,
    /// A client of a socket a sandbox made for one app.
    Sandboxed(SandboxIdentity),
    /// A program in a role of the shell's: a component, by the unit its
    /// process runs in, or another program of the desktop's.
    Shell(ShellRole),
}

/// Where the process that connected a client ran as it connected, read
/// once then by the compositor from the control group the kernel names
/// for that process -- never from anything the client says: what the
/// person's Force Quit ends of it, even once that process has ended while
/// a process it forked holds its connection (the compositor's
/// `desktop::termination`, roadmap M22.460), and the app a connection
/// counts against (M22.313).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Placed {
    /// An app's own unit of the person's service manager, ended whole.
    App(AppRun),
    /// No app's own: the process alone is ended, for the reason held.
    Alone(Alone),
}

/// The run of an app's unit a client connected from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AppRun {
    /// The unit, as `app-org.gnome.Calculator.service`.
    pub unit: String,
    /// Its control group, a path from the hierarchy's root.
    pub group: String,
    /// The run's identity: its group's cgroup ID, the number of the group's
    /// directory, which the kernel never gives another group while the
    /// machine runs -- each run of the unit has a group of its own, so a
    /// later run of the unit, under the same name, is told apart.
    pub run: u64,
}

/// Why a client's process is ended alone.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Alone {
    /// Its unit, named here, is a terminal's shell's, which holds the
    /// shell and every program started from it.
    Terminal(String),
    /// Its unit of the person's manager, its slices and name joined by
    /// `/`, is no app's own.
    Shared(String),
    /// It runs outside the person's own service manager.
    Outside,
    /// Its unit could not be told, for the reason said.
    Untold(String),
}

/// What the display holds for each client: its [`Access`], the process
/// that connected it where the kernel named one -- its [`Caller`], whose
/// pidfd names it and whose number the clients' bounds count it by -- or
/// the program the compositor started on a socket pair, where that
/// process ran as it connected, why it was disconnected once it was, and
/// which of what is said once of it was said ([`SaidOnce`]) -- what lasts
/// exactly as long as the client, and goes with it. Every client of the
/// compositor is inserted with one.
#[derive(Debug)]
pub struct ClientAccess {
    access: Access,
    /// The process that connected, as the kernel named it when the
    /// connection was accepted: read once, by `atomos_peer`'s one reader
    /// (decision 0216).
    caller: Option<Caller>,
    /// The program the compositor started and connected on a socket pair,
    /// which names no connecting process: its pidfd, shared with what
    /// started it.
    started: Option<Arc<OwnedFd>>,
    placed: Option<Placed>,
    ended: Mutex<Option<DisconnectReason>>,
    /// What it holds of the descriptors passed it, and what waits for it
    /// (rulebook R22.64).
    passing: crate::clients::passing::Passing,
    /// What was said once of it, one bit of each, as `SaidOnce::bit`
    /// gives it.
    said_once: AtomicU8,
}

/// What the compositor says once of a client's connection, whatever it
/// sends after, so that a client asking again and again fills no journal
/// ([`ClientAccess::first_said`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SaidOnce {
    /// Its DMA-BUF buffers were refused.
    Dmabuf,
    /// One of its buffers was shown without its writers waited for
    /// ([`crate::compositor::Unready`]).
    Unready,
    /// A mark of its surfaces as left out of captures was refused
    /// (`atomos_protected_surface_v1`, [`crate::protected_surface`]).
    ProtectionRefused,
    /// A mark of its surfaces as left out of captures was granted.
    ProtectionGranted,
}

impl SaidOnce {
    /// Every kind, in the order of the enumeration.
    pub const ALL: [Self; 4] = [
        Self::Dmabuf,
        Self::Unready,
        Self::ProtectionRefused,
        Self::ProtectionGranted,
    ];

    /// The kind's bit among a client's said.
    const fn bit(self) -> u8 {
        match self {
            Self::Dmabuf => 1,
            Self::Unready => 2,
            Self::ProtectionRefused => 4,
            Self::ProtectionGranted => 8,
        }
    }
}

impl ClientAccess {
    /// A client with `access`.
    #[must_use]
    pub const fn new(access: Access) -> Self {
        Self {
            access,
            caller: None,
            started: None,
            placed: None,
            ended: Mutex::new(None),
            passing: crate::clients::passing::Passing::new(),
            said_once: AtomicU8::new(0),
        }
    }

    /// What it holds of the descriptors passed it, and what waits for it
    /// ([`crate::clients::passing`]).
    #[must_use]
    pub(crate) fn passing(&self) -> &crate::clients::passing::Passing {
        &self.passing
    }

    /// The client, connected by `caller`: the process the kernel named as
    /// its connection was accepted from a listening socket
    /// ([`crate::socket::Accepted::Client`]), its pidfd and its number
    /// held while the client is.
    #[must_use]
    pub fn with_caller(mut self, caller: Option<Caller>) -> Self {
        self.caller = caller;
        self
    }

    /// The process that connected the client, as the kernel named it when
    /// the connection was accepted ([`Self::with_caller`]): none for a
    /// client on a socket pair, which names its maker.
    #[must_use]
    pub const fn caller(&self) -> Option<&Caller> {
        self.caller.as_ref()
    }

    /// The client, the program the compositor started and connected on a
    /// socket pair, whose pidfd `started` is, shared with what started it;
    /// held while the client is. A socket pair names its maker, so a client
    /// on one is never named by the kernel.
    #[must_use]
    pub fn with_started(mut self, started: Option<Arc<OwnedFd>>) -> Self {
        self.started = started;
        self
    }

    /// The pidfd of the process at the client's other end: the one the
    /// kernel named as it connected ([`Self::with_caller`]), where it named
    /// one, or the program's the compositor started ([`Self::with_started`]).
    #[must_use]
    pub fn process(&self) -> Option<BorrowedFd<'_>> {
        self.caller
            .as_ref()
            .and_then(|caller| caller.pidfd().ok())
            .or_else(|| self.started.as_deref().map(AsFd::as_fd))
    }

    /// The client, its connecting process having run where `placed` says
    /// as it connected ([`Placed`]), where that was read.
    #[must_use]
    pub fn with_placed(mut self, placed: Option<Placed>) -> Self {
        self.placed = placed;
        self
    }

    /// Where the process that connected the client ran as it connected,
    /// where that was read ([`Self::with_placed`]).
    #[must_use]
    pub const fn placed(&self) -> Option<&Placed> {
        self.placed.as_ref()
    }

    /// A client of the public socket.
    #[must_use]
    pub const fn public() -> Self {
        Self::new(Access::Public)
    }

    /// A component of the shell in `role`.
    #[must_use]
    pub const fn shell(role: ShellRole) -> Self {
        Self::new(Access::Shell(role))
    }

    /// A client of a sandbox's socket, with what the sandbox said of it.
    #[must_use]
    pub const fn sandboxed(identity: SandboxIdentity) -> Self {
        Self::new(Access::Sandboxed(identity))
    }

    /// Who the client is.
    #[must_use]
    pub const fn access(&self) -> &Access {
        &self.access
    }

    /// The id of the process at the client's other end, as the kernel gave
    /// it when the connection was accepted ([`Caller::pid`]): `None` for a
    /// client on a socket pair, or where the kernel named no process in the
    /// compositor's namespace.
    #[must_use]
    pub fn pid(&self) -> Option<i32> {
        self.caller
            .as_ref()?
            .pid()
            .and_then(|pid| i32::try_from(pid).ok())
    }

    /// What the client's connection counts against, as the bounds of the
    /// connections count it ([`Holder::of`]): its process, by the number
    /// its [`Caller`] keeps, a sandboxed app's instance, or a role of the
    /// shell's. A client no caller was named for is of a process the kernel
    /// did not name.
    #[must_use]
    pub fn holder(&self) -> Holder {
        Holder::of(&self.access, self.pid())
    }

    /// Whether the client was disconnected.
    #[must_use]
    pub fn is_disconnected(&self) -> bool {
        locked(&self.ended).is_some()
    }

    /// The protocol error the client was ended with, where it was ended
    /// for one rather than by closing its connection.
    #[must_use]
    pub fn protocol_error(&self) -> Option<ProtocolError> {
        match &*locked(&self.ended) {
            Some(DisconnectReason::ProtocolError(error)) => Some(error.clone()),
            Some(DisconnectReason::ConnectionClosed | DisconnectReason::Backlogged) | None => None,
        }
    }

    /// Whether the client was ended for reading too little of what it was
    /// told: what was queued for it came past a bound of its connection.
    #[must_use]
    pub fn backlogged(&self) -> bool {
        matches!(*locked(&self.ended), Some(DisconnectReason::Backlogged))
    }

    /// Whether this is the client's first `said`: the one a compositor
    /// says, once of each client's connection and kind, so that a client
    /// asking again and again fills no journal.
    pub fn first_said(&self, said: SaidOnce) -> bool {
        // Ordering: Relaxed -- the fetch_or is atomic, so exactly one call sees the kind's bit
        // clear; only the bits' own value is read and no other data is published through them.
        self.said_once.fetch_or(said.bit(), Ordering::Relaxed) & said.bit() == 0
    }
}

impl ClientData for ClientAccess {
    // The backend's own empty answer to the client's start is kept.
    fn disconnected(&self, _client: ClientId, reason: DisconnectReason) {
        *locked(&self.ended) = Some(reason);
    }
}

/// Who `client` is; [`Access::Public`] for a client inserted without a
/// [`ClientAccess`].
#[must_use]
pub fn access_of(client: &Client) -> Access {
    client
        .get_data::<ClientAccess>()
        .map_or(Access::Public, |data| data.access.clone())
}

/// What `client`'s connection counts against ([`ClientAccess::holder`]): a
/// process the kernel did not name for a client inserted without a
/// [`ClientAccess`].
#[must_use]
pub fn holder_of(client: &Client) -> Holder {
    client
        .get_data::<ClientAccess>()
        .map_or(Holder::Process(None), ClientAccess::holder)
}

/// The shell role `client` was inserted with, where it is a component of
/// the shell.
#[must_use]
pub fn role_of(client: &Client) -> Option<ShellRole> {
    match client.get_data::<ClientAccess>()?.access {
        Access::Shell(role) => Some(role),
        Access::Public | Access::Sandboxed(_) => None,
    }
}

/// Whether `client` may see and bind the global of `privilege`: only a
/// shell component whose role [`ROLES`] gives it.
#[must_use]
pub fn permits(client: &Client, privilege: Privilege) -> bool {
    role_of(client).is_some_and(|role| privileges(role).contains(&privilege))
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;
    use std::os::fd::AsRawFd as _;
    use std::os::unix::net::UnixStream;
    use std::sync::Arc;

    use atomos_peer::Caller;

    use super::{
        Access, Alone, AppRun, ClientAccess, Holder, Placed, Privilege, ROLES, SaidOnce, ShellRole,
        privileges,
    };

    /// Verifies: R22.35 (decision 0216: who connected is named once, by
    /// its pidfd). Technique: partition -- a caller named at the
    /// connection, a program started on a socket pair, both, neither.
    /// Oracle: the descriptor's identity -- the pidfd a client gives is the
    /// very descriptor its caller took, never one asked again -- and
    /// getpid(2) for the number.
    #[test]
    fn a_client_holds_the_process_it_was_given_and_none_otherwise() {
        let (ours, _theirs) = UnixStream::pair().expect("a socket pair");
        let caller = Caller::of(&ours).expect("the kernel names the peer");
        let raw = caller.pidfd().expect("a pidfd").as_raw_fd();
        let given = ClientAccess::new(Access::Public).with_caller(Some(caller));
        assert_eq!(given.process().map(|fd| fd.as_raw_fd()), Some(raw));
        assert_eq!(
            given.caller().map(|caller| caller.user().uid()),
            Some(atomos_syscall::process::getuid().as_raw())
        );
        let own = atomos_syscall::process::getpid().expect("this process's number");
        assert_eq!(given.pid(), Some(own.as_raw_nonzero().get()));
        assert_eq!(given.holder(), Holder::Process(given.pid()));
        // A program started, its pidfd shared with what started it.
        let started = Arc::new(
            atomos_syscall::process::pidfd_open(own, atomos_syscall::process::PidfdFlags::empty())
                .expect("a pidfd of this process"),
        );
        let started_raw = started.as_raw_fd();
        let shell = ClientAccess::shell(ShellRole::Panel).with_started(Some(started));
        assert_eq!(shell.process().map(|fd| fd.as_raw_fd()), Some(started_raw));
        assert_eq!((shell.pid(), shell.caller().is_none()), (None, true));
        // Neither: no process, no number -- one holder of them all.
        let public = ClientAccess::public().with_caller(None).with_started(None);
        assert!(public.process().is_none());
        assert_eq!(public.holder(), Holder::Process(None));
    }

    #[test]
    fn a_client_holds_where_its_process_ran_as_it_was_given_and_nothing_otherwise() {
        // Partition: an app's run, a process alone, nothing given.
        let run = Placed::App(AppRun {
            unit: "app-org.x.Y.service".to_owned(),
            group: "/g/app-org.x.Y.service".to_owned(),
            run: 7,
        });
        assert_eq!(
            ClientAccess::public()
                .with_placed(Some(run.clone()))
                .placed(),
            Some(&run)
        );
        let alone = Placed::Alone(Alone::Outside);
        assert_eq!(
            ClientAccess::public()
                .with_placed(Some(alone.clone()))
                .placed(),
            Some(&alone)
        );
        assert_eq!(ClientAccess::public().with_placed(None).placed(), None);
        assert_eq!(ClientAccess::shell(ShellRole::Panel).placed(), None);
    }

    /// Verifies: REQ-COMPOSITOR-26. Technique: state-transition, over each
    /// kind. Oracle: specification -- what is said once of a client is
    /// said at its first time alone, each kind apart, each client apart.
    #[test]
    fn a_client_s_first_of_each_kind_said_once_is_its_only_first_and_another_s_is_its_own() {
        for said in SaidOnce::ALL {
            let client = ClientAccess::public();
            assert!(client.first_said(said), "{said:?}");
            assert!(!client.first_said(said), "{said:?}");
            assert!(!client.first_said(said), "{said:?}");
            // The other kinds are their own firsts still.
            for other in SaidOnce::ALL.into_iter().filter(|other| *other != said) {
                assert!(client.first_said(other), "{other:?} after {said:?}");
                assert!(!client.first_said(other), "{other:?} after {said:?}");
            }
            let another = ClientAccess::shell(ShellRole::Panel);
            assert!(another.first_said(said), "{said:?}");
        }
    }

    #[test]
    fn every_role_has_exactly_one_row_and_no_privilege_twice() {
        for role in ShellRole::ALL {
            let rows = ROLES.iter().filter(|(held, _)| *held == role).count();
            assert_eq!(rows, 1, "{role:?} has {rows} rows");
            let held = privileges(role);
            let distinct: BTreeSet<_> = held.iter().collect();
            assert_eq!(distinct.len(), held.len(), "{role:?} names one twice");
        }
        assert_eq!(ROLES.len(), ShellRole::ALL.len());
    }

    #[test]
    fn the_lock_and_the_launcher_have_their_one_privilege_alone() {
        // SE-17: the lock client gets the session lock only, and nothing
        // else may lock; the launcher alone makes security contexts.
        assert_eq!(privileges(ShellRole::Lock), [Privilege::SessionLock]);
        assert_eq!(
            privileges(ShellRole::Launcher),
            [Privilege::SecurityContext]
        );
        for (role, held) in ROLES {
            if *role != ShellRole::Lock {
                assert!(!held.contains(&Privilege::SessionLock), "{role:?}");
            }
            if *role != ShellRole::Launcher {
                assert!(!held.contains(&Privilege::SecurityContext), "{role:?}");
            }
        }
        assert_eq!(privileges(ShellRole::Greeter), []);
    }

    /// Verifies: R22.34, R18.6. Technique: partition. Oracle: specification.
    ///
    /// Class S: the protected dialog is above everything by the
    /// compositor's own placing, never by a global a client could also be
    /// given; it holds none.
    #[test]
    fn the_prompt_holds_no_privileged_global() {
        assert_eq!(privileges(ShellRole::Prompt), []);
    }
}
