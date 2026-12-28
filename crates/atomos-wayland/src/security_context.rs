// SPDX-License-Identifier: Apache-2.0

//! wp-security-context-v1: a sandbox's own socket for one app, whose
//! clients the compositor knows as that app's (desktop-quality SE-12).
//!
//! The sandbox's launcher -- the one role that sees this global
//! ([`crate::access`]) -- binds and listens on a socket of its own, hands
//! it over with a second descriptor that hangs up when the compositor
//! should stop accepting, names the sandbox engine, the app and its
//! instance, and commits. From then on the compositor accepts on that
//! socket, and every client it accepts is
//! [`Access::Sandboxed`](crate::access::Access::Sandboxed) with that
//! identity: it sees the public globals alone, and cannot make a security
//! context of its own -- the global is never visible to it, so a nested
//! context is refused before this module is reached, as a bind of a global
//! that does not exist (`wl_display.invalid_object`).
//!
//! What the module checks and bounds:
//!
//! - the listening descriptor is a listening Unix stream socket, asked of
//!   the kernel (`SO_DOMAIN`, `SO_TYPE`, `SO_ACCEPTCONN`), or the request
//!   is `invalid_listen_fd`;
//! - each name is set at most once (`already_set`), and no longer than
//!   [`quota::SANDBOX_METADATA_BYTES`] (`invalid_metadata`);
//! - a context is committed once, and takes no request but its
//!   destructor after (`already_used`);
//! - the contexts accepting at once are bounded, per client that made them
//!   and over all ([`quota::SECURITY_CONTEXTS`],
//!   [`quota::SECURITY_CONTEXTS_PER_CLIENT`]); a context outlives the
//!   client that made it, as the protocol asks, and counts against it until
//!   it stops.
//!
//! The accepting itself is [`ContextListenerSource`], an event source of
//! the compositor's loop on the one accepting path the public socket uses
//! (`socket`): a refused `accept(2)` pauses and backs off rather than
//! ending anything. It ends itself once the close descriptor hangs up, or
//! once the sandbox shut its socket, which would otherwise be ready for
//! ever with nothing to accept and turn the loop without end.

use std::collections::HashMap;
use std::io;
use std::os::fd::{AsFd, OwnedFd};
use std::os::unix::net::UnixListener;
use std::sync::{Arc, Mutex};

use atomos_event_loop::{EventSource, Generic, Poll, PostAction, Token, TokenFactory};
use atomos_syscall::event::{PollFd, PollFlags, poll};
use atomos_syscall::net::sockopt::{socket_domain, socket_is_listening, socket_type};
use atomos_syscall::net::{AddressFamily, SocketType};
use atomos_syscall::time::Timespec;
use atomos_wayland_protocols::security_context::server::wp_security_context_manager_v1::{
    self, WpSecurityContextManagerV1,
};
use atomos_wayland_protocols::security_context::server::wp_security_context_v1::{
    self, WpSecurityContextV1,
};
use atomos_wayland_server::{
    Client, DataInit, Dispatch, DisplayHandle, GlobalDispatch, Make, New, Resource, Taken,
};
use atomos_wayland_server::{ClientId, GlobalId};

use crate::access::{Privilege, SandboxIdentity, permits};
use crate::compositor::NO_MEMORY;
use crate::locking::locked;
use crate::naming::ClientName;
use crate::quota;
use crate::socket::{Accepted, Accepting};

/// The version of `wp_security_context_manager_v1` served.
pub const SECURITY_CONTEXT_VERSION: u32 = 1;

/// How many contexts accept, over all and per client that made them.
#[derive(Debug, Default)]
struct Counts {
    total: usize,
    by_client: HashMap<ClientId, usize>,
}

/// A context's place among the counted: given back when the context stops
/// accepting, by its [`ContextListenerSource`] or by the context itself
/// where it never became one.
#[derive(Debug)]
struct Live {
    counts: Arc<Mutex<Counts>>,
    client: ClientId,
}

impl Drop for Live {
    fn drop(&mut self) {
        let mut counts = locked(&self.counts);
        counts.total = counts.total.saturating_sub(1);
        let held = counts.by_client.entry(self.client.clone()).or_default();
        *held = held.saturating_sub(1);
        if *held == 0 {
            counts.by_client.remove(&self.client);
        }
    }
}

/// The `wp_security_context_manager_v1` global.
#[derive(Debug)]
pub struct SecurityContextState {
    global: GlobalId,
    counts: Arc<Mutex<Counts>>,
}

impl SecurityContextState {
    /// The global, made on `display` and seen by the launcher role alone.
    #[must_use]
    pub fn new<D>(display: &DisplayHandle) -> Self
    where
        D: GlobalDispatch<WpSecurityContextManagerV1, ()> + 'static,
    {
        Self {
            global: display
                .create_global::<D, WpSecurityContextManagerV1, ()>(SECURITY_CONTEXT_VERSION, ()),
            counts: Arc::default(),
        }
    }

    /// The global.
    #[must_use]
    pub fn global(&self) -> GlobalId {
        self.global.clone()
    }

    /// How many contexts accept now, or wait to: committed and not yet
    /// stopped, or made and not yet committed.
    #[must_use]
    pub fn live(&self) -> usize {
        locked(&self.counts).total
    }
}

/// A committed context: the socket to accept on, the descriptor that says
/// when to stop, and who its clients are.
#[derive(Debug)]
pub struct SecurityContext {
    listener: UnixListener,
    close_fd: OwnedFd,
    identity: SandboxIdentity,
    live: Live,
}

impl SecurityContext {
    /// The sandbox's listening socket, made not to wait.
    #[must_use]
    pub const fn listener(&self) -> &UnixListener {
        &self.listener
    }

    /// What the sandbox said of the app.
    #[must_use]
    pub const fn identity(&self) -> &SandboxIdentity {
        &self.identity
    }
}

/// What the compositor is told by this module.
pub trait SecurityContextHandler {
    /// The module's state.
    fn security_context_state(&mut self) -> &mut SecurityContextState;

    /// A context was committed: the compositor accepts on it, through
    /// [`ContextListenerSource::new`], until it hangs up.
    fn context_committed(&mut self, context: SecurityContext);
}

/// What a context is before its commit.
#[derive(Debug)]
struct Pending {
    listener: UnixListener,
    close_fd: OwnedFd,
    identity: SandboxIdentity,
    live: Live,
}

/// What a `wp_security_context_v1` carries: the context until its commit
/// hands it to the compositor, nothing after.
#[derive(Debug)]
pub struct ContextData {
    pending: Mutex<Option<Pending>>,
}

/// Whether `descriptor` is a listening Unix stream socket.
fn is_listening_unix_stream(descriptor: &impl AsFd) -> bool {
    socket_domain(descriptor).is_ok_and(|domain| domain == AddressFamily::UNIX)
        && socket_type(descriptor).is_ok_and(|kind| kind == SocketType::STREAM)
        && socket_is_listening(descriptor).unwrap_or(false)
}

impl<D> GlobalDispatch<WpSecurityContextManagerV1, (), D> for SecurityContextState
where
    D: GlobalDispatch<WpSecurityContextManagerV1, ()>
        + Dispatch<WpSecurityContextManagerV1, ()>
        + Make<WpSecurityContextManagerV1, ()>
        + 'static,
{
    fn bind(
        _state: &mut D,
        _handle: &DisplayHandle,
        _client: &Client,
        resource: New<WpSecurityContextManagerV1>,
        _global_data: &(),
        data_init: &mut DataInit<'_, D>,
    ) -> Taken {
        data_init.init(resource, ()).1
    }

    // The launcher alone: never a sandboxed client, so no context nests.
    fn can_view(client: Client, _global_data: &()) -> bool {
        permits(&client, Privilege::SecurityContext)
    }
}

impl<D> Dispatch<WpSecurityContextManagerV1, (), D> for SecurityContextState
where
    D: Dispatch<WpSecurityContextManagerV1, ()> + 'static,
{
    fn request(
        _state: &mut D,
        _client: &Client,
        _manager: &WpSecurityContextManagerV1,
        request: wp_security_context_manager_v1::Request,
        _data: &(),
        _handle: &DisplayHandle,
        _data_init: &mut DataInit<'_, D>,
    ) {
        match request {
            // The destructor: the contexts it made stay.
            wp_security_context_manager_v1::Request::Destroy => {}
        }
    }
}

impl<D> Make<WpSecurityContextManagerV1, (), D> for SecurityContextState
where
    D: Dispatch<WpSecurityContextV1, ContextData> + SecurityContextHandler + 'static,
{
    fn make(
        state: &mut D,
        client: &Client,
        manager: &WpSecurityContextManagerV1,
        making: wp_security_context_manager_v1::Making,
        _data: &(),
        _handle: &DisplayHandle,
        data_init: &mut DataInit<'_, D>,
    ) -> Taken {
        let wp_security_context_manager_v1::Making::CreateListener {
            id,
            listen_fd,
            close_fd,
        } = making;
        // Both descriptors leave the client's account: a context outlives
        // the client that made it, as the protocol asks, and is bounded by
        // the contexts' own counts below, which hold it until it stops.
        let listener = UnixListener::from(listen_fd.release());
        let close_fd = close_fd.release();
        // The compositor's loop never waits at an accept: the listener is
        // made not to wait, which the sandbox's own copy shares, as the
        // protocol leaves it nothing to do with it but close it.
        if !is_listening_unix_stream(&listener) || listener.set_nonblocking(true).is_err() {
            return data_init.refuse_on(
                id,
                &manager.id(),
                wp_security_context_manager_v1::Error::InvalidListenFd,
                "the listening descriptor is no listening Unix stream socket",
            );
        }
        let counts = state.security_context_state().counts.clone();
        let mut held = locked(&counts);
        let of_client = held.by_client.get(&client.id()).copied().unwrap_or(0);
        if held.total >= quota::SECURITY_CONTEXTS
            || of_client >= quota::SECURITY_CONTEXTS_PER_CLIENT
        {
            drop(held);
            return data_init.refuse_on_display(
                id,
                NO_MEMORY,
                format!(
                    "at most {} security contexts accept at once, {} of one client's",
                    quota::SECURITY_CONTEXTS,
                    quota::SECURITY_CONTEXTS_PER_CLIENT
                ),
            );
        }
        held.total += 1;
        *held.by_client.entry(client.id()).or_default() += 1;
        drop(held);
        data_init
            .init(
                id,
                ContextData {
                    pending: Mutex::new(Some(Pending {
                        listener,
                        close_fd,
                        identity: SandboxIdentity::default(),
                        live: Live {
                            counts,
                            client: client.id(),
                        },
                    })),
                },
            )
            .1
    }
}

impl<D> Dispatch<WpSecurityContextV1, ContextData, D> for SecurityContextState
where
    D: Dispatch<WpSecurityContextV1, ContextData> + SecurityContextHandler + 'static,
{
    fn request(
        state: &mut D,
        _client: &Client,
        context: &WpSecurityContextV1,
        request: wp_security_context_v1::Request,
        data: &ContextData,
        _handle: &DisplayHandle,
        _data_init: &mut DataInit<'_, D>,
    ) {
        let mut held = locked(&data.pending);
        if matches!(request, wp_security_context_v1::Request::Commit) {
            let committed = held.take();
            drop(held);
            match committed {
                Some(Pending {
                    listener,
                    close_fd,
                    identity,
                    live,
                }) => state.context_committed(SecurityContext {
                    listener,
                    close_fd,
                    identity,
                    live,
                }),
                None => used(context),
            }
            return;
        }
        let Some(pending) = held.as_mut() else {
            drop(held);
            // Destroy is a destructor, which ends here with nothing to do.
            if !matches!(request, wp_security_context_v1::Request::Destroy) {
                used(context);
            }
            return;
        };
        let (field, value, name) = match request {
            wp_security_context_v1::Request::SetSandboxEngine { name } => {
                (&mut pending.identity.engine, name, "sandbox engine")
            }
            wp_security_context_v1::Request::SetAppId { app_id } => {
                (&mut pending.identity.app_id, app_id, "application id")
            }
            wp_security_context_v1::Request::SetInstanceId { instance_id } => (
                &mut pending.identity.instance_id,
                instance_id,
                "instance id",
            ),
            // Destroy before a commit: the context is given up, its
            // sockets closed, its count given back as its data goes.
            _ => return,
        };
        if field.is_some() {
            drop(held);
            context.post_error(
                wp_security_context_v1::Error::AlreadySet,
                format!("the {name} was set already"),
            );
            return;
        }
        if value.as_str().len() > quota::SANDBOX_METADATA_BYTES {
            drop(held);
            context.post_error(
                wp_security_context_v1::Error::InvalidMetadata,
                format!(
                    "a {name} is at most {} bytes",
                    quota::SANDBOX_METADATA_BYTES
                ),
            );
            return;
        }
        *field = Some(String::from(value));
    }
}

/// Tells `context` it was committed already: no request but its
/// destructor is taken after.
fn used(context: &WpSecurityContextV1) {
    context.post_error(
        wp_security_context_v1::Error::AlreadyUsed,
        "a committed security context takes no further request",
    );
}

/// A committed context's socket as a source of the compositor's loop:
/// each client it accepts, until its close descriptor hangs up, after
/// which the source removes itself and the context's count is given back.
#[derive(Debug)]
pub struct ContextListenerSource {
    accepting: Accepting<UnixListener>,
    close: Generic<OwnedFd>,
    identity: SandboxIdentity,
    _live: Live,
}

/// What a context's socket hands the compositor: what the public socket
/// does, each client to be inserted as
/// [`crate::access::ClientAccess::sandboxed`] with the identity beside it.
pub type ContextAccepted = (Accepted, SandboxIdentity);

impl ContextListenerSource {
    /// The source of `context`.
    #[must_use]
    pub fn new(context: SecurityContext) -> Self {
        let SecurityContext {
            listener,
            close_fd,
            identity,
            live,
        } = context;
        // Named once, here, as every line names a client: by the id the
        // sandbox gave its app, quoted, or as an app that claims nothing
        // yet (`crate::naming`).
        let name = format!(
            "the sandbox's socket of {}",
            ClientName::of_sandbox(&identity, None)
        );
        Self {
            accepting: Accepting::new(listener, &name),
            // Its hang-up alone: data written to it is none, and would
            // otherwise make it ready at every turn of the loop.
            close: Generic::hang_up(close_fd),
            identity,
            _live: live,
        }
    }

    /// What the sandbox said of the app whose clients this socket accepts.
    #[must_use]
    pub const fn identity(&self) -> &SandboxIdentity {
        &self.identity
    }

    /// What every line said of this socket calls it -- the backoff's of a
    /// refused `accept(2)` and the compositor's own --: `the sandbox's
    /// socket of` and its app's name ([`ClientName::of_sandbox`]).
    #[must_use]
    pub fn name(&self) -> &str {
        self.accepting.name()
    }
}

/// Whether `descriptor` ended: it says one of `ended` -- its other end
/// closed, or it shut -- or it fails.
fn ended(descriptor: impl AsFd, ended: PollFlags) -> bool {
    let mut polled = [PollFd::new(&descriptor, PollFlags::IN | ended)];
    let now = Timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    // A poll that fails cannot say the descriptor lives: it is taken as
    // hung up, and the context stops.
    let polled_ok = poll(&mut polled, Some(&now)).is_ok();
    !polled_ok
        || polled[0]
            .revents()
            .intersects(ended | PollFlags::HUP | PollFlags::ERROR | PollFlags::NVAL)
}

impl EventSource for ContextListenerSource {
    type Event = ContextAccepted;
    type Ret = ();

    fn process_events<F>(&mut self, token: Token, mut callback: F) -> Result<PostAction, io::Error>
    where
        F: FnMut(Self::Event) -> Self::Ret,
    {
        // The close descriptor is watched for its hang-up alone: ready,
        // the sandbox closed it, and its socket stops.
        let mut hung_up = false;
        self.close.process_events(token, |()| {
            hung_up = true;
            Ok(PostAction::Continue)
        })?;
        if hung_up {
            return Ok(PostAction::Remove);
        }
        let identity = &self.identity;
        let action = self.accepting.process_events(token, |accepted| {
            callback((accepted, identity.clone()));
        })?;
        // A socket the sandbox shut is ready for ever with nothing to
        // accept: it would turn the loop without end, so it stops. A
        // readiness with nothing to accept is no such thing by itself --
        // another holder of the socket may have taken the client first --
        // so the socket's state decides (`POLLRDHUP`).
        if self.accepting.was_empty() && ended(self.accepting.listener(), PollFlags::READ_HANG_UP) {
            return Ok(PostAction::Remove);
        }
        Ok(action)
    }

    fn register(
        &mut self,
        poll: &mut Poll,
        token_factory: &mut TokenFactory,
    ) -> Result<(), atomos_event_loop::Error> {
        self.close.register(poll, token_factory)?;
        self.accepting.register(poll, token_factory)
    }

    fn reregister(
        &mut self,
        poll: &mut Poll,
        token_factory: &mut TokenFactory,
    ) -> Result<(), atomos_event_loop::Error> {
        self.close.reregister(poll, token_factory)?;
        self.accepting.reregister(poll, token_factory)
    }

    fn unregister(&mut self, poll: &mut Poll) -> Result<(), atomos_event_loop::Error> {
        self.close.unregister(poll)?;
        self.accepting.unregister(poll)
    }
}

/// Delegates wp-security-context-v1's interfaces to
/// [`SecurityContextState`] for the compositor's state type `$state`.
#[macro_export]
macro_rules! delegate_security_context {
    ($state:ty) => {
        atomos_wayland_server::delegate_global_dispatch!($state: [atomos_wayland_protocols::security_context::server::wp_security_context_manager_v1::WpSecurityContextManagerV1: ()] => $crate::security_context::SecurityContextState);
        atomos_wayland_server::delegate_dispatch!($state: [atomos_wayland_protocols::security_context::server::wp_security_context_manager_v1::WpSecurityContextManagerV1: ()] => $crate::security_context::SecurityContextState);
        atomos_wayland_server::delegate_make!($state: [atomos_wayland_protocols::security_context::server::wp_security_context_manager_v1::WpSecurityContextManagerV1: ()] => $crate::security_context::SecurityContextState);
        atomos_wayland_server::delegate_dispatch!($state: [atomos_wayland_protocols::security_context::server::wp_security_context_v1::WpSecurityContextV1: $crate::security_context::ContextData] => $crate::security_context::SecurityContextState);
    };
}
