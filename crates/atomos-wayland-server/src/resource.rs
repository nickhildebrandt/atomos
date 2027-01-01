// SPDX-License-Identifier: Apache-2.0

//! Follows `wayland-server`: `src/client.rs`, `src/lib.rs`; `DispatchError`
//! named `Unread`, and `Client` without `get_credentials`.
//!
//! What the protocol's generated code builds on: the [`Resource`] each
//! interface's server side implements, a [`Weak`] reference to one, and
//! the [`Client`] a request comes from.

use std::any::Any;
use std::hash::{Hash, Hasher};
use std::marker::PhantomData;
use std::os::fd::{BorrowedFd, OwnedFd};
use std::sync::Arc;

use wayland_backend::protocol::{Interface, Message, ProtocolError};

use crate::dispatch::ResourceData;
use crate::state::{ClientData, WeakHandle};
use crate::{
    ClientId, DisconnectReason, Dispatch, DisplayHandle, InvalidId, Kept, ObjectId, Parsed, Permit,
    Served,
};

/// A request read on an object of `I`: the object, and the request as its
/// interface reads it.
pub type ParsedRequest<I> = (I, Parsed<<I as Resource>::Request, <I as Resource>::Making>);

/// An object of an interface, as the server holds it: what the protocol's
/// generated code implements for each interface.
pub trait Resource: Clone + std::fmt::Debug + Sized {
    /// An event the server sends on it.
    type Event<'event>;
    /// A request a client sends on it that makes no object.
    type Request;
    /// A request a client sends on it that makes an object: none of an
    /// interface without one.
    type Making;

    /// Its interface's table.
    fn interface() -> &'static Interface;

    /// Its id.
    fn id(&self) -> ObjectId;

    /// Its client, while it is served.
    fn client(&self) -> Option<Client> {
        let handle = self.handle().upgrade()?;
        let client = handle.get_client(self.id()).ok()?;
        Client::from_id(&DisplayHandle::from(handle), client).ok()
    }

    /// The version of its interface its client speaks.
    fn version(&self) -> u32;

    /// Whether it is still served.
    fn is_alive(&self) -> bool {
        self.handle()
            .upgrade()
            .is_some_and(|handle| handle.object_info(&self.id()).is_ok())
    }

    /// Its data, where it is of type `U`.
    fn data<U: 'static>(&self) -> Option<&U>;

    /// Its data, of whatever type.
    fn object_data(&self) -> Option<&Arc<dyn Any + Send + Sync>>;

    /// The handle of its display.
    fn handle(&self) -> &WeakHandle;

    /// The object `id` of `display`.
    ///
    /// # Errors
    ///
    /// [`InvalidId`] for an id of another interface.
    fn from_id(display: &DisplayHandle, id: ObjectId) -> Result<Self, InvalidId>;

    /// `event` sent on it.
    ///
    /// # Errors
    ///
    /// [`InvalidId`] for an object no longer served.
    fn send_event(&self, event: Self::Event<'_>) -> Result<(), InvalidId>;

    /// Its client told `wl_display.error` `code` on it, with `message`,
    /// and ended.
    fn post_error(&self, code: impl Into<u32>, message: impl Into<String>) {
        if let Some(display) = self.handle().upgrade().map(DisplayHandle::from) {
            let message: String = message.into();
            display.post_error(self, code.into(), &message);
        }
    }

    /// `message`, a request on it, read: the new object it names, where it
    /// names one, made a [`crate::New`] by `permit`.
    ///
    /// # Errors
    ///
    /// [`Unread`] for a request its interface does not read so.
    fn parse_request(
        display: &DisplayHandle,
        message: Message<ObjectId, Kept<OwnedFd>>,
        permit: Permit,
    ) -> Result<ParsedRequest<Self>, Unread>;

    /// `event` written as a message.
    ///
    /// # Errors
    ///
    /// [`InvalidId`] for an object it names that is no longer served.
    fn write_event<'event>(
        &self,
        display: &DisplayHandle,
        event: Self::Event<'event>,
    ) -> Result<Message<ObjectId, BorrowedFd<'event>>, InvalidId>;

    /// A reference to it that keeps nothing alive.
    fn downgrade(&self) -> Weak<Self> {
        Weak {
            handle: self.handle().clone(),
            id: self.id(),
            interface: PhantomData,
        }
    }

    /// Its data set: what the display does as it makes the object.
    #[doc(hidden)]
    fn __set_object_data(&mut self, data: Arc<dyn Any + Send + Sync + 'static>);
}

atomos_error::error! {
    /// A request the generated code could not read.
    #[derive(Debug)]
    pub enum Unread {
        /// Its arguments are not those of its message: a string that is no
        /// UTF-8, an enumeration's value it does not have, an object of another
        /// interface.
        #[error("a malformed message for {interface}@{sender_id} of opcode {opcode}")]
        BadMessage {
            /// The object it was sent on.
            sender_id: ObjectId,
            /// Its interface.
            interface: &'static str,
            /// Its opcode.
            opcode: u16,
        },
    }
}

/// A reference to an object that keeps nothing alive.
#[derive(Debug, Clone)]
pub struct Weak<I> {
    handle: WeakHandle,
    id: ObjectId,
    interface: PhantomData<I>,
}

impl<I: Resource> Weak<I> {
    /// The object, while it is served.
    ///
    /// # Errors
    ///
    /// [`InvalidId`] once it is destroyed, or its display gone.
    pub fn upgrade(&self) -> Result<I, InvalidId> {
        let handle = self.handle.upgrade().ok_or(InvalidId)?;
        handle.object_info(&self.id)?;
        I::from_id(&DisplayHandle::from(handle), self.id.clone())
    }

    /// Whether it is still served.
    #[must_use]
    pub fn is_alive(&self) -> bool {
        self.handle
            .upgrade()
            .is_some_and(|handle| handle.object_info(&self.id).is_ok())
    }

    /// Its id.
    #[must_use]
    pub fn id(&self) -> ObjectId {
        self.id.clone()
    }
}

impl<I> PartialEq for Weak<I> {
    fn eq(&self, other: &Self) -> bool {
        self.id == other.id
    }
}

impl<I> Eq for Weak<I> {}

impl<I> Hash for Weak<I> {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.id.hash(state);
    }
}

impl<I: Resource> PartialEq<I> for Weak<I> {
    fn eq(&self, other: &I) -> bool {
        self.id == other.id()
    }
}

/// A client, as a handler meets it.
#[derive(Debug, Clone)]
pub struct Client {
    pub(crate) id: ClientId,
    pub(crate) data: Arc<dyn ClientData>,
}

impl dyn ClientData {
    /// The data, where it is a `T`.
    #[must_use]
    pub fn downcast_ref<T: ClientData>(&self) -> Option<&T> {
        let data: &dyn Any = self;
        data.downcast_ref()
    }
}

impl std::fmt::Debug for dyn ClientData {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.debug_struct("ClientData").finish_non_exhaustive()
    }
}

impl PartialEq for Client {
    fn eq(&self, other: &Self) -> bool {
        self.id == other.id
    }
}

impl Client {
    /// The client `id` of `display`.
    pub(crate) fn from_id(display: &DisplayHandle, id: ClientId) -> Result<Self, InvalidId> {
        let data = display.handle.get_client_data(&id)?;
        Ok(Self { id, data })
    }

    /// Its id.
    #[must_use]
    pub fn id(&self) -> ClientId {
        self.id.clone()
    }

    /// What the compositor keeps of it, where it is of type `T`.
    #[must_use]
    pub fn get_data<T: ClientData>(&self) -> Option<&T> {
        self.data.downcast_ref()
    }

    /// An object of `I` at `version` the server makes for it, served by
    /// `D` with `data`.
    ///
    /// # Errors
    ///
    /// [`InvalidId`] for a client gone, and for one whose objects the
    /// server made hold every id the display keeps for a client, which it
    /// ends with `wl_display.no_memory`.
    pub fn create_resource<
        I: Served<U, D> + 'static,
        U: Send + Sync + 'static,
        D: Dispatch<I, U> + 'static,
    >(
        &self,
        display: &DisplayHandle,
        version: u32,
        data: U,
    ) -> Result<I, InvalidId> {
        let id = display.handle.create_object::<D>(
            &self.id,
            I::interface(),
            version,
            Arc::new(ResourceData::<I, U>::new(data)),
        )?;
        I::from_id(display, id)
    }

    /// Its object of `protocol_id`, of `I`. Called from outside by
    /// `atomos-wayland`'s tests (`tests/common`, `tests/descriptors_cut.rs`,
    /// `tests/stray_descriptors.rs`; rule 47).
    ///
    /// # Errors
    ///
    /// [`InvalidId`] where it holds none.
    pub fn object_from_protocol_id<I: Resource + 'static>(
        &self,
        display: &DisplayHandle,
        protocol_id: u32,
    ) -> Result<I, InvalidId> {
        let id = display
            .handle
            .object_for_protocol_id(&self.id, I::interface(), protocol_id)?;
        I::from_id(display, id)
    }

    /// It ended, told `error` as `wl_display.error`: on the object `error`
    /// names, where the client holds it, else on its `wl_display`
    /// ([`crate::Handle::kill_client`]).
    pub fn kill(&self, display: &DisplayHandle, error: ProtocolError) {
        display
            .handle
            .kill_client(&self.id, DisconnectReason::ProtocolError(error));
    }
}
