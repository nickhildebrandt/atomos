// SPDX-License-Identifier: Apache-2.0
//
// From wayland-server 0.31.14's `dispatch.rs` by Elinor Berger and the
// wayland-rs contributors, under the MIT licence (ATTRIBUTION.md); the
// requests that make an object handled apart, each answered by the receipt
// only making or refusing it gives, are atomos's own.

//! How a request reaches the compositor's state: the [`Dispatch`] of each
//! interface and data, the [`Make`] of the requests that make an object,
//! and the [`DataInit`] a handler makes or refuses that object with.
//!
//! A request that makes an object -- one that names a new id -- is read
//! into its interface's `Making`, not its `Request`, and handed to
//! [`Make::make`] with a [`New`]. The handler's answer is a [`Taken`], and
//! the only ways to one are taking the `New`: made the object, with its
//! data ([`DataInit::init`]), or refused with a protocol error, which ends
//! the client -- posted on the new object ([`DataInit::refuse`]), on
//! another of the client's ([`DataInit::refuse_on`]) or on its display
//! ([`DataInit::refuse_on_display`]). A handler that does neither does not
//! compile:
//!
//! ```compile_fail
//! use std::marker::PhantomData;
//!
//! use atomos_wayland_server::{Client, DataInit, DisplayHandle, Make, Resource, Taken};
//!
//! struct Ignoring;
//!
//! impl<I: Resource> Make<I, ()> for Ignoring {
//!     fn make(
//!         _state: &mut Self,
//!         _client: &Client,
//!         _resource: &I,
//!         _making: I::Making,
//!         _data: &(),
//!         _display: &DisplayHandle,
//!         _data_init: &mut DataInit<'_, Self>,
//!     ) -> Taken {
//!         // No receipt without the `New`: nothing else makes one.
//!         Taken { sealed: PhantomData }
//!     }
//! }
//! ```
//!
//! (Its twin, which this module's tests compile where the field is seen,
//! is `forging_a_receipt_needs_the_field_only_this_module_sees`.)
//!
//! A request names one new object at most, and a [`New`] is made only
//! from the one [`Permit`] the display hands the reading of each request,
//! so each `Taken` is the receipt of its own request's object. The same
//! holds of a bound global ([`crate::GlobalDispatch::bind`]).

use std::marker::PhantomData;
use std::os::fd::OwnedFd;
use std::sync::Arc;

use wayland_backend::protocol::Message;

use crate::client::{Wrong, subject, told};
use crate::core::{IMPLEMENTATION, INVALID_METHOD};
use crate::state::{Handle, ObjectData};
use crate::{Client, ClientId, DisplayHandle, Kept, ObjectId, Resource, Unread};

/// How the compositor's state, `State`, handles the requests of objects of
/// `I` whose data is `UserData` that make no object.
pub trait Dispatch<I: Resource, UserData, State = Self>: Sized {
    /// `request`, sent by `client` on `resource`, whose data is `data`.
    fn request(
        state: &mut State,
        client: &Client,
        resource: &I,
        request: I::Request,
        data: &UserData,
        display: &DisplayHandle,
        data_init: &mut DataInit<'_, State>,
    );

    /// `resource`, of `client`, destroyed: by a destructor, or with its
    /// client.
    fn destroyed(_state: &mut State, _client: ClientId, _resource: &I, _data: &UserData) {}
}

/// How the compositor's state, `State`, handles the requests of objects of
/// `I` whose data is `UserData` that make an object: each answered by the
/// receipt of the object taken.
pub trait Make<I: Resource, UserData, State = Self>: Sized {
    /// `making`, sent by `client` on `resource`, whose data is `data`: its
    /// new object made or refused through `data_init`.
    fn make(
        state: &mut State,
        client: &Client,
        resource: &I,
        making: I::Making,
        data: &UserData,
        display: &DisplayHandle,
        data_init: &mut DataInit<'_, State>,
    ) -> Taken;
}

/// An interface whose objects of data `U` the state `D` serves: what the
/// protocol's generated code implements, asking [`Make`] of `D` where the
/// interface has a request that makes an object, and nothing where it has
/// none.
pub trait Served<U, D>: Resource {
    /// `making`, sent by `client` on `resource`, handed to `D`'s [`Make`].
    fn make(
        state: &mut D,
        client: &Client,
        resource: &Self,
        making: Self::Making,
        data: &U,
        display: &DisplayHandle,
        data_init: &mut DataInit<'_, D>,
    ) -> Taken;
}

/// A request as its interface reads it: one that makes no object, or one
/// that does.
#[derive(Debug)]
pub enum Parsed<R, M> {
    /// A request that makes no object, for [`Dispatch::request`].
    Request(R),
    /// A request that makes an object, for [`Make::make`].
    Making(M),
}

/// The one new object the reading of a request may name: handed by the
/// display to each request's reading, made a [`New`] once.
#[derive(Debug)]
pub struct Permit {
    /// Made by the display alone.
    sealed: PhantomData<()>,
}

impl Permit {
    /// The permit of one request's reading.
    pub(crate) const fn new() -> Self {
        Self {
            sealed: PhantomData,
        }
    }

    /// `object`, the object the request names new, to be taken.
    pub const fn new_object<I>(self, object: I) -> New<I> {
        let Self { sealed: _ } = self;
        New { id: object }
    }
}

/// An object a request or a bind asks for, not yet made: taken by
/// [`DataInit::init`] or [`DataInit::refuse`].
#[derive(Debug)]
#[must_use = "a new object is made with DataInit::init or refused with DataInit::refuse"]
pub struct New<I> {
    id: I,
}

impl<I> New<I> {
    /// The object asked for, of a bind.
    pub(crate) const fn bound(id: I) -> Self {
        Self { id }
    }
}

/// The receipt of a new object taken: made or refused. A handler of a
/// request that makes an object, or of a bind, answers with it.
#[derive(Debug)]
#[must_use = "a handler answers with the receipt of the object it took"]
pub struct Taken {
    /// Made by taking a `New` alone.
    sealed: PhantomData<()>,
}

impl Taken {
    /// The receipt of one `New` taken.
    const fn new() -> Self {
        Self {
            sealed: PhantomData,
        }
    }
}

/// What a handler makes or refuses the new objects of a request with.
#[derive(Debug)]
pub struct DataInit<'a, D: 'static> {
    handle: &'a Handle,
    state: PhantomData<fn(&mut D)>,
}

impl<'a, D: 'static> DataInit<'a, D> {
    /// What a request served through `handle` makes its objects with.
    pub(crate) const fn new(handle: &'a Handle) -> Self {
        Self {
            handle,
            state: PhantomData,
        }
    }

    /// `resource` made, its data `data`: the object exists from here on,
    /// and may be sent events at once; with the receipt its handler
    /// answers with.
    pub fn init<I, U>(&mut self, resource: New<I>, data: U) -> (I, Taken)
    where
        I: Served<U, D> + 'static,
        U: Send + Sync + 'static,
        D: Dispatch<I, U> + 'static,
    {
        let data = Arc::new(ResourceData::<I, U>::new(data));
        let mut object = resource.id;
        // A client ended meanwhile has no object made: the object answers
        // nothing, as one of a client gone does.
        let _made = self
            .handle
            .initialise::<D>(&object.id(), Arc::<ResourceData<I, U>>::clone(&data));
        object.__set_object_data(data);
        (object, Taken::new())
    }

    /// `resource` refused: its client told `wl_display.error` `code` on it,
    /// with `message`, and ended; with the receipt its handler answers
    /// with.
    pub fn refuse<I: Resource>(
        &mut self,
        resource: New<I>,
        code: impl Into<u32>,
        message: impl Into<String>,
    ) -> Taken {
        let New { id } = resource;
        self.handle
            .post_error(&id.id(), code.into(), &message.into());
        Taken::new()
    }

    /// `resource` refused for what another of its client's objects,
    /// `object`, holds: its client told `wl_display.error` `code` on
    /// `object`, with `message`, and ended -- as a role taken twice is
    /// refused on the object that has it.
    pub fn refuse_on<I: Resource>(
        &mut self,
        resource: New<I>,
        object: &ObjectId,
        code: impl Into<u32>,
        message: impl Into<String>,
    ) -> Taken {
        // The object asked for goes unmade: the error is another's.
        let New { id } = resource;
        drop(id);
        self.handle.post_error(object, code.into(), &message.into());
        Taken::new()
    }

    /// `resource` refused for what its client as a whole holds: its client
    /// told `wl_display.error` `code` on its `wl_display`, with `message`,
    /// and ended -- as a bound reached is `no_memory` there.
    pub fn refuse_on_display<I: Resource>(
        &mut self,
        resource: New<I>,
        code: impl Into<u32>,
        message: impl Into<String>,
    ) -> Taken {
        let New { id } = resource;
        self.handle
            .post_display_error(&id.id().client, code.into(), &message.into());
        Taken::new()
    }
}

/// The data of an object of `I`: the compositor's `udata`.
#[derive(Debug)]
pub struct ResourceData<I, U> {
    marker: PhantomData<fn(I)>,
    /// The data the compositor made the object with.
    udata: U,
}

impl<I, U> ResourceData<I, U> {
    /// The data the compositor made the object with.
    pub const fn udata(&self) -> &U {
        &self.udata
    }

    /// `udata`, as an object's data.
    pub(crate) const fn new(udata: U) -> Self {
        Self {
            marker: PhantomData,
            udata,
        }
    }
}

impl<I, U, D> ObjectData<D> for ResourceData<I, U>
where
    I: Served<U, D> + 'static,
    U: Send + Sync + 'static,
    D: Dispatch<I, U> + 'static,
{
    fn request(
        self: Arc<Self>,
        handle: &Handle,
        data: &mut D,
        client: ClientId,
        message: Message<ObjectId, Kept<OwnedFd>>,
    ) {
        let display = DisplayHandle::from(handle.clone());
        // A client ended meanwhile is served no more.
        let Ok(peer) = Client::from_id(&display, client.clone()) else {
            return;
        };
        let (sender, opcode) = (message.sender_id.clone(), message.opcode);
        // The request, in the server's one form.
        let of = || {
            let interface = sender.interface();
            let request = interface
                .requests
                .get(usize::from(opcode))
                .map(|request| request.name);
            subject(Some(interface.name), sender.protocol_id(), request)
        };
        let (resource, parsed) = match I::parse_request(&display, message, Permit::new()) {
            Ok(parsed) => parsed,
            Err(Unread::BadMessage { .. }) => {
                // Told the client -- which wayland-server 0.31.14 never told
                // it, and only logged.
                let said = told(&of(), &Wrong::BadArgument);
                handle.post_display_error(&client, INVALID_METHOD, &said);
                return;
            }
        };
        let Some(udata) = resource.data::<U>() else {
            let said = told(&of(), &Wrong::OtherData);
            handle.post_display_error(&client, IMPLEMENTATION, &said);
            return;
        };
        let mut init = DataInit::new(handle);
        match parsed {
            Parsed::Request(request) => {
                <D as Dispatch<I, U>>::request(
                    data, &peer, &resource, request, udata, &display, &mut init,
                );
            }
            Parsed::Making(making) => {
                let _taken = <I as Served<U, D>>::make(
                    data, &peer, &resource, making, udata, &display, &mut init,
                );
            }
        }
    }

    fn destroyed(
        self: Arc<Self>,
        handle: &Handle,
        data: &mut D,
        client: ClientId,
        object: ObjectId,
    ) {
        let display = DisplayHandle::from(handle.clone());
        // An object's id is of its own interface: it reads back.
        let Ok(mut resource) = I::from_id(&display, object) else {
            return;
        };
        resource.__set_object_data(Arc::<Self>::clone(&self));
        <D as Dispatch<I, U>>::destroyed(data, client, &resource, &self.udata);
    }
}

/// `$dispatch_from`'s [`Dispatch`] of `$interface` objects of `$udata`
/// handed to `$dispatch_to`'s.
#[macro_export]
macro_rules! delegate_dispatch {
    ($(@< $( $lt:tt $( : $clt:tt $(+ $dlt:tt )* )? ),+ >)? $dispatch_from:ty : [$interface: ty: $udata: ty] => $dispatch_to: ty) => {
        impl$(< $( $lt $( : $clt $(+ $dlt )* )? ),+ >)? $crate::Dispatch<$interface, $udata> for $dispatch_from {
            fn request(
                state: &mut Self,
                client: &$crate::Client,
                resource: &$interface,
                request: <$interface as $crate::Resource>::Request,
                data: &$udata,
                display: &$crate::DisplayHandle,
                data_init: &mut $crate::DataInit<'_, Self>,
            ) {
                <$dispatch_to as $crate::Dispatch<$interface, $udata, Self>>::request(state, client, resource, request, data, display, data_init)
            }

            fn destroyed(state: &mut Self, client: $crate::ClientId, resource: &$interface, data: &$udata) {
                <$dispatch_to as $crate::Dispatch<$interface, $udata, Self>>::destroyed(state, client, resource, data)
            }
        }
    };
}

/// `$dispatch_from`'s [`Make`] of `$interface` objects of `$udata` handed
/// to `$dispatch_to`'s.
#[macro_export]
macro_rules! delegate_make {
    ($(@< $( $lt:tt $( : $clt:tt $(+ $dlt:tt )* )? ),+ >)? $dispatch_from:ty : [$interface: ty: $udata: ty] => $dispatch_to: ty) => {
        impl$(< $( $lt $( : $clt $(+ $dlt )* )? ),+ >)? $crate::Make<$interface, $udata> for $dispatch_from {
            fn make(
                state: &mut Self,
                client: &$crate::Client,
                resource: &$interface,
                making: <$interface as $crate::Resource>::Making,
                data: &$udata,
                display: &$crate::DisplayHandle,
                data_init: &mut $crate::DataInit<'_, Self>,
            ) -> $crate::Taken {
                <$dispatch_to as $crate::Make<$interface, $udata, Self>>::make(state, client, resource, making, data, display, data_init)
            }
        }
    };
}

#[cfg(test)]
mod tests;
