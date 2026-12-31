// SPDX-License-Identifier: Apache-2.0

//! Follows `wayland-backend`: `src/test/protocol_error.rs`; `wayland-server`:
//! `src/global.rs`; their cases of a new object refused and of a state's
//! delegation written anew against this crate's interface.
//!
//! The typed layer the protocol's generated code builds on, as the
//! compositor's handlers meet it: a global bound and a request's new object
//! made or refused through `DataInit`, an object's `Resource`, `Weak` and
//! `Client`, and a handler handed what it cannot serve, which serves
//! nothing.

#![cfg(test)]

use std::any::Any;
use std::collections::HashSet;
use std::convert::Infallible;
use std::marker::PhantomData;
use std::os::fd::{BorrowedFd, OwnedFd};
use std::sync::Arc;

use wayland_backend::protocol::{
    Argument, ArgumentType, Interface, Message, MessageDesc, ProtocolError, same_interface,
};

use super::{DataInit, Dispatch, Make, New, Parsed, Permit, ResourceData, Served, Taken};
use crate::core::{IMPLEMENTATION, INVALID_METHOD};
use crate::display::tests::{Ending, IDS, Peer, string};
use crate::global::{GlobalData, GlobalDispatch};
use crate::map::SERVER_IDS;
use crate::state::{GlobalHandler, ObjectData, WeakHandle};
use crate::{
    Client, ClientId, DisconnectReason, Display, DisplayHandle, InvalidId, Kept, ObjectId,
    Resource, Unread,
};

/// `test_maker`'s one request.
const MAKE: u16 = 0;
/// `test_part`'s one request, and its one event.
const DESTROY: u16 = 0;
const NAMED: u16 = 0;

/// A global that makes parts.
static TEST_MAKER: Interface = Interface {
    name: "test_maker",
    version: 1,
    requests: &[MessageDesc {
        name: "make",
        signature: &[ArgumentType::NewId],
        since: 1,
        is_destructor: false,
        child_interface: Some(&TEST_PART),
        arg_interfaces: &[],
    }],
    events: &[],
    c_ptr: None,
};

/// What a maker makes.
static TEST_PART: Interface = Interface {
    name: "test_part",
    version: 1,
    requests: &[MessageDesc {
        name: "destroy",
        signature: &[],
        since: 1,
        is_destructor: true,
        child_interface: None,
        arg_interfaces: &[],
    }],
    events: &[MessageDesc {
        name: "named",
        signature: &[ArgumentType::Uint],
        since: 1,
        is_destructor: false,
        child_interface: None,
        arg_interfaces: &[],
    }],
    c_ptr: None,
};

/// An interface of these tests, as its typed object reads it.
trait Kind: 'static {
    /// Its table.
    const INTERFACE: &'static Interface;
    /// A request of it that makes no object, read.
    type Request;
    /// A request of it that makes an object, read.
    type Making;
    /// `message`, a request of it, read, its new object made by `permit`;
    /// none where it is not one.
    fn read(
        display: &DisplayHandle,
        message: Message<ObjectId, Kept<OwnedFd>>,
        permit: Permit,
    ) -> Option<Parsed<Self::Request, Self::Making>>;
}

/// `test_maker`, a type alone.
enum Maker {}

/// `test_part`, a type alone.
enum Part {}

impl Kind for Maker {
    const INTERFACE: &'static Interface = &TEST_MAKER;
    type Request = Infallible;
    type Making = New<Typed<Part>>;

    fn read(
        display: &DisplayHandle,
        message: Message<ObjectId, Kept<OwnedFd>>,
        permit: Permit,
    ) -> Option<Parsed<Self::Request, Self::Making>> {
        match message.args.into_iter().next() {
            Some(Argument::NewId(id)) => Typed::<Part>::from_id(display, id)
                .ok()
                .map(|part| Parsed::Making(permit.new_object(part))),
            _ => None,
        }
    }
}

impl Kind for Part {
    const INTERFACE: &'static Interface = &TEST_PART;
    type Request = ();
    type Making = Infallible;

    fn read(
        _: &DisplayHandle,
        _: Message<ObjectId, Kept<OwnedFd>>,
        _: Permit,
    ) -> Option<Parsed<Self::Request, Self::Making>> {
        Some(Parsed::Request(()))
    }
}

/// An object of `K`, as the protocol's generated code makes one.
struct Typed<K> {
    id: ObjectId,
    version: u32,
    data: Option<Arc<dyn Any + Send + Sync>>,
    handle: WeakHandle,
    kind: PhantomData<K>,
}

impl<K> Clone for Typed<K> {
    fn clone(&self) -> Self {
        Self {
            id: self.id.clone(),
            version: self.version,
            data: self.data.clone(),
            handle: self.handle.clone(),
            kind: PhantomData,
        }
    }
}

impl<K> std::fmt::Debug for Typed<K> {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("Typed")
            .field("id", &self.id)
            .finish_non_exhaustive()
    }
}

impl<K: Kind> Resource for Typed<K> {
    type Event<'event> = u32;
    type Request = K::Request;
    type Making = K::Making;

    fn interface() -> &'static Interface {
        K::INTERFACE
    }

    fn id(&self) -> ObjectId {
        self.id.clone()
    }

    fn version(&self) -> u32 {
        self.version
    }

    fn data<U: 'static>(&self) -> Option<&U> {
        self.data
            .as_ref()?
            .downcast_ref::<ResourceData<Self, U>>()
            .map(ResourceData::udata)
    }

    fn object_data(&self) -> Option<&Arc<dyn Any + Send + Sync>> {
        self.data.as_ref()
    }

    fn handle(&self) -> &WeakHandle {
        &self.handle
    }

    fn from_id(display: &DisplayHandle, id: ObjectId) -> Result<Self, InvalidId> {
        if !same_interface(id.interface(), K::INTERFACE) {
            return Err(InvalidId);
        }
        let version = display.object_info(&id).map_or(0, |info| info.version);
        let data = display.get_object_data(&id).ok();
        Ok(Self {
            id,
            version,
            data,
            handle: display.backend_handle().downgrade(),
            kind: PhantomData,
        })
    }

    fn send_event(&self, event: u32) -> Result<(), InvalidId> {
        let display = DisplayHandle::from(self.handle.upgrade().ok_or(InvalidId)?);
        display.send_event(self, event)
    }

    fn parse_request(
        display: &DisplayHandle,
        message: Message<ObjectId, Kept<OwnedFd>>,
        permit: Permit,
    ) -> Result<(Self, Parsed<Self::Request, Self::Making>), Unread> {
        let unread = Unread::BadMessage {
            sender_id: message.sender_id.clone(),
            interface: K::INTERFACE.name,
            opcode: message.opcode,
        };
        let Ok(object) = Self::from_id(display, message.sender_id.clone()) else {
            return Err(unread);
        };
        let request = K::read(display, message, permit).ok_or(unread)?;
        Ok((object, request))
    }

    fn write_event<'event>(
        &self,
        _display: &DisplayHandle,
        event: u32,
    ) -> Result<Message<ObjectId, BorrowedFd<'event>>, InvalidId> {
        Ok(Message {
            sender_id: self.id.clone(),
            opcode: NAMED,
            args: [Argument::Uint(event)].into_iter().collect(),
        })
    }

    fn __set_object_data(&mut self, data: Arc<dyn Any + Send + Sync + 'static>) {
        self.data = Some(data);
    }
}

/// Where a request's new part is refused: on itself, on the maker that
/// asked for it, or on its client's display.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Refusal {
    Itself,
    Maker,
    Display,
}

/// The compositor's state in these tests: what its handlers saw.
#[derive(Debug, Default)]
struct Compositor {
    /// Where a request's new part is refused; none where it is made.
    refusing: Option<Refusal>,
    seen: Vec<String>,
    destroyed: Vec<String>,
}

/// The data of a maker's global whose binds are refused, and of one whose
/// binds are made.
const REFUSED: u32 = 0;
const MADE: u32 = 1;

impl GlobalDispatch<Typed<Maker>, u32> for Compositor {
    fn bind(
        state: &mut Self,
        _display: &DisplayHandle,
        _client: &Client,
        resource: New<Typed<Maker>>,
        global_data: &u32,
        data_init: &mut DataInit<'_, Self>,
    ) -> Taken {
        state.seen.push("bound".to_owned());
        if *global_data == REFUSED {
            data_init.refuse(resource, 3_u32, "refused at its bind")
        } else {
            data_init.init(resource, 7_u8).1
        }
    }
}

impl Dispatch<Typed<Maker>, u8> for Compositor {
    fn request(
        _state: &mut Self,
        _client: &Client,
        _resource: &Typed<Maker>,
        request: Infallible,
        _data: &u8,
        _display: &DisplayHandle,
        _data_init: &mut DataInit<'_, Self>,
    ) {
        match request {}
    }
}

impl Make<Typed<Maker>, u8> for Compositor {
    fn make(
        state: &mut Self,
        _client: &Client,
        resource: &Typed<Maker>,
        making: New<Typed<Part>>,
        data: &u8,
        _display: &DisplayHandle,
        data_init: &mut DataInit<'_, Self>,
    ) -> Taken {
        state.seen.push(format!("made with {data}"));
        match state.refusing {
            Some(Refusal::Itself) => data_init.refuse(making, 5_u32, "refused at its request"),
            Some(Refusal::Maker) => {
                data_init.refuse_on(making, &resource.id(), 6_u32, "refused for its maker")
            }
            Some(Refusal::Display) => {
                data_init.refuse_on_display(making, 2_u32, "refused for its client")
            }
            None => data_init.init(making, ()).1,
        }
    }
}

/// A maker's requests, which make parts, handed to the state's `Make`, as
/// the protocol's generated code hands them.
impl<U, D: Make<Typed<Maker>, U>> Served<U, D> for Typed<Maker> {
    fn make(
        state: &mut D,
        client: &Client,
        resource: &Self,
        making: New<Typed<Part>>,
        data: &U,
        display: &DisplayHandle,
        data_init: &mut DataInit<'_, D>,
    ) -> Taken {
        <D as Make<Self, U>>::make(state, client, resource, making, data, display, data_init)
    }
}

/// A part's requests, which make nothing.
impl<U, D> Served<U, D> for Typed<Part> {
    fn make(
        _state: &mut D,
        _client: &Client,
        _resource: &Self,
        making: Infallible,
        _data: &U,
        _display: &DisplayHandle,
        _data_init: &mut DataInit<'_, D>,
    ) -> Taken {
        match making {}
    }
}

impl Dispatch<Typed<Part>, ()> for Compositor {
    fn request(
        state: &mut Self,
        _client: &Client,
        resource: &Typed<Part>,
        (): (),
        (): &(),
        _display: &DisplayHandle,
        _data_init: &mut DataInit<'_, Self>,
    ) {
        state.seen.push(format!("{} destroyed", resource.id()));
    }

    fn destroyed(state: &mut Self, _client: ClientId, resource: &Typed<Part>, (): &()) {
        state.destroyed.push(resource.id().to_string());
    }
}

/// Verifies: R22.32. Technique: scenario. Oracle: specification
/// (wayland-server 0.31.14's `Resource`, `Weak` and `Client`).
#[test]
fn a_part_made_through_the_typed_layer_is_reached_by_its_client_and_references_until_destroyed() {
    let mut display = Display::<Compositor>::new(IDS).expect("a display");
    let mut state = Compositor::default();
    let handle = display.handle();
    let _global = handle.create_global::<Compositor, Typed<Maker>, u32>(1, MADE);
    let mut peer = Peer::new(&display);
    peer.bind_named("test_maker", 1);
    peer.send(3, MAKE, &[4]);
    display.dispatch_clients(&mut state).expect("dispatched");
    display.flush_clients().expect("flushed");
    let _bound = peer.events();
    assert_eq!(state.seen, ["bound", "made with 7"]);
    let backend = handle.backend_handle();
    let id = backend
        .object_for_protocol_id(&peer.id, &TEST_PART, 4)
        .expect("the part");
    let part = Typed::<Part>::from_id(&handle, id).expect("a part");
    assert_eq!(part.version(), 1);
    assert_eq!(part.data::<()>(), Some(&()));
    assert!(part.data::<u8>().is_none());
    assert!(part.object_data().is_some());
    assert!(part.is_alive());
    // Its client, as a handler meets it.
    let client = part.client().expect("its client");
    assert_eq!(client.id(), peer.id);
    assert_eq!(client, client.clone());
    assert!(client.get_data::<Ending>().is_some());
    assert!(
        format!("{client:?}").contains("data: ClientData { .. }"),
        "{client:?}"
    );
    let found: Typed<Part> = client
        .object_from_protocol_id(&handle, 4)
        .expect("found by its id");
    assert_eq!(found.id(), part.id());
    let made = client
        .create_resource::<Typed<Part>, (), Compositor>(&handle, 1, ())
        .expect("made by the server");
    assert!(made.id().protocol_id() >= SERVER_IDS);
    // A reference to it, which keeps nothing alive.
    let weak = part.downgrade();
    assert_eq!(weak.id(), part.id());
    assert_eq!(weak, part);
    assert_eq!(weak, weak.clone());
    let distinct: HashSet<_> = [weak.clone(), weak.clone(), made.downgrade()]
        .into_iter()
        .collect();
    assert_eq!(distinct.len(), 2);
    assert!(weak.is_alive());
    assert_eq!(weak.upgrade().expect("served").id(), part.id());
    part.send_event(9).expect("sent");
    display.flush_clients().expect("flushed");
    assert_eq!(peer.events(), [(4, NAMED, 9_u32.to_ne_bytes().to_vec())]);
    // Destroyed by its client: its destructor runs, and it is served no
    // more.
    peer.send(4, DESTROY, &[]);
    display.dispatch_clients(&mut state).expect("dispatched");
    display.clean_up(&mut state, &());
    assert_eq!(state.destroyed, ["test_part@4[0]"]);
    assert!(!part.is_alive());
    assert!(!weak.is_alive());
    assert!(weak.upgrade().is_err());
    // Its client ended by the compositor, told the error: on its display,
    // the object the error names being gone.
    client.kill(
        &handle,
        ProtocolError {
            code: 1,
            object_id: 4,
            object_interface: TEST_PART.name.to_owned(),
            message: "ended".to_owned(),
        },
    );
    assert_eq!(
        Peer::error(&peer.events()),
        Some((1, INVALID_METHOD, "ended".to_owned()))
    );
    assert_eq!(peer.reasons(), ["error 1"]);
    // Of a display gone, nothing is reached.
    drop(backend);
    drop(handle);
    drop(display);
    assert!(part.client().is_none());
    assert!(part.send_event(1).is_err());
    part.post_error(1_u32, "of a display gone");
    assert!(weak.upgrade().is_err());
}

/// Verifies: R22.32. Technique: partition. Oracle: specification (a new
/// object refused ends its client with the handler's error, on the object
/// the handler names: the new one, another of the client's, or its
/// display).
#[test]
fn a_new_object_refused_at_its_bind_or_its_request_ends_its_client_with_the_handler_s_error() {
    let mut display = Display::<Compositor>::new(IDS).expect("a display");
    let mut state = Compositor {
        refusing: Some(Refusal::Itself),
        ..Compositor::default()
    };
    let handle = display.handle();
    let _refusing = handle.create_global::<Compositor, Typed<Maker>, u32>(1, REFUSED);
    let _making = handle.create_global::<Compositor, Typed<Maker>, u32>(1, MADE);
    let mut refused = Peer::new(&display);
    refused.bind_named("test_maker", 1);
    let mut asking = Peer::new(&display);
    asking.send(1, 1, &[2]);
    let mut words = vec![2];
    words.extend(string("test_maker"));
    words.extend([1, 3]);
    asking.send(2, 0, &words);
    asking.send(3, MAKE, &[4]);
    display.dispatch_clients(&mut state).expect("dispatched");
    assert_eq!(
        Peer::error(&refused.events()),
        Some((3, 3, "refused at its bind".to_owned()))
    );
    assert_eq!(
        Peer::error(&asking.events()),
        Some((4, 5, "refused at its request".to_owned()))
    );
    let mut seen = state.seen.clone();
    seen.sort();
    assert_eq!(seen, ["bound", "bound", "made with 7"]);
    assert_eq!(refused.reasons(), ["error 3"]);
    assert_eq!(asking.reasons(), ["error 5"]);
    for (refusal, told) in [
        (Refusal::Maker, (3, 6, "refused for its maker")),
        (Refusal::Display, (1, 2, "refused for its client")),
    ] {
        state.refusing = Some(refusal);
        let mut asking = Peer::new(&display);
        asking.send(1, 1, &[2]);
        asking.send(2, 0, &words);
        asking.send(3, MAKE, &[4]);
        display.dispatch_clients(&mut state).expect("dispatched");
        let (object, code, said) = told;
        assert_eq!(
            Peer::error(&asking.events()),
            Some((object, code, said.to_owned())),
            "{refusal:?}"
        );
        assert!(asking.ended_once_closed(), "{refusal:?}");
    }
}

/// Verifies: R22.32. Technique: error guessing. Oracle: specification (a
/// handler serves only a client there and an object of its own interface
/// and data).
#[test]
fn a_handler_handed_what_it_cannot_serve_serves_nothing() {
    let mut display = Display::<Compositor>::new(IDS).expect("a display");
    let mut state = Compositor::default();
    let handle = display.handle();
    let backend = handle.backend_handle();
    let global = handle.create_global::<Compositor, Typed<Maker>, u32>(1, MADE);
    let mut peer = Peer::new(&display);
    peer.bind_named("test_maker", 1);
    display.dispatch_clients(&mut state).expect("dispatched");
    display.flush_clients().expect("flushed");
    let _bound = peer.events();
    let maker = backend
        .object_for_protocol_id(&peer.id, &TEST_MAKER, 3)
        .expect("the maker");
    // A client gone by the time its request, or its bind, is handled.
    let gone = Peer::new(&display);
    backend.kill_client(&gone.id, DisconnectReason::ConnectionClosed);
    display.clean_up(&mut state, &());
    let part_data = Arc::new(ResourceData::<Typed<Part>, ()>::new(()));
    // A part it would serve, but for its client gone.
    let part = backend
        .create_object::<Compositor>(
            &peer.id,
            &TEST_PART,
            1,
            Arc::<ResourceData<Typed<Part>, ()>>::clone(&part_data),
        )
        .expect("made");
    Arc::clone(&part_data).request(
        &backend,
        &mut state,
        gone.id.clone(),
        Message {
            sender_id: part,
            opcode: DESTROY,
            args: [].into_iter().collect(),
        },
    );
    Arc::new(GlobalData::<Typed<Maker>, u32, Compositor>::new(MADE)).bind(
        &backend,
        &mut state,
        gone.id.clone(),
        global,
        maker.clone(),
    );
    // An object of another interface is no part: nothing is destroyed.
    Arc::clone(&part_data).destroyed(&backend, &mut state, peer.id.clone(), maker);
    assert_eq!(state.seen, ["bound"]);
    assert_eq!(state.destroyed, Vec::<String>::new());
    // A part whose data is of another type than its handler's: its client
    // ended, said why.
    let odd = backend
        .create_object::<Compositor>(
            &peer.id,
            &TEST_PART,
            1,
            Arc::new(ResourceData::<Typed<Maker>, u8>::new(1)),
        )
        .expect("made");
    let said = format!(
        "test_part#{}.destroy: the compositor holds the object with data of another type",
        odd.protocol_id()
    );
    part_data.request(
        &backend,
        &mut state,
        peer.id.clone(),
        Message {
            sender_id: odd,
            opcode: DESTROY,
            args: [].into_iter().collect(),
        },
    );
    assert_eq!(Peer::error(&peer.events()), Some((1, IMPLEMENTATION, said)));
    assert_eq!(state.seen, ["bound"]);
}

/// Verifies: R22.32. Technique: partition -- a request whose arguments its
/// interface's generated parse refuses (a string no UTF-8, a value its
/// enumeration has not, an object of another interface). Oracle: the client
/// module's one form, `interface#id.request: what was wrong`, with
/// `invalid_method` (wayland-server 0.31.14 only logged it).
#[test]
fn a_request_its_parse_refuses_ends_its_client_told_which_request_it_was() {
    let mut display = Display::<Compositor>::new(IDS).expect("a display");
    let mut state = Compositor::default();
    let handle = display.handle();
    let backend = handle.backend_handle();
    let _global = handle.create_global::<Compositor, Typed<Maker>, u32>(1, MADE);
    let mut peer = Peer::new(&display);
    peer.bind_named("test_maker", 1);
    display.dispatch_clients(&mut state).expect("dispatched");
    display.flush_clients().expect("flushed");
    let _bound = peer.events();
    let maker = backend
        .object_for_protocol_id(&peer.id, &TEST_MAKER, 3)
        .expect("the maker");
    // A number where its parse reads a new part.
    Arc::new(ResourceData::<Typed<Maker>, u8>::new(7)).request(
        &backend,
        &mut state,
        peer.id.clone(),
        Message {
            sender_id: maker,
            opcode: 0,
            args: [Argument::Uint(1)].into_iter().collect(),
        },
    );
    assert_eq!(
        Peer::error(&peer.events()),
        Some((
            1,
            INVALID_METHOD,
            "test_maker#3.make: an argument is not one the request takes".to_owned()
        ))
    );
    assert_eq!(state.seen, ["bound"]);
}

/// A handler that answers a request that makes an object without taking
/// it: the module's own documentation's refused example, which compiles
/// only where the receipt's field is seen -- here, beside it.
struct Ignoring;

impl<I: Resource> Make<I, ()> for Ignoring {
    fn make(
        _state: &mut Self,
        _client: &Client,
        _resource: &I,
        _making: I::Making,
        _data: &(),
        _display: &DisplayHandle,
        _data_init: &mut DataInit<'_, Self>,
    ) -> Taken {
        // No receipt without the `New`: nothing else makes one.
        Taken {
            sealed: PhantomData,
        }
    }
}

/// The making a forger of receipts answers with.
type Forging = fn(
    &mut Ignoring,
    &Client,
    &Typed<Part>,
    Infallible,
    &(),
    &DisplayHandle,
    &mut DataInit<'_, Ignoring>,
) -> Taken;

/// Verifies: R22.32. Technique: compile-time check (the twin of the
/// module's `compile_fail` example). Oracle: the compiler (the example
/// fails there for the receipt's field alone: here, where the field is
/// seen, the same text compiles).
#[test]
fn forging_a_receipt_needs_the_field_only_this_module_sees() {
    let forging: Forging = <Ignoring as Make<Typed<Part>, ()>>::make;
    // The state forging holds nothing either.
    assert_eq!(size_of_val(&Ignoring), 0);
    // A receipt is nothing but the proof of its making: it holds no byte.
    assert_eq!(size_of::<Taken>(), 0);
    assert_eq!(size_of_val(&forging), size_of::<usize>());
}

/// Whether `T` may be sent to and shared between threads: a bound the
/// compiler checks where it is named.
const fn sent_and_shared<T: Send + Sync>() {}

/// Verifies: R22.32. Technique: compile-time check. Oracle: wayland-tests'
/// `send_sync::send_sync_server` (the display, its handle, a client and a
/// resource `Send` and `Sync`): a type that is not fails to compile here.
#[test]
fn the_display_its_handle_a_client_and_a_resource_go_between_threads() {
    const {
        sent_and_shared::<Display<Compositor>>();
        sent_and_shared::<DisplayHandle>();
        sent_and_shared::<Client>();
        sent_and_shared::<Typed<Part>>();
    }
}

/// A module that serves parts for any state that holds it, as a
/// compositor's protocol modules do.
struct Delegate<A>(PhantomData<A>);

impl<A: 'static, D> Dispatch<Typed<Part>, (), D> for Delegate<A>
where
    D: Dispatch<Typed<Part>, ()> + AsMut<Self>,
{
    fn request(
        state: &mut D,
        _client: &Client,
        _resource: &Typed<Part>,
        (): (),
        (): &(),
        _display: &DisplayHandle,
        _data_init: &mut DataInit<'_, D>,
    ) {
        let _module: &mut Self = state.as_mut();
    }
}

impl<A: 'static, D> GlobalDispatch<Typed<Part>, (), D> for Delegate<A>
where
    D: Dispatch<Typed<Part>, ()> + AsMut<Self> + 'static,
{
    fn bind(
        _state: &mut D,
        _display: &DisplayHandle,
        _client: &Client,
        resource: New<Typed<Part>>,
        (): &(),
        data_init: &mut DataInit<'_, D>,
    ) -> Taken {
        data_init.init(resource, ()).1
    }
}

/// A state that hands its parts to its module.
struct Plain {
    module: Delegate<()>,
}

impl AsMut<Delegate<()>> for Plain {
    fn as_mut(&mut self) -> &mut Delegate<()> {
        &mut self.module
    }
}

crate::delegate_dispatch!(Plain: [Typed<Part>: ()] => Delegate<()>);
crate::delegate_global_dispatch!(Plain: [Typed<Part>: ()] => Delegate<()>);

/// A state of a type parameter that hands its parts to its module of the
/// same parameter.
struct Generic<A> {
    module: Delegate<A>,
}

impl<A> AsMut<Delegate<A>> for Generic<A> {
    fn as_mut(&mut self) -> &mut Delegate<A> {
        &mut self.module
    }
}

crate::delegate_dispatch!(@<A: 'static> Generic<A>: [Typed<Part>: ()] => Delegate<A>);
crate::delegate_global_dispatch!(@<A: 'static> Generic<A>: [Typed<Part>: ()] => Delegate<A>);

/// Whether `D` serves parts, their requests and their globals: a bound the
/// compiler checks where it is named.
const fn delegated<D: Dispatch<Typed<Part>, ()> + GlobalDispatch<Typed<Part>, ()>>() {}

/// Verifies: R22.32. Technique: compile-time check. Oracle: wayland-server
/// 0.31.14's `src/global.rs` tests `smoke_test_dispatch_global_dispatch`
/// and `smoke_test_dispatch_global_dispatch_generics`: a state hands a
/// part's requests and its global's binds to its module by
/// `delegate_dispatch!` and `delegate_global_dispatch!`, of a type
/// parameter too, or this fails to compile.
#[test]
fn a_state_hands_its_requests_and_binds_to_its_module_of_any_type_parameter() {
    const {
        delegated::<Plain>();
        delegated::<Generic<u8>>();
    }
    // Each hands on to the module it holds.
    let mut plain = Plain {
        module: Delegate(PhantomData),
    };
    let _module: &mut Delegate<()> = plain.as_mut();
    let mut generic = Generic::<u8> {
        module: Delegate(PhantomData),
    };
    let _of_the_parameter: &mut Delegate<u8> = generic.as_mut();
}
