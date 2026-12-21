// SPDX-License-Identifier: Apache-2.0

//! Hostile clients against `atomos_wayland::clients`: a handler that
//! panics, a panic as a client's objects are destroyed, a client that never
//! stops writing, one that makes objects past the bound, and a panic inside
//! the backend itself. Each test has a well-behaved client beside the
//! hostile one and asks it, after, whether it is still served.
//!
//! The clients speak the wire by hand: a hostile client is one no library
//! would let a program be, and what it sends is what the test says.

use std::io::{ErrorKind, Read as _, Write as _};
use std::os::unix::net::UnixStream;
use std::sync::Arc;
use std::time::{Duration, Instant};

use atomos_syscall::thread;
use atomos_syscall::time::{self, ClockId};
use atomos_testkit::timeout::Timeout;
use atomos_testkit::wire;
use atomos_wayland::clients::{Clients, Dropped, Error, RECOUNT};
use atomos_wayland::quota;
use atomos_wayland_protocols::wayland::server::wl_compositor::{self, WlCompositor};
use atomos_wayland_protocols::wayland::server::wl_data_device_manager::{
    self, WlDataDeviceManager,
};
use atomos_wayland_protocols::wayland::server::wl_data_source::{self, WlDataSource};
use atomos_wayland_protocols::wayland::server::wl_output::{self, WlOutput};
use atomos_wayland_protocols::wayland::server::wl_region::{self, WlRegion};
use wayland_server::backend::protocol::{Argument, Message};
use wayland_server::backend::{ClientData, ClientId, DisconnectReason};
use wayland_server::{
    Client, DataInit, Dispatch, Display, DisplayHandle, GlobalDispatch, New, Resource as _,
};

/// The compositor of the tests: a region global whose requests can be
/// slow, an output whose `release` fails in the way a test asks, and a
/// data device manager whose sources count the types they are offered.
#[derive(Default)]
struct Hostile {
    /// How long a region's `add` keeps the compositor busy: a request a
    /// client can make cost.
    add: Duration,
    /// How a region's destruction fails.
    destroy: Failure,
    /// How an output's `release` fails.
    release: Failure,
    /// The regions destroyed.
    destroyed: usize,
    /// The outputs bound, each with the display it is of.
    outputs: Vec<(DisplayHandle, WlOutput)>,
    /// The types a data source was offered.
    offered: usize,
}

/// How a handler of the tests' compositor fails.
#[derive(Clone, Copy, Default)]
enum Failure {
    /// Not at all.
    #[default]
    Succeeds,
    /// It panics, as a handler with a defect would.
    Panics,
    /// It sends an event of an opcode the interface does not have on the
    /// first output bound, at which the backend panics while it holds its
    /// own lock.
    PoisonsTheBackend,
}

impl Failure {
    /// Fails, if it does, as the handler of `what`.
    fn fail(self, what: &str, outputs: &[(DisplayHandle, WlOutput)]) {
        match self {
            Self::Succeeds => {}
            Self::Panics => panic!("injected: {what} failed"),
            Self::PoisonsTheBackend => {
                let (handle, output) = outputs.first().expect("an output bound");
                let _sent = handle.backend_handle().send_event(Message {
                    sender_id: output.id(),
                    opcode: 99,
                    args: Vec::<Argument<_, _>>::new().into_iter().collect(),
                });
            }
        }
    }
}

/// The processor time `clock` counted.
fn used(clock: ClockId) -> Duration {
    let read = time::clock_gettime(clock).expect("read");
    Duration::new(
        read.tv_sec.cast_unsigned(),
        u32::try_from(read.tv_nsec).expect("below a second"),
    )
}

/// A client's data: nothing.
struct Plain;

impl ClientData for Plain {}

impl GlobalDispatch<WlCompositor, ()> for Hostile {
    fn bind(
        _: &mut Self,
        _: &DisplayHandle,
        _: &Client,
        resource: New<WlCompositor>,
        (): &(),
        init: &mut DataInit<'_, Self>,
    ) {
        init.init(resource, ());
    }
}

impl Dispatch<WlCompositor, ()> for Hostile {
    fn request(
        _: &mut Self,
        _: &Client,
        _: &WlCompositor,
        request: wl_compositor::Request,
        (): &(),
        _: &DisplayHandle,
        init: &mut DataInit<'_, Self>,
    ) {
        match request {
            wl_compositor::Request::CreateRegion { id } => {
                init.init(id, ());
            }
            other => panic!("the tests' clients never ask {other:?}"),
        }
    }
}

impl Dispatch<WlRegion, ()> for Hostile {
    fn request(
        state: &mut Self,
        _: &Client,
        _: &WlRegion,
        request: wl_region::Request,
        (): &(),
        _: &DisplayHandle,
        _: &mut DataInit<'_, Self>,
    ) {
        if let wl_region::Request::Add { .. } = request {
            // Busy for this much of the processor's time, which is what the
            // deadline counts, however loaded the machine.
            let clock = ClockId::ThreadCpuTime(thread::gettid().expect("own"));
            let began = used(clock);
            while used(clock).saturating_sub(began) < state.add {
                std::hint::spin_loop();
            }
        }
    }

    fn destroyed(state: &mut Self, _: ClientId, _: &WlRegion, (): &()) {
        state.destroy.fail("a region's destructor", &state.outputs);
        state.destroyed += 1;
    }
}

impl GlobalDispatch<WlOutput, ()> for Hostile {
    fn bind(
        state: &mut Self,
        handle: &DisplayHandle,
        _: &Client,
        resource: New<WlOutput>,
        (): &(),
        init: &mut DataInit<'_, Self>,
    ) {
        let output = init.init(resource, ());
        state.outputs.push((handle.clone(), output));
    }
}

impl Dispatch<WlOutput, ()> for Hostile {
    fn request(
        state: &mut Self,
        _: &Client,
        _: &WlOutput,
        _: wl_output::Request,
        (): &(),
        _: &DisplayHandle,
        _: &mut DataInit<'_, Self>,
    ) {
        state.release.fail("a handler", &state.outputs);
    }
}

impl GlobalDispatch<WlDataDeviceManager, ()> for Hostile {
    fn bind(
        _: &mut Self,
        _: &DisplayHandle,
        _: &Client,
        resource: New<WlDataDeviceManager>,
        (): &(),
        init: &mut DataInit<'_, Self>,
    ) {
        init.init(resource, ());
    }
}

impl Dispatch<WlDataDeviceManager, ()> for Hostile {
    fn request(
        _: &mut Self,
        _: &Client,
        _: &WlDataDeviceManager,
        request: wl_data_device_manager::Request,
        (): &(),
        _: &DisplayHandle,
        init: &mut DataInit<'_, Self>,
    ) {
        if let wl_data_device_manager::Request::CreateDataSource { id } = request {
            init.init(id, ());
        }
    }
}

impl Dispatch<WlDataSource, ()> for Hostile {
    fn request(
        state: &mut Self,
        _: &Client,
        _: &WlDataSource,
        request: wl_data_source::Request,
        (): &(),
        _: &DisplayHandle,
        _: &mut DataInit<'_, Self>,
    ) {
        if let wl_data_source::Request::Offer { .. } = request {
            state.offered += 1;
        }
    }
}

/// The globals' names, as the backend numbers them from 1 in the order
/// they are made.
const COMPOSITOR: u32 = 1;
const OUTPUT: u32 = 2;
const DATA: u32 = 3;

/// The ids the tests' clients give their objects, after `wl_display`'s.
const REGISTRY: u32 = 2;
const BOUND: u32 = 3;
/// The first id after the global a client bound.
const FIRST: u32 = 4;
/// The id a client with nothing but its `wl_display` gives its next
/// object: ids are handed out in order, and a callback's is free again once
/// it was answered.
const NEXT: u32 = 2;

/// `wl_compositor.create_region`.
const CREATE_REGION: u16 = 1;

/// A display serving the three globals, and its clients.
struct Served {
    display: Display<Hostile>,
    state: Hostile,
    clients: Clients,
    /// The processor time of the paced turns since the last pause.
    busy: Duration,
}

impl Served {
    fn new(state: Hostile) -> Self {
        let display = Display::<Hostile>::new().expect("a display");
        let handle = display.handle();
        let _compositor = handle.create_global::<Hostile, WlCompositor, ()>(6, ());
        let _output = handle.create_global::<Hostile, WlOutput, ()>(4, ());
        let _data = handle.create_global::<Hostile, WlDataDeviceManager, ()>(3, ());
        Self {
            display,
            state,
            clients: Clients::new().expect("the deadline's thread"),
            busy: Duration::ZERO,
        }
    }

    /// A client connected, its end of the socket returned.
    fn connect(&mut self) -> UnixStream {
        self.connect_known().0
    }

    /// A client connected: its end of the socket, and its id.
    fn connect_known(&mut self) -> (UnixStream, ClientId) {
        let (ours, theirs) = UnixStream::pair().expect("a socket pair");
        let client = self
            .clients
            .insert(&mut self.display.handle(), ours, Arc::new(Plain))
            .expect("served");
        (theirs, client.id())
    }

    /// One turn: every client dispatched, the events sent.
    fn turn(&mut self) -> Result<(), Error> {
        let dispatched = self.clients.dispatch(&mut self.display, &mut self.state);
        let _flushed = self.display.flush_clients();
        dispatched
    }

    /// One turn, and the processor time it used.
    fn timed_turn(&mut self) -> Duration {
        let clock = ClockId::ThreadCpuTime(thread::gettid().expect("own"));
        let began = used(clock);
        self.turn().expect("a turn");
        used(clock).saturating_sub(began)
    }

    /// One turn, paced as [`written`] says.
    fn paced_turn(&mut self) {
        let used = self.timed_turn();
        self.busy += used;
        if self.busy >= quota::DISPATCH_TIME / 4 {
            std::thread::sleep(quota::DISPATCH_WINDOW);
            self.busy = Duration::ZERO;
        }
    }

    /// Turns until a client was dropped: what for.
    fn until_dropped(&mut self) -> Vec<Dropped> {
        let since = Instant::now();
        loop {
            self.turn().expect("a turn");
            let dropped = self.clients.take_dropped();
            if !dropped.is_empty() {
                return dropped;
            }
            assert!(
                since.elapsed() < Timeout::Answer.duration(),
                "no client was dropped"
            );
            std::thread::yield_now();
        }
    }
}

/// `wl_display.get_registry`, then `wl_registry.bind` of the global
/// `name`, `interface` at `version`, as object [`BOUND`].
fn bind(name: u32, interface: &str, version: u32) -> Vec<u8> {
    let mut bytes = wire::get_registry(REGISTRY);
    bytes.extend(wire::bind(REGISTRY, name, interface, version, BOUND));
    bytes
}

/// The `wl_display.error` a client was told: its code, and its message.
fn error(client: &mut UnixStream) -> Option<(u32, String)> {
    wire::error(&wire::read_events(client).expect("its events"))
}

/// Whether `client` is still served: a `wl_display.sync` answered.
fn still_served(served: &mut Served, client: &mut UnixStream, callback: u32) -> bool {
    client.write_all(&wire::sync(callback)).expect("written");
    served.turn().expect("a turn");
    wire::read_events(client)
        .expect("its events")
        .iter()
        .any(|event| (event.object, event.opcode) == (callback, 0))
}

#[test]
fn a_handler_that_panics_ends_its_client_alone() {
    let mut served = Served::new(Hostile {
        release: Failure::Panics,
        ..Hostile::default()
    });
    let mut well = served.connect();
    let mut hostile = served.connect();
    assert!(still_served(&mut served, &mut well, NEXT));
    hostile
        .write_all(&bind(OUTPUT, "wl_output", 4))
        .expect("written");
    hostile
        .write_all(&wire::message(BOUND, 0, &[]))
        .expect("written");
    let dropped = served.until_dropped();
    assert!(
        matches!(
            dropped.as_slice(),
            [Dropped::Failed { pid: Some(pid), cause }]
                if *pid == i32::try_from(std::process::id()).expect("a pid")
                    && cause == "injected: a handler failed"
        ),
        "{dropped:?}"
    );
    assert_eq!(
        error(&mut hostile),
        Some((
            3,
            "the compositor failed in one of this client's requests".to_owned()
        ))
    );
    // Gone, and the other one served as before.
    assert_eq!(served.clients.len(), 1);
    assert!(still_served(&mut served, &mut well, NEXT));
}

#[test]
fn a_null_string_where_the_protocol_allows_none_ends_its_client_and_no_handler_runs() {
    // The porting record's F-16: a string of length 0 is null on the wire,
    // and `wl_data_source.offer`'s type may not be. The request's parse
    // refuses it, and the backend disconnects the client -- no handler
    // runs, and nothing panics; the parsers `wayland-scanner` generated
    // unwrapped it, and the client was ended as one the compositor failed
    // in. The backend tells it nothing (D-1). Its socket is closed within
    // the turn that read the request, not at another client's.
    let mut served = Served::new(Hostile::default());
    let mut well = served.connect();
    let mut hostile = served.connect();
    let mut offer = bind(DATA, "wl_data_device_manager", 3);
    offer.extend(wire::message(BOUND, 0, &[FIRST]));
    offer.extend(wire::message(FIRST, 0, &[0]));
    hostile.write_all(&offer).expect("written");
    served.turn().expect("a turn");
    assert!(closed(&mut hostile));
    assert_eq!(served.state.offered, 0);
    let dropped = served.clients.take_dropped();
    assert!(matches!(dropped.as_slice(), []), "{dropped:?}");
    assert_eq!(served.clients.len(), 1);
    // A type that is one is taken, and the other client served as before.
    let mut offering = served.connect();
    let mut offer = bind(DATA, "wl_data_device_manager", 3);
    offer.extend(wire::message(BOUND, 0, &[FIRST]));
    offer.extend(wire::message(FIRST, 0, &wire::string(b"text/plain")));
    offering.write_all(&offer).expect("written");
    served.turn().expect("a turn");
    assert_eq!(served.state.offered, 1);
    assert!(still_served(&mut served, &mut well, NEXT));
}

/// Whether the compositor closed `client`'s connection: what it sent read,
/// the end of the file.
fn closed(client: &mut UnixStream) -> bool {
    client.set_nonblocking(true).expect("non-blocking");
    let mut buffer = [0_u8; 4096];
    loop {
        match client.read(&mut buffer) {
            Ok(0) => return true,
            Ok(_) => {}
            Err(error) if error.kind() == ErrorKind::WouldBlock => return false,
            Err(error) => panic!("{}", atomos_error::said(&error)),
        }
    }
}

#[test]
fn a_panic_as_a_client_s_objects_are_destroyed_ends_that_client_alone() {
    let mut served = Served::new(Hostile {
        destroy: Failure::Panics,
        ..Hostile::default()
    });
    let mut well = served.connect();
    let mut hostile = served.connect();
    hostile
        .write_all(&bind(COMPOSITOR, "wl_compositor", 6))
        .expect("written");
    hostile
        .write_all(&wire::message(BOUND, CREATE_REGION, &[FIRST]))
        .expect("written");
    served.turn().expect("a turn");
    assert_eq!(served.clients.take_dropped(), []);
    // Gone: the backend destroys its region, and the destructor fails.
    drop(hostile);
    let dropped = served.until_dropped();
    assert!(
        matches!(dropped.as_slice(), [Dropped::Failed { cause, .. }]
            if cause == "injected: a region's destructor failed"),
        "{dropped:?}"
    );
    served.turn().expect("a turn");
    assert_eq!(served.clients.len(), 1);
    assert!(still_served(&mut served, &mut well, NEXT));
}

#[test]
fn a_client_disconnected_between_dispatches_is_cleaned_up_before_any_is_dispatched() {
    let mut served = Served::new(Hostile {
        destroy: Failure::Panics,
        ..Hostile::default()
    });
    let mut well = served.connect();
    let (mut hostile, id) = served.connect_known();
    hostile
        .write_all(&bind(COMPOSITOR, "wl_compositor", 6))
        .expect("written");
    hostile
        .write_all(&wire::message(BOUND, CREATE_REGION, &[FIRST]))
        .expect("written");
    served.turn().expect("a turn");
    // Disconnected outside its dispatch, as for events it never read; its
    // region's destructor fails when its objects are destroyed. The other
    // client has a request to be read: its dispatch must not be where.
    served
        .display
        .handle()
        .backend_handle()
        .kill_client(id, DisconnectReason::ConnectionClosed);
    well.write_all(&wire::sync(NEXT)).expect("written");
    served.turn().expect("a turn");
    let dropped = served.clients.take_dropped();
    assert!(
        matches!(dropped.as_slice(), [Dropped::Failed { cause, .. }]
            if cause == "as its objects were destroyed: injected: a region's destructor failed"),
        "{dropped:?}"
    );
    assert!(
        wire::read_events(&mut well)
            .expect("its events")
            .iter()
            .any(|event| (event.object, event.opcode) == (NEXT, 0))
    );
    assert_eq!(served.clients.len(), 1);
    assert!(still_served(&mut served, &mut well, NEXT));
}

#[test]
fn a_destructor_that_fails_after_its_client_failed_is_said_as_such() {
    let mut served = Served::new(Hostile {
        destroy: Failure::Panics,
        release: Failure::Panics,
        ..Hostile::default()
    });
    let mut well = served.connect();
    let mut hostile = served.connect();
    // A region, then an output whose release fails: ended for the
    // failure, its region's destructor fails in turn.
    hostile
        .write_all(&bind(COMPOSITOR, "wl_compositor", 6))
        .expect("written");
    hostile
        .write_all(&wire::message(BOUND, CREATE_REGION, &[FIRST]))
        .expect("written");
    hostile
        .write_all(&wire::bind(REGISTRY, OUTPUT, "wl_output", 4, FIRST + 1))
        .expect("written");
    hostile
        .write_all(&wire::message(FIRST + 1, 0, &[]))
        .expect("written");
    let dropped = served.until_dropped();
    assert!(
        matches!(dropped.as_slice(), [
            Dropped::Failed { cause: first, .. },
            Dropped::Failed { cause: second, .. },
        ] if first == "injected: a handler failed"
            && second == "as its objects were destroyed: injected: a region's destructor failed"),
        "{dropped:?}"
    );
    assert_eq!(served.clients.len(), 1);
    assert!(still_served(&mut served, &mut well, NEXT));
}

/// What one `wl_region.add` costs the tests' compositor where a test makes
/// it costly: far more than writing it costs the client.
const COSTLY: Duration = Duration::from_micros(100);

#[test]
fn a_client_that_never_stops_writing_is_ended_once_a_dispatch_uses_its_budget() {
    let mut served = Served::new(Hostile {
        add: COSTLY,
        ..Hostile::default()
    });
    let mut well = served.connect();
    let mut hostile = served.connect();
    hostile
        .write_all(&bind(COMPOSITOR, "wl_compositor", 6))
        .expect("written");
    hostile
        .write_all(&wire::message(BOUND, CREATE_REGION, &[FIRST]))
        .expect("written");
    served.turn().expect("a turn");
    // Its socket full of costly requests: some 7,500, three quarters of a
    // second of the compositor's processor time, more than one dispatch may
    // use -- what a client that never stops writing has queued whenever it
    // is read.
    hostile.set_nonblocking(true).expect("non-blocking");
    let adds = additions(FIRST, 256).concat();
    let mut queued = 0_usize;
    'full: loop {
        let mut rest = adds.as_slice();
        while !rest.is_empty() {
            match hostile.write(rest) {
                Ok(wrote) => {
                    queued += wrote;
                    rest = &rest[wrote..];
                }
                Err(error) => {
                    assert_eq!(error.kind(), ErrorKind::WouldBlock);
                    break 'full;
                }
            }
        }
    }
    let backlog = COSTLY * u32::try_from(queued / 24).expect("few");
    assert!(backlog > quota::DISPATCH_TIME * 2, "{backlog:?} queued");
    // One turn: the deadline ends the dispatch at its budget and discards
    // the rest, of which the compositor handles no more than its own
    // buffer, 4 KiB, held -- 170 requests here.
    let used = served.timed_turn();
    let dropped = served.clients.take_dropped();
    assert!(
        matches!(dropped.as_slice(), [Dropped::Overran { pid: Some(_) }]),
        "{dropped:?}"
    );
    let bound = quota::DISPATCH_TIME + quota::DISPATCH_TIME / 16 + COSTLY * 4096 / 24;
    assert!(
        used >= quota::DISPATCH_TIME && used <= bound + quota::DISPATCH_TIME / 8,
        "the dispatch used {used:?}, bound {bound:?}, of a backlog of {backlog:?}"
    );
    // Its next write is refused: the compositor reads it no more.
    let refused = hostile.write(&adds).expect_err("refused");
    assert_eq!(refused.kind(), ErrorKind::BrokenPipe);
    served.turn().expect("a turn");
    assert_eq!(served.clients.len(), 1);
    assert!(still_served(&mut served, &mut well, NEXT));
    assert_eq!(served.clients.take_dropped(), []);
}

#[test]
fn a_client_that_writes_in_bursts_is_ended_once_they_use_the_budget_within_the_window() {
    let mut served = Served::new(Hostile {
        add: COSTLY,
        ..Hostile::default()
    });
    let mut well = served.connect();
    let mut hostile = served.connect();
    hostile
        .write_all(&bind(COMPOSITOR, "wl_compositor", 6))
        .expect("written");
    hostile
        .write_all(&wire::message(BOUND, CREATE_REGION, &[FIRST]))
        .expect("written");
    served.turn().expect("a turn");
    // Bursts of 150 ms of the compositor's processor time, each short of a
    // dispatch's deadline, a quarter of a second apart: without the window
    // they would hold every other client's frames for 150 ms of every
    // 400, under three frames a second for the rest of the desktop.
    let burst = additions(FIRST, 1500).concat();
    hostile.write_all(&burst).expect("written");
    let first = served.timed_turn();
    assert!(first < quota::DISPATCH_TIME, "{first:?}");
    assert_eq!(served.clients.take_dropped(), []);
    std::thread::sleep(Duration::from_millis(250));
    served.turn().expect("a turn");
    hostile.write_all(&burst).expect("written");
    served.turn().expect("a turn");
    let dropped = served.clients.take_dropped();
    assert!(
        matches!(dropped.as_slice(), [Dropped::Hogged { pid: Some(_), used }]
            if *used > quota::DISPATCH_TIME && *used < quota::DISPATCH_TIME * 2),
        "{dropped:?}"
    );
    // Gone, and the other one served as before.
    assert_eq!(served.clients.len(), 1);
    assert!(still_served(&mut served, &mut well, NEXT));
}

/// `wl_region.add`: a request that makes no object.
const ADD: u16 = 1;

/// Writes `messages` to `client`, the compositor turning whenever the
/// socket takes no more, and once after: each dispatch reads at most a
/// socket buffer, far from the deadline even in a debug build, and no write
/// waits on a reader that is not running. The turns are paced: once they
/// used a quarter of [`quota::DISPATCH_TIME`] of the processor, the writing
/// pauses for a [`quota::DISPATCH_WINDOW`], so that a client the test only
/// means to have make many objects is not taken for one that hogs the
/// compositor.
///
/// # Errors
///
/// When the compositor no longer reads the client.
fn written(
    served: &mut Served,
    client: &mut UnixStream,
    messages: &[Vec<u8>],
) -> std::io::Result<()> {
    let bytes = messages.concat();
    client.set_nonblocking(true)?;
    let mut at = 0;
    while let Some(rest) = bytes.get(at..).filter(|rest| !rest.is_empty()) {
        match client.write(rest) {
            Ok(wrote) => at += wrote,
            Err(error) if error.kind() == ErrorKind::WouldBlock => served.paced_turn(),
            Err(error) => return Err(error),
        }
    }
    client.set_nonblocking(false)?;
    served.paced_turn();
    Ok(())
}

/// `count` additions to the region `region`, which make no object.
fn additions(region: u32, count: usize) -> Vec<Vec<u8>> {
    vec![wire::message(region, ADD, &[0, 0, 1, 1]); count]
}

#[test]
fn a_client_may_hold_its_bound_of_objects_and_not_one_more() {
    let mut served = Served::new(Hostile::default());
    let mut well = served.connect();
    let mut hostile = served.connect();
    // wl_display, the registry and the compositor are three: the regions
    // fill the bound to its last object.
    hostile
        .write_all(&bind(COMPOSITOR, "wl_compositor", 6))
        .expect("written");
    let regions = u32::try_from(quota::OBJECTS - 3).expect("ids");
    let made: Vec<Vec<u8>> = (FIRST..FIRST + regions)
        .map(|id| wire::message(BOUND, CREATE_REGION, &[id]))
        .collect();
    written(&mut served, &mut hostile, &made).expect("read");
    // Counted again at the bound, and kept.
    written(&mut served, &mut hostile, &additions(FIRST, RECOUNT)).expect("read");
    assert_eq!(served.clients.take_dropped(), []);
    assert!(still_served(&mut served, &mut hostile, FIRST + regions));
    // The callback was one more, answered and destroyed: one more region,
    // on its id, is past the bound. Too few messages came since the last
    // count for another, and the client is not counted yet ...
    hostile
        .write_all(&wire::message(BOUND, CREATE_REGION, &[FIRST + regions]))
        .expect("written");
    served.turn().expect("a turn");
    assert_eq!(served.clients.take_dropped(), []);
    // ... until enough did.
    // Ended as it is counted, the client may find its last additions
    // refused.
    let _written = written(&mut served, &mut hostile, &additions(FIRST, RECOUNT));
    let dropped = served.until_dropped();
    assert_eq!(
        dropped,
        [Dropped::Objects {
            pid: Some(i32::try_from(std::process::id()).expect("a pid")),
            objects: quota::OBJECTS + 1
        }]
    );
    assert_eq!(
        error(&mut hostile),
        Some((
            2,
            "the client holds more objects than the compositor keeps for one".to_owned()
        ))
    );
    // Its regions went with it, each destroyed.
    assert_eq!(served.state.destroyed, quota::OBJECTS - 2);
    assert_eq!(served.clients.len(), 1);
    assert!(still_served(&mut served, &mut well, NEXT));
}

#[test]
fn a_panic_inside_the_backend_is_an_error_of_the_whole_dispatch() {
    let mut served = Served::new(Hostile {
        release: Failure::PoisonsTheBackend,
        ..Hostile::default()
    });
    let _well = served.connect();
    let mut hostile = served.connect();
    hostile
        .write_all(&bind(OUTPUT, "wl_output", 4))
        .expect("written");
    hostile
        .write_all(&wire::message(BOUND, 0, &[]))
        .expect("written");
    let since = Instant::now();
    let error = loop {
        match served
            .clients
            .dispatch(&mut served.display, &mut served.state)
        {
            Ok(()) => assert!(since.elapsed() < Timeout::Answer.duration(), "dispatched"),
            Err(error) => break error,
        }
    };
    assert!(
        matches!(error, Error::Backend),
        "{}",
        atomos_error::said(&error)
    );
    assert_eq!(
        atomos_error::said(&error),
        "the Wayland backend failed while it held its state, and no client can be served any more"
    );
}

#[test]
fn a_panic_inside_the_backend_as_objects_are_destroyed_is_an_error_of_the_whole_dispatch() {
    let mut served = Served::new(Hostile {
        destroy: Failure::PoisonsTheBackend,
        ..Hostile::default()
    });
    // The well-behaved client's output is where the destructor sends.
    let mut well = served.connect();
    well.write_all(&bind(OUTPUT, "wl_output", 4))
        .expect("written");
    let (mut hostile, id) = served.connect_known();
    hostile
        .write_all(&bind(COMPOSITOR, "wl_compositor", 6))
        .expect("written");
    hostile
        .write_all(&wire::message(BOUND, CREATE_REGION, &[FIRST]))
        .expect("written");
    served.turn().expect("a turn");
    // Disconnected between dispatches, its region is destroyed before any
    // client is dispatched, and the destructor breaks the backend.
    served
        .display
        .handle()
        .backend_handle()
        .kill_client(id, DisconnectReason::ConnectionClosed);
    // Dispatched alone: nothing can be sent once the backend is broken.
    let error = served
        .clients
        .dispatch(&mut served.display, &mut served.state)
        .expect_err("the backend broken");
    assert!(
        matches!(error, Error::Backend),
        "{}",
        atomos_error::said(&error)
    );
    let dropped = served.clients.take_dropped();
    assert!(
        matches!(dropped.as_slice(), [Dropped::Failed { cause, .. }]
            if cause.starts_with("as its objects were destroyed: ")),
        "{dropped:?}"
    );
}

#[test]
fn a_client_that_hangs_up_is_forgotten() {
    let mut served = Served::new(Hostile::default());
    let well = served.connect();
    let mut other = served.connect();
    assert_eq!(served.clients.len(), 2);
    assert!(!served.clients.is_empty());
    assert!(still_served(&mut served, &mut other, NEXT));
    drop(well);
    drop(other);
    served.turn().expect("a turn");
    assert_eq!(served.clients.len(), 0);
    assert_eq!(served.clients.take_dropped(), []);
}
