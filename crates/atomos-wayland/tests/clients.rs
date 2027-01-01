// SPDX-License-Identifier: Apache-2.0

//! Hostile clients against `atomos_wayland::clients`: a handler that
//! panics, a panic as a client's objects are destroyed, a client that never
//! stops writing, a process that spreads its time over many connections or
//! connects anew, one that makes objects past the bound, and a panic inside
//! the backend itself. Each test has a well-behaved client beside the
//! hostile one, of a holder of its own -- each connection a test makes is
//! a sandboxed app's instance of its own unless it says another holder --
//! and asks it, after, whether it is still served. Where a
//! test needs a machine that takes the compositor's processor time -- a
//! thrashing one -- the control group's stalls are a file of the test's,
//! which the handlers advance by what the machine took of their time.
//!
//! The clients speak the wire by hand: a hostile client is one no library
//! would let a program be, and what it sends is what the test says.

#[path = "clients/globals.rs"]
mod globals;
#[path = "clients/stalling.rs"]
mod stalling;
#[path = "clients/ticking.rs"]
mod ticking;

use std::io::{ErrorKind, Read as _, Write as _};
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use atomos_monotonic::Moved;
use atomos_syscall::net::sockopt::socket_send_buffer_size;
use atomos_syscall::thread;
use atomos_syscall::time::{self, ClockId};
use atomos_syscall_process::Errno;
use atomos_testkit::timeout::Timeout;
use atomos_testkit::wire;
use atomos_wayland::access::{ClientAccess, SandboxIdentity};
use atomos_wayland::clients::account::Costs;
use atomos_wayland::clients::machine::Machine;
use atomos_wayland::clients::{
    Clients, Dropped, Ended, Error, Held, Judged, ProcessorClock, RECOUNT, ThreadClocks,
};
use atomos_wayland::quota;
use atomos_wayland_protocols::WireString;
use atomos_wayland_protocols::role::ShellRole;
use atomos_wayland_protocols::wayland::server::wl_compositor::{self, WlCompositor};
use atomos_wayland_protocols::wayland::server::wl_data_device_manager::WlDataDeviceManager;
use atomos_wayland_protocols::wayland::server::wl_output::WlOutput;
use atomos_wayland_protocols::wayland::server::wl_region::{self, WlRegion};
use atomos_wayland_server::bounds::INCOMING_BYTES;
use atomos_wayland_server::protocol::{Argument, Message};
use atomos_wayland_server::{
    Client, DataInit, Dispatch, Display, DisplayHandle, GlobalDispatch, Make, New, Resource as _,
    Taken,
};
use atomos_wayland_server::{ClientId, DisconnectReason};
use proptest::prelude::*;

use stalling::Stalling;
use ticking::Ticking;

/// The compositor of the tests: a region global whose requests can be
/// slow, an output whose `release` fails in the way a test asks, and a
/// data device manager whose sources count the types they are offered.
#[derive(Default)]
struct Hostile {
    /// How long a region's `add` keeps the compositor busy: a request a
    /// client can make cost.
    add: Duration,
    /// How long making a region keeps it busy: an allocation, which on a
    /// thrashing machine is the kernel's reclaim.
    make: Duration,
    /// Where the machine is one that stalls: its control group's
    /// `memory.pressure`, what of a request's time is the machine's, and
    /// the stalls so far.
    stalling: Option<Stalling>,
    /// How long destroying a region keeps the compositor busy: the
    /// compositor's own work when its client is gone.
    teardown: Duration,
    /// How many `wl_output.description` events, of [`TOLD_BYTES`] each,
    /// every output bound is sent at each `wl_region.subtract`: a request
    /// that tells every client something, as a change of the selection or
    /// of a window's title does.
    told: usize,
    /// How a region's destruction fails.
    destroy: Failure,
    /// How an output's `release` fails.
    release: Failure,
    /// The regions destroyed.
    destroyed: usize,
    /// The regions made, of every client, which the compositor may be done
    /// with outside a dispatch, as it is with a frame's callbacks.
    made: Vec<WlRegion>,
    /// The outputs bound, each with the display it is of.
    outputs: Vec<(DisplayHandle, WlOutput)>,
    /// The types a data source was offered.
    offered: usize,
    /// Where the test counts the processor clock its clients are judged
    /// on: what a costly request moves it by, without keeping the thread
    /// busy.
    charged: Option<Charged>,
    /// The region's `add`, counted from the first, at which the machine
    /// holds the dispatching thread, and for how long of its clock.
    held: Option<(usize, Duration)>,
    /// The regions' `add`s so far.
    added: usize,
}

/// How often a stalling machine's part is said at most, on the dispatching
/// thread's clock: half the 10 ms tick the thread's `stat` counts its
/// kernel time in, so that each tick is said as it falls due, and its
/// writes take a twentieth of the clock at most where each is as slow as
/// instrumented code makes it.
const SAID_EVERY: Duration = Duration::from_millis(5);

/// How a handler of the tests' compositor fails.
#[derive(Clone, Copy, Default)]
enum Failure {
    /// Not at all.
    #[default]
    Succeeds,
    /// It panics, as a handler with a defect would.
    Panics,
    /// It sends an event of an opcode the interface does not have on the
    /// first output bound, at which wayland-backend 0.3.17 panicked while
    /// it held its own lock; the adopted backend refuses it.
    SendsNoSuchEvent,
}

impl Failure {
    /// Fails, if it does, as the handler of `what`.
    fn fail(self, what: &str, outputs: &[(DisplayHandle, WlOutput)]) {
        match self {
            Self::Succeeds => {}
            Self::Panics => panic!("injected: {what} failed"),
            Self::SendsNoSuchEvent => {
                let (handle, output) = outputs.first().expect("an output bound");
                let sent = handle.backend_handle().send_event(Message {
                    sender_id: output.id(),
                    opcode: 99,
                    args: Vec::<Argument<_, _>>::new().into_iter().collect(),
                });
                assert!(sent.is_err(), "an event of no such opcode refused");
            }
        }
    }
}

impl Hostile {
    /// Keeps the compositor busy for `cost` of the processor's time, which
    /// is what a holder's window counts, however loaded the machine; on a
    /// machine that stalls, its part of the thread's time said as it goes.
    /// Where the test counts the processor clock, `cost` is counted on it,
    /// and the thread kept busy for none of it.
    fn busy(&mut self, cost: Duration) {
        if let Some(charged) = &self.charged {
            let now = charged.charge(cost);
            if let Some(stalling) = &mut self.stalling {
                stalling.took(now);
            }
            return;
        }
        let clock = ClockId::ThreadCpuTime(thread::gettid().expect("own"));
        let began = used(clock);
        loop {
            let now = used(clock);
            if let Some(stalling) = &mut self.stalling {
                stalling.took(now);
            }
            if now.saturating_sub(began) >= cost {
                break;
            }
            std::hint::spin_loop();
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

impl GlobalDispatch<WlCompositor, ()> for Hostile {
    fn bind(
        _: &mut Self,
        _: &DisplayHandle,
        _: &Client,
        resource: New<WlCompositor>,
        (): &(),
        init: &mut DataInit<'_, Self>,
    ) -> Taken {
        init.init(resource, ()).1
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
        _: &mut DataInit<'_, Self>,
    ) {
        panic!("the tests' clients never ask {request:?}");
    }
}

impl Make<WlCompositor, ()> for Hostile {
    fn make(
        state: &mut Self,
        _: &Client,
        _: &WlCompositor,
        making: wl_compositor::Making,
        (): &(),
        _: &DisplayHandle,
        init: &mut DataInit<'_, Self>,
    ) -> Taken {
        match making {
            wl_compositor::Making::CreateRegion { id } => {
                let (region, taken) = init.init(id, ());
                state.made.push(region);
                state.busy(state.make);
                taken
            }
            other @ wl_compositor::Making::CreateSurface { .. } => {
                panic!("the tests' clients never ask {other:?}")
            }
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
        match request {
            wl_region::Request::Add { .. } => {
                state.added += 1;
                if let Some((_, held)) = state.held.filter(|(at, _)| *at == state.added) {
                    held_by_the_machine(held);
                }
                state.busy(state.add);
            }
            wl_region::Request::Subtract { .. } => {
                let description = WireString::new(&"x".repeat(TOLD_BYTES)).expect("no NUL");
                for (_, output) in &state.outputs {
                    for _ in 0..state.told {
                        output.description(description.clone());
                    }
                }
            }
            wl_region::Request::Destroy => {}
        }
    }

    fn destroyed(state: &mut Self, _: ClientId, _: &WlRegion, (): &()) {
        state.destroy.fail("a region's destructor", &state.outputs);
        state.busy(state.teardown);
        state.destroyed += 1;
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
/// The id a client that holds a registry, the compositor bound and one
/// region ([`regions`]) gives its next object.
const AFTER_ONE_REGION: u32 = FIRST + 1;

/// `wl_compositor.create_region`.
const CREATE_REGION: u16 = 1;

/// The processor clock the tests' clients are judged on where a test
/// counts it: it moves only by what the test's costly requests cost, so
/// that what the kernel charges to the dispatching thread besides -- the
/// interrupts handled on its processor, the time the hypervisor held it --
/// is no client's, and a dispatch uses what the test says.
#[derive(Debug, Clone, Default)]
struct Charged(Arc<Mutex<Duration>>);

impl Charged {
    /// `cost` used: the clock after it.
    fn charge(&self, cost: Duration) -> Duration {
        let mut counted = self.0.lock().expect("the clock");
        *counted += cost;
        *counted
    }
}

impl ProcessorClock for Charged {
    fn used(&self, _: ClockId) -> Result<Duration, Errno> {
        Ok(*self.0.lock().expect("the clock"))
    }
}

impl Charged {
    /// What the clock says now.
    fn now(&self) -> Duration {
        *self.0.lock().expect("the clock")
    }
}

/// The dispatching thread held for `duration` of its own clock by what the
/// machine does on its processor: an interrupt, the hypervisor's time,
/// which the kernel charges to the thread that was on it.
fn held_by_the_machine(duration: Duration) {
    let clock = ClockId::ThreadCpuTime(thread::gettid().expect("own"));
    let began = used(clock);
    while used(clock).saturating_sub(began) < duration {
        std::hint::spin_loop();
    }
}

/// A display serving the three globals, and its clients.
struct Served {
    display: Display<Hostile>,
    state: Hostile,
    clients: Clients,
    /// The clock the clients' windows are counted on: it stands still
    /// until the test moves it, so that which dispatches share a window is
    /// what the test says, however long the machine keeps a dispatch from
    /// its processor.
    clock: Arc<Moved>,
    /// The sandboxed instances made so far for [`Served::connect`], each
    /// a holder of its own.
    instances: usize,
}

impl Served {
    fn new(state: Hostile) -> Self {
        Self::on(state, Self::no_machine())
    }

    /// A machine that takes nothing, none of its sources there: what a
    /// loaded machine takes is the subject of the tests that say one.
    fn no_machine() -> Machine {
        let none = Path::new("/nonexistent/atomos-wayland-test");
        Machine::at(none.join("stat"), none.join("task"), None)
    }

    /// The display, its clients' time judged on `machine`.
    fn on(state: Hostile, machine: Machine) -> Self {
        Self::counted(state, machine, ThreadClocks)
    }

    /// The display, its clients' time judged on `machine` and counted on a
    /// processor clock the test counts: each costly request moves it by its
    /// cost.
    fn charged(mut state: Hostile, machine: Machine) -> Self {
        let charged = Charged::default();
        state.charged = Some(charged.clone());
        Self::counted(state, machine, charged)
    }

    /// The display, its clients' time judged on `machine` and read on
    /// `processor`.
    fn counted(state: Hostile, machine: Machine, processor: impl ProcessorClock + 'static) -> Self {
        let display = Display::<Hostile>::new(atomos_wayland::quota::IDS).expect("a display");
        let handle = display.handle();
        let _compositor = handle.create_global::<Hostile, WlCompositor, ()>(6, ());
        let _output = handle.create_global::<Hostile, WlOutput, ()>(4, ());
        let _data = handle.create_global::<Hostile, WlDataDeviceManager, ()>(3, ());
        let clock = Arc::new(Moved::new());
        Self {
            display,
            state,
            clients: Clients::on(machine, Arc::clone(&clock), processor).expect("the clients"),
            clock,
            instances: 0,
        }
    }

    /// `duration` passed on the clock the clients' windows are counted on.
    fn passes(&self, duration: Duration) {
        self.clock.advance(duration);
    }

    /// A client connected, a holder of its own, its end of the socket
    /// returned.
    fn connect(&mut self) -> UnixStream {
        self.connect_known().0
    }

    /// A client connected, a holder of its own: a sandboxed app's
    /// instance no other connection is of. Its end of the socket, and its
    /// id.
    fn connect_known(&mut self) -> (UnixStream, ClientId) {
        self.instances += 1;
        let access = sandboxed_instance(&self.instances.to_string());
        self.connect_as(access)
    }

    /// A client of `access` connected: its end of the socket, and its id.
    /// Every connection of the public socket a test makes is of the test's
    /// own process, one holder.
    fn connect_as(&mut self, access: ClientAccess) -> (UnixStream, ClientId) {
        let (ours, theirs) = UnixStream::pair().expect("a socket pair");
        let client = self
            .clients
            .insert(&mut self.display.handle(), ours, Arc::new(access))
            .expect("served");
        (theirs, client.id())
    }

    /// Turns until the display names no client with something to read --
    /// each turn reads a client once ([`INCOMING_BYTES`] at most) -- at most
    /// `turns` times: the clients dropped meanwhile.
    fn drained(&mut self, turns: usize) -> Vec<Dropped> {
        let mut dropped = Vec::new();
        for _ in 0..turns {
            self.turn().expect("a turn");
            dropped.extend(self.clients.take_dropped());
            if self.display.ready_clients().expect("polled").is_empty() {
                return dropped;
            }
        }
        panic!("clients still had something to read after {turns} turns: {dropped:?}");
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

/// A sandboxed app's instance `name`: a holder of its own.
fn sandboxed_instance(name: &str) -> ClientAccess {
    ClientAccess::sandboxed(SandboxIdentity {
        engine: Some("org.atomos.sandbox".to_owned()),
        app_id: Some("org.example.Hostile".to_owned()),
        instance_id: Some(name.to_owned()),
    })
}

/// The turns that read `bytes` of requests of at most 24 bytes each: a
/// read takes all but the part of one held, and one turn more finds the
/// socket empty.
fn turns_for(bytes: usize) -> usize {
    bytes.div_ceil(INCOMING_BYTES - 24) + 1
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

/// Whether `client` is still served: a `wl_display.sync` answered, and no
/// error said -- a callback of an id in use is one, and the end of the
/// client.
fn still_served(served: &mut Served, client: &mut UnixStream, callback: u32) -> bool {
    client.write_all(&wire::sync(callback)).expect("written");
    served.turn().expect("a turn");
    let events = wire::read_events(client).expect("its events");
    wire::error(&events).is_none()
        && events
            .iter()
            .any(|event| (event.object, event.opcode) == (callback, 0))
}

/// Verifies: R22.32.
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
fn every_client_whose_connection_ended_is_taken_once_by_its_process() {
    // One hangs up, one is ended for a handler that failed: each is taken
    // once, by the process the kernel named at its connection, and the
    // client still served is not.
    let mut served = Served::new(Hostile {
        release: Failure::Panics,
        ..Hostile::default()
    });
    let ended = Ended {
        pid: Some(i32::try_from(std::process::id()).expect("a pid")),
    };
    let mut well = served.connect();
    let leaving = served.connect();
    let mut hostile = served.connect();
    assert!(still_served(&mut served, &mut well, NEXT));
    assert_eq!(served.clients.take_ended(), []);
    drop(leaving);
    served.turn().expect("a turn");
    assert_eq!(served.clients.take_ended(), [ended]);
    assert_eq!(served.clients.take_ended(), []);
    hostile
        .write_all(&bind(OUTPUT, "wl_output", 4))
        .expect("written");
    hostile
        .write_all(&wire::message(BOUND, 0, &[]))
        .expect("written");
    let _dropped = served.until_dropped();
    assert_eq!(served.clients.take_ended(), [ended]);
    assert_eq!(served.clients.len(), 1);
    assert!(still_served(&mut served, &mut well, NEXT));
    assert_eq!(served.clients.take_ended(), []);
}

#[test]
fn a_null_string_where_the_protocol_allows_none_ends_its_client_and_no_handler_runs() {
    // The porting record's F-16: a string of length 0 is null on the wire,
    // and `wl_data_source.offer`'s type may not be. The backend refuses it
    // as it reads the frame, as libwayland's `wl_connection_demarshal`
    // does, and tells the client `invalid_method`, naming the request --
    // no handler runs, and nothing panics; the parsers `wayland-scanner`
    // generated unwrapped it, and the client was ended as one the
    // compositor failed in. Its socket is closed within the turn that read
    // the request, not at another client's (roadmap M22.5).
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
    assert_eq!(
        served.clients.take_dropped(),
        [Dropped::Refused {
            pid: Some(i32::try_from(std::process::id()).expect("a pid")),
            interface: "wl_display".to_owned(),
            code: 1,
            message: format!("wl_data_source#{FIRST}.offer: a null where the protocol allows none"),
        }],
        "said as the backend refused it"
    );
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

/// What a client the request's parse refused is said with: ended by the
/// backend with `wl_display.invalid_method`, naming the request, `request`
/// of the data source `object`.
fn malformed(object: u32, request: &str) -> Dropped {
    Dropped::Refused {
        pid: Some(i32::try_from(std::process::id()).expect("a pid")),
        interface: "wl_display".to_owned(),
        code: 1,
        message: format!(
            "wl_data_source#{object}.{request}: an argument is not one the request takes"
        ),
    }
}

/// Verifies: R22.32, 0122 (a client's ending is said). Technique: state
/// transition -- served, refused, gone. Oracle: the protocol's XML, which
/// names the error, and the rule that a component never fails silently.
#[test]
fn a_client_ended_for_a_protocol_error_is_said_once_with_its_process_and_the_error_s_name() {
    let mut served = Served::new(Hostile::default());
    let mut well = served.connect();
    let mut hostile = served.connect();
    let mut sent = bind(DATA, "wl_data_device_manager", 3);
    sent.extend(wire::message(BOUND, 0, &[FIRST]));
    // `wl_data_source.set_actions`, which the handler refuses, twice.
    sent.extend(wire::message(FIRST, 2, &[1]));
    sent.extend(wire::message(FIRST, 2, &[1]));
    hostile.write_all(&sent).expect("written");
    served.turn().expect("a turn");
    assert_eq!(
        error(&mut hostile),
        Some((0, "the actions are refused".to_owned()))
    );
    let dropped = served.clients.take_dropped();
    assert_eq!(
        dropped,
        [Dropped::Refused {
            pid: Some(i32::try_from(std::process::id()).expect("a pid")),
            interface: "wl_data_source".to_owned(),
            code: 0,
            message: "the actions are refused".to_owned(),
        }]
    );
    assert_eq!(
        dropped[0].to_string(),
        format!(
            "the client of process {} was disconnected for a protocol error: \
             wl_data_source.invalid_action_mask (0); it was told \"the actions are refused\"",
            std::process::id()
        )
    );
    // Gone, said once however many turns follow, and the other served.
    assert!(still_served(&mut served, &mut well, NEXT));
    assert_eq!(served.clients.take_dropped(), Vec::<Dropped>::new());
    assert_eq!(served.clients.len(), 1);
}

/// Verifies: CONTRIBUTING §6a (no silent repair), the porting record's
/// F-16 beside it. Technique: partition -- a string of bytes that are no
/// UTF-8. Oracle: the protocol's string, UTF-8 by its definition.
#[test]
fn a_string_that_is_not_utf8_ends_its_client_and_no_handler_runs() {
    let mut served = Served::new(Hostile::default());
    let mut well = served.connect();
    let mut hostile = served.connect();
    let mut offer = bind(DATA, "wl_data_device_manager", 3);
    offer.extend(wire::message(BOUND, 0, &[FIRST]));
    offer.extend(wire::message(FIRST, 0, &wire::string(b"text/\xffplain")));
    hostile.write_all(&offer).expect("written");
    served.turn().expect("a turn");
    assert!(closed(&mut hostile));
    assert_eq!(served.state.offered, 0, "no handler ran");
    assert_eq!(served.clients.take_dropped(), [malformed(FIRST, "offer")]);
    assert!(still_served(&mut served, &mut well, NEXT));
}

/// Verifies: R22.32. Technique: boundary -- a string's length past what is
/// left of its frame, and a request any decoder reads behind it. Oracle:
/// specification -- libwayland 1.23 refuses the message as "message too
/// short" and ends the client with `wl_display.error` `invalid_method` at
/// the turn that read it; a client's fault reaches that client alone.
/// wayland-backend 0.3.17 read such a length as data still to come and
/// waited at the message (the porting record's D-1, found by
/// `drive_compositor`, 2026-12-23) until the client's read buffer was full;
/// the adopted backend reads each argument from its frame alone (roadmap
/// M22.5).
#[test]
fn a_message_whose_argument_runs_past_its_frame_ends_its_client_at_its_first_turn_and_no_other() {
    let mut served = Served::new(Hostile::default());
    let mut well = served.connect();
    let mut held = served.connect();
    let mut sent = bind(DATA, "wl_data_device_manager", 3);
    sent.extend(wire::message(BOUND, 0, &[FIRST]));
    // `wl_data_source.offer`, its type's length 0xffff_ffe8 in a frame of
    // one word after it.
    sent.extend(wire::message(
        FIRST,
        0,
        &[0xffff_ffe8, u32::from_ne_bytes(*b"tex\0")],
    ));
    // Behind it, an offer any decoder reads.
    sent.extend(wire::message(FIRST, 0, &wire::string(b"text/plain")));
    held.write_all(&sent).expect("written");
    served.turn().expect("a turn");
    assert_eq!(served.state.offered, 0, "nothing behind the message read");
    assert_eq!(
        error(&mut held),
        Some((
            1,
            format!(
                "wl_data_source#{FIRST}.offer: the message ends before its header and arguments \
                 do"
            )
        ))
    );
    assert!(closed(&mut held), "the client ended at its first turn");
    assert_eq!(served.clients.len(), 1);
    assert!(still_served(&mut served, &mut well, NEXT));
}

/// Verifies: R22.32, 0122 (a client's ending is said, its cause named).
/// Technique: decision-table -- the eight hostile requests of clarity
/// round 32 (N32-5), each on a client of its own over a real socket.
/// Oracle: wayland.xml -- each code, the object it is posted on, and
/// `wl_display`'s errors posted on any object -- and the server's one form
/// for what it tells (`interface#id.request: what was wrong`), whose words
/// the journal's line quotes after the error it names.
#[test]
fn each_hostile_request_is_told_in_one_form_and_said_with_the_error_it_was_ended_by() {
    let with_source = |request: Vec<u8>| {
        let mut sent = bind(DATA, "wl_data_device_manager", 3);
        sent.extend(wire::message(BOUND, 0, &[FIRST]));
        sent.extend(request);
        sent
    };
    let mut set_twice = wire::message(FIRST, 2, &[1]);
    set_twice.extend(wire::message(FIRST, 2, &[1]));
    let cases: Vec<(Vec<u8>, u32, String, &str)> = vec![
        (
            with_source(wire::message(FIRST, 0, &[0])),
            1,
            format!("wl_data_source#{FIRST}.offer: a null where the protocol allows none"),
            "wl_display.invalid_method (1)",
        ),
        (
            with_source(wire::message(FIRST, 0, &wire::string(b"text/\xffplain"))),
            1,
            format!("wl_data_source#{FIRST}.offer: an argument is not one the request takes"),
            "wl_display.invalid_method (1)",
        ),
        (
            with_source(wire::message(
                FIRST,
                0,
                &[0xffff_ffe8, u32::from_ne_bytes(*b"tex\0")],
            )),
            1,
            format!(
                "wl_data_source#{FIRST}.offer: the message ends before its header and arguments \
                 do"
            ),
            "wl_display.invalid_method (1)",
        ),
        (
            with_source(set_twice),
            0,
            "the actions are refused".to_owned(),
            "wl_data_source.invalid_action_mask (0)",
        ),
        (
            wire::message(77, 0, &[1]),
            0,
            "#77: no object of the client has this id".to_owned(),
            "wl_display.invalid_object (0)",
        ),
        (
            wire::message(1, 9, &[]),
            1,
            "wl_display#1: the interface has no request 9".to_owned(),
            "wl_display.invalid_method (1)",
        ),
        (
            bind(DATA, "wl_output", 3),
            0,
            "wl_registry#2.bind: global 3 is a wl_data_device_manager".to_owned(),
            "wl_display.invalid_object (0) on its wl_registry",
        ),
        (
            bind(DATA, "wl_data_device_manager", 99),
            0,
            "wl_registry#2.bind: global 3 is of version 3, below 99".to_owned(),
            "wl_display.invalid_object (0) on its wl_registry",
        ),
    ];
    for (sent, code, told, error_said) in cases {
        let mut served = Served::new(Hostile::default());
        let mut hostile = served.connect();
        hostile.write_all(&sent).expect("written");
        served.turn().expect("a turn");
        assert_eq!(error(&mut hostile), Some((code, told.clone())), "{told}");
        let dropped = served.clients.take_dropped();
        let said: Vec<String> = dropped.iter().map(ToString::to_string).collect();
        assert_eq!(
            said,
            [format!(
                "the client of process {} was disconnected for a protocol error: {error_said}; \
                 it was told {told:?}",
                std::process::id()
            )],
            "{told}"
        );
    }
}

/// Whether the compositor closed `client`'s connection: what it sent read,
/// the end of the file -- or the connection reset, which is how the kernel
/// tells a client the other end closed before it read all the client sent.
fn closed(client: &mut UnixStream) -> bool {
    client.set_nonblocking(true).expect("non-blocking");
    let mut buffer = [0_u8; 4096];
    loop {
        match client.read(&mut buffer) {
            Ok(0) => return true,
            Err(error) if error.kind() == ErrorKind::ConnectionReset => return true,
            Ok(_) => {}
            Err(error) if error.kind() == ErrorKind::WouldBlock => return false,
            Err(error) => panic!("{}", atomos_error::said(&error)),
        }
    }
}

/// Verifies: R22.32.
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
    // Gone: the backend destroys its region, and the destructor fails --
    // after its requests, as its objects are destroyed.
    drop(hostile);
    let dropped = served.until_dropped();
    assert!(
        matches!(dropped.as_slice(), [Dropped::Failed { cause, .. }]
            if cause == "as its objects were destroyed: injected: a region's destructor failed"),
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
        .kill_client(&id, DisconnectReason::ConnectionClosed);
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

/// Writes `requests` to `client` again and again until its socket takes no
/// more, as a client that never stops writing has it whenever it is read:
/// the bytes written.
fn filled(client: &mut UnixStream, requests: &[u8]) -> usize {
    client.set_nonblocking(true).expect("non-blocking");
    let mut queued = 0_usize;
    loop {
        let mut rest = requests;
        while !rest.is_empty() {
            match client.write(rest) {
                Ok(wrote) => {
                    queued += wrote;
                    rest = &rest[wrote..];
                }
                Err(error) => {
                    assert_eq!(error.kind(), ErrorKind::WouldBlock);
                    return queued;
                }
            }
        }
    }
}

/// What a client ended for the processor time its dispatches used is
/// told, with `wl_display.no_memory` (2), the code of every bound past
/// which the compositor gives a client no more.
const TIME_SPENT: &str =
    "the client's requests kept the compositor past the processor time it gives one client";

/// What one `wl_region.add` costs the tests' compositor where a test makes
/// it costly: far more than writing it costs the client.
const COSTLY: Duration = Duration::from_micros(100);

/// The requests of `wl_region.add` one turn hands on at most: those whole
/// in one read ([`INCOMING_BYTES`]), 24 bytes each.
const ADDS_PER_READ: usize = INCOMING_BYTES / 24;

/// Verifies: R22.33. (F-14: a client that never stops writing holds the
/// compositor's thread no longer than one read's requests at a time, and
/// its holder's window ends it). Technique: scenario -- a socket kept full
/// of costly requests, a well-behaved client of another holder beside it.
/// Oracle: specification -- each turn hands on one read's requests, the
/// other client served at every turn, and the hostile one ended by its
/// holder's window once it used the budget, watched from the quarter on:
/// counted by the turns and on the test's processor clock, never by the
/// time that passes (block dispatchperholder, replacing the deadline
/// thread's test, whose wake by the wall clock failed 4 of 400 runs,
/// chancereds3).
#[test]
fn a_client_that_never_stops_writing_is_served_in_turns_and_ended_by_its_holder_s_window() {
    let mut served = Served::charged(
        Hostile {
            add: COSTLY,
            ..Hostile::default()
        },
        Served::no_machine(),
    );
    let charged = served.state.charged.clone().expect("the test's clock");
    let mut well = served.connect();
    let mut hostile = served.connect();
    hostile
        .write_all(&bind(COMPOSITOR, "wl_compositor", 6))
        .expect("written");
    hostile
        .write_all(&wire::message(BOUND, CREATE_REGION, &[FIRST]))
        .expect("written");
    served.turn().expect("a turn");
    // Its socket full of costly requests, more than the budget's worth --
    // what a client that never stops writing has queued whenever it is
    // read.
    let adds = additions(FIRST, 256).concat();
    let queued = filled(&mut hostile, &adds);
    let backlog = COSTLY * u32::try_from(queued / 24).expect("few");
    assert!(backlog > quota::DISPATCH_TIME * 2, "{backlog:?} queued");
    // Each turn: one read's requests of the hostile client, and the other
    // client's request answered.
    let per_turn = COSTLY * u32::try_from(ADDS_PER_READ).expect("few");
    let mut turns = 0_u32;
    let dropped = loop {
        let before = charged.now();
        well.write_all(&wire::sync(NEXT)).expect("written");
        served.turn().expect("a turn");
        turns += 1;
        assert!(
            charged.now().saturating_sub(before) <= per_turn,
            "turn {turns}"
        );
        let events = wire::read_events(&mut well).expect("its events");
        assert!(
            events
                .iter()
                .any(|event| (event.object, event.opcode) == (NEXT, 0)),
            "turn {turns}: {events:?}"
        );
        let dropped = served.clients.take_dropped();
        if !dropped.is_empty() {
            break dropped;
        }
        assert!(turns < 64, "never ended");
    };
    // Ended at the turn that took its window past the budget: as many
    // turns as the budget holds of one read's time, and one.
    let budget_turns = quota::DISPATCH_TIME.as_nanos() / per_turn.as_nanos();
    assert_eq!(turns, u32::try_from(budget_turns + 1).expect("few"));
    let [
        Dropped::Hogged {
            pid: Some(_),
            connections: 1,
            judged,
            costs,
            ..
        },
    ] = dropped.as_slice()
    else {
        panic!("{dropped:?}");
    };
    assert!(
        judged.used > quota::DISPATCH_TIME && judged.used <= quota::DISPATCH_TIME + per_turn,
        "{judged:?}"
    );
    assert!(
        judged.own >= quota::JUDGED_TIME && judged.own == judged.measured,
        "{judged:?}"
    );
    // Its line names what its time went to.
    assert!(
        costs
            .costliest()
            .is_some_and(|cost| cost.kind.to_string() == "wl_region.add"),
        "{costs:?}"
    );
    let said = dropped[0].to_string();
    assert!(
        said.contains(" ms accounted, wl_region.add took "),
        "{said}"
    );
    // It was told why, with the bound's code, and is read no more: its
    // connection is closed.
    assert_eq!(error(&mut hostile), Some((2, TIME_SPENT.to_owned())));
    assert!(closed(&mut hostile));
    served.turn().expect("a turn");
    assert_eq!(served.clients.len(), 1);
    assert!(still_served(&mut served, &mut well, NEXT));
    assert_eq!(served.clients.take_dropped(), []);
}

/// Verifies: R22.33. (one dispatch path: a request that makes an object is
/// a request as any, its handler run by the display's meter). Technique:
/// scenario -- a client that floods `wl_compositor.create_region`, each
/// region costly to make. Oracle: specification -- its holder's window
/// ends it once it used the budget, and its line names the making request
/// as what its time went to, as it names any other request.
#[test]
fn a_client_that_floods_requests_that_make_objects_is_charged_them_and_ended_at_its_budget() {
    let mut served = Served::charged(
        Hostile {
            make: COSTLY,
            ..Hostile::default()
        },
        Served::no_machine(),
    );
    let mut well = served.connect();
    let mut hostile = served.connect();
    hostile
        .write_all(&bind(COMPOSITOR, "wl_compositor", 6))
        .expect("written");
    served.turn().expect("a turn");
    // Its socket full of requests that each make a region, every id the
    // next one: more than its socket takes, so that none is used twice.
    let makes: Vec<u8> = (FIRST..FIRST + 40_000)
        .flat_map(|id| wire::message(BOUND, CREATE_REGION, &[id]))
        .collect();
    let queued = filled(&mut hostile, &makes);
    assert!(queued < makes.len(), "{queued} of {} queued", makes.len());
    let backlog = COSTLY * u32::try_from(queued / 12).expect("few");
    assert!(backlog > quota::DISPATCH_TIME * 2, "{backlog:?} queued");
    let dropped = served.drained(turns_for(queued));
    let [Dropped::Hogged { judged, costs, .. }] = dropped.as_slice() else {
        panic!("{dropped:?}");
    };
    assert!(judged.used > quota::DISPATCH_TIME, "{judged:?}");
    assert!(
        costs.costliest().is_some_and(|cost| {
            cost.kind.to_string() == "wl_compositor.create_region"
                && cost.time >= costs.covered() / 2
        }),
        "{costs:?}"
    );
    let said = dropped[0].to_string();
    assert!(
        said.contains(" ms accounted, wl_compositor.create_region took "),
        "{said}"
    );
    // The regions it made in its time are its own, and go with it.
    served.turn().expect("a turn");
    assert_eq!(served.clients.len(), 1);
    assert!(still_served(&mut served, &mut well, NEXT));
}

/// Writes `bytes` to `client` and a `wl_display.sync` of `callback` after
/// them, the compositor turning until it answered that sync -- every
/// request before it handed on, over as many reads as they take -- or the
/// client was ended: the clients dropped meanwhile. At most as many turns
/// as the reads of the bytes take ([`turns_for`]).
fn served_whole(
    served: &mut Served,
    client: &mut UnixStream,
    bytes: &[u8],
    callback: u32,
) -> Vec<Dropped> {
    let mut written = bytes.to_vec();
    written.extend(wire::sync(callback));
    client.write_all(&written).expect("written");
    let mut dropped = Vec::new();
    for _ in 0..turns_for(written.len()) {
        served.turn().expect("a turn");
        dropped.extend(served.clients.take_dropped());
        let events = wire::read_events(client).expect("its events");
        if !dropped.is_empty()
            || events
                .iter()
                .any(|event| (event.object, event.opcode) == (callback, 0))
        {
            return dropped;
        }
    }
    panic!(
        "the sync of {callback} was not answered in {} turns",
        turns_for(written.len())
    );
}

#[test]
fn a_client_that_writes_in_bursts_is_ended_once_they_use_the_budget_within_the_window() {
    let mut served = Served::charged(
        Hostile {
            add: COSTLY,
            ..Hostile::default()
        },
        Served::no_machine(),
    );
    let mut well = served.connect();
    let mut hostile = served.connect();
    hostile
        .write_all(&bind(COMPOSITOR, "wl_compositor", 6))
        .expect("written");
    hostile
        .write_all(&wire::message(BOUND, CREATE_REGION, &[FIRST]))
        .expect("written");
    served.turn().expect("a turn");
    // Bursts of 150 ms of the compositor's processor time, a quarter of a
    // second apart: without the window they would hold every other
    // client's frames for 150 ms of every 400, under three frames a second
    // for the rest of the desktop.
    let burst = additions(FIRST, 1500).concat();
    assert_eq!(
        served_whole(&mut served, &mut hostile, &burst, AFTER_ONE_REGION),
        []
    );
    served.passes(Duration::from_millis(250));
    let dropped = served_whole(&mut served, &mut hostile, &burst, AFTER_ONE_REGION);
    // Watched since its first burst neared the budget, the rest accounted
    // from each dispatch's start: what the window's line names. Ended at
    // the read that took it past the budget.
    let per_read = COSTLY * u32::try_from(ADDS_PER_READ).expect("few");
    assert!(
        matches!(dropped.as_slice(), [Dropped::Hogged { pid: Some(_), judged, costs, .. }]
            if judged.used > quota::DISPATCH_TIME
                && judged.used <= quota::DISPATCH_TIME + per_read
                && judged.own >= quota::JUDGED_TIME
                && costs.costliest().is_some_and(|cost| cost.kind.to_string() == "wl_region.add")),
        "{dropped:?}"
    );
    // Gone -- told why as the client that never stops writing is, its
    // error read by the turns above -- and the other one served as before.
    assert_eq!(served.clients.len(), 1);
    assert!(still_served(&mut served, &mut well, NEXT));
}

/// The requests that bind the compositor and make one region,
/// [`FIRST`]: what each hostile connection of the holders' tests sends
/// first.
fn with_a_region() -> Vec<u8> {
    let mut bytes = bind(COMPOSITOR, "wl_compositor", 6);
    bytes.extend(wire::message(BOUND, CREATE_REGION, &[FIRST]));
    bytes
}

/// What one turn of a costly flood hands on at most, on the test's
/// processor clock: one read's additions ([`ADDS_PER_READ`]).
fn one_read() -> Duration {
    COSTLY * u32::try_from(ADDS_PER_READ).expect("few")
}

/// Verifies: R22.33. (a holder past its budget said once). Technique:
/// scenario -- four connections of one sandboxed app's instance, each
/// bursting 48 kB of costly requests, all four ready at every turn, on the
/// test's processor clock: each dispatch is one read's additions,
/// [`one_read`]. Oracle: specification -- the holder is ended at the
/// dispatch that takes its window past the budget, every connection of it
/// with it, and said once; the connections are dispatched in the order
/// they connected, so the one that ends it is the third of its turn, and
/// the fourth, still ready in that turn, is read no more: the additions
/// handled are those of the dispatches up to the ending one, not one read
/// more. The other holder is served.
#[test]
fn a_holder_whose_connections_are_ready_together_is_ended_and_said_once() {
    const CONNECTIONS: usize = 4;
    let mut served = Served::charged(
        Hostile {
            add: COSTLY,
            ..Hostile::default()
        },
        Served::no_machine(),
    );
    let mut well = served.connect();
    let mut connections: Vec<UnixStream> = (0..CONNECTIONS)
        .map(|_| {
            let (mut connection, _) = served.connect_as(sandboxed_instance("together"));
            connection.write_all(&with_a_region()).expect("written");
            connection
        })
        .collect();
    served.turn().expect("a turn");
    // The dispatches that take the window past the budget, the last of
    // them the third connection of its turn.
    let ending = usize::try_from(quota::DISPATCH_TIME.as_nanos() / one_read().as_nanos())
        .expect("a few dispatches")
        + 1;
    assert_eq!((ending - 1) % CONNECTIONS, 2, "{ending} dispatches");
    let burst = additions(FIRST, 2000).concat();
    for connection in &mut connections {
        connection.write_all(&burst).expect("written");
    }
    let dropped = served.drained(turns_for(burst.len()));
    let [
        Dropped::Hogged {
            holder,
            connections: 4,
            ..
        },
    ] = dropped.as_slice()
    else {
        panic!("{dropped:?}");
    };
    assert_eq!(*holder, sandboxed_instance("together").holder());
    assert_eq!(served.state.added, ending * ADDS_PER_READ);
    for connection in &mut connections {
        assert!(closed(connection));
    }
    assert!(still_served(&mut served, &mut well, NEXT));
}

/// Verifies: R22.33. (a connection's holder is the process at its other
/// end). Technique: scenario -- a client connected over a socket pair of
/// the test's own process. Oracle: specification -- the client served is
/// named by a pidfd of the process at its other end.
#[test]
fn a_client_served_is_named_by_a_pidfd_of_the_process_at_its_other_end() {
    let mut served = Served::new(Hostile::default());
    let (_peer, id) = served.connect_known();
    let _pidfd = served
        .clients
        .peer_pidfd(&id)
        .expect("served")
        .expect("named by the kernel");
}

/// Verifies: R22.33. (a dispatch charged to its holder however it ended).
/// Technique: scenario -- a sandboxed app's instance whose one connection
/// took its window to 240 ms, and whose other sends 15 ms of requests and
/// one whose handler panics, in one read. Oracle: specification -- the
/// failing connection is ended for its failure, and the dispatch's time
/// taken the window past the budget, the holder's other connection with
/// it, each said; the other holder is served.
#[test]
fn a_dispatch_that_failed_is_charged_to_its_holder_and_ends_it_past_the_budget() {
    let mut served = Served::charged(
        Hostile {
            add: COSTLY,
            release: Failure::Panics,
            ..Hostile::default()
        },
        Served::no_machine(),
    );
    let mut well = served.connect();
    let (mut first, _) = served.connect_as(sandboxed_instance("failing"));
    let (mut failing, _) = served.connect_as(sandboxed_instance("failing"));
    let output = FIRST + 1;
    let mut made = with_a_region();
    made.extend(wire::bind(REGISTRY, OUTPUT, "wl_output", 4, output));
    failing.write_all(&made).expect("written");
    first.write_all(&with_a_region()).expect("written");
    served.turn().expect("a turn");
    // 240 ms: short of the budget, past its judged part.
    let dropped = served_whole(
        &mut served,
        &mut first,
        &additions(FIRST, 2400).concat(),
        AFTER_ONE_REGION,
    );
    assert_eq!(dropped, []);
    let mut last = additions(FIRST, 150).concat();
    last.extend(wire::message(output, 0, &[]));
    failing.write_all(&last).expect("written");
    let dropped = served.drained(2);
    let [
        Dropped::Failed { cause, .. },
        Dropped::Hogged {
            holder,
            connections: 1,
            judged,
            ..
        },
    ] = dropped.as_slice()
    else {
        panic!("{dropped:?}");
    };
    assert_eq!(cause, "injected: a handler failed");
    assert_eq!(*holder, sandboxed_instance("failing").holder());
    assert!(judged.used > quota::DISPATCH_TIME, "{judged:?}");
    assert!(closed(&mut first));
    assert!(closed(&mut failing));
    assert!(still_served(&mut served, &mut well, NEXT));
}

/// Verifies: R22.33. (ST-7: the processor time bounded per holder, never
/// per connection; archreview-r92 Q1-1 (a)). Technique: scenario -- one
/// sandboxed app's instance of eight connections, each bursting 40 ms,
/// short of the budget alone, a client of another holder beside it.
/// Oracle: specification -- `quota::DISPATCH_WINDOW`'s claim, a holder
/// takes at most the budget of the thread within the window, an eighth on
/// average: the holder is ended at the burst that takes its window past
/// the budget, the seventh, every connection of it with it, said once; the
/// other holder is served after each burst. A window kept per connection,
/// as before, ended none of the eight.
#[test]
fn a_holder_of_eight_connections_each_short_of_the_budget_is_ended_at_the_holder_s_budget() {
    let mut served = Served::charged(
        Hostile {
            add: COSTLY,
            ..Hostile::default()
        },
        Served::no_machine(),
    );
    let mut well = served.connect();
    let mut connections: Vec<UnixStream> = (0..8)
        .map(|_| {
            let (mut connection, _) = served.connect_as(sandboxed_instance("eight"));
            connection.write_all(&with_a_region()).expect("written");
            connection
        })
        .collect();
    served.turn().expect("a turn");
    let burst = additions(FIRST, 400).concat();
    let mut dropped = Vec::new();
    let mut bursts = 0;
    for connection in &mut connections {
        dropped = served_whole(&mut served, connection, &burst, AFTER_ONE_REGION);
        bursts += 1;
        if !dropped.is_empty() {
            break;
        }
        assert!(still_served(&mut served, &mut well, NEXT), "burst {bursts}");
    }
    // Six bursts of 40 ms are 240 ms: the seventh takes the window past
    // the budget, at its first read.
    assert_eq!(bursts, 7);
    let [
        Dropped::Hogged {
            pid: Some(_),
            holder,
            connections: 8,
            judged,
            ..
        },
    ] = dropped.as_slice()
    else {
        panic!("{dropped:?}");
    };
    assert_eq!(*holder, sandboxed_instance("eight").holder());
    assert!(
        judged.used > quota::DISPATCH_TIME && judged.used <= quota::DISPATCH_TIME + one_read(),
        "{judged:?}"
    );
    assert!(
        dropped[0]
            .to_string()
            .contains("was disconnected with the other connections of the sandboxed app"),
        "{}",
        dropped[0]
    );
    for connection in &mut connections {
        assert!(closed(connection));
    }
    served.turn().expect("a turn");
    assert_eq!(served.clients.len(), 1);
    assert!(still_served(&mut served, &mut well, NEXT));
    assert_eq!(served.clients.take_dropped(), []);
}

/// A connection of `access` made, its region made, and `burst` served
/// whole on it: the connection, and the clients dropped meanwhile.
fn connected_and_bursting(
    served: &mut Served,
    access: ClientAccess,
    burst: &[u8],
) -> (UnixStream, Vec<Dropped>) {
    let (mut connection, _) = served.connect_as(access);
    connection.write_all(&with_a_region()).expect("written");
    served.turn().expect("a turn");
    let dropped = served_whole(served, &mut connection, burst, AFTER_ONE_REGION);
    (connection, dropped)
}

/// Verifies: R22.33. (F-14: a connection made anew starts no window of its
/// own; archreview-r92 Q1-1 (b)). Technique: state-transition -- a process
/// that bursts, hangs up and connects anew at once, and one that comes
/// back a window after its last connection went. Oracle: specification --
/// the window is the holder's and outlives its connections by one window:
/// the second burst of 150 ms within it ends the holder; a window later
/// its window holds nothing, and a burst as large is served.
#[test]
fn a_holder_that_connects_anew_between_bursts_is_ended_at_the_second_and_one_a_window_later_is_not()
{
    let mut served = Served::charged(
        Hostile {
            add: COSTLY,
            ..Hostile::default()
        },
        Served::no_machine(),
    );
    let mut well = served.connect();
    let burst = additions(FIRST, 1500).concat();
    let (first, dropped) = connected_and_bursting(&mut served, sandboxed_instance("again"), &burst);
    assert_eq!(dropped, []);
    // It hangs up, and is forgotten.
    drop(first);
    served.turn().expect("a turn");
    assert_eq!(served.clients.len(), 1);
    let (mut second, dropped) =
        connected_and_bursting(&mut served, sandboxed_instance("again"), &burst);
    assert!(
        matches!(dropped.as_slice(), [Dropped::Hogged { connections: 1, judged, .. }]
            if judged.used > quota::DISPATCH_TIME
                && judged.used <= quota::DISPATCH_TIME + one_read()),
        "{dropped:?}"
    );
    assert!(closed(&mut second));
    served.turn().expect("a turn");
    // A window after its last connection went, it starts anew.
    served.passes(quota::DISPATCH_WINDOW);
    assert!(still_served(&mut served, &mut well, NEXT));
    let (mut third, dropped) =
        connected_and_bursting(&mut served, sandboxed_instance("again"), &burst);
    assert_eq!(dropped, []);
    assert!(!closed(&mut third));
    assert!(still_served(&mut served, &mut well, NEXT));
}

/// Verifies: R22.33. Technique: partition -- two connections of the public
/// socket of one process, of one sandboxed app's instance, of one role of
/// the shell's, and pairs of two holders: two instances, two roles, a
/// process and an instance, a role and a process. Oracle: specification
/// -- `connections::Holder::of`: a window is a process's, an instance's
/// or a role's. Two bursts of 150 ms, short of the budget each, past it
/// together: the pair of one holder is ended, both connections, and a pair
/// of two is served.
#[test]
fn the_connections_of_one_process_instance_or_role_share_a_window_and_no_two_holders_do() {
    let panel = || ClientAccess::shell(ShellRole::Panel);
    let cases = [
        (ClientAccess::public(), ClientAccess::public(), true),
        (sandboxed_instance("a"), sandboxed_instance("a"), true),
        (panel(), panel(), true),
        (sandboxed_instance("a"), sandboxed_instance("b"), false),
        (panel(), ClientAccess::shell(ShellRole::Lock), false),
        (ClientAccess::public(), sandboxed_instance("a"), false),
        (panel(), ClientAccess::public(), false),
    ];
    let burst = additions(FIRST, 1500).concat();
    for (first, second, shared) in cases {
        let case = format!("{} and {}", first.holder(), second.holder());
        let mut served = Served::charged(
            Hostile {
                add: COSTLY,
                ..Hostile::default()
            },
            Served::no_machine(),
        );
        let mut well = served.connect();
        let (mut one, dropped) = connected_and_bursting(&mut served, first, &burst);
        assert_eq!(dropped, [], "{case}");
        let (mut two, dropped) = connected_and_bursting(&mut served, second, &burst);
        if shared {
            assert!(
                matches!(dropped.as_slice(), [Dropped::Hogged { connections: 2, .. }]),
                "{case}: {dropped:?}"
            );
            assert!(closed(&mut one) && closed(&mut two), "{case}");
        } else {
            assert_eq!(dropped, [], "{case}");
            assert!(!closed(&mut one) && !closed(&mut two), "{case}");
        }
        assert!(still_served(&mut served, &mut well, NEXT), "{case}");
    }
}

/// The steps of a schedule of bursts: which of three holders bursts, on
/// which of its three connections, how many costly requests -- up to 60 ms
/// of them, three to four reads --, and how many spans of the window pass
/// after it.
fn schedule() -> impl Strategy<Value = Vec<(usize, usize, usize, u32)>> {
    prop::collection::vec((0..3_usize, 0..3_usize, 1..=600_usize, 0..=4_u32), 1..48)
}

proptest! {
    // Each case serves its bursts on the test's processor clock, which no
    // request keeps the thread busy for: a few milliseconds a case.
    #![proptest_config(atomos_testkit::properties::with_cases(48))]

    /// Verifies: R22.33. (ST-7; archreview-r92 Q1-1). Technique: property,
    /// state-transition -- random schedules of bursts over three holders of
    /// three connections each, the window's clock moving between them.
    /// Oracle: invariant, against a model of the window -- the processor
    /// time each holder's dispatches used in the spans of the last window,
    /// as the test's processor clock counted each burst: a holder served is
    /// never past the budget, one ended was past it by no more than one
    /// read's requests, ended at the read that took it past and with every
    /// connection of it, and the other holders are served on.
    #[test]
    fn no_holder_s_share_of_a_window_passes_the_budget_by_more_than_one_read(steps in schedule()) {
        let mut served = Served::charged(
            Hostile {
                add: COSTLY,
                ..Hostile::default()
            },
            Served::no_machine(),
        );
        let charged = served.state.charged.clone().expect("the test's clock");
        let mut holders: Vec<Vec<UnixStream>> = (0..3)
            .map(|holder| {
                (0..3)
                    .map(|_| {
                        let (mut connection, _) =
                            served.connect_as(sandboxed_instance(&format!("holder {holder}")));
                        connection.write_all(&with_a_region()).expect("written");
                        connection
                    })
                    .collect()
            })
            .collect();
        served.turn().expect("a turn");
        let span = quota::DISPATCH_WINDOW / 16;
        let mut now = 0_u32;
        // Each holder's bursts: the span each was served in, and the time
        // it used.
        let mut used: [Vec<(u32, Duration)>; 3] = Default::default();
        let mut ended = [false; 3];
        for (holder, connection, requests, passed) in steps {
            if !ended[holder] {
                let before = charged.now();
                let dropped = served_whole(
                    &mut served,
                    &mut holders[holder][connection],
                    &additions(FIRST, requests).concat(),
                    AFTER_ONE_REGION,
                );
                used[holder].push((now, charged.now().saturating_sub(before)));
                let share: Duration = used[holder]
                    .iter()
                    .filter(|(at, _)| at + 16 > now)
                    .map(|(_, time)| *time)
                    .sum();
                match dropped.as_slice() {
                    [] => prop_assert!(share <= quota::DISPATCH_TIME, "{share:?}"),
                    [Dropped::Hogged { connections: 3, judged, .. }] => {
                        prop_assert!(share > quota::DISPATCH_TIME, "{share:?}");
                        prop_assert!(share <= quota::DISPATCH_TIME + one_read(), "{share:?}");
                        prop_assert_eq!(judged.used, share);
                        ended[holder] = true;
                        for connection in &mut holders[holder] {
                            prop_assert!(closed(connection));
                        }
                    }
                    other => prop_assert!(false, "{other:?}"),
                }
            }
            served.passes(span * passed);
            now += passed;
        }
        // Every holder not ended is served on, each of its connections.
        for (holder, connections) in holders.iter_mut().enumerate() {
            for connection in connections {
                prop_assert_eq!(!closed(connection), !ended[holder]);
            }
        }
    }
}

/// Verifies: R22.33. (archreview-r115 R115-9 (a), r129 R129-3 (2): what the
/// server answers itself is charged to its holder's window). Technique:
/// scenario -- a client that keeps its socket full of `wl_display.sync`,
/// which the server answers with no handler of the compositor's, beside a
/// client of another holder, on a processor clock that moves a fixed tick
/// at each reading ([`Ticking`]). Oracle: specification -- each turn
/// answers one read's syncs at most, the other client's request answered
/// at every turn, and the flooding holder ended by its window at the turn
/// the readings say, its line naming `wl_display.sync` as what its time
/// went to: a dispatch not watched reads the clock as it begins, as its
/// account ends and as it ends, two ticks charged; once its window reached
/// [`quota::JUDGED_TIME`] the holder is watched from the next dispatch on,
/// which reads the clock at the end of each request served -- the server's
/// own work counted as a handler's --, and that dispatch's one read of
/// syncs takes the window past the budget.
#[test]
fn a_holder_flooding_wl_display_sync_is_ended_by_its_window_and_another_holder_served() {
    let tick = quota::ACCOUNTED_TIME / 64;
    let mut served = Served::counted(Hostile::default(), Served::no_machine(), Ticking::new(tick));
    let mut well = served.connect();
    let mut flooding = served.connect();
    let sync = wire::sync(NEXT);
    let per_read = INCOMING_BYTES / sync.len();
    // The turns not watched, two ticks each, until the window reached the
    // point of watching; then the one watched.
    let not_watched = quota::JUDGED_TIME
        .as_nanos()
        .div_ceil((tick * 2).as_nanos());
    let ending = usize::try_from(not_watched).expect("a few turns") + 1;
    let mut dropped = Vec::new();
    for turn in 1..=ending {
        assert_eq!(dropped, [], "ended before turn {turn}");
        // What a client that never stops writing has queued whenever it is
        // read.
        let _queued = filled(&mut flooding, &sync.repeat(256));
        well.write_all(&wire::sync(NEXT)).expect("written");
        served.turn().expect("a turn");
        let answered = wire::read_events(&mut flooding)
            .expect("its events")
            .iter()
            .filter(|event| (event.object, event.opcode) == (NEXT, 0))
            .count();
        assert!(answered <= per_read, "turn {turn}: {answered} answered");
        let events = wire::read_events(&mut well).expect("its events");
        assert!(
            events
                .iter()
                .any(|event| (event.object, event.opcode) == (NEXT, 0)),
            "turn {turn}: {events:?}"
        );
        dropped = served.clients.take_dropped();
    }
    let [Dropped::Hogged { judged, costs, .. }] = dropped.as_slice() else {
        panic!("not ended at turn {ending}: {dropped:?}");
    };
    assert!(judged.used > quota::DISPATCH_TIME, "{judged:?}");
    assert!(
        costs
            .costliest()
            .is_some_and(|cost| cost.kind.to_string() == "wl_display.sync"
                && cost.time >= costs.covered() / 2),
        "{costs:?}"
    );
    assert!(closed(&mut flooding));
    served.turn().expect("a turn");
    assert_eq!(served.clients.len(), 1);
    assert!(still_served(&mut served, &mut well, NEXT));
}

/// `wl_region.add`: a request that makes no object.
const ADD: u16 = 1;

/// `wl_region.subtract`: what tells every output bound
/// [`Hostile::told`] events.
const SUBTRACT: u16 = 2;

/// The bytes of each event [`SUBTRACT`] tells: a description near the
/// longest message the wire carries.
const TOLD_BYTES: usize = 4000;

/// Events of [`TOLD_BYTES`] that come past what the compositor queues for
/// a client that reads nothing, [`quota::OUTGOING_BYTES`], beside the
/// least send buffer its socket keeps: the client is ended at the
/// `wl_region.subtract` of another client that tells it them.
const PAST_THE_BACKLOG: usize = quota::OUTGOING_BYTES / TOLD_BYTES + 16;

/// What destroying one region costs the tests' compositor where a test
/// makes it costly: the panel's clean-up of train C, its objects destroyed
/// at 250 ms of the processor and more, spread over 200 regions.
const TEARDOWN: Duration = Duration::from_millis(2);

/// Regions whose destruction costs more than a dispatch may use,
/// [`TEARDOWN`] each: 400 ms.
const REGIONS: u32 = 200;

/// The requests that bind the compositor as [`BOUND`] and make `count`
/// regions from `first` on.
fn regions(first: u32, count: u32) -> Vec<u8> {
    let mut bytes = bind(COMPOSITOR, "wl_compositor", 6);
    for id in first..first + count {
        bytes.extend(wire::message(BOUND, CREATE_REGION, &[id]));
    }
    bytes
}

/// The one call said as held of the client of this process: its parts.
fn held_once(served: &mut Served) -> Held {
    let held = served.clients.take_held();
    let [held] = held.as_slice() else {
        panic!("{held:?}");
    };
    assert_eq!(
        held.pid,
        Some(i32::try_from(std::process::id()).expect("a pid"))
    );
    held.clone()
}

/// The compositor done with every region of the client `id` outside any
/// dispatch, as it is with a client's frame callbacks at a frame: their
/// destructors put off by the backend until the end of the next dispatch.
fn done_with_regions_of(served: &mut Served, id: &ClientId) {
    let handle = served.display.handle();
    for region in served
        .state
        .made
        .iter()
        .filter(|region| region.client().is_some_and(|client| client.id() == *id))
    {
        handle
            .backend_handle()
            .destroy_object::<Hostile>(&region.id())
            .expect("destroyed");
    }
}

/// Whether `costs` went mostly to destroying regions, each of them
/// counted.
fn mostly_regions_destroyed(costs: &Costs) -> bool {
    costs.costliest().is_some_and(|cost| {
        cost.kind.to_string() == "wl_region destroyed"
            && cost.count >= u64::from(REGIONS / 2)
            && cost.time >= costs.covered() / 2
    })
}

/// Verifies: R22.33. Technique: scenario, the case train C proved.
/// Oracle: specification -- a dispatch is charged its client's requests
/// alone, and a call held past [`quota::ACCOUNTED_TIME`] is said with what
/// it went to.
#[test]
fn a_client_that_hangs_up_is_charged_nothing_of_the_destruction_of_its_objects() {
    // The case train C proved (2026-12-26, serial.log:4221): the shell's
    // panel, stopped, hung up; the backend destroyed its objects at the
    // end of the dispatch that read the end of its socket, on the
    // dispatching thread, and the deadline charged the panel for them --
    // "one dispatch of its requests kept the compositor for 250 ms" -- a
    // client that was gone. The destruction is the compositor's own work:
    // charged to no one, accounted and said.
    let mut served = Served::new(Hostile {
        teardown: TEARDOWN,
        ..Hostile::default()
    });
    let mut well = served.connect();
    let mut leaving = served.connect();
    leaving
        .write_all(&regions(FIRST, REGIONS))
        .expect("written");
    served.turn().expect("a turn");
    assert_eq!(served.clients.take_dropped(), []);
    assert_eq!(served.clients.take_held(), []);
    drop(leaving);
    let used = served.timed_turn();
    let cost = TEARDOWN * REGIONS;
    assert!(used >= cost, "{used:?}");
    assert_eq!(
        served.state.destroyed,
        usize::try_from(REGIONS).expect("few")
    );
    assert_eq!(served.clients.take_dropped(), []);
    // Said: next to nothing charged, the clean-up whole, and what it went
    // to, from the part on where its account began.
    let held = held_once(&mut served);
    assert!(held.charged < quota::ACCOUNTED_TIME, "{held:?}");
    assert!(held.clean_up >= cost, "{held:?}");
    assert!(held.account.charged.is_empty(), "{held:?}");
    // Accounted from the end of the first destruction past
    // [`quota::ACCOUNTED_TIME`].
    assert!(held.account.clean_up.covered() >= cost / 2, "{held:?}");
    assert!(mostly_regions_destroyed(&held.account.clean_up), "{held:?}");
    let said = held.to_string();
    assert!(
        said.contains(" ms the clean-up after them; the clean-up, of the last ")
            && said.contains(": wl_region destroyed x"),
        "{said}"
    );
    assert_eq!(served.clients.len(), 1);
    assert!(still_served(&mut served, &mut well, NEXT));
}

/// Verifies: R22.33. Technique: scenario. Oracle: specification -- the
/// clean-up after a client the backend ended in another's dispatch is
/// charged to neither.
#[test]
fn the_clean_up_of_a_client_ended_in_another_s_dispatch_is_charged_to_neither() {
    // A client the backend ends while it serves another -- its connection
    // full, told more than it reads -- has its objects destroyed at the
    // end of that other client's dispatch. The dispatched client is
    // charged for its own request alone.
    let mut served = Served::new(Hostile {
        teardown: TEARDOWN,
        told: PAST_THE_BACKLOG,
        ..Hostile::default()
    });
    let mut well = served.connect();
    well.write_all(&regions(FIRST, 1)).expect("written");
    // A client that never reads, of the least send buffer the kernel
    // keeps: an output bound, and regions.
    let (ours, mut stalled) = UnixStream::pair().expect("a socket pair");
    atomos_syscall::net::sockopt::set_socket_send_buffer_size(&ours, 1)
        .expect("the least send buffer");
    let _stalled = served
        .clients
        .insert(
            &mut served.display.handle(),
            ours,
            Arc::new(ClientAccess::public()),
        )
        .expect("served");
    let mut bytes = regions(FIRST, REGIONS);
    bytes.extend(wire::bind(
        REGISTRY,
        OUTPUT,
        "wl_output",
        4,
        FIRST + REGIONS,
    ));
    stalled.write_all(&bytes).expect("written");
    served.turn().expect("a turn");
    assert_eq!(served.clients.take_dropped(), []);
    assert_eq!(served.clients.take_held(), []);
    // The well-behaved client's request tells every output: the other
    // client's connection fills, and the backend ends it.
    well.write_all(&wire::message(FIRST, SUBTRACT, &[0, 0, 1, 1]))
        .expect("written");
    let used = served.timed_turn();
    let cost = TEARDOWN * REGIONS;
    assert!(used >= cost, "{used:?}");
    assert_eq!(
        served.state.destroyed,
        usize::try_from(REGIONS).expect("few")
    );
    // Said as ended for what it did not read, and nothing else.
    assert_eq!(
        served.clients.take_dropped(),
        [Dropped::Backlogged {
            pid: Some(i32::try_from(std::process::id()).expect("a pid"))
        }]
    );
    let held = held_once(&mut served);
    assert!(held.charged < quota::DISPATCH_TIME / 2, "{held:?}");
    assert!(held.clean_up >= cost, "{held:?}");
    assert!(mostly_regions_destroyed(&held.account.clean_up), "{held:?}");
    assert!(closed(&mut stalled));
    assert_eq!(served.clients.len(), 1);
    assert!(still_served(&mut served, &mut well, AFTER_ONE_REGION));
}

/// Verifies: R22.33. Technique: scenario. Oracle: specification -- what
/// the compositor was done with of a client that stays, outside any
/// dispatch, is destroyed at the end of another client's dispatch and
/// charged to neither (the review of block panelbudget, its finding 1).
#[test]
fn what_the_compositor_was_done_with_of_a_client_that_stays_is_charged_to_no_one() {
    let mut served = Served::new(Hostile {
        teardown: TEARDOWN,
        ..Hostile::default()
    });
    let mut well = served.connect();
    let (mut staying, id) = served.connect_known();
    staying
        .write_all(&regions(FIRST, REGIONS))
        .expect("written");
    served.turn().expect("a turn");
    assert_eq!(served.clients.take_dropped(), []);
    assert_eq!(served.clients.take_held(), []);
    done_with_regions_of(&mut served, &id);
    // The other client's next dispatch runs their destructors.
    well.write_all(&wire::sync(NEXT)).expect("written");
    let used = served.timed_turn();
    let cost = TEARDOWN * REGIONS;
    assert!(used >= cost, "{used:?}");
    assert_eq!(
        served.state.destroyed,
        usize::try_from(REGIONS).expect("few")
    );
    assert_eq!(served.clients.take_dropped(), []);
    let held = held_once(&mut served);
    assert!(held.charged < quota::ACCOUNTED_TIME, "{held:?}");
    assert!(held.clean_up >= cost, "{held:?}");
    assert!(mostly_regions_destroyed(&held.account.clean_up), "{held:?}");
    assert!(
        wire::read_events(&mut well)
            .expect("its events")
            .iter()
            .any(|event| (event.object, event.opcode) == (NEXT, 0))
    );
    assert_eq!(served.clients.len(), 2);
    assert!(still_served(&mut served, &mut well, NEXT));
    assert!(still_served(&mut served, &mut staying, FIRST + REGIONS));
}

/// Verifies: R22.32, R22.33. Technique: scenario, error guessing.
/// Oracle: specification -- a flood is ended for its time, said as such,
/// though a destructor of another client panicked in the clean-up after
/// its dispatch (the review of block panelbudget, its finding 4).
#[test]
fn a_flood_whose_clean_up_failed_in_another_client_s_destructor_is_ended_for_its_time_all_the_same()
{
    let mut served = Served::new(Hostile {
        add: COSTLY,
        destroy: Failure::Panics,
        told: PAST_THE_BACKLOG,
        ..Hostile::default()
    });
    let mut well = served.connect();
    let (ours, mut stalled) = UnixStream::pair().expect("a socket pair");
    atomos_syscall::net::sockopt::set_socket_send_buffer_size(&ours, 1)
        .expect("the least send buffer");
    let _stalled = served
        .clients
        .insert(
            &mut served.display.handle(),
            ours,
            Arc::new(ClientAccess::public()),
        )
        .expect("served");
    let mut bytes = regions(FIRST, 1);
    bytes.extend(wire::bind(REGISTRY, OUTPUT, "wl_output", 4, FIRST + 1));
    stalled.write_all(&bytes).expect("written");
    let mut hostile = served.connect();
    hostile.write_all(&regions(FIRST, 1)).expect("written");
    served.turn().expect("a turn");
    assert_eq!(served.clients.take_dropped(), []);
    // One request that ends the stalled client, its connection full, and
    // then a socket full of costly ones: the clean-up after the first
    // dispatch fails in the stalled client's destructor, and the flood's
    // window ends it.
    hostile
        .write_all(&wire::message(FIRST, SUBTRACT, &[0, 0, 1, 1]))
        .expect("written");
    let queued = filled(&mut hostile, &additions(FIRST, 256).concat());
    let dropped = served.drained(turns_for(queued));
    assert!(
        dropped
            .iter()
            .any(|dropped| matches!(dropped, Dropped::Failed { cause, .. }
            if cause == "as its objects were destroyed: injected: a region's destructor failed")),
        "{dropped:?}"
    );
    assert!(
        dropped
            .iter()
            .any(|dropped| matches!(dropped, Dropped::Hogged { judged, .. }
            if judged.used > quota::DISPATCH_TIME)),
        "{dropped:?}"
    );
    assert!(closed(&mut stalled));
    served.turn().expect("a turn");
    assert_eq!(served.clients.len(), 1);
    assert!(still_served(&mut served, &mut well, NEXT));
}

/// Verifies: R22.32, R22.33. Technique: scenario, error guessing.
/// Oracle: specification -- a handler that panics as the objects of a
/// client ended in another's dispatch are destroyed is that client's
/// failure; the one dispatched is served on.
#[test]
fn a_panic_as_the_objects_of_a_client_ended_in_another_s_dispatch_are_destroyed_is_that_client_s() {
    let mut served = Served::new(Hostile {
        destroy: Failure::Panics,
        told: PAST_THE_BACKLOG,
        ..Hostile::default()
    });
    let mut well = served.connect();
    well.write_all(&regions(FIRST, 1)).expect("written");
    let (ours, mut stalled) = UnixStream::pair().expect("a socket pair");
    atomos_syscall::net::sockopt::set_socket_send_buffer_size(&ours, 1)
        .expect("the least send buffer");
    let _stalled = served
        .clients
        .insert(
            &mut served.display.handle(),
            ours,
            Arc::new(ClientAccess::public()),
        )
        .expect("served");
    let mut bytes = regions(FIRST, 1);
    bytes.extend(wire::bind(REGISTRY, OUTPUT, "wl_output", 4, FIRST + 1));
    stalled.write_all(&bytes).expect("written");
    served.turn().expect("a turn");
    assert_eq!(served.clients.take_dropped(), []);
    // The well-behaved client's request ends the stalled one, whose
    // region's destructor fails at the end of that dispatch.
    well.write_all(&wire::message(FIRST, SUBTRACT, &[0, 0, 1, 1]))
        .expect("written");
    served.turn().expect("a turn");
    let dropped = served.clients.take_dropped();
    assert!(
        matches!(dropped.as_slice(), [Dropped::Failed { cause, .. }]
            if cause == "as its objects were destroyed: injected: a region's destructor failed"),
        "{dropped:?}"
    );
    assert!(closed(&mut stalled));
    served.turn().expect("a turn");
    assert_eq!(served.clients.len(), 1);
    assert!(still_served(&mut served, &mut well, AFTER_ONE_REGION));
    assert_eq!(served.clients.take_dropped(), []);
}

/// Verifies: R22.32, R22.33. Technique: scenario, error guessing.
/// Oracle: specification -- a handler that panics as an object the
/// compositor was done with is destroyed, at the end of another client's
/// dispatch, is the failure of the object's client, which is still there:
/// it is ended for it, and the client dispatched is served on.
#[test]
fn a_panic_as_an_object_of_a_client_that_stays_is_destroyed_ends_that_client_alone() {
    let mut served = Served::new(Hostile {
        destroy: Failure::Panics,
        ..Hostile::default()
    });
    let mut well = served.connect();
    let (mut staying, id) = served.connect_known();
    staying.write_all(&regions(FIRST, 1)).expect("written");
    served.turn().expect("a turn");
    assert_eq!(served.clients.take_dropped(), []);
    done_with_regions_of(&mut served, &id);
    well.write_all(&wire::sync(NEXT)).expect("written");
    served.turn().expect("a turn");
    let dropped = served.clients.take_dropped();
    assert!(
        matches!(dropped.as_slice(), [Dropped::Failed { cause, .. }]
            if cause == "as its objects were destroyed: injected: a region's destructor failed"),
        "{dropped:?}"
    );
    assert_eq!(
        error(&mut staying),
        Some((
            3,
            "the compositor failed in one of this client's requests".to_owned()
        ))
    );
    assert!(
        wire::read_events(&mut well)
            .expect("its events")
            .iter()
            .any(|event| (event.object, event.opcode) == (NEXT, 0))
    );
    served.turn().expect("a turn");
    assert_eq!(served.clients.len(), 1);
    assert!(still_served(&mut served, &mut well, NEXT));
}

/// How a client other than the honest one of the property leaves.
#[derive(Debug, Clone, Copy)]
enum Leaving {
    /// It hangs up: its own dispatch reads the end of its socket.
    HangsUp,
    /// It never reads, and is ended in the honest client's dispatch, its
    /// connection full of what that client's request tells it.
    Stalls,
    /// It stays, and the compositor is done with its objects outside any
    /// dispatch.
    Stays,
}

/// Each other client of a case: how it leaves, and the regions it holds.
fn others() -> impl Strategy<Value = Vec<(Leaving, u32)>> {
    prop::collection::vec(
        (
            prop_oneof![
                Just(Leaving::HangsUp),
                Just(Leaving::Stalls),
                Just(Leaving::Stays)
            ],
            20..120_u32,
        ),
        1..4,
    )
}

proptest! {
    // Each case spends the processor time of the destructions it draws,
    // up to 0.7 s: a dozen cases.
    #![proptest_config(atomos_testkit::properties::with_cases(12))]

    /// Verifies: R22.33. Technique: property, state-transition. Oracle:
    /// invariant -- an honest client's charge never holds the clean-up
    /// after others: however many of them, up to three, hang up, are ended
    /// in its dispatch, or stay while the compositor is done with their
    /// objects outside any dispatch, it is never ended, no
    /// destruction is counted in its charge, and what it is charged stays
    /// under half of [`quota::DISPATCH_TIME`] -- its one request, in a
    /// debug build on a loaded machine, against up to 0.7 s of the
    /// clean-up's.
    #[test]
    fn an_honest_client_s_charge_never_holds_the_clean_up_after_others(others in others()) {
        let mut served = Served::new(Hostile {
            teardown: TEARDOWN,
            told: PAST_THE_BACKLOG,
            ..Hostile::default()
        });
        let mut honest = served.connect();
        honest.write_all(&regions(FIRST, 1)).expect("written");
        let mut leaving = Vec::new();
        for (way, count) in &others {
            let (ours, theirs) = UnixStream::pair().expect("a socket pair");
            if matches!(way, Leaving::Stalls) {
                atomos_syscall::net::sockopt::set_socket_send_buffer_size(&ours, 1)
                    .expect("the least send buffer");
            }
            let client = served
                .clients
                .insert(&mut served.display.handle(), ours, Arc::new(ClientAccess::public()))
                .expect("served");
            let mut theirs = theirs;
            let mut bytes = regions(FIRST, *count);
            bytes.extend(wire::bind(REGISTRY, OUTPUT, "wl_output", 4, FIRST + count));
            theirs.write_all(&bytes).expect("written");
            leaving.push((*way, theirs, client.id()));
        }
        served.turn().expect("a turn");
        prop_assert_eq!(served.clients.take_held(), []);
        // Those that hang up do; the compositor is done with the objects
        // of those that stay; the honest client's request tells every
        // output, which ends those that stall.
        let mut stalled = Vec::new();
        let mut staying = Vec::new();
        for (way, client, id) in leaving {
            match way {
                Leaving::HangsUp => drop(client),
                Leaving::Stalls => stalled.push(client),
                Leaving::Stays => {
                    done_with_regions_of(&mut served, &id);
                    staying.push(client);
                }
            }
        }
        honest
            .write_all(&wire::message(FIRST, SUBTRACT, &[0, 0, 1, 1]))
            .expect("written");
        served.turn().expect("a turn");
        let regions_held: u32 = others.iter().map(|(_, count)| count).sum();
        prop_assert_eq!(served.state.destroyed, usize::try_from(regions_held).expect("few"));
        // Only those that stalled are said ended, each for what it did not
        // read.
        let dropped = served.clients.take_dropped();
        prop_assert_eq!(dropped.len(), stalled.len(), "{:?}", dropped);
        prop_assert!(
            dropped.iter().all(|dropped| matches!(dropped, Dropped::Backlogged { .. })),
            "{:?}",
            dropped
        );
        for held in served.clients.take_held() {
            prop_assert!(held.charged < quota::DISPATCH_TIME / 2, "{held:?}");
            prop_assert!(
                held.account.charged.costs().iter().all(|cost| cost.kind.to_string() != "wl_region destroyed"),
                "{held:?}"
            );
        }
        for mut client in stalled {
            prop_assert!(closed(&mut client));
        }
        prop_assert_eq!(served.clients.len(), 1 + staying.len());
        prop_assert!(still_served(&mut served, &mut honest, AFTER_ONE_REGION));
    }
}

/// Writes `messages` to `client`, the compositor turning whenever the
/// socket takes no more, and after until it read them all, so that no
/// write waits on a reader that is not running. The turns read a socket
/// buffer, one read a turn: in a
/// debug build some 120 ms of the processor, up to 350 ms -- the size of
/// [`quota::DISPATCH_TIME`] itself (measurement 0476) -- so a test that
/// writes this way judges its clients on its own processor clock
/// ([`Served::charged`]), never on the thread's.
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
            Err(error) if error.kind() == ErrorKind::WouldBlock => served.turn().expect("a turn"),
            Err(error) => return Err(error),
        }
    }
    client.set_nonblocking(false)?;
    // What the socket still holds, one read a turn.
    for _ in 0..turns_for(bytes.len()) {
        served.turn().expect("a turn");
        if served.display.ready_clients().expect("polled").is_empty() {
            break;
        }
    }
    Ok(())
}

/// `count` additions to the region `region`, which make no object.
fn additions(region: u32, count: usize) -> Vec<Vec<u8>> {
    vec![wire::message(region, ADD, &[0, 0, 1, 1]); count]
}

/// Verifies: R22.33.
#[test]
fn a_client_may_hold_its_bound_of_objects_and_not_one_more() {
    // The bound of objects alone ends the client: its time is counted on
    // the test's clock, which none of its requests moves ([`written`]).
    let mut served = Served::charged(Hostile::default(), Served::no_machine());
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

/// What the client's socket holds, read without a wait and kept in `into`.
fn drained(client: &mut UnixStream, into: &mut Vec<u8>) {
    client.set_nonblocking(true).expect("not waiting");
    let mut buffer = vec![0_u8; 65_536];
    while let Ok(read @ 1..) = client.read(&mut buffer) {
        into.extend_from_slice(&buffer[..read]);
    }
    client.set_nonblocking(false).expect("waiting");
}

/// Verifies: R22.33. Technique: boundary -- archreview-r168's probe: a
/// client that names a fresh id at each `wl_display.sync`, each callback
/// destroyed by the compositor once done, so that it holds nothing but its
/// display, to the bound's last id and one past it. Oracle: specification
/// -- every id up to [`quota::IDS`] is answered, the next ends the client
/// with `wl_display.no_memory` in words that name the bound, said as the
/// client's line; it is read no more, so nothing it names takes the
/// compositor's memory further; and its neighbour is served on
/// (archreview-r168-2).
#[test]
fn a_client_naming_ever_new_ids_is_ended_past_its_bound_of_ids_and_its_neighbour_served() {
    // Its time is counted on the test's clock, which none of its requests
    // moves ([`written`]): the bound of ids alone ends it.
    let mut served = Served::charged(Hostile::default(), Served::no_machine());
    let mut well = served.connect();
    let mut hostile = served.connect();
    let last = u32::try_from(quota::IDS).expect("ids");
    let mut told = Vec::new();
    // In batches, each read before the next: a client that reads none of
    // its answers is ended for its backlog instead.
    let syncs: Vec<Vec<u8>> = (NEXT..=last).map(wire::sync).collect();
    for batch in syncs.chunks(2048) {
        written(&mut served, &mut hostile, batch).expect("read");
        drained(&mut hostile, &mut told);
    }
    // What the last turn could not send yet.
    served.turn().expect("a turn");
    drained(&mut hostile, &mut told);
    assert_eq!(served.clients.take_dropped(), []);
    let events = wire::events(&told);
    assert_eq!(wire::error(&events), None);
    let answered: Vec<u32> = events
        .iter()
        .filter(|event| event.object != 1 && event.opcode == 0)
        .map(|event| event.object)
        .collect();
    assert_eq!(answered, (NEXT..=last).collect::<Vec<u32>>());
    // One past the bound.
    hostile.write_all(&wire::sync(last + 1)).expect("written");
    let dropped = served.until_dropped();
    let words = format!(
        "wl_display#1.sync: new id {} is past the ids one client may take",
        last + 1
    );
    assert_eq!(
        dropped,
        [Dropped::Refused {
            pid: Some(i32::try_from(std::process::id()).expect("a pid")),
            interface: "wl_display".to_owned(),
            code: 2,
            message: words.clone(),
        }]
    );
    let said = dropped[0].to_string();
    assert!(
        said.ends_with(&format!(
            "was disconnected for a protocol error: wl_display.no_memory (2); it was told {words:?}"
        )),
        "{said}"
    );
    assert_eq!(error(&mut hostile), Some((2, words)));
    // Read no more: what it writes is refused.
    served.turn().expect("a turn");
    let refused = hostile.write(&wire::sync(last + 2)).expect_err("refused");
    assert_eq!(refused.kind(), ErrorKind::BrokenPipe);
    assert_eq!(served.clients.len(), 1);
    assert!(still_served(&mut served, &mut well, NEXT));
}

/// Verifies: R22.32. Technique: fault-injection -- a handler sends an
/// event of an opcode its object's interface has not. Oracle: specification
/// -- the event is refused, nothing panics, and every client is served on.
#[test]
fn an_event_of_no_such_opcode_is_refused_and_every_client_served_on() {
    let mut served = Served::new(Hostile {
        release: Failure::SendsNoSuchEvent,
        ..Hostile::default()
    });
    let mut well = served.connect();
    let mut hostile = served.connect();
    hostile
        .write_all(&bind(OUTPUT, "wl_output", 4))
        .expect("written");
    hostile
        .write_all(&wire::message(BOUND, 0, &[]))
        .expect("written");
    served.turn().expect("a turn");
    assert_eq!(served.clients.take_dropped(), []);
    assert!(still_served(&mut served, &mut well, NEXT));
    // Its registry holds `NEXT`; the output it released was the last id.
    assert!(still_served(&mut served, &mut hostile, FIRST));
}

/// Verifies: R22.32. Technique: fault-injection -- the destructor of an
/// ended client's object sends an event of an opcode its interface has
/// not. Oracle: specification -- the event is refused, nothing panics, and
/// the other client is served on.
#[test]
fn an_event_of_no_such_opcode_as_objects_are_destroyed_is_refused_and_the_rest_served_on() {
    let mut served = Served::new(Hostile {
        destroy: Failure::SendsNoSuchEvent,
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
    served
        .display
        .handle()
        .backend_handle()
        .kill_client(&id, DisconnectReason::ConnectionClosed);
    served.turn().expect("a turn");
    assert_eq!(served.state.destroyed, 1);
    // Its registry holds `NEXT`, and its output the id after.
    assert!(still_served(&mut served, &mut well, FIRST));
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

#[test]
fn a_client_whose_dispatches_a_thrashing_machine_took_is_served_on() {
    // A machine whose control group thrashes: each of the client's two
    // dispatches reads twice the budget on the thread's clock, every bit
    // of it the kernel's work for the machine -- the desktop's QEMU test
    // saw 286 ms for a dispatch of two small requests. Its window does
    // not end it.
    let directory = tempfile::tempdir().expect("a directory");
    let (machine, stalling) = Stalling::new(directory.path(), 100);
    let mut served = Served::on(
        Hostile {
            add: quota::DISPATCH_TIME * 2,
            stalling: Some(stalling),
            ..Hostile::default()
        },
        machine,
    );
    let mut innocent = served.connect();
    innocent
        .write_all(&bind(COMPOSITOR, "wl_compositor", 6))
        .expect("written");
    innocent
        .write_all(&wire::message(BOUND, CREATE_REGION, &[FIRST]))
        .expect("written");
    served.turn().expect("a turn");
    for callback in [FIRST + 1, FIRST + 2] {
        innocent
            .write_all(&additions(FIRST, 1).concat())
            .expect("written");
        let used = served.timed_turn();
        assert!(used >= quota::DISPATCH_TIME * 2, "{used:?}");
        assert_eq!(served.clients.take_dropped(), []);
        assert!(still_served(&mut served, &mut innocent, callback));
    }
}

#[test]
fn a_flood_on_a_loaded_machine_is_ended_once_its_own_time_used_the_budget() {
    // Half of each costly request's processor time the machine's, and a
    // socket full of them: the client is ended once the last quarter of
    // the budget was its own, the machine's half left out.
    let directory = tempfile::tempdir().expect("a directory");
    let (machine, stalling) = Stalling::new(directory.path(), 50);
    let mut served = Served::on(
        Hostile {
            add: COSTLY,
            stalling: Some(stalling),
            ..Hostile::default()
        },
        machine,
    );
    let mut well = served.connect();
    let mut hostile = served.connect();
    hostile
        .write_all(&bind(COMPOSITOR, "wl_compositor", 6))
        .expect("written");
    hostile
        .write_all(&wire::message(BOUND, CREATE_REGION, &[FIRST]))
        .expect("written");
    served.turn().expect("a turn");
    // A socket buffer of them: 7,500 requests, each of 100 us on the clock,
    // half of it the machine's.
    let queued = filled(&mut hostile, &additions(FIRST, 256).concat());
    let dropped = served.drained(turns_for(queued));
    let [
        Dropped::Hogged {
            pid: Some(_),
            judged,
            ..
        },
    ] = dropped.as_slice()
    else {
        panic!("{dropped:?}");
    };
    // Of the part measured, about half the machine's: the client's own
    // quarter was used before it was ended.
    assert!(judged.own >= quota::JUDGED_TIME, "{judged:?}");
    assert!(judged.measured >= judged.own + judged.own / 2, "{judged:?}");
    assert!(judged.used > quota::DISPATCH_TIME, "{judged:?}");
    assert_eq!(served.clients.len(), 1);
    assert!(still_served(&mut served, &mut well, NEXT));
}

#[test]
fn a_client_in_bursts_on_a_loaded_machine_is_ended_by_its_own_time_in_the_window() {
    // Bursts of 150 ms on the clock, half of it the machine's: the window
    // ends the client once what it used as its own within it reached the
    // last quarter of the budget.
    let directory = tempfile::tempdir().expect("a directory");
    let (machine, stalling) = Stalling::new(directory.path(), 50);
    let mut served = Served::on(
        Hostile {
            add: COSTLY,
            stalling: Some(stalling),
            ..Hostile::default()
        },
        machine,
    );
    let mut well = served.connect();
    let mut hostile = served.connect();
    hostile
        .write_all(&bind(COMPOSITOR, "wl_compositor", 6))
        .expect("written");
    hostile
        .write_all(&wire::message(BOUND, CREATE_REGION, &[FIRST]))
        .expect("written");
    served.turn().expect("a turn");
    let burst = additions(FIRST, 1500).concat();
    let mut ended = None;
    for _ in 0..3 {
        let dropped = served_whole(&mut served, &mut hostile, &burst, AFTER_ONE_REGION);
        if let [Dropped::Hogged { judged, .. }] = dropped.as_slice() {
            ended = Some(*judged);
            break;
        }
        assert_eq!(dropped, []);
        // A quarter of a second apart: the spacing the window is for.
        served.passes(Duration::from_millis(250));
    }
    let judged: Judged = ended.expect("ended by its window");
    assert!(judged.used > quota::DISPATCH_TIME, "{judged:?}");
    assert!(judged.own >= quota::JUDGED_TIME, "{judged:?}");
    assert!(judged.measured >= judged.own + judged.own / 2, "{judged:?}");
    assert_eq!(served.clients.len(), 1);
    assert!(still_served(&mut served, &mut well, NEXT));
}

#[test]
fn a_client_that_makes_objects_on_a_machine_that_takes_all_its_time_is_ended_by_their_bound() {
    // The threat a budget of the client's own time leaves open: a client
    // whose requests make the compositor allocate until the machine
    // reclaims, all of its time the machine's. Written without a pause, it
    // keeps the compositor far past the budget, and the budget never ends
    // it -- the objects' bound does.
    let directory = tempfile::tempdir().expect("a directory");
    let (machine, stalling) = Stalling::new(directory.path(), 100);
    let mut served = Served::on(
        Hostile {
            make: Duration::from_micros(10),
            stalling: Some(stalling),
            ..Hostile::default()
        },
        machine,
    );
    let mut well = served.connect();
    let mut hostile = served.connect();
    hostile
        .write_all(&bind(COMPOSITOR, "wl_compositor", 6))
        .expect("written");
    let regions = u32::try_from(quota::OBJECTS - 2).expect("ids");
    let made: Vec<u8> = (FIRST..FIRST + regions)
        .flat_map(|id| wire::message(BOUND, CREATE_REGION, &[id]))
        .chain(additions(FIRST, RECOUNT).concat())
        .collect();
    hostile.set_nonblocking(true).expect("non-blocking");
    let mut used = Duration::ZERO;
    let mut at = 0;
    let since = Instant::now();
    let dropped = loop {
        if let Some(rest) = made.get(at..).filter(|rest| !rest.is_empty()) {
            match hostile.write(rest) {
                Ok(wrote) => at += wrote,
                Err(error) => assert_eq!(error.kind(), ErrorKind::WouldBlock),
            }
        }
        used += served.timed_turn();
        let dropped = served.clients.take_dropped();
        if !dropped.is_empty() {
            break dropped;
        }
        assert!(
            since.elapsed() < Timeout::Answer.duration(),
            "no client was dropped"
        );
    };
    assert!(used > quota::DISPATCH_TIME * 2, "{used:?}");
    assert_eq!(
        dropped,
        [Dropped::Objects {
            pid: Some(i32::try_from(std::process::id()).expect("a pid")),
            objects: quota::OBJECTS + 1
        }]
    );
    assert_eq!(served.clients.len(), 1);
    assert!(still_served(&mut served, &mut well, NEXT));
}

#[test]
fn a_client_whose_window_fell_back_is_measured_anew_once_it_nears_the_budget_again() {
    // Bursts of 150 ms on a machine that takes nothing: the first makes the
    // client watched; a window later it fell back, and a dispatch ends its
    // watch; the next burst makes it watched again, and the one after is
    // ended by its window, measured from that burst's watch on alone. The window
    // is counted on the test's clock: the last two bursts share one however
    // long the machine kept either dispatch from its processor. The bursts'
    // processor time is counted by the test too, so that what the machine
    // holds the thread for inside one -- here a whole dispatch's budget,
    // halfway through the first of the two -- is no client's: on the
    // kernel's clock it ended the client by the deadline of one dispatch,
    // before block dispatchperholder.
    let directory = tempfile::tempdir().expect("a directory");
    let (machine, stalling) = Stalling::new(directory.path(), 0);
    let requests = 1500;
    let mut served = Served::charged(
        Hostile {
            add: COSTLY,
            stalling: Some(stalling),
            held: Some((requests + requests / 2, quota::DISPATCH_TIME)),
            ..Hostile::default()
        },
        machine,
    );
    let mut hostile = served.connect();
    hostile
        .write_all(&bind(COMPOSITOR, "wl_compositor", 6))
        .expect("written");
    hostile
        .write_all(&wire::message(BOUND, CREATE_REGION, &[FIRST]))
        .expect("written");
    served.turn().expect("a turn");
    let burst = additions(FIRST, requests).concat();
    assert_eq!(
        served_whole(&mut served, &mut hostile, &burst, AFTER_ONE_REGION),
        []
    );
    served.passes(quota::DISPATCH_WINDOW + quota::DISPATCH_WINDOW / 8);
    assert!(still_served(&mut served, &mut hostile, AFTER_ONE_REGION));
    // The two bursts after, until one ends it.
    let mut dropped = Vec::new();
    for _ in 0..2 {
        dropped.extend(served_whole(
            &mut served,
            &mut hostile,
            &burst,
            AFTER_ONE_REGION,
        ));
        if !dropped.is_empty() {
            break;
        }
    }
    let [Dropped::Hogged { judged, .. }] = dropped.as_slice() else {
        panic!("{dropped:?}");
    };
    // The two bursts' window, measured from where the second neared the
    // budget on: the first was watched, a window before, and is in it no
    // more.
    assert!(judged.used > quota::DISPATCH_TIME, "{judged:?}");
    assert!(
        judged.measured < quota::DISPATCH_TIME && judged.measured >= quota::JUDGED_TIME,
        "{judged:?}"
    );
    assert_eq!(judged.own, judged.measured);
}

#[test]
fn a_machine_that_takes_nothing_is_said_once_however_long_the_compositor_works() {
    // What the tests' machine says is written on the dispatching thread,
    // inside the dispatch of the client whose requests keep the compositor
    // busy, and is charged to that client: of a machine that takes
    // nothing, nothing but what it said at its start.
    let directory = tempfile::tempdir().expect("a directory");
    let (_machine, stalling) = Stalling::new(directory.path(), 0);
    let mut hostile = Hostile {
        stalling: Some(stalling),
        ..Hostile::default()
    };
    // Fifty requests' processor time, many milliseconds of the thread's
    // clock.
    hostile.busy(COSTLY * 50);
    let stalling = hostile.stalling.as_ref().expect("a machine that stalls");
    assert_eq!(stalling.times, 1);
}

/// Whether `descriptor` is readable now, asked without a wait.
#[expect(
    clippy::disallowed_methods,
    reason = "a test's own wait for its peer's descriptor, granted by its file (ci/owners.tsv, decision 0149)"
)]
fn readable(descriptor: std::os::fd::BorrowedFd<'_>) -> bool {
    let mut asked = [atomos_syscall::event::PollFd::new(
        &descriptor,
        atomos_syscall::event::PollFlags::IN,
    )];
    let look = time::Timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    atomos_syscall::event::poll(&mut asked, Some(&look)).expect("polled") == 1
}

#[test]
fn a_connection_awaited_wakes_the_loop_while_it_has_room_and_never_once_full_or_let_be() {
    // State transitions of one connection's room: awaited with room -- a
    // quarter of its socket's send buffer -- the waker readable; filled by
    // answers it does not read past that quarter (no room, the waker
    // quiet); read empty (room again); and no longer awaited (quiet though
    // it has room); a client not served has none. Oracle: Linux's
    // `unix_writable`, the socket's send buffer as the kernel keeps it, and
    // the backend's flush.
    let mut served = Served::new(Hostile::default());
    let (mut client, id) = served.connect_known();
    let (other_end, other) = served.connect_known();
    let handle = served.display.handle();
    // A socket pair's ends are made with the same send buffer.
    let quarter = socket_send_buffer_size(&client).expect("its send buffer") / 4;
    assert_eq!(served.clients.room(&handle, &id), quarter);
    assert!(!readable(served.clients.room_waker()));
    served.clients.await_room(std::slice::from_ref(&id));
    assert!(readable(served.clients.room_waker()));
    // Callbacks answered, 24 bytes each with their `delete_id`: half again
    // a quarter of the send buffer, unread.
    let count = u32::try_from(quarter * 3 / 2 / 24).expect("a count");
    let syncs: Vec<u8> = (0..count)
        .flat_map(|index| wire::sync(NEXT + index))
        .collect();
    client.write_all(&syncs).expect("written");
    assert_eq!(served.drained(turns_for(syncs.len())), []);
    assert_eq!(served.clients.room(&handle, &id), 0);
    assert!(!readable(served.clients.room_waker()));
    let events = wire::read_events(&mut client).expect("its events");
    assert_eq!(
        events.len(),
        2 * usize::try_from(count).expect("a count"),
        "every answer read, none lost"
    );
    assert_eq!(served.clients.room(&handle, &id), quarter);
    assert!(readable(served.clients.room_waker()));
    served.clients.await_room(&[]);
    assert!(!readable(served.clients.room_waker()));
    // A client not served has no room; one gone is not awaited.
    drop(other_end);
    let since = Instant::now();
    while served.clients.len() > 1 {
        assert!(
            since.elapsed() < Timeout::Answer.duration(),
            "the client gone was never forgotten"
        );
        served.turn().expect("a turn");
    }
    assert_eq!(served.clients.room(&handle, &other), 0);
    served.clients.await_room(&[other]);
    assert!(!readable(served.clients.room_waker()));
}

#[test]
fn a_connection_whose_peer_shut_its_reading_is_ended_at_the_flush_that_fails_and_wakes_the_loop_no_more()
 {
    // State transition of a connection that takes nothing any more: its
    // peer shut its reading, so that its socket still polls writable, and
    // the backend holds an answer it cannot write. Asked for room, the
    // client is ended -- it has none -- and the next dispatch forgets it,
    // after which the waker, which awaited it, is quiet. Oracle: Linux's
    // `shutdown(2)` (`EPIPE` to the writer, `EPOLLOUT` still), and the
    // backend's end of the client.
    let mut served = Served::new(Hostile::default());
    let (mut client, id) = served.connect_known();
    let handle = served.display.handle();
    served.clients.await_room(std::slice::from_ref(&id));
    client
        .shutdown(std::net::Shutdown::Read)
        .expect("its reading shut");
    client.write_all(&wire::sync(NEXT)).expect("written");
    served.turn().expect("a turn");
    // The answer waits in the backend: the turn's flush failed.
    assert!(readable(served.clients.room_waker()));
    assert_eq!(served.clients.room(&handle, &id), 0);
    let since = Instant::now();
    while !served.clients.is_empty() {
        assert!(
            since.elapsed() < Timeout::Answer.duration(),
            "the client ended was never forgotten"
        );
        served.turn().expect("a turn");
    }
    assert!(!readable(served.clients.room_waker()));
    assert_eq!(served.clients.room(&handle, &id), 0);
}

#[test]
fn a_connection_whose_socket_is_full_holds_the_rest_in_the_backend_and_has_no_room_until_read() {
    // Boundary of the backend's own buffer: a socket of the least send
    // buffer the kernel keeps (SOCK_MIN_SNDBUF, some 4.5 KB), sent some
    // 7 KB of answers -- more than the socket takes, less than it and the
    // backend's 4 KB together. The rest waits in the backend, which a
    // flush cannot write: no room, the client not ended; read empty, the
    // rest is written, and once that is read too, room. Oracle: the
    // backend's flush and Linux's `unix_writable`.
    let mut served = Served::new(Hostile::default());
    let (ours, mut client) = UnixStream::pair().expect("a socket pair");
    atomos_syscall::net::sockopt::set_socket_send_buffer_size(&ours, 1)
        .expect("the least send buffer");
    let id = served
        .clients
        .insert(
            &mut served.display.handle(),
            ours,
            Arc::new(ClientAccess::public()),
        )
        .expect("served")
        .id();
    let handle = served.display.handle();
    let syncs: Vec<u8> = (0..300)
        .flat_map(|index| wire::sync(NEXT + index))
        .collect();
    client.write_all(&syncs).expect("written");
    assert_eq!(served.drained(turns_for(syncs.len())), []);
    assert_eq!(served.clients.room(&handle, &id), 0);
    // Read as bytes, and parsed once: a read may end inside a message.
    let mut bytes = Vec::new();
    client.set_nonblocking(true).expect("non-blocking");
    let mut read = |bytes: &mut Vec<u8>| {
        let mut chunk = [0; 4096];
        while let Ok(count @ 1..) = client.read(&mut chunk) {
            bytes.extend_from_slice(&chunk[..count]);
        }
    };
    let since = Instant::now();
    loop {
        read(&mut bytes);
        if served.clients.room(&handle, &id) > 0 {
            break;
        }
        assert!(
            since.elapsed() < Timeout::Answer.duration(),
            "the connection never had room again"
        );
    }
    read(&mut bytes);
    let events = wire::events(&bytes);
    assert_eq!(events.len(), 600, "every answer read, none lost");
    assert!(wire::error(&events).is_none());
}

/// Verifies: M22.5 (archreview-r70: the order of two clients' requests
/// kept). Technique: scenario -- two clients ready on one wake, the one
/// that connected second written to first, each binding two outputs.
/// Oracle: specification -- on one wake the clients ready are dispatched
/// in the order they connected, as they were before the display's epoll
/// named them, each read whole before the next and its own requests in the
/// order it sent them. The protocol orders no two clients' requests, and
/// the kernel promises no order of its ready list: a dispatch in the order
/// the epoll names them reads the client written to first, here the second.
#[test]
fn two_clients_ready_on_one_wake_are_dispatched_in_the_order_they_connected() {
    let mut served = Served::new(Hostile::default());
    let (mut first, first_id) = served.connect_known();
    let (mut second, second_id) = served.connect_known();
    for client in [&mut second, &mut first] {
        let mut sent = bind(OUTPUT, "wl_output", 4);
        sent.extend(wire::bind(REGISTRY, OUTPUT, "wl_output", 4, FIRST));
        client.write_all(&sent).expect("written");
    }
    served.turn().expect("a turn");
    let bound: Vec<Option<ClientId>> = served
        .state
        .outputs
        .iter()
        .map(|(_, output)| output.client().map(|client| client.id()))
        .collect();
    assert_eq!(
        bound,
        [
            Some(first_id.clone()),
            Some(first_id),
            Some(second_id.clone()),
            Some(second_id)
        ]
    );
}
