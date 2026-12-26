// SPDX-License-Identifier: Apache-2.0

//! Hostile clients against `atomos_wayland::clients`: a handler that
//! panics, a panic as a client's objects are destroyed, a client that never
//! stops writing, one that makes objects past the bound, and a panic inside
//! the backend itself. Each test has a well-behaved client beside the
//! hostile one and asks it, after, whether it is still served. Where a
//! test needs a machine that takes the compositor's processor time -- a
//! thrashing one -- the control group's stalls are a file of the test's,
//! which the handlers advance by what the machine took of their time.
//!
//! The clients speak the wire by hand: a hostile client is one no library
//! would let a program be, and what it sends is what the test says.

use std::io::{ErrorKind, Read as _, Write as _};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use atomos_syscall::net::sockopt::socket_send_buffer_size;
use atomos_syscall::thread;
use atomos_syscall::time::{self, ClockId};
use atomos_syscall_process::Errno;
use atomos_syscall_process::replacement::{Existing, Name, moved};
use atomos_testkit::timeout::Timeout;
use atomos_testkit::wire;
use atomos_wayland::clients::clock::Clock;
use atomos_wayland::clients::machine::Machine;
use atomos_wayland::clients::{
    Clients, Dropped, Error, Judged, ProcessorClock, RECOUNT, ThreadClocks,
};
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
    /// How long making a region keeps it busy: an allocation, which on a
    /// thrashing machine is the kernel's reclaim.
    make: Duration,
    /// Where the machine is one that stalls: its control group's
    /// `memory.pressure`, what of a request's time is the machine's, and
    /// the stalls so far.
    stalling: Option<Stalling>,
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

/// A machine that takes a part of the compositor's processor time, as a
/// thrashing one does: the kernel reclaiming memory on the compositor's
/// thread, its stall counted as it goes, and the thread's time in the
/// kernel with it.
struct Stalling {
    /// The control group's `memory.pressure`, the test's own.
    pressure: PathBuf,
    /// The dispatching thread's `stat`, the test's own.
    task: PathBuf,
    /// The part of the dispatching thread's processor time that is the
    /// machine's, in hundredths.
    percent: u32,
    /// The thread's clock when the machine began to take its part.
    since: Option<Duration>,
    /// The thread's clock when the stall was last said.
    said: Duration,
    /// The stall in all, as it was last said.
    total: Duration,
    /// How often it was said: the thread is said to be on processor 0 and
    /// 1 in turn, as the scheduler moves a thread.
    times: usize,
}

impl Stalling {
    /// A machine whose control group's stalls and dispatching thread --
    /// the calling one -- are in `directory`, taking `percent` of that
    /// thread's processor time from its first request on.
    fn new(directory: &Path, percent: u32) -> (Machine, Self) {
        let tasks = directory.join("task");
        let task = tasks.join(thread::gettid().expect("own").as_raw_nonzero().to_string());
        std::fs::create_dir_all(&task).expect("made");
        let mut stalling = Self {
            pressure: directory.join("memory.pressure"),
            task: task.join("stat"),
            percent,
            since: None,
            said: Duration::ZERO,
            total: Duration::ZERO,
            times: 0,
        };
        stalling.say(Duration::ZERO);
        let machine = Machine::at(
            directory.join("no-stat"),
            tasks,
            Some(stalling.pressure.clone()),
        );
        (machine, stalling)
    }

    /// Says the machine's part of the thread's clock, `now`, at most once
    /// a millisecond of it, and only where it grew: saying it writes two
    /// files on the dispatching thread, inside the client's dispatch, whose
    /// processor time is the client's, and a machine that takes nothing has
    /// nothing new to say. Said each millisecond, a write of 0.4 ms -- a
    /// file system a loaded machine slows -- took two fifths of every
    /// millisecond, and a burst of 150 ms of requests used the 250 ms of
    /// one dispatch and was ended by the deadline.
    fn took(&mut self, now: Duration) {
        let since = *self.since.get_or_insert(now);
        if now.saturating_sub(self.said) >= Duration::from_millis(1) {
            self.said = now;
            let total = now.saturating_sub(since) * self.percent / 100;
            if total != self.total {
                self.say(total);
            }
        }
    }

    /// Says the control group stalled `total` in all, and the thread spent
    /// as long in the kernel, as the kernel writes them: each file replaced
    /// whole, so that no reader sees half of it.
    fn say(&mut self, total: Duration) {
        self.total = total;
        self.times += 1;
        let fields = |count: usize| vec!["0"; count].join(" ");
        for (path, text) in [
            (
                &self.task,
                format!(
                    "1 (compositor) R {} {} {} {} 0 0\n",
                    fields(11),
                    total.as_millis() / 10,
                    fields(23),
                    self.times % 2
                ),
            ),
            (
                &self.pressure,
                format!(
                    "some avg10=0.00 avg60=0.00 avg300=0.00 total={}\n\
                     full avg10=0.00 avg60=0.00 avg300=0.00 total=0\n",
                    total.as_micros()
                ),
            ),
        ] {
            let written = path.with_extension("new");
            std::fs::write(&written, text).expect("written");
            // Over what was said before.
            moved(Name::path(&written), Name::path(&path), Existing::Replaced).expect("replaced");
        }
    }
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

impl Hostile {
    /// Keeps the compositor busy for `cost` of the processor's time, which
    /// is what the deadline counts, however loaded the machine; on a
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
        state: &mut Self,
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
                state.busy(state.make);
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
            state.added += 1;
            if let Some((_, held)) = state.held.filter(|(at, _)| *at == state.added) {
                held_by_the_machine(held);
            }
            state.busy(state.add);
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

/// The clock the tests' clients' windows are counted on: it stands still
/// until the test moves it, so that which dispatches share a window is
/// what the test says, however long the machine keeps a dispatch from its
/// processor.
#[derive(Debug, Clone)]
struct Stepped(Arc<Mutex<Instant>>);

impl Clock for Stepped {
    fn now(&self) -> Instant {
        *self.0.lock().expect("the clock")
    }
}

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
    /// The clock the clients' windows are counted on.
    clock: Stepped,
    /// The processor time of the paced turns since a window last passed.
    busy: Duration,
}

impl Served {
    fn new(state: Hostile) -> Self {
        // A machine that takes nothing, none of its sources there: what a
        // loaded machine takes is the subject of the tests that say one.
        let none = Path::new("/nonexistent/atomos-wayland-test");
        Self::on(
            state,
            Machine::at(none.join("stat"), none.join("task"), None),
        )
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
        let display = Display::<Hostile>::new().expect("a display");
        let handle = display.handle();
        let _compositor = handle.create_global::<Hostile, WlCompositor, ()>(6, ());
        let _output = handle.create_global::<Hostile, WlOutput, ()>(4, ());
        let _data = handle.create_global::<Hostile, WlDataDeviceManager, ()>(3, ());
        let clock = Stepped(Arc::new(Mutex::new(Instant::now())));
        Self {
            display,
            state,
            clients: Clients::on(machine, clock.clone(), processor).expect("the deadline's thread"),
            clock,
            busy: Duration::ZERO,
        }
    }

    /// `duration` passed on the clock the clients' windows are counted on.
    fn passes(&self, duration: Duration) {
        *self.clock.0.lock().expect("the clock") += duration;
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
            self.passes(quota::DISPATCH_WINDOW);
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

/// The bytes `wayland-backend` 0.3.17 reads of one client before it
/// parses them: a buffer of this fixed size (`rs/mod.rs:11`,
/// `DEFAULT_MAX_BUFFER_SIZE`, made in `rs/socket.rs:146` and never grown
/// for what comes in), which a message that has not been read whole stays
/// at the front of.
const BACKEND_READ_BUFFER: usize = 4096;

#[test]
fn a_message_whose_argument_runs_past_its_frame_reaches_no_other_client_and_no_further_than_its_buffer()
 {
    // Boundary of the wire's framing: a message's size word bounds its
    // arguments, so a string whose length is past what is left of its
    // frame is no message a decoder can read -- libwayland refuses it as
    // "message too short" and ends the client with `wl_display.error`
    // `invalid_method`. `wayland-backend` 0.3.17 reads such a length as
    // data still to come (`rs/wire.rs`, `read_array_from_payload`) and
    // waits at the message (the porting record's D-1, found by
    // `drive_compositor`, 2026-12-23). Oracle: R22.32 -- a client's fault
    // reaches that client alone -- and the backend's own bound. What holds
    // now and once the backend is atomos's (roadmap M22.5): nothing the
    // client sends behind the message is read, another client is served
    // meanwhile, and the client is ended no later than its read buffer is
    // full. M22.5 makes the bound the message itself: the client ended at
    // its first turn, told `invalid_method`, which this test then asserts.
    let mut served = Served::new(Hostile::default());
    let mut well = served.connect();
    let mut held = served.connect();
    let mut sent = bind(DATA, "wl_data_device_manager", 3);
    sent.extend(wire::message(BOUND, 0, &[FIRST]));
    let past = sent.len();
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
    assert!(still_served(&mut served, &mut well, NEXT));
    // As many `wl_display.sync`s behind it as fill the read buffer, and
    // one more: none of them is answered, and the client ends there.
    let sync = wire::sync(FIRST + 1);
    let behind = sent.len() - past;
    let more = (BACKEND_READ_BUFFER - behind) / sync.len() + 1;
    // Written whole, or refused by a connection already ended.
    if let Err(error) = held.write_all(&sync.repeat(more)) {
        assert!(
            matches!(
                error.kind(),
                ErrorKind::BrokenPipe | ErrorKind::ConnectionReset
            ),
            "{}",
            atomos_error::said(&error)
        );
    }
    served.turn().expect("a turn");
    assert!(closed(&mut held), "the client ended at its full buffer");
    assert_eq!(served.state.offered, 0);
    assert_eq!(served.clients.len(), 1);
    assert!(still_served(&mut served, &mut well, NEXT));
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
    let adds = additions(FIRST, 256).concat();
    let queued = filled(&mut hostile, &adds);
    let backlog = COSTLY * u32::try_from(queued / 24).expect("few");
    assert!(backlog > quota::DISPATCH_TIME * 2, "{backlog:?} queued");
    // One turn: the deadline ends the dispatch at its budget and discards
    // the rest, of which the compositor handles no more than its own
    // buffer, 4 KiB, held -- 170 requests here.
    let used = served.timed_turn();
    let dropped = served.clients.take_dropped();
    assert!(
        matches!(dropped.as_slice(), [Dropped::Overran { pid: Some(_), judged }]
            if judged.used >= quota::DISPATCH_TIME && judged.own >= quota::JUDGED_TIME),
        "{dropped:?}"
    );
    let bound = quota::DISPATCH_TIME + quota::DISPATCH_TIME / 8 + COSTLY * 4096 / 24;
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
    served.passes(Duration::from_millis(250));
    served.turn().expect("a turn");
    hostile.write_all(&burst).expect("written");
    served.turn().expect("a turn");
    let dropped = served.clients.take_dropped();
    assert!(
        matches!(dropped.as_slice(), [Dropped::Hogged { pid: Some(_), judged }]
            if judged.used > quota::DISPATCH_TIME && judged.used < quota::DISPATCH_TIME * 2
                && judged.own >= quota::JUDGED_TIME),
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
/// used a quarter of [`quota::DISPATCH_TIME`] of the processor, a
/// [`quota::DISPATCH_WINDOW`] passes on the clients' clock, so that a
/// client the test only means to have make many objects is not taken for
/// one that hogs the compositor.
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

#[test]
fn a_client_whose_dispatches_a_thrashing_machine_took_is_served_on() {
    // A machine whose control group thrashes: each of the client's two
    // dispatches reads twice the budget on the thread's clock, every bit
    // of it the kernel's work for the machine -- the desktop's QEMU test
    // saw 286 ms for a dispatch of two small requests. Neither the
    // deadline nor the window ends it.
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
    // socket full of them: the dispatch is cut once the last quarter of the
    // budget was the client's own, the machine's half left out.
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
    let _queued = filled(&mut hostile, &additions(FIRST, 256).concat());
    let used = served.timed_turn();
    let dropped = served.clients.take_dropped();
    let [
        Dropped::Overran {
            pid: Some(_),
            judged,
        },
    ] = dropped.as_slice()
    else {
        panic!("{dropped:?}");
    };
    // Of the part measured, about half the machine's: the clock ran on past
    // the budget for the client's own quarter.
    assert!(judged.own >= quota::JUDGED_TIME, "{judged:?}");
    assert!(judged.measured >= judged.own + judged.own / 2, "{judged:?}");
    assert!(
        judged.used >= quota::DISPATCH_TIME + quota::JUDGED_TIME / 2 && used >= judged.used,
        "{judged:?}, {used:?}"
    );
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
        hostile.write_all(&burst).expect("written");
        let used = served.timed_turn();
        assert!(used < quota::DISPATCH_TIME, "{used:?}");
        let dropped = served.clients.take_dropped();
        if let [Dropped::Hogged { judged, .. }] = dropped.as_slice() {
            ended = Some(*judged);
            break;
        }
        assert_eq!(dropped, []);
        // A quarter of a second apart: the spacing the window is for.
        served.passes(Duration::from_millis(250));
        served.turn().expect("a turn");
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
    // ended by its window, measured from that burst on alone. The window
    // is counted on the test's clock: the last two bursts share one however
    // long the machine kept either dispatch from its processor. The bursts'
    // processor time is counted by the test too, so that what the machine
    // holds the thread for inside one -- here a whole dispatch's budget,
    // halfway through the first of the two -- is no client's: on the
    // kernel's clock it ended the client by the deadline of one dispatch.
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
    hostile.write_all(&burst).expect("written");
    served.turn().expect("a turn");
    served.passes(quota::DISPATCH_WINDOW + quota::DISPATCH_WINDOW / 8);
    assert!(still_served(&mut served, &mut hostile, FIRST + 1));
    // Each of the two bursts' turns: the processor time it used, and the
    // clients it ended.
    let mut turns = Vec::new();
    for _ in 0..2 {
        hostile.write_all(&burst).expect("written");
        let used = served.timed_turn();
        turns.push((used, served.clients.take_dropped()));
    }
    let dropped: Vec<Dropped> = turns
        .iter()
        .flat_map(|(_, dropped)| dropped.iter().cloned())
        .collect();
    let [Dropped::Hogged { judged, .. }] = dropped.as_slice() else {
        panic!("{turns:?}");
    };
    // The two bursts' window, of which the last alone was measured: the
    // first was watched, a window before, and is in it no more.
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
    served.turn().expect("a turn");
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
        .insert(&mut served.display.handle(), ours, Arc::new(Plain))
        .expect("served")
        .id();
    let handle = served.display.handle();
    let syncs: Vec<u8> = (0..300)
        .flat_map(|index| wire::sync(NEXT + index))
        .collect();
    client.write_all(&syncs).expect("written");
    served.turn().expect("a turn");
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
