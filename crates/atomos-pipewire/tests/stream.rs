// SPDX-License-Identifier: Apache-2.0

//! A video stream produced against PipeWire's own daemon (1.4, Debian's,
//! which `ci/host-setup.sh` installs): a producer and a viewer of the
//! test's own, each a client node, linked as a session manager links them
//! (`pw-link`), and driven by the daemon's driver -- the format negotiated,
//! the buffers made and the cycle run by the daemon, as for any stream.

use std::os::fd::BorrowedFd;
use std::time::{Duration, Instant};

use atomos_pipewire::connection::Connection;
use atomos_pipewire::param::{PixelFormat, VideoOffer};
use atomos_pipewire::pod::Fraction;
use atomos_pipewire::properties::Properties;
use atomos_pipewire::protocol::{Event, Interface};
use atomos_pipewire::stream::{Cycle, Producer};
use atomos_syscall::event::{PollFd, PollFlags, poll};
use atomos_syscall::time::Timespec;
use atomos_testkit::timeout::Timeout;
use atomos_testkit_oracles::pipewire::Viewer;
use atomos_testkit_oracles::pipewire::daemon::{Clients, Daemon, LOG, MANAGER, text};

/// The frame's width and height: small, so that a frame is a few pages.
const WIDTH: u32 = 64;
const HEIGHT: u32 = 48;

/// The producer, its connection, and what its cycles did.
struct Source {
    /// Its connection.
    connection: Connection,
    /// The stream.
    producer: Producer,
    /// Each cycle that ran.
    cycles: Vec<Cycle>,
    /// How often its eventfd woke it.
    woken: usize,
    /// The daemon's log.
    log: std::path::PathBuf,
}

impl Source {
    /// A producer of `WIDTH` by `HEIGHT` on `daemon`'s manager socket.
    fn new(daemon: &Daemon) -> Self {
        let mut connection = daemon.client(MANAGER, "atomos-test-producer");
        let properties = Properties::new()
            .with(text("node.name"), text("atomos-test-stream"))
            .with(text("media.class"), text("Video/Source"))
            .with(text("node.want-driver"), text("true"));
        let producer = Producer::create(
            &mut connection,
            &properties,
            VideoOffer {
                width: WIDTH,
                height: HEIGHT,
                most_rate: Some(Fraction {
                    numerator: 60,
                    denominator: 1,
                }),
            },
            Timeout::Answer.duration(),
        )
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        Self {
            connection,
            producer,
            cycles: Vec::new(),
            woken: 0,
            log: daemon.runtime().join(LOG),
        }
    }

    /// Every event that came taken in.
    fn receive(&mut self) {
        while let Some(event) = self
            .connection
            .receive(Duration::ZERO)
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
        {
            match event {
                Event::ClientNode(event) => self
                    .producer
                    .handle(&mut self.connection, event, Timeout::Answer.duration())
                    .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error))),
                Event::Error(refusal) => panic!("the daemon refused the producer: {refusal}"),
                _ => {}
            }
        }
    }

    /// A frame of `WIDTH` by `HEIGHT`, every byte `value`, written:
    /// whether a buffer was free for it.
    fn write(&mut self, value: u8) -> bool {
        let frame = frame(value);
        self.producer
            .write_frame(|memory, at, stride| {
                assert_eq!(stride, WIDTH * 4);
                memory.write(at, &frame)
            })
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
    }
}

/// A frame every byte of which is `value`.
fn frame(value: u8) -> Vec<u8> {
    vec![value; usize::try_from(WIDTH * HEIGHT * 4).expect("small")]
}

/// Each descriptor of `descriptors` readable within `within`.
fn readable(descriptors: &[BorrowedFd<'_>], within: Duration) -> Vec<bool> {
    let mut polled: Vec<PollFd<'_>> = descriptors
        .iter()
        .map(|descriptor| PollFd::new(descriptor, PollFlags::IN))
        .collect();
    poll(&mut polled, Some(&Timespec::from(within)))
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    polled
        .iter()
        .map(|descriptor| descriptor.revents().contains(PollFlags::IN))
        .collect()
}

/// One turn of both: what came read, and each cycle the graph woke them
/// for run, a tenth of an answer's timeout at most.
fn turn(source: &mut Source, viewer: &mut Viewer) {
    let wakes = (source.producer.wake(), viewer.wake());
    let mut descriptors = vec![source.connection_fd(), viewer.socket()];
    descriptors.extend(wakes.0);
    descriptors.extend(wakes.1);
    let ready = readable(&descriptors, Timeout::Answer.duration() / 10);
    let producer_woken = wakes.0.is_some() && ready[2];
    let viewer_woken = wakes.1.is_some() && ready[2 + usize::from(wakes.0.is_some())];
    source.receive();
    viewer
        .receive()
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    if producer_woken {
        source.woken += 1;
        let cycle = source
            .producer
            .process()
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        if cycle.ran {
            source.cycles.push(cycle);
        }
    }
    if viewer_woken {
        viewer
            .process()
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    }
}

impl Source {
    /// Its connection's descriptor.
    fn connection_fd(&self) -> BorrowedFd<'_> {
        use std::os::fd::AsFd as _;
        self.connection.as_fd()
    }
}

/// Turns of both until `done`, an answer's timeout at most.
fn driven_until(
    source: &mut Source,
    viewer: &mut Viewer,
    what: &str,
    mut done: impl FnMut(&Source, &Viewer) -> bool,
) {
    let deadline = Instant::now() + Timeout::Answer.duration();
    while !done(source, viewer) {
        assert!(
            Instant::now() < deadline,
            "{what} did not come in time: the producer was woken {} times and ran {} cycles ({:?}), streaming {}, waking {} nodes, waited on {:?}, its status {:?}; the viewer was handed {} frames; the daemon said: {}",
            source.woken,
            source.cycles.len(),
            source.cycles.last(),
            source.producer.is_streaming(),
            source.producer.activation().peers(),
            source.producer.wake(),
            source.producer.activation().status(),
            viewer.received().len(),
            std::fs::read_to_string(&source.log).unwrap_or_default()
        );
        turn(source, viewer);
    }
}

/// The global of the port of the node named `node`, as `connection` sees
/// it, waited for.
fn port_of(source: &mut Source, viewer: &mut Viewer, node: &str) -> u32 {
    let mut found = None;
    driven_until(source, viewer, "the node's port", |source, _| {
        let registry = source.connection.registry();
        let Some(node) = registry
            .of(Interface::Node)
            .find(|global| global.properties.get("node.name") == Some(&text(node)))
        else {
            return false;
        };
        let id = text(&node.id.to_string());
        found = registry
            .of(Interface::Port)
            .find(|port| port.properties.get("node.id") == Some(&id))
            .map(|port| port.id);
        found.is_some()
    });
    found.unwrap_or_default()
}

/// The producer and the viewer, linked and streaming.
fn linked_to_a_viewer(daemon: &Daemon) -> (Source, Viewer) {
    let mut source = Source::new(daemon);
    let mut viewer = Viewer::new(
        daemon.client(MANAGER, "atomos-test-viewer"),
        "atomos-test-viewer",
        WIDTH,
        HEIGHT,
    )
    .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let output = port_of(&mut source, &mut viewer, "atomos-test-stream");
    let input = port_of(&mut source, &mut viewer, "atomos-test-viewer");
    // pw-link waits for the link to be made, which needs both nodes to
    // answer the daemon: they are driven while it runs.
    let mut linking = atomos_testkit::run::orphanless("pw-link")
        .env("PIPEWIRE_RUNTIME_DIR", daemon.runtime())
        .env("PIPEWIRE_REMOTE", MANAGER)
        .arg(output.to_string())
        .arg(input.to_string())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .unwrap_or_else(|error| panic!("pw-link: {}", atomos_error::said(&error)));
    driven_until(&mut source, &mut viewer, "pw-link's end", |_, _| {
        linking
            .try_wait()
            .unwrap_or_else(|error| panic!("pw-link: {}", atomos_error::said(&error)))
            .is_some()
    });
    let linked = linking
        .wait_with_output()
        .unwrap_or_else(|error| panic!("pw-link: {}", atomos_error::said(&error)));
    assert!(
        linked.status.success(),
        "pw-link: {}; the daemon said: {}",
        String::from_utf8_lossy(&linked.stderr),
        daemon.log()
    );
    driven_until(&mut source, &mut viewer, "the stream", |source, viewer| {
        source.producer.is_streaming() && viewer.ready()
    });
    (source, viewer)
}

/// Verifies: REQ-PIPEWIRE-15. Technique: scenario. Oracle: differential.
#[test]
fn a_linked_viewer_is_handed_each_frame_written_and_nothing_between() {
    let daemon = Daemon::started(Clients::Granted);
    let (mut source, mut viewer) = linked_to_a_viewer(&daemon);
    let format = source.producer.format().expect("a format, streaming");
    assert_eq!(format.pixel, PixelFormat::Rgbx);
    assert_eq!((format.width, format.height), (WIDTH, HEIGHT));
    // The graph wakes the producer, and it wakes the next node.
    assert!(source.producer.activation().peers() > 0);
    // Its place in the cycle is read from its activation: one of
    // PipeWire's five statuses.
    let (status, _, _) = source
        .producer
        .activation()
        .status()
        .expect("an activation, streaming");
    assert!(status <= 4, "{status}");
    for value in 1..=5 {
        assert!(source.write(value), "a buffer free");
        driven_until(&mut source, &mut viewer, "the frame", |_, viewer| {
            viewer.received().len() == usize::from(value)
        });
        assert_eq!(viewer.received().last(), Some(&frame(value)));
    }
    // Twenty cycles of the driver with no frame written hand on none.
    let ran = source.cycles.len();
    driven_until(&mut source, &mut viewer, "twenty cycles", |source, _| {
        source.cycles.len() >= ran + 20
    });
    assert_eq!(viewer.received().len(), 5, "no frame without a new one");
    assert!(source.cycles[ran..].iter().all(|cycle| cycle.handed == 0));
    // Each frame's buffer came back.
    assert!(
        source
            .cycles
            .iter()
            .map(|cycle| cycle.returned)
            .sum::<usize>()
            >= 4
    );
}

/// Verifies: REQ-PIPEWIRE-15. Technique: scenario. Oracle: reference --
/// PipeWire's own producer (`stream.c`), which hands out the buffers given
/// back in the order they were: a link's area names a buffer once its
/// consumer took it, which `pipewiresrc` may still hold, so each frame is
/// written into the next buffer, never the one just taken back.
#[test]
fn each_frame_is_written_into_the_next_buffer_never_the_one_just_taken_back() {
    let daemon = Daemon::started(Clients::Granted);
    let (mut source, mut viewer) = linked_to_a_viewer(&daemon);
    let returned = |source: &Source| {
        source
            .cycles
            .iter()
            .map(|cycle| cycle.returned)
            .sum::<usize>()
    };
    for value in 1..=5 {
        let before = returned(&source);
        assert!(source.write(value), "a buffer free");
        driven_until(
            &mut source,
            &mut viewer,
            "the frame taken back",
            |source, viewer| {
                viewer.received().len() == usize::from(value) && returned(source) > before
            },
        );
    }
    let taken = viewer.taken();
    assert_eq!(taken.len(), 5);
    assert!(taken.windows(2).all(|pair| pair[0] != pair[1]), "{taken:?}");
    assert_eq!(taken.first(), Some(&0), "{taken:?}");
}

/// Verifies: REQ-PIPEWIRE-15. Technique: scenario. Oracle: specification.
#[test]
fn a_viewer_that_keeps_every_buffer_drops_frames_and_never_holds_the_producer() {
    let daemon = Daemon::started(Clients::Granted);
    let (mut source, mut viewer) = linked_to_a_viewer(&daemon);
    viewer.hold();
    // Frames, each waited for, until every buffer is held: a frame is
    // then written into none -- dropped for the viewer -- and the write
    // returns, as every write does, without waiting for it.
    let mut value = 0_u8;
    loop {
        value = value.wrapping_add(1);
        if !source.write(value) {
            break;
        }
        let seen = viewer.received().len();
        driven_until(&mut source, &mut viewer, "the frame", |_, viewer| {
            viewer.received().len() > seen
        });
    }
    let kept = viewer.received().len();
    assert!(
        (2..=16).contains(&kept),
        "{kept} buffers, of the 2 to 16 asked"
    );
    // The driver's cycles go on, the producer's with them, and hand on
    // nothing more to a viewer that holds every buffer.
    let ran = source.cycles.len();
    driven_until(&mut source, &mut viewer, "twenty cycles", |source, _| {
        source.cycles.len() >= ran + 20
    });
    assert_eq!(viewer.received().len(), kept);
    assert!(!source.write(0), "still no buffer free");
}

/// Verifies: REQ-PIPEWIRE-15. Technique: boundary -- no pixels, and one
/// past the most a side, either way. Oracle: specification
/// ([`atomos_pipewire::stream::MOST_SIDE`]: a frame's bytes counted in 32
/// bits): refused before a node is made.
#[test]
fn a_frame_of_no_pixels_or_past_the_most_a_side_is_refused_before_a_node_is_made() {
    use atomos_pipewire::stream::{Error, MOST_SIDE};
    let daemon = Daemon::started(Clients::Granted);
    let mut connection = daemon.client(MANAGER, "atomos-test-producer");
    for (width, height) in [
        (0, HEIGHT),
        (WIDTH, 0),
        (MOST_SIDE + 1, HEIGHT),
        (WIDTH, MOST_SIDE + 1),
    ] {
        let refused = Producer::create(
            &mut connection,
            &Properties::new(),
            VideoOffer {
                width,
                height,
                most_rate: Some(Fraction {
                    numerator: 60,
                    denominator: 1,
                }),
            },
            Timeout::Answer.duration(),
        );
        assert!(
            matches!(refused, Err(Error::Size { width: w, height: h }) if (w, h) == (width, height)),
            "{width}x{height}: {refused:?}"
        );
    }
    // Nothing sent: the connection goes on as it was.
    connection
        .roundtrip(Timeout::Answer.duration())
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
}
