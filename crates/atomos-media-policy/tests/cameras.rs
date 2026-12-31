// SPDX-License-Identifier: Apache-2.0

//! The policy's cameras against a recorded daemon (the coordinator's ruling
//! of 2026-12-29 on the review of the media policy, point 3): the daemon a
//! test scripts (`atomos_pipewire::scripted`), which answers the policy's
//! `CreateObject` of a camera's node as PipeWire's daemon answers it -- the
//! node's global by `Core::BoundProps`, or `Core::Error` where SPA's V4L2
//! plugin cannot open the device -- since a build machine has no camera
//! the real daemon's plugin would open. The kernel's announcements come on
//! a socket of the test's, sysfs's class of video devices, the devices'
//! files and udev's database are directories of its own, and logind is
//! played on a bus of its own.
//!
//! - A camera the person may not open is asked of nobody; once logind's
//!   access is given, its node is asked of `spa-node-factory` as SPA's V4L2
//!   source, named as WirePlumber names it.
//! - A metadata node and a device udev has not handled are no camera.
//! - The node is taken away as the access is withdrawn, the session leaves
//!   the screen or the camera is unplugged, and asked again as each comes
//!   back.
//! - A node the daemon refuses is said and passed over until the camera
//!   comes again; a refusal of the daemon's no call waits for is said and
//!   passed over, and the policy runs on.

use std::collections::BTreeMap;
use std::os::fd::OwnedFd;
use std::os::unix::net::{UnixDatagram, UnixListener};
use std::path::{Path, PathBuf};
use std::sync::mpsc;

use atomos_media_policy::service::{MANAGER_SOCKET, Places, Policy, Start};
use atomos_pipewire::message::Footer;
use atomos_pipewire::pod::Value;
use atomos_pipewire::scripted::{Peer, Served, bound, refusal_of, removed};
use atomos_syscall_process::replacement::{Attributes, Existing, replace};
use atomos_testkit::bus::{Bus, Configuration};
use atomos_testkit::logind::{Logind, Session, State};
use atomos_testkit::timeout::Timeout;

/// logind's name, which the test's bus lets its stand-in own.
const LOGIND: &str = "org.freedesktop.login1";

/// The camera's device below `/sys`, a platform's.
const DEVICE: &str = "/devices/platform/fake";

/// The global the scripted daemon gives each node made.
const GLOBAL: u32 = 70;

/// What a step of the daemon's script saw.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Seen {
    /// A node asked of the factory, with these properties, and made.
    Made(BTreeMap<String, String>),
    /// A node asked and refused.
    Refused,
    /// The proxy of a node let go of.
    Released,
    /// Nothing asked since the handshake.
    Quiet(bool),
}

/// The machine's places as the test lays them out: sysfs's class of video
/// devices and their devices, the devices' files and udev's database.
struct Machine {
    /// The directory of it all.
    root: atomos_testkit::shallow::Directory,
}

impl Machine {
    /// Three video devices of one camera, as a UVC camera's and udev's:
    /// `video0` captures, `video1` is its metadata node, `video2` one udev
    /// has not handled yet; the files of the last two there for the
    /// person, the camera's not yet.
    fn laid_out() -> Self {
        let root = atomos_testkit::shallow::directory("media-policy-cameras")
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        let machine = Self { root };
        for directory in ["class", "snd", "sound", "dev", "udev"] {
            made(&machine.place(directory));
        }
        for number in 0..3 {
            let device = machine.place(&format!("{DEVICE}/video4linux/video{number}"));
            made(&device);
            written(&device.join("dev"), &format!("81:{number}\n"));
            std::os::unix::fs::symlink(
                format!("..{DEVICE}/video4linux/video{number}"),
                machine.place(&format!("class/video{number}")),
            )
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        }
        written(
            &machine.place("udev/c81:0"),
            "I:4711\nE:ID_V4L_CAPABILITIES=:capture:\nE:ID_PATH=platform-fake\n\
             E:ID_V4L_PRODUCT=Fake Camera\nG:uaccess\n",
        );
        written(
            &machine.place("udev/c81:1"),
            "E:ID_V4L_CAPABILITIES=:\nE:ID_PATH=platform-fake\n",
        );
        written(&machine.file(1), "");
        written(&machine.file(2), "");
        machine
    }

    /// `relative` below the root.
    fn place(&self, relative: &str) -> PathBuf {
        self.root.path().join(relative.trim_start_matches('/'))
    }

    /// The file of the video device `number`.
    fn file(&self, number: u32) -> PathBuf {
        self.place(&format!("dev/video{number}"))
    }

    /// The places the policy is given.
    fn places(&self) -> Places {
        Places {
            socket: MANAGER_SOCKET.to_owned(),
            bus: String::new(),
            sound_class: self.place("sound"),
            sound_devices: self.place("snd"),
            video_class: self.place("class"),
            video_devices: self.place("dev"),
            udev_data: self.place("udev"),
        }
    }

    /// The camera's file given to the person, or withdrawn, as logind's
    /// access list does.
    fn granted(&self, granted: bool) {
        let mode = if granted { 0o600 } else { 0o000 };
        replace(
            &self.file(0),
            Attributes::mode(mode),
            Existing::Replaced,
            |_| Ok(()),
        )
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    }
}

/// The directory `path` made.
fn made(path: &Path) {
    std::fs::create_dir_all(path).unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
}

/// `text` written to `path`.
fn written(path: &Path, text: &str) {
    std::fs::write(path, text).unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
}

/// The announcement the kernel makes of `action` on the device
/// `node` of the subsystem `subsystem`.
fn announcement_of(action: &str, node: &str, subsystem: &str) -> Vec<u8> {
    let devpath = format!("{DEVICE}/{node}");
    format!(
        "{action}@{devpath}\0ACTION={action}\0DEVPATH={devpath}\0SUBSYSTEM={subsystem}\0SEQNUM=1\0"
    )
    .into_bytes()
}

/// The properties of a dictionary as the protocol lays one out.
fn dictionary(value: &Value) -> BTreeMap<String, String> {
    let Value::Struct(fields) = value else {
        panic!("a dictionary that is no struct: {value:?}");
    };
    fields[1..]
        .chunks(2)
        .map(|pair| {
            let text = |value: &Value| match value {
                Value::String(text) => text.to_str().unwrap_or_default().to_owned(),
                other => panic!("a key or value that is no string: {other:?}"),
            };
            (text(&pair[0]), text(&pair[1]))
        })
        .collect()
}

/// The client's `CreateObject` of a node of `spa-node-factory` read: its
/// properties, the proxy it is made for, and the message's sequence.
fn asked(peer: &mut Peer) -> (BTreeMap<String, String>, u32, u32) {
    let message = peer.message();
    assert_eq!((message.id, message.opcode), (0, 6), "{message:?}");
    let Value::Struct(fields) = &message.payload else {
        panic!("a payload that is no struct: {message:?}");
    };
    assert_eq!(
        fields[..3],
        [
            Value::String(atomos_pipewire::pod::Text::new("spa-node-factory").expect("no NUL")),
            Value::String(
                atomos_pipewire::pod::Text::new("PipeWire:Interface:Node").expect("no NUL")
            ),
            Value::Int(3),
        ]
    );
    let Value::Int(proxy) = &fields[4] else {
        panic!("a new id that is no integer: {message:?}");
    };
    (
        dictionary(&fields[3]),
        u32::try_from(*proxy).expect("a proxy's id"),
        message.sequence,
    )
}

/// The node the client asks made, as the daemon makes it: its global said
/// and the client's sync answered.
fn make(peer: &mut Peer, seen: &mpsc::Sender<Seen>) {
    let (properties, proxy, _) = asked(peer);
    peer.send(&bound(proxy, GLOBAL, &[]));
    peer.synchronise(Footer::default());
    seen.send(Seen::Made(properties)).expect("the test waits");
}

/// The proxy the client lets go of: its id given back, as the daemon gives
/// it back.
fn release(peer: &mut Peer, seen: &mpsc::Sender<Seen>) {
    let destroyed = peer.method(0, 7);
    let [Value::Int(proxy)] = &destroyed[..] else {
        panic!("a destroy of no proxy: {destroyed:?}");
    };
    peer.send(&removed(u32::try_from(*proxy).expect("a proxy's id")));
    seen.send(Seen::Released).expect("the test waits");
}

/// The daemon's script: the handshake, then what the test's steps make the
/// policy ask, in their order.
fn script(peer: &mut Peer, go: &mpsc::Receiver<()>, seen: &mpsc::Sender<Seen>) {
    peer.welcome(&[]);
    go.recv_timeout(Timeout::Answer.duration())
        .expect("the policy started");
    seen.send(Seen::Quiet(peer.quiet()))
        .expect("the test waits");
    make(peer, seen); // access given
    release(peer, seen); // access withdrawn
    // A refusal no call waits for, as PipeWire says one of a resource it
    // no longer has: said, and passed over.
    peer.send(&refusal_of(0, 4711, -2, "unknown resource 9 op:7"));
    make(peer, seen); // access given again
    release(peer, seen); // the session left the screen
    make(peer, seen); // the session back
    release(peer, seen); // unplugged
    // Plugged in again, and refused: SPA's V4L2 plugin's `ENODEV`.
    let (_, proxy, sequence) = asked(peer);
    peer.send(&refusal_of(
        proxy,
        sequence,
        -19,
        "/dev/video0 is no device",
    ));
    peer.synchronise(Footer::default());
    seen.send(Seen::Refused).expect("the test waits");
    make(peer, seen); // unplugged and plugged in again
}

/// Verifies: REQ-MEDIAPOLICY-16, REQ-MEDIAPOLICY-19. Technique: scenario,
/// a camera, its metadata node and a device udev has not handled, the
/// person's access given, withdrawn and given, the session away and back,
/// the camera unplugged, plugged in and refused. Oracle: observation, what
/// the policy asked of a daemon recorded as PipeWire's answers it.
#[test]
fn a_camera_s_node_is_asked_while_the_person_may_open_it_at_the_screen() {
    let machine = Machine::laid_out();
    let runtime = atomos_testkit::shallow::directory("media-policy-runtime")
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let listener = UnixListener::bind(runtime.path().join(MANAGER_SOCKET))
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let (go, going) = mpsc::channel();
    let (seeing, seen) = mpsc::channel();
    let served = Served::serve(listener, move |peer| script(peer, &going, &seeing));
    let uid = atomos_syscall::process::getuid().as_raw();
    let bus = Bus::configured("media-policy", Configuration::system().owning(LOGIND));
    let logind = Logind::start(&bus, State::of(Session::graphical("2", uid)));
    let (kernel, heard) =
        UnixDatagram::pair().unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let start = Start {
        uid,
        state: machine.place("."),
        runtime: OwnedFd::from(
            std::fs::File::open(runtime.path())
                .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error))),
        ),
        places: Places {
            bus: bus.address().to_owned(),
            ..machine.places()
        },
        announcements: Some(heard.into()),
    };
    let (ready, started) = mpsc::channel();
    std::thread::spawn(move || match Policy::start(start) {
        Ok(mut policy) => {
            let _ = ready.send(None);
            policy.run()
        }
        Err(error) => {
            let _ = ready.send(Some(atomos_error::said(&error)));
            error
        }
    });
    let outcome = started
        .recv_timeout(Timeout::Answer.duration())
        .expect("the policy started in time");
    assert_eq!(outcome, None, "the policy started");
    let next = || {
        seen.recv_timeout(Timeout::Answer.duration())
            .expect("the policy asked in time")
    };
    let send = |message: &[u8]| {
        kernel
            .send(message)
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    };

    // Control: ready, and nothing asked -- the camera's file not the
    // person's yet, the metadata node no camera, the third not handled.
    go.send(()).expect("the script waits");
    assert_eq!(next(), Seen::Quiet(true));
    // The camera's file made, the person's, as udev and logind make it.
    written(&machine.file(0), "");
    let Seen::Made(properties) = next() else {
        panic!("no node made");
    };
    let path = machine.file(0).display().to_string();
    for (key, value) in [
        ("factory.name", "api.v4l2.source"),
        ("media.class", "Video/Source"),
        ("media.role", "Camera"),
        ("api.v4l2.path", path.as_str()),
        ("node.name", "v4l2_input.platform-fake"),
        ("node.description", "Fake Camera (V4L2)"),
        ("node.nick", "Fake Camera"),
        ("priority.session", "1000"),
    ] {
        assert_eq!(
            properties.get(key).map(String::as_str),
            Some(value),
            "{key}"
        );
    }

    machine.granted(false);
    assert_eq!(next(), Seen::Released);
    machine.granted(true);
    assert!(matches!(next(), Seen::Made(_)));

    logind.set_active("2", false);
    assert_eq!(next(), Seen::Released);
    // Away from the screen, a camera announced is not taken.
    send(&announcement_of("add", "video4linux/video0", "video4linux"));
    logind.set_active("2", true);
    assert!(matches!(next(), Seen::Made(_)));

    // Another device's announcement says nothing of a camera.
    send(&announcement_of("add", "sound/card9/pcmC9D0p", "sound"));
    send(&announcement_of(
        "remove",
        "video4linux/video0",
        "video4linux",
    ));
    assert_eq!(next(), Seen::Released);
    send(&announcement_of("add", "video4linux/video0", "video4linux"));
    assert_eq!(next(), Seen::Refused);
    // Refused, it is not asked again until it comes again.
    send(&announcement_of(
        "remove",
        "video4linux/video0",
        "video4linux",
    ));
    send(&announcement_of("add", "video4linux/video0", "video4linux"));
    assert!(matches!(next(), Seen::Made(_)));
    served.ended(Timeout::Answer.duration());
}
