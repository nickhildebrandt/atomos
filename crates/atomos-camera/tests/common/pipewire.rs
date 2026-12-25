// SPDX-License-Identifier: GPL-3.0-or-later

//! A `PipeWire` daemon of the test's own, on a runtime directory of its own,
//! with a camera on it: the path the Camera takes in a session -- the
//! portal's remote, `pipewiredeviceprovider`, its `pipewiresrc` -- run
//! whole, with no session daemon behind it (the gate machines mask the
//! user's `pipewire.socket`, and a test never leans on one).
//!
//! The daemon loads what a client and a provided node need and nothing of a
//! session: no real-time module, no D-Bus, no devices. The camera is a
//! `pipewiresink` in `provide` mode, a `Video/Source` node of the role
//! `Camera`, as libcamera's and V4L2's nodes are. No session manager runs:
//! the test links the Camera's stream to the camera itself
//! ([`Daemon::linking`]), as `WirePlumber` does for `target.object`.
//!
//! The camera is paced as a camera of a session is, by a clock of its own
//! and never by its consumer: the daemon's driver drives it, the two in
//! one node group ([`GROUP`]). In `provide` mode `pipewiresink` drives the
//! graph itself, a cycle for each frame it sends, and between two frames
//! it waits for a free buffer of the 16 the link negotiated until a cycle
//! signals one (1.4.2's `acquire_buffer`). A buffer the Camera still
//! holds is refused it as busy (`SPA_META_Busy`): the Camera held its
//! first frame across the ring's first turn, as the viewfinder started,
//! and the sink, refused, waited for a cycle only its own next frame would
//! start -- the stream stopped for good (measurement 0246). Driven, the
//! sink is signalled each cycle and takes the next free buffer.
//! libcamera's and V4L2's nodes are driven by their device and take no
//! busy mark into account.
//!
//! The runtime directory -- the daemon's socket, its configuration, its
//! log -- is a shallow one ([`atomos_testkit::shallow`]), never under
//! `CARGO_TARGET_TMPDIR`: at the coverage stage's depth the socket's path
//! is longer than an address holds, and the daemon cannot bind it.

use std::os::fd::AsRawFd;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::Stdio;

use atomos_testkit::run::Run;
use gstreamer::prelude::*;

use super::followed::{Followed, Stream};

/// The camera's node name.
pub(crate) const CAMERA: &str = "atomos_test_camera";

/// The daemon's socket's name in its runtime directory.
const SOCKET: &str = "pipewire-0";

/// The camera's description, its name in the Camera.
pub(crate) const DESCRIPTION: &str = "PipeWire Test Camera";

/// The node group of the camera and the daemon's driver, which so drives
/// the camera by its own clock ([`daemon_configuration`]).
const GROUP: &str = "atomos-test-camera";

/// The daemon's configuration but its objects: the native protocol, client
/// nodes and the adapter around them, links made on request.
const CONFIGURATION: &str = r"context.properties = { core.daemon = true core.name = pipewire-0 }
context.spa-libs = {
    support.* = support/libspa-support
    video.convert.* = videoconvert/libspa-videoconvert
}
context.modules = [
    { name = libpipewire-module-protocol-native }
    { name = libpipewire-module-metadata }
    { name = libpipewire-module-spa-node-factory }
    { name = libpipewire-module-client-node }
    { name = libpipewire-module-access }
    { name = libpipewire-module-adapter }
    { name = libpipewire-module-link-factory }
]
";

/// The daemon's configuration: [`CONFIGURATION`], and a driver that clocks
/// the graph, of the camera's node group ([`GROUP`]).
fn daemon_configuration() -> String {
    format!(
        "{CONFIGURATION}context.objects = [
    {{ factory = spa-node-factory
        args = {{ factory.name = support.node.driver node.name = Dummy-Driver
            priority.driver = 200000 node.group = {GROUP} }} }}
]
"
    )
}

/// The daemon, and the camera it carries once [`Daemon::with_camera`] made
/// it; both end with it.
pub(crate) struct Daemon {
    /// The daemon's process, its log followed: ended before its directory
    /// goes, as fields are dropped in their order.
    process: Followed,
    /// Its runtime directory: its socket, its configuration, its log.
    directory: tempfile::TempDir,
    /// The camera's pipeline, and its connection to the daemon.
    camera: Option<(gstreamer::Pipeline, UnixStream)>,
}

impl Daemon {
    /// A daemon started on a runtime directory of its own, its socket
    /// accepting.
    pub(crate) fn started() -> Self {
        // A shallow directory (CONTRIBUTING.md §5d rules 31 and 40): the
        // daemon binds its socket by its path, which deep in a checkout's
        // build directory is longer than a socket's address holds.
        let directory = atomos_testkit::shallow::directory("camera-pipewire")
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        let configuration = directory.path().join("pipewire.conf");
        std::fs::write(&configuration, daemon_configuration())
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        let log = std::fs::File::create(directory.path().join("daemon.log"))
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        let kept = log
            .try_clone()
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        let mut command = atomos_testkit::run::orphanless("pipewire");
        command
            .arg("-c")
            .arg(&configuration)
            .env("XDG_RUNTIME_DIR", directory.path())
            .env("PIPEWIRE_RUNTIME_DIR", directory.path())
            .env_remove("PIPEWIRE_REMOTE")
            // Its informational messages, the word that it listens among
            // them.
            .env("PIPEWIRE_DEBUG", "3")
            .stdin(Stdio::null())
            .stdout(log);
        let mut daemon = Self {
            process: Followed::started(command, "pipewire", Stream::Error, Some(kept)),
            directory,
            camera: None,
        };
        // The native protocol's module says it listens on its socket once
        // `listen(2)` returned (PipeWire 1.4.2, module-protocol-native's
        // `add_server`: bind, listen, then "Listening on '<name>'", an
        // informational message): the daemon's word, after which a client
        // is never refused.
        let listening = format!("Listening on '{SOCKET}'");
        if let Err(said) = daemon.process.line(|line| line.ends_with(&listening)) {
            panic!(
                "the daemon did not say it listens on {SOCKET}; it said: {}",
                said.join("\n")
            );
        }
        // Its later messages go to its log alone.
        daemon.process.unheeded();
        daemon
    }

    /// The daemon's socket, which the portal hands the Camera a connection
    /// to.
    pub(crate) fn socket(&self) -> PathBuf {
        self.directory.path().join(SOCKET)
    }

    /// The daemon with a camera on it, its port listed: a live test
    /// pattern in I420, 640 by 480 at 30 frames a second.
    pub(crate) fn with_camera(mut self) -> Self {
        super::provider::registered();
        let connection = UnixStream::connect(self.socket())
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        // The registry's announcements followed before the camera is made,
        // so that its port is said whenever it comes.
        let outputs = monitor(self.directory.path(), "-o");
        let pipeline = gstreamer::Pipeline::with_name("camera-node");
        let pattern = gstreamer::ElementFactory::make("videotestsrc")
            .property("is-live", true)
            .property_from_str("pattern", "colors")
            .build()
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        let caps = gstreamer::Caps::builder("video/x-raw")
            .field("format", "I420")
            .field("width", 640)
            .field("height", 480)
            .field("framerate", gstreamer::Fraction::new(30, 1))
            .build();
        let filter = gstreamer::ElementFactory::make("capsfilter")
            .property("caps", &caps)
            .build()
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        let properties = gstreamer::Structure::builder("props")
            .field("media.class", "Video/Source")
            .field("media.role", "Camera")
            .field("node.name", CAMERA)
            .field("node.description", DESCRIPTION)
            .field("node.group", GROUP)
            .build();
        // The sink connects through a copy of the descriptor it is given.
        let sink = gstreamer::ElementFactory::make("pipewiresink")
            .property_from_str("mode", "provide")
            .property("fd", connection.as_raw_fd())
            .property("stream-properties", &properties)
            .build()
            .unwrap_or_else(|error| {
                panic!(
                    "pipewiresink, of gstreamer1.0-pipewire, which ci/host-setup.sh installs: {}",
                    atomos_error::said(&error)
                )
            });
        pipeline
            .add_many([&pattern, &filter, &sink])
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        gstreamer::Element::link_many([&pattern, &filter, &sink])
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        pipeline
            .set_state(gstreamer::State::Playing)
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        self.camera = Some((pipeline, connection));
        let port = format!("{CAMERA}:");
        if let Err(said) =
            outputs.line(|line| announced(line).is_some_and(|listed| listed.starts_with(&port)))
        {
            panic!(
                "the camera's port was not listed; pw-link said: {}; the daemon said: {}",
                said.join("\n"),
                self.log()
            );
        }
        self
    }

    /// The camera's stream stopped, its node kept on the daemon: its
    /// pipeline is ready, its threads ended, and none of the daemon's
    /// buffers is held in it once this returns, so that a stream that
    /// leaves the camera takes its buffers from a sink at rest.
    /// `pipewiresink` 1.4.2 frees its buffers on the daemon's thread as its
    /// consumer leaves, under a frame it is sending at that moment, and
    /// then sends that frame through the freed buffer
    /// (`gst_pipewire_pool_remove_buffer`, `do_send_buffer`): the test's
    /// process ended by SIGSEGV (measurement 0246). Paused, the sink would
    /// still hold the frame it was sending. A camera of a session is a node
    /// of the daemon (libcamera's, V4L2's), which takes its buffers back on
    /// its own thread.
    pub(crate) fn stop_streaming(&self) {
        let (pipeline, _) = self
            .camera
            .as_ref()
            .unwrap_or_else(|| panic!("the daemon carries a camera"));
        let changed = pipeline.set_state(gstreamer::State::Ready);
        assert_eq!(
            changed,
            Ok(gstreamer::StateChangeSuccess::Success),
            "the camera's stream did not stop"
        );
    }

    /// Links the camera to the stream that asks for it, once that stream's
    /// port is listed -- what the session manager does -- on a thread of
    /// its own: `pipewiresrc` waits for its link within its state change,
    /// on the thread that plays it, the Camera's main thread. What the
    /// thread says is whether it linked, an answer's timeout at most.
    pub(crate) fn linking(&self) -> std::thread::JoinHandle<Result<(), String>> {
        let directory = self.directory.path().to_owned();
        std::thread::spawn(move || {
            let camera = format!("{CAMERA}:");
            let output = ports(&directory, "-o")
                .into_iter()
                .find(|listed| listed.starts_with(&camera))
                .ok_or("the camera has no port")?;
            // The first input port the registry lists, there as the
            // monitor began or announced since: the Camera's stream's.
            let input = monitor(&directory, "-i")
                .line(|line| announced(line).is_some())
                .map_err(|said| {
                    format!(
                        "the Camera's stream listed no port in time; pw-link said: {}",
                        said.join("\n")
                    )
                })
                .and_then(|line| {
                    announced(&line)
                        .map(str::to_owned)
                        .ok_or_else(|| format!("{line}: no port"))
                })?;
            let linked = linker(&directory)
                .args([output.as_str(), input.as_str()])
                .output()
                .map_err(|error| atomos_error::said(&error))?;
            if linked.status.success() {
                Ok(())
            } else {
                Err(format!(
                    "pw-link {output} {input}: {}",
                    String::from_utf8_lossy(&linked.stderr)
                ))
            }
        })
    }

    /// What the daemon wrote.
    fn log(&self) -> String {
        std::fs::read_to_string(self.directory.path().join("daemon.log")).unwrap_or_default()
    }
}

impl Drop for Daemon {
    /// The camera stopped; the daemon then ends with its follower, and
    /// its directory after it.
    fn drop(&mut self) {
        if let Some((pipeline, _connection)) = self.camera.take() {
            let _ = pipeline.set_state(gstreamer::State::Null);
        }
    }
}

/// The ports `pw-link` lists by `which` on the daemon of `directory`: `-o`
/// the outputs, `-i` the inputs.
fn ports(directory: &Path, which: &str) -> Vec<String> {
    let listed = linker(directory)
        .args([which])
        .output()
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    String::from_utf8_lossy(&listed.stdout)
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty())
        .map(str::to_owned)
        .collect()
}

/// `pw-link --monitor` on the daemon of `directory`, its lines followed:
/// the ports `which` names -- `-o` the outputs, `-i` the inputs -- listed
/// as it begins, and each one the registry announces after.
fn monitor(directory: &Path, which: &str) -> Followed {
    let mut command = atomos_testkit::run::orphanless("pw-link");
    command
        .args(["--monitor", which])
        .env("XDG_RUNTIME_DIR", directory)
        .env("PIPEWIRE_RUNTIME_DIR", directory)
        .env_remove("PIPEWIRE_REMOTE")
        .stdin(Stdio::null());
    Followed::started(command, "pw-link", Stream::Output, None)
}

/// The port a line of `pw-link --monitor` names as there: listed as it
/// began (`=`) or added since (`+`); none for one removed (`-`).
fn announced(line: &str) -> Option<&str> {
    let line = line.trim();
    let port = line
        .strip_prefix('=')
        .or_else(|| line.strip_prefix('+'))
        .unwrap_or(line)
        .trim_start();
    (!port.is_empty() && !line.starts_with('-')).then_some(port)
}

/// `pw-link`, of the daemon of `directory`.
fn linker(directory: &Path) -> Run {
    Run::new("pw-link")
        .env("XDG_RUNTIME_DIR", directory)
        .env("PIPEWIRE_RUNTIME_DIR", directory)
        .env_remove("PIPEWIRE_REMOTE")
}
