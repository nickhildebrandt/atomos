// SPDX-License-Identifier: GPL-3.0-or-later

//! A `PipeWire` daemon of the test's own, on a runtime directory of its own,
//! with a camera on it: the path the Camera takes in a session -- the
//! portal's remote, `pipewiredeviceprovider`, its `pipewiresrc` -- run
//! whole, with no session daemon behind it (the gate machines mask the
//! user's `pipewire.socket`, and a test never leans on one).
//!
//! The test plays the session manager's part: it links the camera to the
//! stream that says it is a camera's video capture -- `media.type`,
//! `media.category` and `media.role` as the Camera declares them
//! ([`atomos_camera::devices::declared`]) -- found in `PipeWire`'s registry
//! through atomos's one client of its protocol (`atomos-pipewire`), as a
//! session manager finds the stream it places. A stream that declared
//! nothing is linked to nothing, as `WirePlumber` 0.5.8 left one on the
//! test laptop ("target not found", 2026-12-29).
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
//! log -- is the kit's ([`atomos_testkit::shallow`]), whose path is short
//! wherever it lies, never under `CARGO_TARGET_TMPDIR`: at the coverage
//! stage's depth the socket's path is longer than an address holds, and
//! the daemon cannot bind it.

use std::os::fd::{AsFd, AsRawFd};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::Stdio;

use atomos_pipewire::connection::{Connection, SOCKET};
use atomos_pipewire::properties::Properties;
use atomos_pipewire::protocol::Interface;
use atomos_testkit::own_time::Within;
use atomos_testkit::run::Run;
use atomos_testkit::timeout::Timeout;
use gstreamer::prelude::*;

use super::followed::Followed;

/// The camera's node name.
pub(crate) const CAMERA: &str = "atomos_test_camera";

/// The camera's description, its name in the Camera.
pub(crate) const DESCRIPTION: &str = "PipeWire Test Camera";

/// The node name of the camera that lends its buffers as a camera's node
/// does ([`Daemon::lending`]).
pub(crate) const LENDING: &str = "atomos_test_lending_camera";

/// The node group of the camera and the daemon's driver, which so drives
/// the camera by its own clock ([`daemon_configuration`]).
const GROUP: &str = "atomos-test-camera";

/// The daemon's configuration but its objects: the native protocol, client
/// nodes and the adapter around them, links made on request.
const CONFIGURATION: &str = r"context.properties = { core.daemon = true core.name = pipewire-0 }
context.spa-libs = {
    support.* = support/libspa-support
    video.convert.* = videoconvert/libspa-videoconvert
    videotestsrc = videotestsrc/libspa-videotestsrc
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

/// The daemon's configuration: [`CONFIGURATION`], a driver that clocks
/// the graph, of the camera's node group ([`GROUP`]), and `objects`.
fn daemon_configuration(objects: &str) -> String {
    format!(
        "{CONFIGURATION}context.objects = [
    {{ factory = spa-node-factory
        args = {{ factory.name = support.node.driver node.name = Dummy-Driver
            priority.driver = 200000 node.group = {GROUP} }} }}
{objects}]
"
    )
}

/// A camera of `PipeWire`'s own test pattern, SPA's `videotestsrc` -- its
/// "SMPTE snow", whose picture changes every frame -- which lends its
/// buffers as a camera's V4L2 node does: it takes each back at its next
/// cycle, whoever holds it, and draws a later picture into it, from a ring
/// of two (`spa/plugins/videotestsrc/videotestsrc.c`, 1.4.2:
/// `impl_node_process` reuses the buffer its `io` names, and no busy mark
/// is read). It drives itself, live.
fn lending_camera() -> String {
    format!(
        "    {{ factory = spa-node-factory
        args = {{ factory.name = videotestsrc node.name = {LENDING}
            node.description = \"PipeWire Lending Test Camera\"
            media.class = Video/Source media.role = Camera
            }} }}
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
    directory: atomos_testkit::shallow::Directory,
    /// The camera's pipeline, and its connection to the daemon.
    camera: Option<(gstreamer::Pipeline, UnixStream)>,
}

impl Daemon {
    /// A daemon started on a runtime directory of its own, its socket
    /// accepting.
    pub(crate) fn started() -> Self {
        Self::started_with("")
    }

    /// A daemon with a camera of its own that lends its buffers as a
    /// camera's node does ([`LENDING`]), its port listed.
    pub(crate) fn lending() -> Self {
        let daemon = Self::started_with(&lending_camera());
        daemon.listed(LENDING);
        daemon
    }

    /// A daemon started with `objects` beside its driver.
    fn started_with(objects: &str) -> Self {
        // The kit's directory (CONTRIBUTING.md §5d rules 31 and 40), whose
        // path is short wherever it lies: the daemon binds its socket by its
        // path, which deep in a checkout's build directory is longer than a
        // socket's address holds.
        let directory = atomos_testkit::shallow::directory("camera-pipewire")
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        let configuration = directory.path().join("pipewire.conf");
        std::fs::write(&configuration, daemon_configuration(objects))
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
            process: Followed::started(command, "pipewire", Some(kept)),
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
        self.listed(CAMERA);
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

    /// Links the camera to the stream that says it is a camera's video
    /// capture ([`declared_input`]), once that stream's port is listed --
    /// what the session manager does -- on a thread of its own: `pipewiresrc` waits for its link within its state change,
    /// on the thread that plays it, the Camera's main thread. What the
    /// thread says is whether it linked, an answer's timeout at most.
    pub(crate) fn linking(&self) -> std::thread::JoinHandle<Result<(), String>> {
        self.linking_from(CAMERA)
    }

    /// Links the camera of the node name `camera` to the stream that says
    /// it is a camera's video capture, as [`Daemon::linking`] does.
    pub(crate) fn linking_from(
        &self,
        camera: &'static str,
    ) -> std::thread::JoinHandle<Result<(), String>> {
        let directory = self.directory.path().to_owned();
        std::thread::spawn(move || {
            let camera = format!("{camera}:");
            let output = outputs(&directory)
                .into_iter()
                .find(|listed| listed.starts_with(&camera))
                .ok_or("the camera has no port")?;
            let input = declared_input(&directory)?;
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

    /// Waits until the daemon's registry lists an output port of the node
    /// named `camera` ([`output_listed`]), saying the daemon's log where it
    /// does not in time.
    fn listed(&self, camera: &str) {
        if let Err(why) = output_listed(self.directory.path(), camera) {
            panic!("{why}; the daemon said: {}", self.log());
        }
    }

    /// What the daemon wrote.
    fn log(&self) -> String {
        std::fs::read_to_string(self.directory.path().join("daemon.log")).unwrap_or_default()
    }
}

impl Drop for Daemon {
    fn drop(&mut self) {
        if let Some((pipeline, _connection)) = self.camera.take() {
            let _ = pipeline.set_state(gstreamer::State::Null);
        }
    }
}

/// The input port, as `pw-link` names it (`node.name:port.name`), of the
/// stream on the daemon of `directory` that says it is a camera's video
/// capture -- its `media.type`, `media.category` and `media.role` the
/// Camera's ([`atomos_camera::devices`]) -- once the daemon's registry
/// lists the stream and its port, an answer's timeout at most: read as the
/// globals come, through atomos's client of `PipeWire`'s protocol.
fn declared_input(directory: &Path) -> Result<String, String> {
    let opened = std::fs::File::open(directory).map_err(|error| atomos_error::said(&error))?;
    let within = Within::new(Timeout::Answer.duration());
    let mut connection = Connection::open(
        opened.as_fd(),
        SOCKET,
        &Properties::new(),
        Timeout::Answer.duration(),
    )
    .map_err(|error| atomos_error::said(&error))?;
    loop {
        let registry = connection.registry();
        let stream = registry.of(Interface::Node).find(|node| {
            says(
                &node.properties,
                "media.type",
                atomos_camera::devices::MEDIA_TYPE,
            ) && says(
                &node.properties,
                "media.category",
                atomos_camera::devices::MEDIA_CATEGORY,
            ) && says(
                &node.properties,
                "media.role",
                atomos_camera::devices::MEDIA_ROLE,
            )
        });
        let found = stream.and_then(|node| {
            let name = node.properties.get("node.name")?;
            let id = node.id.to_string();
            registry
                .of(Interface::Port)
                .find(|port| {
                    says(&port.properties, "node.id", &id)
                        && says(&port.properties, "port.direction", "in")
                })
                .and_then(|port| port.properties.get("port.name"))
                .map(|port| format!("{name}:{port}"))
        });
        if let Some(input) = found {
            return Ok(input);
        }
        if within.passed() {
            return Err(match stream {
                Some(_) => "the stream that says it is a camera's video capture listed no input port in time",
                None => "no stream that says it is a camera's video capture was listed in time",
            }
            .to_owned());
        }
        connection
            .receive(within.bound())
            .map_err(|error| atomos_error::said(&error))?;
    }
}

/// Whether a node's `properties` hold `key` as `value`.
fn says(properties: &Properties, key: &str, value: &str) -> bool {
    properties.get(key).and_then(|held| held.to_str()) == Some(value)
}

/// Waits until the registry of the daemon of `directory` lists an output
/// port of the node named `camera`, an answer's timeout at most: read as
/// the globals come, through atomos's client of `PipeWire`'s protocol --
/// the registry's own announcement of the port, never a listing asked for
/// again after a while.
fn output_listed(directory: &Path, camera: &str) -> Result<(), String> {
    let opened = std::fs::File::open(directory).map_err(|error| atomos_error::said(&error))?;
    let within = Within::new(Timeout::Answer.duration());
    let mut connection = Connection::open(
        opened.as_fd(),
        SOCKET,
        &Properties::new(),
        Timeout::Answer.duration(),
    )
    .map_err(|error| atomos_error::said(&error))?;
    loop {
        let registry = connection.registry();
        let listed = registry
            .of(Interface::Node)
            .find(|node| says(&node.properties, "node.name", camera))
            .is_some_and(|node| {
                let id = node.id.to_string();
                registry.of(Interface::Port).any(|port| {
                    says(&port.properties, "node.id", &id)
                        && says(&port.properties, "port.direction", "out")
                })
            });
        if listed {
            return Ok(());
        }
        if within.passed() {
            return Err(format!("{camera}'s output port was not listed in time"));
        }
        connection
            .receive(within.bound())
            .map_err(|error| atomos_error::said(&error))?;
    }
}

/// The output ports `pw-link` lists on the daemon of `directory`.
fn outputs(directory: &Path) -> Vec<String> {
    let listed = linker(directory)
        .args(["-o"])
        .output()
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    String::from_utf8_lossy(&listed.stdout)
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty())
        .map(str::to_owned)
        .collect()
}

/// `pw-link`, of the daemon of `directory`.
fn linker(directory: &Path) -> Run {
    Run::new("pw-link")
        .env("XDG_RUNTIME_DIR", directory)
        .env("PIPEWIRE_RUNTIME_DIR", directory)
        .env_remove("PIPEWIRE_REMOTE")
}
