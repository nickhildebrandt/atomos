// SPDX-License-Identifier: GPL-3.0-or-later

//! What the compositor keeps of its clients' lives: the program as it
//! ships, headless, under Valgrind's memcheck (`atomos_testkit::retained`),
//! its clients connecting, mapping a window, resizing it and going --
//! dying with everything they made still alive, or destroying it first --
//! over and over. Nothing the compositor allocated for a client, no
//! descriptor and no thread may stay once the client is gone: whatever
//! grows in every round is named by the stack that allocated it.

mod common;

use std::io::BufRead as _;
use std::os::fd::AsFd as _;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::mpsc::{self, Receiver};
use std::time::Instant;

use atomos_syscall::event::{PollFd, PollFlags, poll};
use atomos_syscall::time::Timespec;
use atomos_syscall_process::process::{Pid, Signal, kill_process};
use atomos_testkit::retained::{LEAST_WARM_UP, Memcheck};
use atomos_testkit::run;
use atomos_testkit::timeout::Timeout;
use atomos_wayland::compositor::COMPOSITOR_VERSION;
use atomos_wayland::shm::SHM_VERSION;
use atomos_wayland_protocols::xdg_shell::client::{xdg_surface, xdg_toplevel, xdg_wm_base};
use wayland_client::protocol::{wl_buffer, wl_compositor, wl_shm, wl_surface};
use wayland_client::{Connection, EventQueue, QueueHandle};

use common::program::{Killed, PROGRAM, Started, started_by};
use common::world::Told;

/// The compositor under memcheck, serving on its socket, and what it says
/// on its standard error, read as it says it.
struct Served {
    memcheck: Memcheck,
    child: Killed,
    socket: PathBuf,
    lines: Receiver<String>,
    /// Its runtime directory, which holds its socket.
    _runtime: tempfile::TempDir,
}

impl Served {
    /// The program started headless under memcheck, once it says it
    /// serves, as every test of it starts it (`common::program`).
    fn started() -> Self {
        let memcheck = Memcheck::new().expect("the instrument");
        let mut command = memcheck.command(PROGRAM);
        command.stdin(Stdio::null()).stdout(Stdio::null());
        let Started {
            child,
            runtime,
            name,
            lines: said,
            ..
        } = started_by(command, &[], &[]);
        // Its later lines are read as it says them, by a thread of their
        // own, so that a program that says a line for each client never
        // waits for a reader.
        let (sender, lines) = mpsc::channel();
        std::thread::spawn(move || {
            for line in said.lines().map_while(Result::ok) {
                if sender.send(line).is_err() {
                    break;
                }
            }
        });
        Self {
            memcheck,
            child,
            socket: runtime.path().join(name),
            lines,
            _runtime: runtime,
        }
    }

    /// The first line it says that `wanted` holds of, within
    /// [`Timeout::Start`]: memcheck runs it some twenty times slower.
    fn line(&self, wanted: impl Fn(&str) -> bool, what: &str) -> String {
        let deadline = Instant::now() + Timeout::Start.duration();
        let mut said = String::new();
        loop {
            let left = deadline.saturating_duration_since(Instant::now());
            match self.lines.recv_timeout(left) {
                Ok(line) if wanted(&line) => return line,
                Ok(line) => {
                    said.push_str(&line);
                    said.push('\n');
                }
                Err(error) => panic!(
                    "{what} not said ({}): {said}; memcheck: {}",
                    atomos_error::said(&error),
                    self.memcheck.said()
                ),
            }
        }
    }

    /// Sent SIGTERM and waited for: whether it ended as it should.
    fn stopped(mut self) -> bool {
        let pid = Pid::from_child(self.child.0.id()).expect("its process");
        kill_process(pid, Signal::TERM).expect("the signal sent");
        let ended = run::ended(&self.child.0, Timeout::Start).expect("its end waited for");
        let status = self.child.0.wait().expect("its status");
        ended && status.success()
    }
}

impl Drop for Served {
    /// A test that failed ends the compositor and says what it and memcheck
    /// said to its end; and no compositor is left behind ([`Killed`]).
    #[expect(
        clippy::print_stderr,
        reason = "a test's own lines, which cargo's test harness holds and shows with the test, are no tool's output (CONTRIBUTING.md \u{a7}6b)"
    )]
    fn drop(&mut self) {
        if std::thread::panicking()
            && let Some(pid) = Pid::from_child(self.child.0.id())
            && kill_process(pid, Signal::TERM).is_ok()
            && run::ended(&self.child.0, Timeout::Start).unwrap_or(false)
        {
            // Its end closed its standard error, and the reader's channel
            // with it.
            let said: Vec<String> = self.lines.iter().collect();
            eprintln!(
                "the compositor said:\n{}\nmemcheck said:\n{}",
                said.join("\n"),
                self.memcheck.said()
            );
        }
    }
}

/// Why a client's life ended before its end: what it was waiting for, and
/// what the connection said.
#[derive(Debug)]
struct Ended(String);

/// A client of the compositor at `socket`: its connection, its queue, and
/// what it was told.
struct Client {
    connection: Connection,
    queue: EventQueue<Told>,
    told: Told,
}

impl Client {
    /// Connected to `socket`, every global it was told of known.
    fn connected(socket: &Path) -> Result<Self, Ended> {
        let stream = UnixStream::connect(socket).expect("connected");
        let connection = Connection::from_socket(stream).expect("a client");
        let queue = connection.new_event_queue();
        let mut client = Self {
            connection,
            queue,
            told: Told::default(),
        };
        let _registry = client
            .connection
            .display()
            .get_registry(&client.handle(), ());
        let sync = client.connection.display().sync(&client.handle(), ());
        drop(sync);
        client.until(|told| !told.globals.is_empty(), "the globals")?;
        Ok(client)
    }

    fn handle(&self) -> QueueHandle<Told> {
        self.queue.handle()
    }

    /// The global `interface` bound at `version`, or the version it is
    /// served at where that is lower.
    fn bound<I>(&self, interface: &str, version: u32) -> I
    where
        I: wayland_client::Proxy + 'static,
        Told: wayland_client::Dispatch<I, ()>,
    {
        let (name, _, served) = self
            .told
            .globals
            .iter()
            .find(|(_, held, _)| held == interface)
            .unwrap_or_else(|| panic!("no global {interface}"));
        self.connection
            .display()
            .get_registry(&self.handle(), ())
            .bind::<I, (), Told>(*name, version.min(*served), &self.handle(), ())
    }

    /// Reads and dispatches what the compositor says until `done` holds of
    /// what the client was told, within [`Timeout::Start`] -- memcheck runs
    /// the compositor some twenty times slower --; [`Ended`] where the
    /// connection ended first.
    fn until(&mut self, done: impl Fn(&Told) -> bool, what: &str) -> Result<(), Ended> {
        let deadline = Instant::now() + Timeout::Start.duration();
        loop {
            if let Err(error) = self.queue.dispatch_pending(&mut self.told) {
                return Err(Ended(format!(
                    "{what}: the events not dispatched, {}: {:?}",
                    atomos_error::said(&error),
                    self.connection.protocol_error()
                )));
            }
            if done(&self.told) {
                return Ok(());
            }
            if let Err(error) = self.connection.flush() {
                return Err(Ended(format!(
                    "{what}: the requests not sent, {}",
                    atomos_error::said(&error)
                )));
            }
            let Some(guard) = self.connection.prepare_read() else {
                continue;
            };
            let left = Timespec::from(deadline.saturating_duration_since(Instant::now()));
            let socket = guard.connection_fd();
            let mut waited = [PollFd::new(&socket, PollFlags::IN)];
            let ready = poll(&mut waited, Some(&left)).expect("polled");
            assert!(ready > 0, "{what} not told in time");
            if let Err(error) = guard.read() {
                return Err(Ended(format!(
                    "{what}: the connection ended, {}: {:?}",
                    atomos_error::said(&error),
                    self.connection.protocol_error()
                )));
            }
        }
    }

    /// A toplevel of `app_id` and `title`, configured and acknowledged.
    fn window(&mut self, app_id: &str, title: &str) -> Result<Window, Ended> {
        let compositor: wl_compositor::WlCompositor =
            self.bound("wl_compositor", COMPOSITOR_VERSION);
        let wm_base: xdg_wm_base::XdgWmBase = self.bound("xdg_wm_base", 6);
        let handle = self.handle();
        let surface = compositor.create_surface(&handle, ());
        let xdg_surface = wm_base.get_xdg_surface(&surface, &handle, ());
        let toplevel = xdg_surface.get_toplevel(&handle, ());
        toplevel.set_app_id(common::wire(app_id));
        toplevel.set_title(common::wire(title));
        surface.commit();
        self.until(|told| told.configure.is_some(), "the first configure")?;
        let serial = self.told.configure.take().expect("a serial");
        xdg_surface.ack_configure(serial);
        Ok(Window {
            surface,
            xdg_surface,
            toplevel,
            wm_base,
            compositor,
        })
    }

    /// `surface` drawn at `width` x `height`: a buffer of shared memory
    /// attached, committed, and its frame waited for.
    fn drawn(
        &mut self,
        surface: &wl_surface::WlSurface,
        width: i32,
        height: i32,
    ) -> Result<Buffer, Ended> {
        // At the version that lets a client release the global.
        let shm: wl_shm::WlShm = self.bound("wl_shm", SHM_VERSION);
        let stride = width * 4;
        let size = stride * height;
        let memory = std::fs::File::from(
            atomos_syscall::fs::memfd_create(
                "atomos-compositor-retained",
                atomos_syscall::fs::MemfdFlags::CLOEXEC,
            )
            .expect("a memfd"),
        );
        memory
            .set_len(u64::try_from(size).expect("a size"))
            .expect("the memfd's size");
        let handle = self.handle();
        let pool = shm.create_pool(memory.as_fd(), size, &handle, ());
        let buffer = pool.create_buffer(
            0,
            width,
            height,
            stride,
            wl_shm::Format::Argb8888,
            &handle,
            (),
        );
        surface.attach(Some(&buffer), 0, 0);
        surface.damage_buffer(0, 0, width, height);
        let frames = self.told.done.len();
        let _frame = surface.frame(&handle, ());
        surface.commit();
        self.until(|told| told.done.len() > frames, "the frame drawn")?;
        pool.destroy();
        Ok(Buffer { buffer, shm })
    }
}

/// A client's window and what made it.
struct Window {
    surface: wl_surface::WlSurface,
    xdg_surface: xdg_surface::XdgSurface,
    toplevel: xdg_toplevel::XdgToplevel,
    wm_base: xdg_wm_base::XdgWmBase,
    compositor: wl_compositor::WlCompositor,
}

/// A buffer a surface was drawn with, and the global that made it.
struct Buffer {
    buffer: wl_buffer::WlBuffer,
    shm: wl_shm::WlShm,
}

/// One client's life: connected, its window mapped at 64 x 48 and resized
/// to 128 x 96, each drawn; then, where `tidy`, everything it made
/// destroyed in order -- the shared memory's globals released -- and a
/// last round trip made before it disconnects; otherwise its connection
/// simply dropped, as a client that crashed. [`Ended`] where the
/// compositor ended it first.
fn lived(socket: &Path, tidy: bool) -> Result<(), Ended> {
    let mut client = Client::connected(socket)?;
    let window = client.window("test.atomos.Retained", "Kept nothing")?;
    let first = client.drawn(&window.surface, 64, 48)?;
    let second = client.drawn(&window.surface, 128, 96)?;
    if tidy {
        for Buffer { buffer, .. } in [&first, &second] {
            buffer.destroy();
        }
        window.toplevel.destroy();
        window.xdg_surface.destroy();
        window.surface.destroy();
        window.wm_base.destroy();
        for Buffer { shm, .. } in [&first, &second] {
            shm.release();
        }
        let synced = client.told.done.len();
        let _sync = client.connection.display().sync(&client.handle(), ());
        client.until(|told| told.done.len() > synced, "the last round trip")?;
    }
    drop(window.compositor);
    drop(client);
    Ok(())
}

/// The first life, lived again until the compositor serves one to its
/// end. Memcheck translates each of the compositor's paths the first time
/// it runs it, at many times what running it costs after, and the
/// compositor charges that to the client it serves then: a first life may
/// pass the processor time a client may use and be ended for it, which the
/// compositor says. A life ended otherwise fails the test.
fn first_lived(served: &Served, tidy: bool) {
    let ours = format!(
        "the client of process {} was disconnected: ",
        std::process::id()
    );
    let deadline = Instant::now() + Timeout::Start.duration();
    while let Err(Ended(why)) = lived(&served.socket, tidy) {
        let line = served.line(|line| line.contains(&ours), "the client's end");
        assert!(
            line.contains("kept the compositor for"),
            "the first life ended, {why}, not for its processor time: {line}"
        );
        assert!(
            Instant::now() < deadline,
            "no first life served to its end within {:?}: {line}",
            Timeout::Start.duration()
        );
    }
}

/// What the compositor keeps of a client's life, `tidy` or not, judged;
/// and whether it then ended as it should.
fn retained_by(tidy: bool) {
    let served = Served::started();
    first_lived(&served, tidy);
    let retention = served
        .memcheck
        .retention(served.child.0.id(), LEAST_WARM_UP, || {
            lived(&served.socket, tidy)
                .unwrap_or_else(|Ended(why)| panic!("a life ended before its end: {why}"));
        })
        .unwrap_or_else(|error| {
            panic!("{}: {}", atomos_error::said(&error), served.memcheck.said())
        });
    let said = served.memcheck.said();
    assert!(
        served.stopped(),
        "the compositor did not end on SIGTERM: {said}"
    );
    assert_eq!(retention.kept, [], "{retention}{said}");
    assert_eq!(retention.spread, [], "{retention}{said}");
}

#[test]
fn a_client_that_maps_resizes_and_crashes_leaves_nothing_kept() {
    // Its connection dropped with its window, surface and buffers alive:
    // the compositor ends every object of it.
    retained_by(false);
}

#[test]
fn a_client_that_destroys_what_it_made_and_goes_leaves_nothing_kept() {
    retained_by(true);
}
