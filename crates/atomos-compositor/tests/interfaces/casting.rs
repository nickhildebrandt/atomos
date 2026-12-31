// SPDX-License-Identifier: GPL-3.0-or-later

//! The screen casts' consumer in the tests of the interfaces: a viewer of
//! the test's PipeWire served by the loop, a cast's port linked to it, and
//! the loop woken as a child ends.

use std::cell::RefCell;
use std::process::Child;
use std::rc::Rc;

use atomos_compositor::headless::Headless;
use atomos_compositor::session::Session;
use atomos_event_loop::{Generic, PostAction};
use atomos_syscall::process::PidfdFlags;
use atomos_syscall_process::process::Pid;
use atomos_testkit_oracles::pipewire::Viewer;
use atomos_testkit_oracles::pipewire::daemon::{CLIENTS, Daemon, port_of};

use super::Casting;

impl Casting {
    /// A viewer of `daemon`'s graph named `name`, of pictures of `width` by
    /// `height`, served by the loop: what its connection brings taken in as
    /// it comes, and each cycle the graph wakes it for run.
    pub(super) fn view(
        &self,
        daemon: &Daemon,
        name: &str,
        width: u32,
        height: u32,
    ) -> Rc<RefCell<Viewer>> {
        let viewer = Viewer::new(daemon.client(CLIENTS, name), name, width, height)
            .unwrap_or_else(|error| panic!("the viewer: {}", atomos_error::said(&error)));
        let viewer = Rc::new(RefCell::new(viewer));
        let socket = viewer
            .borrow()
            .socket()
            .try_clone_to_owned()
            .expect("a copy");
        let handle = self.event_loop.handle();
        let (served, watching) = (Rc::clone(&viewer), handle.clone());
        let mut watched = false;
        handle
            .insert_source(
                Generic::<_, std::convert::Infallible>::new(socket),
                move |_, _: &mut Session<Headless>| {
                    served.borrow_mut().receive().unwrap_or_else(|error| {
                        panic!("the viewer: {}", atomos_error::said(&error))
                    });
                    // Its eventfd watched once the daemon handed it.
                    let wake = served
                        .borrow()
                        .wake()
                        .filter(|_| !watched)
                        .map(|wake| wake.try_clone_to_owned().expect("a copy"));
                    if let Some(wake) = wake {
                        watched = true;
                        let cycled = Rc::clone(&served);
                        watching
                            .insert_source(
                                Generic::<_, std::convert::Infallible>::new(wake),
                                move |_, _: &mut Session<Headless>| {
                                    cycled.borrow_mut().process().unwrap_or_else(|error| {
                                        panic!("the viewer: {}", atomos_error::said(&error))
                                    });
                                    Ok(PostAction::Continue)
                                },
                            )
                            .expect("watched");
                    }
                    Ok(PostAction::Continue)
                },
            )
            .expect("watched");
        viewer
    }

    /// The output port of the node `cast` linked to the input port of the
    /// node `consumer`, as a session manager links a portal's consumer:
    /// both ports waited for as the daemon lists and adds them, then
    /// `pw-link` waited for until it ends, its success asserted.
    pub(super) fn linked(&mut self, daemon: &Daemon, cast: &str, consumer: &str) {
        let mut watching = [daemon.watch_ports("-o"), daemon.watch_ports("-i")];
        let [outputs, inputs] = watching.each_mut().map(|watcher| self.hear(watcher));
        let mut ports = (None, None);
        self.turns(daemon, "both ports listed", |_| {
            ports = (
                port_of(&outputs.borrow(), cast),
                port_of(&inputs.borrow(), consumer),
            );
            ports.0.is_some() && ports.1.is_some()
        });
        for mut watcher in watching {
            // Killed, it is reaped: its end is no failure.
            let _killed = watcher.kill();
            let _reaped = watcher.wait();
        }
        let (output, input) = (
            ports.0.expect("the cast's port listed"),
            ports.1.expect("the consumer's port listed"),
        );
        let mut linking = daemon.link(&[output.as_str(), input.as_str()]);
        self.wake_at_end(&linking);
        self.turns(daemon, "pw-link's end", |_| {
            linking.try_wait().ok().flatten().is_some()
        });
        let linked = linking.wait_with_output().expect("pw-link's end");
        assert!(
            linked.status.success(),
            "pw-link: {}; the daemon said: {}",
            String::from_utf8_lossy(&linked.stderr),
            daemon.log()
        );
    }

    /// The loop woken once `child` ended: its pidfd is readable then.
    pub(super) fn wake_at_end(&self, child: &Child) {
        let pid =
            Pid::from_raw(i32::try_from(child.id()).expect("a process number")).expect("not zero");
        let ended = atomos_syscall::process::pidfd_open(pid, PidfdFlags::empty()).expect("a pidfd");
        self.event_loop
            .handle()
            .insert_source(
                Generic::<_, std::convert::Infallible>::new(ended),
                |_, _: &mut Session<Headless>| Ok(PostAction::Remove),
            )
            .expect("watched");
    }
}
