// SPDX-License-Identifier: GPL-3.0-or-later

//! The compositor played over a socket pair on a thread of its own: it
//! offers two seats and the standard idle notifier (`ext-idle-notify-v1`)
//! -- the seats or the notifier left out where the test says -- keeps the
//! notifications it is asked for, says `idled` when the test has it and
//! `resumed` to those that went idle -- as the protocol has a compositor
//! say it -- and withdraws its second seat. Each round of its loop -- the
//! client's requests dispatched, the test's orders done, what it says sent
//! -- is said as a change a test may wait for (`super::changed`), and so is
//! its end; between rounds it waits on the client's next request, an
//! order, or its end, whichever the kernel says first.

use std::collections::{BTreeMap, BTreeSet};
use std::io::{Read as _, Write as _};
use std::os::unix::net::UnixStream;
use std::sync::{Arc, Mutex, mpsc};
use std::thread::JoinHandle;

use atomos_syscall::event::{PollFd, PollFlags, poll};
use atomos_syscall_process::Errno;
use atomos_wayland_protocols::ext_idle_notify::server::ext_idle_notification_v1::{
    self, ExtIdleNotificationV1,
};
use atomos_wayland_protocols::ext_idle_notify::server::ext_idle_notifier_v1::{
    self, ExtIdleNotifierV1,
};
use wayland_server::backend::ClientData;
use wayland_server::protocol::wl_seat::{self, WlSeat};
use wayland_server::{
    Client, DataInit, Dispatch, Display, DisplayHandle, GlobalDispatch, New, Resource as _,
};

/// What the compositor offers.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Offered {
    /// Its seats: the first, which a client binds, and a second.
    pub(crate) seat: bool,
    /// The idle notifier.
    pub(crate) notifier: bool,
}

/// What the test has the compositor do.
pub(crate) enum Order {
    /// Say `idled` on the notification asked with this many milliseconds.
    Idle(u32),
    /// Say `resumed` on every notification.
    Resume,
    /// Withdraw the second seat.
    Withdraw,
    /// Close the connection.
    End,
}

/// The compositor played.
pub(crate) struct Compositor {
    orders: mpsc::Sender<Order>,
    /// The test's end of a pair the compositor's thread polls beside its
    /// display: a byte written with each order, and the end closed as the
    /// compositor is dropped.
    bell: Option<UnixStream>,
    asked: Arc<Mutex<BTreeMap<u32, u32>>>,
    thread: Option<JoinHandle<()>>,
}

/// What the compositor's dispatching works on: the notifications asked
/// for, by their object, with their milliseconds.
struct Served {
    asked: Arc<Mutex<BTreeMap<u32, u32>>>,
    notifications: BTreeMap<u32, ExtIdleNotificationV1>,
    /// Those gone idle, not yet resumed.
    idle: BTreeSet<u32>,
}

/// The client's data, of which the compositor keeps nothing.
struct Nothing;

impl ClientData for Nothing {}

impl Compositor {
    /// The compositor offering `offered`, and the daemon's end of its
    /// connection.
    pub(crate) fn start(offered: Offered) -> (Self, UnixStream) {
        let (daemon, ours) = UnixStream::pair().expect("a socket pair");
        (Self::over(offered, ours), daemon)
    }

    /// The compositor offering `offered` to the client at the other end of
    /// `stream`.
    pub(crate) fn over(offered: Offered, stream: UnixStream) -> Self {
        let (orders, received) = mpsc::channel();
        let (bell, rung) = UnixStream::pair().expect("a socket pair");
        let asked = Arc::new(Mutex::new(BTreeMap::new()));
        let thread = {
            let asked = Arc::clone(&asked);
            std::thread::spawn(move || {
                serve(offered, stream, &received, asked, &rung);
                super::changed();
            })
        };
        Self {
            orders,
            bell: Some(bell),
            asked,
            thread: Some(thread),
        }
    }

    /// Has the compositor do `order`: handed over, then its byte rung. A
    /// compositor ending -- an earlier order's -- may still take the order,
    /// and its bell then fails to ring, which changes nothing.
    pub(crate) fn order(&self, order: Order) {
        self.orders.send(order).expect("the compositor runs");
        if let Some(mut bell) = self.bell.as_ref() {
            let _ = bell.write_all(&[1]);
        }
    }

    /// The milliseconds of the notifications asked for, smallest first.
    pub(crate) fn asked(&self) -> Vec<u32> {
        let mut asked: Vec<u32> = self
            .asked
            .lock()
            .expect("the notifications")
            .values()
            .copied()
            .collect();
        asked.sort_unstable();
        asked
    }
}

/// The compositor's loop: the client's requests dispatched, the test's
/// orders done -- each order's byte rung on `rung` -- until an order ends
/// it, the client's connection fails, or `rung`'s other end is closed.
fn serve(
    offered: Offered,
    stream: UnixStream,
    orders: &mpsc::Receiver<Order>,
    asked: Arc<Mutex<BTreeMap<u32, u32>>>,
    rung: &UnixStream,
) {
    let mut display: Display<Served> = Display::new().expect("a display");
    let handle = display.handle();
    let spare = offered.seat.then(|| {
        handle.create_global::<Served, WlSeat, ()>(1, ());
        handle.create_global::<Served, WlSeat, ()>(1, ())
    });
    if offered.notifier {
        handle.create_global::<Served, ExtIdleNotifierV1, ()>(1, ());
    }
    display
        .handle()
        .insert_client(stream, Arc::new(Nothing))
        .expect("the daemon's connection");
    let mut served = Served {
        asked,
        notifications: BTreeMap::new(),
        idle: BTreeSet::new(),
    };
    loop {
        if display.dispatch_clients(&mut served).is_err() {
            return;
        }
        while let Ok(order) = orders.try_recv() {
            match order {
                Order::Idle(milliseconds) => {
                    let asked = served.asked.lock().expect("the notifications").clone();
                    for (id, notification) in &served.notifications {
                        if asked.get(id) == Some(&milliseconds) && served.idle.insert(*id) {
                            notification.idled();
                        }
                    }
                }
                Order::Resume => {
                    for id in std::mem::take(&mut served.idle) {
                        served.notifications[&id].resumed();
                    }
                }
                Order::Withdraw => {
                    if let Some(spare) = spare.clone() {
                        handle.remove_global::<Served>(spare);
                    }
                }
                Order::End => return,
            }
        }
        let _ = display.flush_clients();
        super::changed();
        // The client's next request, an order, or the end: whichever the
        // kernel says first, for as long as the compositor is kept.
        let mut ready = [
            PollFd::new(&display, PollFlags::IN),
            PollFd::new(rung, PollFlags::IN),
        ];
        match poll(&mut ready, None) {
            Ok(_) | Err(Errno::INTR) => {}
            Err(error) => panic!("the compositor's poll: {}", atomos_error::said(&error)),
        }
        if !ready[1].revents().is_empty() {
            // The orders' bytes read, their orders taken next round; the
            // end of the file is the compositor dropped.
            let mut bytes = [0_u8; 64];
            if !matches!((&*rung).read(&mut bytes), Ok(1..)) {
                return;
            }
        }
    }
}

impl GlobalDispatch<WlSeat, ()> for Served {
    fn bind(
        _: &mut Self,
        _: &DisplayHandle,
        _: &Client,
        seat: New<WlSeat>,
        (): &(),
        init: &mut DataInit<'_, Self>,
    ) {
        // What it has, said at once, as a compositor says it.
        let seat = init.init(seat, ());
        seat.capabilities(wl_seat::Capability::Pointer | wl_seat::Capability::Keyboard);
    }
}

impl Dispatch<WlSeat, ()> for Served {
    fn request(
        _: &mut Self,
        _: &Client,
        _: &WlSeat,
        _: wl_seat::Request,
        (): &(),
        _: &DisplayHandle,
        _: &mut DataInit<'_, Self>,
    ) {
    }
}

impl GlobalDispatch<ExtIdleNotifierV1, ()> for Served {
    fn bind(
        _: &mut Self,
        _: &DisplayHandle,
        _: &Client,
        notifier: New<ExtIdleNotifierV1>,
        (): &(),
        init: &mut DataInit<'_, Self>,
    ) {
        init.init(notifier, ());
    }
}

impl Dispatch<ExtIdleNotifierV1, ()> for Served {
    fn request(
        served: &mut Self,
        _: &Client,
        _: &ExtIdleNotifierV1,
        request: ext_idle_notifier_v1::Request,
        (): &(),
        _: &DisplayHandle,
        init: &mut DataInit<'_, Self>,
    ) {
        if let ext_idle_notifier_v1::Request::GetIdleNotification { id, timeout, .. } = request {
            let notification = init.init(id, ());
            served
                .asked
                .lock()
                .expect("the notifications")
                .insert(notification.id().protocol_id(), timeout);
            served
                .notifications
                .insert(notification.id().protocol_id(), notification);
        }
    }
}

impl Dispatch<ExtIdleNotificationV1, ()> for Served {
    fn request(
        served: &mut Self,
        _: &Client,
        notification: &ExtIdleNotificationV1,
        request: ext_idle_notification_v1::Request,
        (): &(),
        _: &DisplayHandle,
        _: &mut DataInit<'_, Self>,
    ) {
        if matches!(request, ext_idle_notification_v1::Request::Destroy) {
            served
                .asked
                .lock()
                .expect("the notifications")
                .remove(&notification.id().protocol_id());
            served
                .notifications
                .remove(&notification.id().protocol_id());
            served.idle.remove(&notification.id().protocol_id());
        }
    }
}

impl Drop for Compositor {
    fn drop(&mut self) {
        drop(self.bell.take());
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}
