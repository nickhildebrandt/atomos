// SPDX-License-Identifier: GPL-3.0-or-later

//! The compositor played over a socket pair on a thread of its own: it
//! offers two seats and the standard idle notifier (`ext-idle-notify-v1`)
//! -- the seats or the notifier left out where the test says -- keeps the
//! notifications it is asked for, says `idled` when the test has it and
//! `resumed` to those that went idle -- as the protocol has a compositor
//! say it -- and withdraws its second seat.

use std::collections::{BTreeMap, BTreeSet};
use std::os::unix::net::UnixStream;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, mpsc};
use std::thread::JoinHandle;

use atomos_wayland_protocols::ext_idle_notify::server::ext_idle_notification_v1::{
    self, ExtIdleNotificationV1,
};
use atomos_wayland_protocols::ext_idle_notify::server::ext_idle_notifier_v1::{
    self, ExtIdleNotifierV1,
};
use atomos_wayland_protocols::wayland::server::wl_seat::{self, WlSeat};
use atomos_wayland_server::ClientData;
use atomos_wayland_server::{
    Client, DataInit, Dispatch, Display, DisplayHandle, GlobalDispatch, Make, New, Resource as _,
    Taken,
};

/// `wl_display.error`'s `implementation`: what a client asking for what
/// this compositor does not serve is ended with.
const IMPLEMENTATION: u32 = 3;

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
    asked: Arc<Mutex<BTreeMap<u32, u32>>>,
    stopped: Arc<AtomicBool>,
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

/// The ids of each side the display keeps for the daemon's connection:
/// the daemon holds a handful of objects, far fewer.
const IDS: usize = 1024;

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
        let asked = Arc::new(Mutex::new(BTreeMap::new()));
        let stopped = Arc::new(AtomicBool::new(false));
        let thread = {
            let asked = Arc::clone(&asked);
            let stopped = Arc::clone(&stopped);
            std::thread::spawn(move || serve(offered, stream, &received, asked, &stopped))
        };
        Self {
            orders,
            asked,
            stopped,
            thread: Some(thread),
        }
    }

    /// Has the compositor do `order`.
    pub(crate) fn order(&self, order: Order) {
        self.orders.send(order).expect("the compositor runs");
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
/// orders done.
fn serve(
    offered: Offered,
    stream: UnixStream,
    orders: &mpsc::Receiver<Order>,
    asked: Arc<Mutex<BTreeMap<u32, u32>>>,
    stopped: &AtomicBool,
) {
    let mut display: Display<Served> = Display::new(IDS);
    let handle = display.handle();
    let spare = offered.seat.then(|| {
        handle.create_global::<Served, WlSeat, ()>(1, ());
        handle.create_global::<Served, WlSeat, ()>(1, ())
    });
    if offered.notifier {
        handle.create_global::<Served, ExtIdleNotifierV1, ()>(1, ());
    }
    let daemon = display
        .handle()
        .insert_client(stream, Arc::new(Nothing))
        .expect("the daemon's connection")
        .id();
    let mut served = Served {
        asked,
        notifications: BTreeMap::new(),
        idle: BTreeSet::new(),
    };
    // Ordering: Relaxed -- a stop flag that is only polled; on seeing it the thread ends and reads
    // nothing the test wrote before setting it.
    while !stopped.load(Ordering::Relaxed) {
        // The daemon named at each round, as a loop names a client ready:
        // with nothing to read, it reads nothing.
        let _read = display.dispatch_clients(&mut served, std::slice::from_ref(&daemon));
        match orders.try_recv() {
            Ok(Order::Idle(milliseconds)) => {
                let asked = served.asked.lock().expect("the notifications").clone();
                for (id, notification) in &served.notifications {
                    if asked.get(id) == Some(&milliseconds) && served.idle.insert(*id) {
                        notification.idled();
                    }
                }
            }
            Ok(Order::Resume) => {
                for id in std::mem::take(&mut served.idle) {
                    served.notifications[&id].resumed();
                }
            }
            Ok(Order::Withdraw) => {
                if let Some(spare) = spare.clone() {
                    handle.remove_global(&spare);
                }
            }
            Ok(Order::End) => return,
            Err(_) => super::pause(),
        }
        let _ = display.flush_clients();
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
    ) -> Taken {
        // What it has, said at once, as a compositor says it.
        let (seat, taken) = init.init(seat, ());
        seat.capabilities(wl_seat::Capability::POINTER | wl_seat::Capability::KEYBOARD);
        taken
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

impl Make<WlSeat, ()> for Served {
    fn make(
        _: &mut Self,
        _: &Client,
        _: &WlSeat,
        making: wl_seat::Making,
        (): &(),
        _: &DisplayHandle,
        init: &mut DataInit<'_, Self>,
    ) -> Taken {
        // The settings daemon asks for no device of the seat: one asked is
        // refused as a compositor of none would refuse it.
        let said = "this compositor serves no device of its seat";
        match making {
            wl_seat::Making::GetPointer { id } => init.refuse_on_display(id, IMPLEMENTATION, said),
            wl_seat::Making::GetKeyboard { id } => init.refuse_on_display(id, IMPLEMENTATION, said),
            wl_seat::Making::GetTouch { id } => init.refuse_on_display(id, IMPLEMENTATION, said),
        }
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
    ) -> Taken {
        init.init(notifier, ()).1
    }
}

impl Dispatch<ExtIdleNotifierV1, ()> for Served {
    fn request(
        _: &mut Self,
        _: &Client,
        _: &ExtIdleNotifierV1,
        _: ext_idle_notifier_v1::Request,
        (): &(),
        _: &DisplayHandle,
        _: &mut DataInit<'_, Self>,
    ) {
    }
}

impl Make<ExtIdleNotifierV1, ()> for Served {
    fn make(
        served: &mut Self,
        _: &Client,
        _: &ExtIdleNotifierV1,
        making: ext_idle_notifier_v1::Making,
        (): &(),
        _: &DisplayHandle,
        init: &mut DataInit<'_, Self>,
    ) -> Taken {
        // Idle by any input or only by the person's: one notification to
        // this compositor, which tells idleness alone.
        let (ext_idle_notifier_v1::Making::GetIdleNotification { id, timeout, .. }
        | ext_idle_notifier_v1::Making::GetInputIdleNotification { id, timeout, .. }) = making;
        let (notification, taken) = init.init(id, ());
        served
            .asked
            .lock()
            .expect("the notifications")
            .insert(notification.id().protocol_id(), timeout);
        served
            .notifications
            .insert(notification.id().protocol_id(), notification);
        taken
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
        // Ordering: Relaxed -- the stop flag publishes no data; the join below
        // synchronises.
        self.stopped.store(true, Ordering::Relaxed);
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}
