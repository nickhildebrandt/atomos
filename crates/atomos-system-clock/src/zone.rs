// SPDX-License-Identifier: Apache-2.0

//! The machine's zone: its file watched, and read again off the main
//! thread whenever it changes (R12.4), the result matched three ways
//! (R12.2) -- the zone, the reader's error and its panic.

use std::rc::Rc;

use gio::prelude::*;
use jiff::tz::TimeZone;

use crate::{Event, Fault, Inner};

/// Where the machine's zone is configured: every change of zone replaces
/// the file.
pub(crate) const LOCALTIME: &str = "/etc/localtime";

/// A monitor on the file at `path`, which follows the file's replacement.
pub(crate) fn file_monitor(path: &str) -> Result<gio::FileMonitor, glib::Error> {
    gio::File::for_path(path)
        .monitor_file(gio::FileMonitorFlags::WATCH_MOVES, gio::Cancellable::NONE)
}

/// The zone file's `monitor`, watched for `inner`: every change has the
/// zone read again. Without one -- told as [`Fault::Unwatched`] -- the zone
/// stays as it is.
pub(crate) fn monitored(
    inner: &Rc<Inner>,
    monitor: Result<gio::FileMonitor, glib::Error>,
) -> Option<gio::FileMonitor> {
    match monitor {
        Ok(monitor) => {
            let weak = Rc::downgrade(inner);
            monitor.connect_changed(move |_, _, _, _| {
                drop(weak.upgrade().map(|inner| reread(&inner)));
            });
            Some(monitor)
        }
        Err(error) => {
            inner.tell(Event::Fault(Fault::Unwatched(error)));
            None
        }
    }
}

/// Reads the machine's zone off the main thread and hands it to `inner`,
/// if it still lives and no later read was begun meanwhile -- reads that
/// end out of order would set the zone back; the task's handle.
pub(crate) fn reread(inner: &Rc<Inner>) -> glib::JoinHandle<()> {
    let begun = inner.zone_reads.get().wrapping_add(1);
    inner.zone_reads.set(begun);
    let handle = gio::spawn_blocking(|| {
        jiff::tz::reset_system_time_zone_cache();
        TimeZone::try_system()
    });
    let weak = Rc::downgrade(inner);
    glib::spawn_future_local(async move {
        let read = handle.await;
        let Some(inner) = weak.upgrade() else {
            return;
        };
        newest_into(&inner, begun, read);
    })
}

/// Hands `inner` the zone `read` by the read it numbered `begun`, where no
/// later read was begun since; a read overtaken is dropped.
pub(crate) fn newest_into(
    inner: &Inner,
    begun: u64,
    read: Result<Result<TimeZone, jiff::Error>, Box<dyn std::any::Any + Send>>,
) {
    if inner.zone_reads.get() == begun {
        read_into(inner, read);
    }
}

/// Hands `inner` the zone `read`: the clock moves to it, or the failure is
/// told and the zone stays.
pub(crate) fn read_into(
    inner: &Inner,
    read: Result<Result<TimeZone, jiff::Error>, Box<dyn std::any::Any + Send>>,
) {
    match read {
        Ok(Ok(zone)) => moved(inner, zone),
        Ok(Err(error)) => inner.tell(Event::Fault(Fault::Zone(error))),
        Err(_) => inner.tell(Event::Fault(Fault::Panicked)),
    }
}

/// Moves `inner` to `zone`, and tells it where it changed.
pub(crate) fn moved(inner: &Inner, zone: TimeZone) {
    if *inner.zone.borrow() == zone {
        return;
    }
    inner.zone.replace(zone);
    inner.tell(Event::Zone);
}
