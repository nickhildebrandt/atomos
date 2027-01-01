// SPDX-License-Identifier: Apache-2.0

//! atomos's own.
//!
//! The one inotify instance of a thread, shared by every file watch on it.
//!
//! The kernel lets a user hold `/proc/sys/fs/inotify/max_user_instances`
//! inotify descriptors -- 128 by default -- across all of the user's
//! processes, and a program past it makes every other program of the
//! session fail to watch (measurement 0170 met it once). So a thread holds
//! one, made by its first watch and closed with its last, and every
//! directory watched on the thread is a watch of it: a loop's sources live
//! on its thread, so a loop never holds more than one. Two watches of one
//! directory are the kernel's one watch of it, which tells what either
//! asks for (`IN_MASK_ADD`) and each watch tells only what it asked for
//! of it; the watch is taken away (`inotify_rm_watch(2)`) as the last that
//! holds it goes. What one watch asked for alone is read by the others as
//! long as the kernel's watch lasts, and they tell nothing of it: the
//! kernel's watch is never narrowed, since its path may name another
//! directory by then.
//!
//! Each watch waits on a descriptor of its own for the instance (a
//! duplicate, which the loop's epoll set holds apart), so that each is a
//! source of its own; whichever reads the queue first hands every event to
//! the watches of its directory, and wakes them by their [`Ping`]. An
//! overflow of the queue is every watch's.

#![expect(
    clippy::disallowed_types,
    reason = "the one watch of the file system adds each watch to its thread's instance (decision 0149, ci/owners.tsv)"
)]

use std::cell::RefCell;
use std::collections::BTreeMap;
use std::os::fd::OwnedFd;
use std::path::Path;
use std::rc::{Rc, Weak};

use atomos_syscall::fs::inotify::{self, CreateFlags, Event, EventFlags, WatchFlags};
use atomos_syscall::malformed::Unreadable;
use atomos_syscall_process::Errno;

use crate::{Error, Ping};

/// The bytes one read takes in: some hundred events, and at least the one
/// that is largest, `size_of::<inotify_event>() + NAME_MAX + 1`.
pub(super) const READ: usize = 16 * 1024;

/// The reads one dispatch makes at most, before it leaves the rest of the
/// kernel's queue to the next: some thousand events.
pub(super) const READS: usize = 4;

thread_local! {
    /// The thread's instance, while a watch holds it.
    static INSTANCE: RefCell<Weak<Instance>> = const { RefCell::new(Weak::new()) };
}

/// The thread's inotify instance and who its events are for.
#[derive(Debug)]
pub(super) struct Instance {
    /// The descriptor, read by whichever watch is dispatched first.
    inotify: OwnedFd,
    /// Who each event is for.
    routes: RefCell<Routes>,
}

/// The watches of the instance, each with the number the kernel gives its
/// directory's watch, and what each was handed and has not read yet.
#[derive(Debug, Default)]
struct Routes {
    /// Each watch's own: its kernel watch, its wakeup, its events.
    queues: BTreeMap<u64, Queue>,
    /// The number the next watch is given.
    next: u64,
    /// Room for one read's events.
    buffer: Vec<u8>,
}

/// One watch's place in the instance.
#[derive(Debug)]
struct Queue {
    /// The kernel's watch of its directory.
    watch: i32,
    /// What wakes it.
    wake: Ping,
    /// What another watch read for it, in the kernel's order.
    pending: Vec<Event>,
}

/// A watch of a directory through the thread's instance: the instance
/// held, and its place in it, given up as it is dropped.
#[derive(Debug)]
pub(super) struct Subscription {
    instance: Rc<Instance>,
    id: u64,
}

impl Instance {
    /// The thread's instance: the one a watch holds, or a new one.
    ///
    /// # Errors
    ///
    /// [`Error::Kernel`] of `inotify_init1` where the user holds as many
    /// instances as `max_user_instances` allows.
    fn of_this_thread() -> Result<Rc<Self>, Error> {
        if let Some(held) = INSTANCE.with_borrow(Weak::upgrade) {
            return Ok(held);
        }
        #[expect(
            clippy::disallowed_methods,
            reason = "the one watch of the file system makes its thread's one inotify instance (decision 0149, roadmap M22.622)"
        )]
        let made = Rc::new(Self {
            inotify: inotify::init(CreateFlags::NONBLOCK)
                .map_err(Error::kernel("inotify_init1"))?,
            routes: RefCell::new(Routes {
                buffer: vec![0; READ],
                ..Routes::default()
            }),
        });
        INSTANCE.set(Rc::downgrade(&made));
        Ok(made)
    }

    /// Each of `events` handed to the watches of its directory -- an
    /// overflow to every watch -- but `reader`'s, which it returns; each
    /// other watch handed some woken.
    fn routed(routes: &mut Routes, reader: u64, events: Vec<Event>) -> Vec<Event> {
        let mut own = Vec::new();
        for event in events {
            let overflow = event.mask.contains(EventFlags::Q_OVERFLOW);
            let watches = routes
                .queues
                .iter_mut()
                .filter(|(_, queue)| overflow || queue.watch == event.watch);
            for (&id, queue) in watches {
                if id == reader {
                    own.push(event.clone());
                } else {
                    queue.pending.push(event.clone());
                    queue.wake.ping();
                }
            }
        }
        own
    }
}

impl Subscription {
    /// The directory at `path` watched for `flags` through the thread's
    /// instance -- added to what the kernel's watch of it tells already --,
    /// `wake` sent where another watch reads events for it.
    ///
    /// # Errors
    ///
    /// [`Error::Kernel`] of `inotify_init1` (see [`Instance`]), and of
    /// `inotify_add_watch` where `path` names no directory that can be
    /// read or the user holds as many watches as `max_user_watches`
    /// allows.
    pub(super) fn of(path: &Path, flags: WatchFlags, wake: Ping) -> Result<Self, Error> {
        let instance = Instance::of_this_thread()?;
        let watch = inotify::add_watch(&instance.inotify, path, flags | WatchFlags::MASK_ADD)
            .map_err(Error::kernel("inotify_add_watch"))?;
        let id = {
            let mut routes = instance.routes.borrow_mut();
            let id = routes.next;
            routes.next += 1;
            routes.queues.insert(
                id,
                Queue {
                    watch,
                    wake,
                    pending: Vec::new(),
                },
            );
            id
        };
        Ok(Self { instance, id })
    }

    /// A descriptor of the instance of the watch's own, for the loop to
    /// wait on.
    ///
    /// # Errors
    ///
    /// [`Error::Kernel`] of `fcntl` where the process holds as many
    /// descriptors as it may.
    pub(super) fn descriptor(&self) -> Result<OwnedFd, Error> {
        atomos_syscall::io::dup(&self.instance.inotify).map_err(Error::kernel("fcntl"))
    }

    /// What was handed to the watch, then up to [`READS`] reads of the
    /// kernel's queue, each event of the watch's directory added to
    /// `events` in its order and every other one handed to its own;
    /// whether the kernel's queue was read empty.
    pub(super) fn read(&self, events: &mut Vec<Event>) -> Result<bool, Unreadable> {
        let mut routes = self.instance.routes.borrow_mut();
        events.extend(
            routes
                .queues
                .get_mut(&self.id)
                .map_or_default(|queue| std::mem::take(&mut queue.pending)),
        );
        for _ in 0..READS {
            let read = {
                let Routes { buffer, .. } = &mut *routes;
                match inotify::read_events(&self.instance.inotify, buffer) {
                    Ok(read) => read,
                    Err(Unreadable::Kernel(Errno::AGAIN)) => return Ok(true),
                    Err(unreadable) => return Err(unreadable),
                }
            };
            events.extend(Instance::routed(&mut routes, self.id, read));
        }
        Ok(false)
    }
}

impl Drop for Subscription {
    /// The watch's place given up, and the kernel's watch of its directory
    /// taken away where no other watch holds it.
    fn drop(&mut self) {
        let mut routes = self.instance.routes.borrow_mut();
        let watch = routes.queues.remove(&self.id).map(|queue| queue.watch);
        let last = watch.filter(|&watch| routes.queues.values().all(|queue| queue.watch != watch));
        if let Some(watch) = last {
            // The kernel may have ended it already, as its directory went
            // (`IN_IGNORED`): then there is nothing to take away.
            let _ = inotify::remove_watch(&self.instance.inotify, watch);
        }
    }
}

#[cfg(test)]
mod tests {
    use std::os::fd::AsRawFd as _;

    use atomos_syscall::fs::inotify::{EventFlags, WatchFlags};
    use atomos_syscall::malformed::Unreadable;
    use atomos_syscall_process::Errno;

    use super::{INSTANCE, Subscription};

    /// The kernel's watches of `subscription`'s instance, as fdinfo(5)
    /// lists them.
    fn kernel_watches(subscription: &Subscription) -> usize {
        std::fs::read_to_string(format!(
            "/proc/self/fdinfo/{}",
            subscription.instance.inotify.as_raw_fd()
        ))
        .expect("the descriptor's information")
        .lines()
        .filter(|line| line.starts_with("inotify wd:"))
        .count()
    }

    /// A watch of `path` for names made, its wakeup at hand.
    fn subscribed(path: &std::path::Path) -> (Subscription, crate::PingSource) {
        let (wake, woken) = crate::make_ping().expect("a wakeup");
        (
            Subscription::of(path, WatchFlags::CREATE, wake).expect("watched"),
            woken,
        )
    }

    /// Verifies: REQ-WATCH-10. Technique: state-transition. Oracle:
    /// observation, fdinfo(5). The watches of a thread share one instance;
    /// two of one directory are the kernel's one watch of it, which goes
    /// with the last of them; the instance goes with its last watch.
    #[test]
    fn a_thread_s_watches_share_one_instance_and_the_kernel_s_watch_of_a_directory() {
        let (one, other) = (
            tempfile::tempdir().expect("a directory"),
            tempfile::tempdir().expect("a directory"),
        );
        let (first, _woken_first) = subscribed(one.path());
        let (second, _woken_second) = subscribed(one.path());
        let (third, _woken_third) = subscribed(other.path());
        assert!(std::rc::Rc::ptr_eq(&first.instance, &third.instance));
        assert_eq!(kernel_watches(&first), 2);
        drop(second);
        assert_eq!(kernel_watches(&first), 2);
        drop(first);
        assert_eq!(kernel_watches(&third), 1);
        drop(third);
        assert!(INSTANCE.with_borrow(|held| held.upgrade().is_none()));
        // A new watch makes a new instance.
        let (again, _woken_again) = subscribed(one.path());
        assert_eq!(kernel_watches(&again), 1);
    }

    /// Verifies: REQ-WATCH-10. Technique: state-transition. Oracle:
    /// observation. The watch that reads the queue hands each event to
    /// the watches of its directory and wakes them -- both of a directory
    /// watched twice -- and the queue's overflow to every watch; an event
    /// of a kernel's watch no watch holds any more is dropped.
    #[test]
    fn events_read_by_one_watch_are_handed_to_the_watches_of_their_directory() {
        let (one, other) = (
            tempfile::tempdir().expect("a directory"),
            tempfile::tempdir().expect("a directory"),
        );
        let (reader, _woken_reader) = subscribed(one.path());
        let (twin, mut woken_twin) = subscribed(one.path());
        let (beside, mut woken_beside) = subscribed(other.path());
        std::fs::write(one.path().join("a"), b"").expect("made");
        std::fs::write(other.path().join("b"), b"").expect("made");
        let mut read = Vec::new();
        assert_eq!(reader.read(&mut read), Ok(true));
        let names = |events: &[atomos_syscall::fs::inotify::Event]| {
            events
                .iter()
                .map(|event| event.name.clone().unwrap_or_default())
                .collect::<Vec<_>>()
        };
        assert_eq!(names(&read), ["a"]);
        let mut woken = 0;
        for source in [&mut woken_twin, &mut woken_beside] {
            let mut tokens = crate::TokenFactory::new(crate::Token::first(1, 0).registration());
            let mut poll = crate::Poll::new().expect("a poll");
            crate::EventSource::register(source, &mut poll, &mut tokens).expect("registered");
            let mut ready = Vec::new();
            poll.wait(Some(std::time::Duration::ZERO), &mut ready)
                .expect("waited");
            woken += ready.len();
        }
        assert_eq!(woken, 2);
        let (mut twin_read, mut beside_read) = (Vec::new(), Vec::new());
        assert_eq!(twin.read(&mut twin_read), Ok(true));
        assert_eq!(beside.read(&mut beside_read), Ok(true));
        assert_eq!(
            (names(&twin_read), names(&beside_read)),
            (vec!["a".into()], vec!["b".into()])
        );
        // The overflow, every watch's; an unknown watch's event, nobody's.
        let mut routes = reader.instance.routes.borrow_mut();
        let overflow = atomos_syscall::fs::inotify::Event {
            watch: -1,
            mask: EventFlags::Q_OVERFLOW,
            cookie: 0,
            name: None,
        };
        let stray = atomos_syscall::fs::inotify::Event {
            watch: 9999,
            mask: EventFlags::CREATE,
            cookie: 0,
            name: Some("stray".into()),
        };
        let own = super::Instance::routed(&mut routes, reader.id, vec![overflow.clone(), stray]);
        assert_eq!(own, std::slice::from_ref(&overflow));
        for id in [twin.id, beside.id] {
            assert_eq!(routes.queues[&id].pending, std::slice::from_ref(&overflow));
        }
        drop(routes);
        // A read the kernel refuses: a buffer too small for the next event.
        let refused = {
            let mut routes = reader.instance.routes.borrow_mut();
            routes.buffer.truncate(8);
            drop(routes);
            std::fs::write(one.path().join("c"), b"").expect("made");
            reader.read(&mut Vec::new())
        };
        assert_eq!(refused, Err(Unreadable::Kernel(Errno::INVAL)));
    }

    /// Verifies: REQ-WATCH-8. Technique: boundary. Oracle: observation. A
    /// dispatch reads a bounded share of the kernel's queue and says
    /// whether it read it empty.
    #[test]
    fn a_dispatch_reads_a_bounded_share_of_the_queue() {
        let directory = tempfile::tempdir().expect("a directory");
        let (watch, _woken) = subscribed(directory.path());
        let mut events = Vec::new();
        assert_eq!(watch.read(&mut events), Ok(true));
        // More events than the reads of a dispatch hold: each at least
        // the header's 16 bytes and a name padded to 16.
        let many = super::READ * super::READS / 32 + 1;
        for number in 0..many {
            std::fs::create_dir(directory.path().join(format!("{number:015}"))).expect("made");
        }
        assert_eq!(watch.read(&mut events), Ok(false));
        assert!(events.len() < many, "{}", events.len());
        assert_eq!(watch.read(&mut events), Ok(true));
        assert_eq!(events.len(), many);
    }

    /// Verifies: REQ-WATCH-10. Technique: boundary. Oracle: observation.
    /// A watch's own descriptor waits on the one instance; a watch whose
    /// directory the kernel ended already is given up without an error.
    #[test]
    fn a_watch_s_descriptor_is_the_instance_s_and_an_ended_watch_is_given_up() {
        let root = tempfile::tempdir().expect("a directory");
        let path = root.path().join("ended");
        std::fs::create_dir(&path).expect("made");
        let (watch, _woken) = subscribed(&path);
        let descriptor = watch.descriptor().expect("its descriptor");
        assert_ne!(descriptor.as_raw_fd(), watch.instance.inotify.as_raw_fd());
        std::fs::remove_dir(&path).expect("removed");
        let mut events = Vec::new();
        assert_eq!(watch.read(&mut events), Ok(true));
        assert!(
            events
                .iter()
                .any(|event| event.mask.contains(EventFlags::IGNORED)),
            "{events:?}"
        );
        drop(watch);
    }
}
