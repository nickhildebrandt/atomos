// SPDX-License-Identifier: Apache-2.0

//! A virtual device known attached: its event node opened by the session,
//! heard as it happens rather than looked for again and again.
//!
//! A device's keys reach the session only once the compositor holds its
//! event node open: logind opens it for the compositor (`TakeDevice`)
//! once udev announced it and libinput asked for it, and from then on the
//! kernel keeps every event the device sends for that descriptor. So the
//! driver watches the directory of the event nodes for an opening
//! (inotify's `IN_OPEN`, which a watch of a directory hears for every file
//! in it) before it makes the device ([`Attaching::watch`]), reads which
//! node the kernel gave the device ([`node_of`]), and waits until that
//! node is opened ([`Attaching::attached`]): no opening can come before
//! the watch, and the wait ends on the opening itself.
//!
//! Nothing but logind opens a virtual device's node on an atomos machine:
//! udev reads what it tells of an input device from sysfs (its `input_id`
//! builtin), and opens a node only to set a keyboard's codes from its
//! hardware database, which holds nothing for the injector's vendor.

use std::os::fd::OwnedFd;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use atomos_syscall::event::{PollFd, PollFlags};
use atomos_syscall::fs::inotify::{self, CreateFlags, WatchFlags};
use atomos_syscall::io;
use atomos_syscall::time::Timespec;
use atomos_syscall_process::Errno;

/// Where the kernel's event nodes are.
pub const INPUT: &str = "/dev/input";

/// Where sysfs shows the input devices.
pub const CLASS: &str = "/sys/class/input";

/// The fixed head of an inotify event: its watch, its mask, its cookie and
/// the length of its name (`struct inotify_event`, inotify(7)).
const EVENT_HEAD: usize = 16;

/// Why a device was not known attached.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// The directory of event nodes was not watched, or its watch not
    /// read.
    #[error("{} could not be watched", directory.display())]
    Watched {
        /// The directory.
        directory: PathBuf,
        /// What the kernel answered.
        #[source]
        source: Errno,
    },
    /// sysfs names no event node for the device.
    #[error("{} names no event node", device.display())]
    NoNode {
        /// The device's directory in sysfs.
        device: PathBuf,
    },
    /// Nothing opened the node within the bound: no session reads the
    /// seat's devices.
    #[error("no session opened {node} within {} ms", within.as_millis())]
    Unopened {
        /// The node.
        node: String,
        /// The bound.
        within: Duration,
    },
}

/// The event node of the device `system_name` (`input7`, the name
/// [`atomos_syscall::uinput::Emitter::system_name`] answers) as `class`
/// ([`CLASS`]) shows it: the one `event<N>` beneath its directory.
///
/// # Errors
///
/// [`Error::NoNode`] where it shows none.
pub fn node_of(class: &Path, system_name: &str) -> Result<String, Error> {
    let device = class.join(system_name);
    std::fs::read_dir(&device)
        .ok()
        .and_then(|entries| {
            entries
                .filter_map(Result::ok)
                .filter_map(|entry| entry.file_name().into_string().ok())
                .find(|name| {
                    name.strip_prefix("event")
                        .is_some_and(|number| number.parse::<u32>().is_ok())
                })
        })
        .ok_or(Error::NoNode { device })
}

/// Whether `bytes`, events an inotify descriptor read, tell `node` opened:
/// an event of `IN_OPEN` whose name is the node's. A tail too short for its
/// event, which the kernel never writes, is passed over.
#[must_use]
pub fn opened(bytes: &[u8], node: &str) -> bool {
    let mut rest = bytes;
    while let Some(head) = rest.get(..EVENT_HEAD) {
        let word =
            |at: usize| u32::from_ne_bytes([head[at], head[at + 1], head[at + 2], head[at + 3]]);
        let (mask, length) = (word(4), usize::try_from(word(12)).unwrap_or(usize::MAX));
        let name = rest
            .get(EVENT_HEAD..EVENT_HEAD.saturating_add(length))
            .unwrap_or_default();
        // The name is padded with NULs to the event's length.
        let name = name.split(|byte| *byte == 0).next().unwrap_or_default();
        if mask & WatchFlags::OPEN.bits() != 0 && !name.is_empty() && name == node.as_bytes() {
            return true;
        }
        rest = rest
            .get(EVENT_HEAD.saturating_add(length)..)
            .unwrap_or_default();
    }
    false
}

/// A watch of the event nodes' directory for openings.
#[derive(Debug)]
pub struct Attaching {
    inotify: OwnedFd,
    directory: PathBuf,
}

impl Attaching {
    /// `directory` ([`INPUT`]) watched for every opening of a node in it --
    /// before the device to be attached is made.
    ///
    /// # Errors
    ///
    /// [`Error::Watched`].
    pub fn watch(directory: &Path) -> Result<Self, Error> {
        let failed = refused(directory);
        let inotify =
            inotify::init(CreateFlags::CLOEXEC | CreateFlags::NONBLOCK).map_err(&failed)?;
        inotify::add_watch(&inotify, directory, WatchFlags::OPEN).map_err(&failed)?;
        Ok(Self {
            inotify,
            directory: directory.to_owned(),
        })
    }

    /// Waits until `node` in the watched directory is opened, `within` at
    /// most: each wait for the watch's next openings bounded by what is
    /// left of it, and what they say read once they are there.
    ///
    /// # Errors
    ///
    /// [`Error::Unopened`] where the bound passed first, and
    /// [`Error::Watched`] where the watch did not read.
    pub fn attached(&self, node: &str, within: Duration) -> Result<(), Error> {
        let failed = refused(&self.directory);
        let deadline = Instant::now() + within;
        let mut bytes = vec![0_u8; 4_096];
        loop {
            let left = deadline.saturating_duration_since(Instant::now());
            let ready = io::retry_on_intr(|| {
                atomos_syscall::event::poll(
                    &mut [PollFd::new(&self.inotify, PollFlags::IN)],
                    Some(&Timespec::from(left)),
                )
            })
            .map_err(&failed)?;
            if ready == 0 {
                return Err(Error::Unopened {
                    node: node.to_owned(),
                    within,
                });
            }
            let read =
                io::retry_on_intr(|| io::read(&self.inotify, &mut bytes)).map_err(&failed)?;
            if opened(bytes.get(..read).unwrap_or_default(), node) {
                return Ok(());
            }
        }
    }
}

/// What a watch of `directory` that did not take or read says, `source` the
/// kernel's answer.
fn refused(directory: &Path) -> impl Fn(Errno) -> Error + '_ {
    move |source| Error::Watched {
        directory: directory.to_owned(),
        source,
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use atomos_syscall::fs::inotify::WatchFlags;
    use atomos_testkit::timeout::Timeout;

    use super::{Attaching, Error, node_of, opened};

    /// An inotify event of `mask` naming `name`, padded with NULs to
    /// `length`.
    fn event(mask: u32, name: &str, length: u32) -> Vec<u8> {
        let mut bytes = Vec::new();
        bytes.extend(1_i32.to_ne_bytes());
        bytes.extend(mask.to_ne_bytes());
        bytes.extend(0_u32.to_ne_bytes());
        bytes.extend(length.to_ne_bytes());
        let mut name = name.as_bytes().to_vec();
        name.resize(usize::try_from(length).expect("small"), 0);
        bytes.extend(name);
        bytes
    }

    #[test]
    fn an_opening_of_the_node_is_told_and_nothing_else_is() {
        let open = WatchFlags::OPEN.bits();
        let modified = WatchFlags::MODIFY.bits();
        let mut bytes = event(open, "event3", 16);
        bytes.extend(event(modified, "event7", 16));
        bytes.extend(event(open, "event7", 16));
        assert!(opened(&bytes, "event7"));
        assert!(opened(&bytes, "event3"));
        assert!(!opened(&bytes, "event"));
        assert!(!opened(&event(modified, "event7", 16), "event7"));
        // The directory's own opening names nothing; a tail too short is
        // passed over.
        assert!(!opened(&event(open, "", 0), ""));
        assert!(!opened(&event(open, "event7", 16)[..20], "event7"));
        assert!(!opened(&[], "event7"));
    }

    #[test]
    fn a_device_s_node_is_the_one_event_beneath_it() {
        let class = tempfile::tempdir().expect("a directory");
        for path in [
            "input7/event12",
            "input7/capabilities",
            "input7/eventual",
            "input8",
        ] {
            std::fs::create_dir_all(class.path().join(path)).expect("made");
        }
        assert_eq!(node_of(class.path(), "input7").expect("found"), "event12");
        let none = node_of(class.path(), "input8").expect_err("none");
        assert_eq!(
            none.to_string(),
            format!(
                "{} names no event node",
                class.path().join("input8").display()
            )
        );
        assert!(matches!(
            node_of(class.path(), "input9"),
            Err(Error::NoNode { .. })
        ));
    }

    #[test]
    fn a_node_opened_after_the_watch_is_heard_and_one_never_opened_is_not() {
        let directory = tempfile::tempdir().expect("a directory");
        let node = directory.path().join("event4");
        std::fs::write(&node, b"").expect("made");
        std::fs::write(directory.path().join("event5"), b"").expect("made");
        let attaching = Attaching::watch(directory.path()).expect("watched");
        // Another node opened first, then the device's.
        std::fs::File::open(directory.path().join("event5")).expect("opened");
        std::fs::File::open(&node).expect("opened");
        attaching
            .attached("event4", Timeout::Answer.duration())
            .expect("attached");
        let unopened = attaching
            .attached("event4", Duration::ZERO)
            .expect_err("not again");
        assert_eq!(unopened.to_string(), "no session opened event4 within 0 ms");
        // Another node's opening read is no attachment: the wait goes on
        // until its bound.
        std::fs::File::open(directory.path().join("event5")).expect("opened");
        let other = attaching
            .attached("event4", Duration::ZERO)
            .expect_err("another node");
        assert!(matches!(other, Error::Unopened { .. }), "{other:?}");
        let missing = directory.path().join("missing");
        let unwatched = Attaching::watch(&missing).expect_err("missing");
        assert_eq!(
            unwatched.to_string(),
            format!("{} could not be watched", missing.display())
        );
    }
}
