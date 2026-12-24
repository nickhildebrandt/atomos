// SPDX-License-Identifier: Apache-2.0

//! Which piece of work runs when: one queue for each device that work
//! writes to, the devices in parallel with one another and the work of
//! one device one after another (the owner's Q-629 e: copies to one disk
//! side by side make it seek, as long-standing reports of other file
//! managers say, Launchpad bug 306630). Within one piece of work, the
//! files go by as many streams as the device takes ([`streams`]).

use std::collections::{BTreeMap, VecDeque};
use std::num::NonZeroUsize;
use std::path::PathBuf;

/// How many files are copied at once to a solid-state drive, and to a
/// device the kernel lists no queue for -- a file system of several
/// devices, as ZFS, btrfs over more than one, or one in memory: four,
/// where the research measured 1.75 to 1.96 times one stream's speed on
/// small files (operations-robustness §3.6), measured again on ZFS by
/// roadmap M12.88's measurements.
const SOLID: NonZeroUsize = match NonZeroUsize::new(4) {
    Some(four) => four,
    None => NonZeroUsize::MIN,
};

/// How many files are best copied at once to `device`, as the kernel's
/// `/sys/dev/block` says it: one to a rotating disk, a USB stick or a
/// card, several to a solid-state drive (the owner's Q-629 e). The
/// service reads it -- the job's helper reaches no `/sys`.
#[must_use]
pub fn streams(device: u64) -> NonZeroUsize {
    // `makedev(3)`'s layout of a device number.
    let major = ((device >> 8) & 0xfff) | ((device >> 32) & !0xfff);
    let minor = (device & 0xff) | ((device >> 12) & !0xff);
    let block = PathBuf::from(format!("/sys/dev/block/{major}:{minor}"));
    // A partition's queue and removability are its disk's.
    let said = |name: &str| {
        std::fs::read_to_string(block.join(name))
            .or_else(|_| std::fs::read_to_string(block.join("..").join(name)))
            .ok()
    };
    streams_of(
        said("queue/rotational").as_deref(),
        said("removable").as_deref(),
    )
}

/// How many streams a device takes, as its queue's `rotational` and its
/// `removable` say: one where either says 1, [`SOLID`] otherwise and
/// where neither is known.
fn streams_of(rotational: Option<&str>, removable: Option<&str>) -> NonZeroUsize {
    if [rotational, removable]
        .iter()
        .any(|said| said.is_some_and(|said| said.trim() == "1"))
    {
        NonZeroUsize::MIN
    } else {
        SOLID
    }
}

/// The queues, by the device each writes to.
#[derive(Debug, Default)]
pub struct Queues {
    /// Each device's running work, then what waits for it.
    devices: BTreeMap<u64, VecDeque<String>>,
}

impl Queues {
    /// Work `id` queued for `device`: whether it runs at once, its device
    /// free.
    pub fn queued(&mut self, device: u64, id: String) -> bool {
        let queue = self.devices.entry(device).or_default();
        queue.push_back(id);
        queue.len() == 1
    }

    /// The running work of `device` ended, or work `id` left its queue
    /// before it ran: the work to run next on the device, where one waits
    /// and the one that left was running.
    pub fn left(&mut self, device: u64, id: &str) -> Option<String> {
        let queue = self.devices.get_mut(&device)?;
        let position = queue.iter().position(|queued| queued == id)?;
        queue.remove(position);
        let next = queue.front().filter(|_| position == 0).cloned();
        if queue.is_empty() {
            self.devices.remove(&device);
        }
        next
    }

    /// Whether any work runs or waits.
    #[must_use]
    pub fn busy(&self) -> bool {
        !self.devices.is_empty()
    }

    /// The work waiting, not running, on every device.
    pub fn waiting(&self) -> impl Iterator<Item = &str> {
        self.devices
            .values()
            .flat_map(|queue| queue.iter().skip(1).map(String::as_str))
    }
}

#[cfg(test)]
mod tests {
    use std::num::NonZeroUsize;

    use super::{Queues, streams, streams_of};

    /// Verifies: REQ-OPS-7. Technique: state-transition. Oracle:
    /// specification.
    #[test]
    fn work_for_one_device_runs_one_after_another_and_devices_side_by_side() {
        let mut queues = Queues::default();
        assert!(!queues.busy());
        assert!(queues.queued(1, "a".to_owned()));
        assert!(!queues.queued(1, "b".to_owned()));
        assert!(!queues.queued(1, "c".to_owned()));
        assert!(queues.queued(2, "x".to_owned()));
        assert_eq!(queues.waiting().collect::<Vec<_>>(), ["b", "c"]);
        // One that waits leaves: nothing new runs.
        assert_eq!(queues.left(1, "c"), None);
        assert_eq!(queues.left(1, "a"), Some("b".to_owned()));
        assert_eq!(queues.left(1, "b"), None);
        assert_eq!(queues.left(1, "b"), None);
        assert_eq!(queues.left(2, "nothing"), None);
        assert!(queues.busy());
        assert_eq!(queues.left(2, "x"), None);
        assert!(!queues.busy());
        assert!(queues.queued(1, "d".to_owned()));
    }

    /// Verifies: REQ-OPS-7. Technique: decision-table. Oracle:
    /// specification (the owner's Q-629 e).
    #[test]
    fn one_stream_goes_to_a_rotating_or_removable_device_and_four_to_others() {
        let four = NonZeroUsize::new(4).expect("four");
        for (rotational, removable, expected) in [
            (Some("1\n"), Some("0\n"), NonZeroUsize::MIN),
            (Some("0\n"), Some("1\n"), NonZeroUsize::MIN),
            (Some("0\n"), Some("0\n"), four),
            (None, None, four),
        ] {
            assert_eq!(streams_of(rotational, removable), expected);
        }
        // No device numbered 0 has a queue the kernel lists.
        assert_eq!(streams(0), four);
        let root =
            std::fs::metadata("/").map(|metadata| std::os::unix::fs::MetadataExt::dev(&metadata));
        let root = streams(root.expect("the root")).get();
        assert!(root == 1 || root == 4, "{root}");
    }
}
