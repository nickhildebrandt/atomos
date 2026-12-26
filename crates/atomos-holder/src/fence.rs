// SPDX-License-Identifier: Apache-2.0

//! The fence: what stops a workload this machine may no longer run, done by
//! a process of its own -- no network, the right to write the pods' control
//! groups and to reset the machine, and nothing else -- that the holding
//! process, which has the network and no privilege, asks over a local
//! socket (as the time service's steerer is asked, decision 0207).
//!
//! **A fence** ([`Pods::fence`]) freezes each pod's control group
//! (`cgroup.freeze`) and kills everything in it (`cgroup.kill`), then waits
//! for the kernel to say it is empty (`populated 0` in `cgroup.events`,
//! whose change the kernel signals as `POLLPRI`) -- within the holder's
//! margin `m_stop` of decision 0127, half the watchdog's interval. Frozen
//! first, so that a container the kubelet starts again in the pod -- as it
//! does whatever the API says, a partition among it -- starts frozen: a
//! group is frozen while any group above it is (cgroup-v2(7)), and stays so
//! until the holder thaws it ([`Pods::thaw`]) as it promotes. A kill the
//! kernel does not confirm in time -- a process in uninterruptible I/O --
//! resets the machine, with no shutdown, which could wait on that very I/O
//! (replication-review §2.4.2; cluster-secrets §4.14 rule 4).
//!
//! **The deadline** is the asker's, on the boot clock that is the
//! machine's alone (`CLOCK_BOOTTIME`): the end of the belief the pods ran
//! under, carried in the request -- never counted from the fence's own
//! start, which systemd may make late, or after another fence it asked
//! first. A kill not confirmed by then, or by the holder's margin from the
//! fence's start where that comes first, resets the machine; a deadline
//! already past confirms only a group that is empty already.
//!
//! **A pod with no group** is not there yet: the kubelet has not made its
//! group, and may still start it. It is never answered as stopped
//! ([`Reply::Absent`]), and its asker fences it again until the API says
//! the pod is gone, or bound to another machine.
//!
//! It acts on the pods' control groups alone: it is handed uids
//! ([`Uid`]), never a path, and finds each pod's group where the kubelet
//! makes it, under the pods' slice it is given -- systemd's driver names a
//! pod's slice by the pod's quality of service and its uid.
//!
//! **The protocol** is one request a connection, read to its end: `F`, the
//! deadline in nanoseconds of the boot clock (eight bytes, big-endian) and
//! up to [`MOST_PODS`] uids to fence, or `T` and one uid to thaw; one byte
//! the reply ([`Reply`]). A fence the kernel does not confirm is answered
//! by the machine's reset, never by a reply.

use std::fs::OpenOptions;
use std::io::{self, Read as _, Seek as _, Write as _};
use std::os::fd::AsFd;
use std::path::{Path, PathBuf};
use std::time::Duration;

use atomos_kubernetes::pod::Uid;
use atomos_syscall::event::{PollFd, PollFlags, poll};
use atomos_syscall::time::Timespec;

/// The most pods one request fences: what a machine holds of a site's
/// guarded workloads, and more.
pub const MOST_PODS: usize = 64;

/// The bytes of a fence's deadline: nanoseconds of the boot clock, as an
/// unsigned 64-bit number -- some 584 years of uptime.
pub const DEADLINE_LENGTH: usize = 8;

/// The longest request: its kind, a fence's deadline and [`MOST_PODS`]
/// uids.
pub const REQUEST_LENGTH: usize = 1 + DEADLINE_LENGTH + MOST_PODS * Uid::LENGTH;

/// Why a record is no request, or a byte no reply.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Malformed {
    /// It is empty.
    #[error("the record is empty")]
    Empty,
    /// Its first byte names no request or reply.
    #[error("the record's kind {0:#04x} is none of the fence's")]
    Kind(u8),
    /// Its uids are not whole, or more than [`MOST_PODS`], or none -- or a
    /// fence's deadline is not whole.
    #[error("the record's {0} bytes of uids are not one to {MOST_PODS} whole uids")]
    Length(usize),
    /// A uid is none the API gives.
    #[error("the record's uid {0:?} is none")]
    Uid(String),
}

/// Why the fence gave the holding process no reply.
#[derive(Debug, thiserror::Error)]
pub enum Unanswered {
    /// Its socket could not be connected to.
    #[error("the fence could not be reached")]
    Unreached(#[source] std::io::Error),
    /// The request could not be written whole.
    #[error("the request could not be sent to the fence")]
    Unsent(#[source] std::io::Error),
    /// No answer came within the bound.
    #[error("the fence did not answer within {0:?}")]
    Late(std::time::Duration),
    /// The connection failed while the answer was read.
    #[error("the fence's connection failed")]
    Broken(#[source] std::io::Error),
    /// The answer is none the fence gives.
    #[error("the fence answered no reply")]
    Unreadable(#[source] Malformed),
}

/// What the holding process asks of the fence.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Request {
    /// Freeze and kill the pods' groups, and confirm each empty by the
    /// deadline.
    Fence {
        /// The pods.
        uids: Vec<Uid>,
        /// The moment of the boot clock by which each kill is confirmed, or
        /// the machine reset.
        deadline: Duration,
    },
    /// Thaw the pod's group: it may run here again.
    Thaw(Uid),
}

impl Request {
    /// The request as a record.
    #[must_use]
    pub fn written(&self) -> Vec<u8> {
        let mut record = Vec::with_capacity(REQUEST_LENGTH);
        let uids = match self {
            Self::Fence { uids, deadline } => {
                record.push(b'F');
                let nanoseconds = u64::try_from(deadline.as_nanos()).unwrap_or(u64::MAX);
                record.extend_from_slice(&nanoseconds.to_be_bytes());
                uids.as_slice()
            }
            Self::Thaw(uid) => {
                record.push(b'T');
                std::slice::from_ref(uid)
            }
        };
        for uid in uids {
            record.extend_from_slice(uid.as_str().as_bytes());
        }
        record
    }

    /// The request `input`, a record, is.
    ///
    /// # Errors
    ///
    /// [`Malformed`] where it is empty, of no kind of the fence's, a
    /// fence's deadline is not whole, or its uids are not whole, too many,
    /// none, or not uids.
    pub fn read(input: &[u8]) -> Result<Self, Malformed> {
        let (&kind, rest) = input.split_first().ok_or(Malformed::Empty)?;
        let (most, deadline, rest) = match kind {
            b'F' => {
                let (deadline, uids) = rest
                    .split_first_chunk::<DEADLINE_LENGTH>()
                    .ok_or(Malformed::Length(rest.len()))?;
                (
                    MOST_PODS,
                    Duration::from_nanos(u64::from_be_bytes(*deadline)),
                    uids,
                )
            }
            b'T' => (1, Duration::ZERO, rest),
            other => return Err(Malformed::Kind(other)),
        };
        if rest.is_empty()
            || !rest.len().is_multiple_of(Uid::LENGTH)
            || rest.len() > most * Uid::LENGTH
        {
            return Err(Malformed::Length(rest.len()));
        }
        let uids = rest
            .chunks(Uid::LENGTH)
            .map(|chunk| {
                std::str::from_utf8(chunk)
                    .ok()
                    .and_then(Uid::read)
                    .ok_or_else(|| Malformed::Uid(String::from_utf8_lossy(chunk).into_owned()))
            })
            .collect::<Result<Vec<_>, _>>()?;
        Ok(match kind {
            b'T' => Self::Thaw(uids.into_iter().next().ok_or(Malformed::Length(0))?),
            _ => Self::Fence { uids, deadline },
        })
    }
}

/// The fence's answer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Reply {
    /// Every pod's group is empty, and frozen; or it is gone.
    Stopped,
    /// Every group there is empty and frozen, and a pod has none yet: not
    /// there yet, never stopped -- the kubelet may still make its group and
    /// start it.
    Absent,
    /// The pod's group is thawed, or gone.
    Thawed,
    /// A kill was not confirmed, and the machine's reset was refused: the
    /// fence has not the right it needs, which its unit grants.
    Unconfirmed,
    /// The request was none, or the group could not be thawed.
    Refused,
}

impl Reply {
    /// The reply as its byte.
    #[must_use]
    pub const fn written(self) -> [u8; 1] {
        [match self {
            Self::Stopped => b'S',
            Self::Absent => b'A',
            Self::Thawed => b'T',
            Self::Unconfirmed => b'U',
            Self::Refused => b'R',
        }]
    }

    /// The reply `input` is.
    ///
    /// # Errors
    ///
    /// [`Malformed`] where it is empty, longer than a byte, or no reply.
    pub fn read(input: &[u8]) -> Result<Self, Malformed> {
        match input {
            [] => Err(Malformed::Empty),
            [b'S'] => Ok(Self::Stopped),
            [b'A'] => Ok(Self::Absent),
            [b'T'] => Ok(Self::Thawed),
            [b'U'] => Ok(Self::Unconfirmed),
            [b'R'] => Ok(Self::Refused),
            [other] => Err(Malformed::Kind(*other)),
            longer => Err(Malformed::Length(longer.len())),
        }
    }
}

/// What a fence came to.
#[derive(Debug)]
pub enum Fenced {
    /// Every group is empty and frozen, or gone.
    Stopped,
    /// Every group there is empty and frozen, or gone, and a pod has no
    /// group yet.
    Absent,
    /// The group's kill was not confirmed within the deadline: the machine
    /// is to be reset.
    Unconfirmed {
        /// The group.
        group: PathBuf,
        /// Why: what the kernel answered, or that the deadline passed.
        why: io::Error,
    },
}

/// The pods' control groups, under the pods' slice the kubelet makes.
#[derive(Debug, Clone)]
pub struct Pods {
    root: PathBuf,
    prefix: String,
}

impl Pods {
    /// The pods under `root`, the pods' slice: with systemd's driver, a
    /// directory `<prefix>.slice` whose pods are `<prefix>-pod<uid>.slice`
    /// (guaranteed), or under `<prefix>-burstable.slice` and
    /// `<prefix>-besteffort.slice` by their class.
    #[must_use]
    pub fn new(root: &Path) -> Self {
        let prefix = root
            .file_name()
            .and_then(|name| name.to_str())
            .map_or("", |name| name.trim_end_matches(".slice"))
            .to_owned();
        Self {
            root: root.to_owned(),
            prefix,
        }
    }

    /// The control group of the pod `uid`, where the kubelet made one.
    #[must_use]
    pub fn group(&self, uid: &Uid) -> Option<PathBuf> {
        let prefix = &self.prefix;
        let pod = uid.escaped();
        [
            self.root.join(format!("{prefix}-pod{pod}.slice")),
            self.root
                .join(format!("{prefix}-burstable.slice"))
                .join(format!("{prefix}-burstable-pod{pod}.slice")),
            self.root
                .join(format!("{prefix}-besteffort.slice"))
                .join(format!("{prefix}-besteffort-pod{pod}.slice")),
        ]
        .into_iter()
        .find(|group| group.is_dir())
    }

    /// Every pod of `uids` frozen and killed, and each confirmed empty by
    /// `deadline` of the boot clock `now` reads -- absent where one has no
    /// group yet.
    #[must_use]
    pub fn fence(
        &self,
        uids: &[Uid],
        deadline: Duration,
        now: &mut dyn FnMut() -> Duration,
    ) -> Fenced {
        let groups: Vec<PathBuf> = uids.iter().filter_map(|uid| self.group(uid)).collect();
        let absent = groups.len() < uids.len();
        // Every group frozen and killed before any is waited for: the kills
        // run at once, and the slowest bounds the wait.
        for group in &groups {
            if let Err(why) = written(group, "cgroup.freeze").and(written(group, "cgroup.kill"))
                && !gone(&why)
            {
                return Fenced::Unconfirmed {
                    group: group.clone(),
                    why,
                };
            }
        }
        for group in groups {
            match emptied(&group, deadline, now) {
                Err(why) if !gone(&why) => return Fenced::Unconfirmed { group, why },
                _ => {}
            }
        }
        if absent {
            Fenced::Absent
        } else {
            Fenced::Stopped
        }
    }

    /// The pod `uid`'s group thawed, where the kubelet made one.
    ///
    /// # Errors
    ///
    /// What the kernel answered where it could not be thawed.
    pub fn thaw(&self, uid: &Uid) -> Result<(), io::Error> {
        match self.group(uid) {
            Some(group) => match write_to(&group.join("cgroup.freeze"), b"0") {
                Err(error) if gone(&error) => Ok(()),
                other => other,
            },
            None => Ok(()),
        }
    }
}

/// Whether `error` says the group is gone: not there when it was opened
/// (`ENOENT`), or removed while it was open (`ENODEV`) -- the kernel
/// removes only an empty group, so a group gone is one emptied.
fn gone(error: &io::Error) -> bool {
    error.kind() == io::ErrorKind::NotFound
        || atomos_syscall_process::Errno::from_io_error(error)
            == Some(atomos_syscall_process::Errno::NODEV)
}

/// `1` written to the group's `file`.
fn written(group: &Path, file: &str) -> Result<(), io::Error> {
    write_to(&group.join(file), b"1")
}

/// `value` written to `path`, a file of the kernel's that is there: never
/// made.
fn write_to(path: &Path, value: &[u8]) -> Result<(), io::Error> {
    OpenOptions::new().write(true).open(path)?.write_all(value)
}

/// Whether the group is empty by `deadline`: its `cgroup.events` read, and
/// read again each time the kernel signals a change, until it says
/// `populated 0` -- a group gone is empty.
fn emptied(
    group: &Path,
    deadline: Duration,
    now: &mut dyn FnMut() -> Duration,
) -> Result<(), io::Error> {
    let mut events = match std::fs::File::open(group.join("cgroup.events")) {
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(()),
        opened => opened?,
    };
    let mut said = String::new();
    events.read_to_string(&mut said)?;
    while !said.lines().any(|line| line == "populated 0") {
        let left = deadline.saturating_sub(now());
        if left.is_zero() || !changed(&events, left)? {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "the kernel did not say the group empty in time",
            ));
        }
        // Read again from its start: the kernel writes the file anew.
        said.clear();
        events
            .rewind()
            .and_then(|()| events.read_to_string(&mut said))?;
    }
    Ok(())
}

/// Whether `events` changed within `left`: the kernel's `POLLPRI` on it.
fn changed(events: &impl AsFd, left: Duration) -> Result<bool, io::Error> {
    let mut descriptors = [PollFd::new(events, PollFlags::PRI)];
    let within = Timespec {
        tv_sec: i64::try_from(left.as_secs()).unwrap_or(i64::MAX),
        tv_nsec: i64::from(left.subsec_nanos()),
    };
    Ok(poll(&mut descriptors, Some(&within))? > 0)
}

#[cfg(test)]
mod tests {
    use std::path::Path;
    use std::time::{Duration, Instant};

    use atomos_kubernetes::pod::Uid;
    use proptest::prelude::{any, prop_assert_eq, proptest};

    use super::{Fenced, MOST_PODS, Malformed, Pods, REQUEST_LENGTH, Reply, Request};

    const UID: &str = "7c9d1e5a-0b6f-4c3a-9a51-2f7e0c1d2b3a";

    #[test]
    fn a_group_not_there_or_removed_while_open_is_gone_and_no_other_error() {
        // Partition of the kernel's answers (rule 5's confirmation): a
        // group the kernel removed was empty; any other error confirms
        // nothing.
        let errno = |number: atomos_syscall_process::Errno| {
            std::io::Error::from_raw_os_error(number.raw_os_error())
        };
        assert!(super::gone(&errno(atomos_syscall_process::Errno::NOENT)));
        assert!(super::gone(&errno(atomos_syscall_process::Errno::NODEV)));
        assert!(!super::gone(&errno(atomos_syscall_process::Errno::BUSY)));
        assert!(!super::gone(&std::io::Error::other("no number")));
    }

    fn uid(text: &str) -> Uid {
        Uid::read(text).expect("a uid")
    }

    /// A pods' slice as the kubelet lays it out, in a test's directory: one
    /// pod of each class, each group's files as the kernel shows them.
    fn slice(directory: &Path, populated: u8) -> (Pods, [Uid; 3]) {
        let root = directory.join("workload-kubepods.slice");
        let uids = [
            uid("00000000-0000-0000-0000-000000000001"),
            uid("00000000-0000-0000-0000-000000000002"),
            uid("00000000-0000-0000-0000-000000000003"),
        ];
        let groups = [
            root.join("workload-kubepods-pod00000000_0000_0000_0000_000000000001.slice"),
            root.join("workload-kubepods-burstable.slice")
                .join("workload-kubepods-burstable-pod00000000_0000_0000_0000_000000000002.slice"),
            root.join("workload-kubepods-besteffort.slice")
                .join("workload-kubepods-besteffort-pod00000000_0000_0000_0000_000000000003.slice"),
        ];
        for group in &groups {
            std::fs::create_dir_all(group).expect("made");
            std::fs::write(group.join("cgroup.freeze"), "0").expect("written");
            std::fs::write(group.join("cgroup.kill"), "").expect("written");
            std::fs::write(
                group.join("cgroup.events"),
                format!("populated {populated}\nfrozen 0\n"),
            )
            .expect("written");
        }
        (Pods::new(&root), uids)
    }

    fn boot_clock() -> impl FnMut() -> Duration {
        let start = Instant::now();
        move || start.elapsed()
    }

    /// Verifies: REQ-REPLICATION-22. Technique: partition. Oracle: specification.
    #[test]
    fn a_pod_s_group_is_found_where_the_kubelet_makes_it_by_its_class() {
        let directory = tempfile::tempdir().expect("a directory");
        let (pods, uids) = slice(directory.path(), 0);
        for uid in &uids {
            let group = pods.group(uid).expect("its group");
            assert!(
                group.to_string_lossy().contains(&uid.escaped()),
                "{}",
                group.display()
            );
        }
        assert_eq!(pods.group(&uid(UID)), None);
    }

    /// Verifies: REQ-REPLICATION-17. Technique: state-transition. Oracle: specification.
    #[test]
    fn a_fence_freezes_and_kills_each_group_and_is_confirmed_by_its_events() {
        let directory = tempfile::tempdir().expect("a directory");
        let (pods, uids) = slice(directory.path(), 0);
        let fenced = pods.fence(&uids, Duration::from_secs(1), &mut boot_clock());
        assert!(matches!(fenced, Fenced::Stopped), "{fenced:?}");
        for uid in &uids {
            let group = pods.group(uid).expect("its group");
            assert_eq!(
                std::fs::read_to_string(group.join("cgroup.freeze")).expect("read"),
                "1"
            );
            assert_eq!(
                std::fs::read_to_string(group.join("cgroup.kill")).expect("read"),
                "1"
            );
        }
        // Thawed again, one at a time.
        pods.thaw(&uids[1]).expect("thawed");
        let group = pods.group(&uids[1]).expect("its group");
        assert_eq!(
            std::fs::read_to_string(group.join("cgroup.freeze")).expect("read"),
            "0"
        );
        // A pod with no group is not there yet, never stopped -- alone or
        // beside one that is stopped -- and thawed already.
        assert!(matches!(
            pods.fence(&[uid(UID)], Duration::ZERO, &mut boot_clock()),
            Fenced::Absent
        ));
        assert!(matches!(
            pods.fence(
                &[uids[0].clone(), uid(UID)],
                Duration::from_secs(1),
                &mut boot_clock()
            ),
            Fenced::Absent
        ));
        pods.thaw(&uid(UID)).expect("nothing to thaw");
    }

    /// Verifies: REQ-REPLICATION-17. Technique: boundary. Oracle: specification.
    #[test]
    fn a_kill_the_kernel_does_not_confirm_by_the_deadline_is_unconfirmed() {
        let directory = tempfile::tempdir().expect("a directory");
        let (pods, uids) = slice(directory.path(), 1);
        let mut clock = boot_clock();
        let fenced = pods.fence(&uids[..1], Duration::from_millis(50), &mut clock);
        let Fenced::Unconfirmed { group, why } = fenced else {
            panic!("confirmed: {fenced:?}");
        };
        assert_eq!(Some(group), pods.group(&uids[0]));
        assert_eq!(why.kind(), std::io::ErrorKind::TimedOut);
        // The wait ran to the deadline, and not much past it.
        assert!(clock() >= Duration::from_millis(50));
        // A deadline already past waits for nothing.
        assert!(matches!(
            pods.fence(&uids[..1], Duration::ZERO, &mut boot_clock()),
            Fenced::Unconfirmed { .. }
        ));
    }

    /// Verifies: REQ-REPLICATION-17. Technique: fault-injection. Oracle: specification.
    #[test]
    fn a_group_that_cannot_be_written_or_read_is_unconfirmed_and_one_gone_is_stopped() {
        let directory = tempfile::tempdir().expect("a directory");
        let (pods, uids) = slice(directory.path(), 0);
        let group = pods.group(&uids[0]).expect("its group");
        // The kill cannot be written: a directory where the file is.
        std::fs::remove_file(group.join("cgroup.kill")).expect("removed");
        std::fs::create_dir(group.join("cgroup.kill")).expect("made");
        assert!(matches!(
            pods.fence(&uids[..1], Duration::from_secs(1), &mut boot_clock()),
            Fenced::Unconfirmed { .. }
        ));
        // Neither the thaw.
        std::fs::remove_file(group.join("cgroup.freeze")).expect("removed");
        std::fs::create_dir(group.join("cgroup.freeze")).expect("made");
        assert!(pods.thaw(&uids[0]).is_err());
        // Its files gone with it as the kubelet removes it: stopped.
        let group = pods.group(&uids[1]).expect("its group");
        for file in ["cgroup.freeze", "cgroup.kill", "cgroup.events"] {
            std::fs::remove_file(group.join(file)).expect("removed");
        }
        assert!(matches!(
            pods.fence(&uids[1..2], Duration::from_secs(1), &mut boot_clock()),
            Fenced::Stopped
        ));
        pods.thaw(&uids[1]).expect("nothing to thaw");
        // Its events unreadable: a directory where the file is.
        let group = pods.group(&uids[2]).expect("its group");
        std::fs::remove_file(group.join("cgroup.events")).expect("removed");
        std::fs::create_dir(group.join("cgroup.events")).expect("made");
        assert!(matches!(
            pods.fence(&uids[2..], Duration::from_secs(1), &mut boot_clock()),
            Fenced::Unconfirmed { .. }
        ));
    }

    /// Verifies: REQ-REPLICATION-17. Technique: fault-injection. Oracle: specification.
    #[test]
    fn events_signalled_changed_that_cannot_be_read_again_are_unconfirmed() {
        let directory = tempfile::tempdir().expect("a directory");
        let (pods, uids) = slice(directory.path(), 1);
        let events = pods
            .group(&uids[0])
            .expect("its group")
            .join("cgroup.events");
        // A pipe in the file's place: its writer's end is a change to poll
        // (POLLHUP, said whatever was asked for), and a pipe is never read
        // from its start again.
        std::fs::remove_file(&events).expect("removed");
        atomos_syscall::fs::mknodat(
            atomos_syscall::fs::CWD,
            &events,
            atomos_syscall::fs::FileType::Fifo,
            atomos_syscall::fs::Mode::from_raw_mode(0o600),
            0,
        )
        .expect("a pipe");
        let writing = {
            let events = events.clone();
            std::thread::spawn(move || std::fs::write(events, "populated 1\n"))
        };
        let fenced = pods.fence(&uids[..1], Duration::from_secs(60), &mut boot_clock());
        writing.join().expect("the writer").expect("written");
        assert!(
            matches!(&fenced, Fenced::Unconfirmed { why, .. }
                if why.kind() == std::io::ErrorKind::NotSeekable),
            "{fenced:?}"
        );
    }

    /// Verifies: REQ-REPLICATION-22. Technique: partition. Oracle: specification.
    #[test]
    fn requests_and_replies_are_read_as_written() {
        let fence = Request::Fence {
            uids: vec![uid(UID), uid("00000000-0000-0000-0000-000000000001")],
            deadline: Duration::new(4_000, 123_456_789),
        };
        let written = fence.written();
        assert_eq!(
            written[..9],
            [b'F', 0, 0, 0x03, 0xa3, 0x59, 0xf0, 0x0d, 0x15]
        );
        assert_eq!(Request::read(&written), Ok(fence));
        let thaw = Request::Thaw(uid(UID));
        assert_eq!(thaw.written()[0], b'T');
        assert_eq!(Request::read(&thaw.written()), Ok(thaw));
        for reply in [
            Reply::Stopped,
            Reply::Absent,
            Reply::Thawed,
            Reply::Unconfirmed,
            Reply::Refused,
        ] {
            assert_eq!(Reply::read(&reply.written()), Ok(reply));
        }
        let most = Request::Fence {
            uids: vec![uid(UID); MOST_PODS],
            deadline: Duration::MAX,
        };
        assert_eq!(most.written().len(), REQUEST_LENGTH);
        // A deadline past what the record holds is read as its most.
        assert_eq!(
            Request::read(&most.written()),
            Ok(Request::Fence {
                uids: vec![uid(UID); MOST_PODS],
                deadline: Duration::from_nanos(u64::MAX),
            })
        );
    }

    /// Verifies: REQ-REPLICATION-22. Technique: boundary. Oracle: specification.
    #[test]
    fn a_record_that_is_no_request_is_refused_by_its_cause() {
        assert_eq!(Request::read(b""), Err(Malformed::Empty));
        assert_eq!(Request::read(b"X"), Err(Malformed::Kind(b'X')));
        assert_eq!(Request::read(b"F"), Err(Malformed::Length(0)));
        assert_eq!(Request::read(b"F1234567"), Err(Malformed::Length(7)));
        assert_eq!(Request::read(b"F12345678"), Err(Malformed::Length(0)));
        let fence = |uids: &[u8]| [b"F12345678".as_slice(), uids].concat();
        assert_eq!(
            Request::read(&fence(&UID.as_bytes()[1..])),
            Err(Malformed::Length(35))
        );
        let two = [b"T", UID.as_bytes(), UID.as_bytes()].concat();
        assert_eq!(Request::read(&two), Err(Malformed::Length(72)));
        let more = fence(&UID.repeat(MOST_PODS + 1).into_bytes());
        assert_eq!(
            Request::read(&more),
            Err(Malformed::Length(Uid::LENGTH * (MOST_PODS + 1)))
        );
        let upper = UID.to_uppercase();
        assert_eq!(
            Request::read(&fence(upper.as_bytes())),
            Err(Malformed::Uid(upper))
        );
        let mut invalid = fence(UID.as_bytes());
        invalid[9] = 0xff;
        assert!(matches!(Request::read(&invalid), Err(Malformed::Uid(_))));
        assert_eq!(Reply::read(b""), Err(Malformed::Empty));
        assert_eq!(Reply::read(b"Z"), Err(Malformed::Kind(b'Z')));
        assert_eq!(Reply::read(b"SS"), Err(Malformed::Length(2)));
        assert_eq!(
            Malformed::Length(3).to_string(),
            "the record's 3 bytes of uids are not one to 64 whole uids"
        );
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]

        /// Verifies: REQ-REPLICATION-22. Technique: property. Oracle: invariant.
        #[test]
        fn any_record_is_read_or_refused_and_a_request_read_is_written_back_the_same(
            input in proptest::collection::vec(any::<u8>(), 0..200),
        ) {
            if let Ok(request) = Request::read(&input) {
                prop_assert_eq!(request.written(), input);
            }
        }
    }
}
