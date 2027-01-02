// SPDX-License-Identifier: Apache-2.0

//! The addresses a member's own pods send from (roadmap M5.1, decision
//! 0148): the subnet k3s gives the member out of the pods' range, as
//! flannel writes it at k3s's start (`FLANNEL_SUBNET` in [`SUBNET`]), laid
//! as the one element of the firewall's set [`SET`] -- in a file
//! `nftables.service` includes at every load of the ruleset, and that k3s's
//! unit loads once it has started (`atomos-node cluster-pods`, then `nft
//! -f` of it).
//!
//! A frame bridged from one pod's interface to another pod is held to it
//! (the firewall module's early chain): a pod cannot send as another
//! member's pod, nor as any address outside its member's subnet. A pod's
//! packet routed up through the bridge is held by the strict reverse-path
//! check, where another member's subnet routes by the pods' tunnel and
//! every other address elsewhere. Within its own subnet a pod may still
//! send as another pod of the same member; binding each pod's interface to
//! its own address is roadmap M5.157.

#![expect(
    clippy::disallowed_types,
    reason = "a watch of its own of a pod's directory, its mask named until 04-servingusers4 takes it onto atomos-event-loop's FileWatch (ci/owners.tsv, roadmap M22.622)"
)]

use std::io::Write as _;
use std::net::Ipv4Addr;
use std::os::unix::fs::PermissionsExt as _;
use std::path::Path;
use std::time::{Duration, Instant};

use atomos_syscall_process::replacement;

/// Where flannel writes the member's subnet at k3s's start.
pub const SUBNET: &str = "/run/flannel/subnet.env";

/// The directory the set's file is in, which `nftables.service` includes
/// every file of (`*.nft`, none at all before k3s's first start).
pub const DIRECTORY: &str = "/run/atomos-k3s-pods";

/// The file of the set's element, in [`DIRECTORY`].
pub const FILE: &str = "/run/atomos-k3s-pods/own.nft";

/// The firewall's set of the addresses this member's pods send from, in
/// atomos's table.
pub const SET: &str = "pods_own";

/// The mode of [`FILE`], and of [`DIRECTORY`] with the search bits: root's
/// to write and every account's to read -- the atomos Network Manager's
/// among them, which reads the set's element to explain a pod's packet
/// (`ExplainPacket`, roadmap M21.23). Nothing secret: the member's subnet
/// is the address of its pods' bridge, which `ip address` shows every
/// account.
const READABLE: u32 = 0o644;

/// The bits that let every account into [`DIRECTORY`] to read [`FILE`].
const SEARCHABLE: u32 = 0o111;

/// How long k3s's unit has flannel waited for to write the subnet, in
/// seconds: k3s writes it once its node has one, which on the first start
/// of a member takes as long as the cluster takes to give it.
pub const WAIT_SECONDS: u64 = 120;

/// The word of flannel's file that says the member's subnet.
const SAID: &str = "FLANNEL_SUBNET=";

/// What could not be done.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// Flannel wrote no subnet in the time it was given.
    #[error(
        "{path} was not written within {} s: k3s's flannel gives it once the member's node has a subnet",
        .waited.as_secs_f64()
    )]
    Unwritten {
        /// Where it is looked for.
        path: String,
        /// How long it was waited for, a part of a second said as given.
        waited: Duration,
    },
    /// The file says no subnet of the kind flannel writes.
    #[error("{path} says no subnet as `{SAID}<address>/<length>`: {said:?}")]
    Unsaid {
        /// Where.
        path: String,
        /// What it says, its first line.
        said: String,
    },
    /// The subnet is not within the pods' range.
    #[error("the member's subnet {subnet} is not within the pods' range {range}")]
    Outside {
        /// The member's subnet.
        subnet: String,
        /// The pods' range.
        range: String,
    },
    /// A file could not be read or written.
    #[error("{doing} {path}")]
    File {
        /// What was being done.
        doing: &'static str,
        /// Where.
        path: String,
        /// Why not.
        source: std::io::Error,
    },
}

/// An IPv4 network: its address, the bits past its length cleared, and its
/// length.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Network {
    /// Its first address.
    pub address: Ipv4Addr,
    /// Its prefix's length.
    pub length: u8,
}

impl Network {
    /// `text` as `<address>/<length>`, of the network the address is in:
    /// none where it is not one.
    #[must_use]
    pub fn read(text: &str) -> Option<Self> {
        let (address, length) = text.trim().split_once('/')?;
        let address: Ipv4Addr = address.parse().ok()?;
        let length: u8 = length.parse().ok().filter(|length| *length <= 32)?;
        Some(Self {
            address: Ipv4Addr::from(u32::from(address) & mask(length)),
            length,
        })
    }

    /// Whether `other` is within this network.
    #[must_use]
    pub fn holds(self, other: Self) -> bool {
        other.length >= self.length
            && u32::from(other.address) & mask(self.length) == u32::from(self.address)
    }
}

impl std::fmt::Display for Network {
    fn fmt(&self, out: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(out, "{}/{}", self.address, self.length)
    }
}

/// The bits a prefix of `length` keeps.
fn mask(length: u8) -> u32 {
    u32::MAX.checked_shl(32 - u32::from(length)).unwrap_or(0)
}

/// The member's subnet, as flannel's file at `path` says `said`, held to
/// the pods' `range`.
///
/// # Errors
///
/// [`Error::Unsaid`] where it says none, [`Error::Outside`] where it is not
/// within `range`.
pub fn own(said: &str, path: &Path, range: Network) -> Result<Network, Error> {
    let subnet = said
        .lines()
        .find_map(|line| line.trim().strip_prefix(SAID))
        .and_then(Network::read)
        .ok_or_else(|| Error::Unsaid {
            path: path.display().to_string(),
            said: said.lines().next().unwrap_or_default().to_owned(),
        })?;
    if !range.holds(subnet) {
        return Err(Error::Outside {
            subnet: subnet.to_string(),
            range: range.to_string(),
        });
    }
    Ok(subnet)
}

/// The file that makes `subnet` the set's one element, as `nft -f` and the
/// ruleset's include read it: the set emptied first, so that a member whose
/// subnet changed keeps no other.
#[must_use]
pub fn file(subnet: Network) -> String {
    format!(
        "# Written by atomos-node: the addresses this member's own pods send\n\
         # from (decision 0148), as flannel says them.\n\
         flush set inet atomos {SET}\n\
         add element inet atomos {SET} {{ {subnet} }}\n"
    )
}

/// `atomos-node cluster-pods`, for the pods' `range`: flannel's file at
/// `subnet` waited for up to `wait` -- looked for once, and again each time
/// inotify(7) tells of a name made, moved in or written in its directory,
/// never after a pause; a file there that says no subnet yet is one being
/// written, never read as whole -- and the member's subnet written as
/// [`file()`] at `written`.
///
/// # Errors
///
/// [`Error::Unwritten`] where flannel wrote nothing in time, the errors of
/// [`own`] -- [`Error::Unsaid`] where its file said no subnet by then -- and [`Error::File`] where the file cannot be watched, read or
/// written.
pub fn lay(
    range: Network,
    (subnet, written): (&Path, &Path),
    wait: Duration,
) -> Result<Network, Error> {
    let deadline = Instant::now() + wait;
    let said = loop {
        // Watched before it is looked for: a file flannel writes between
        // the two is told, never missed.
        let watch = Watch::on(subnet)?;
        let left = deadline.saturating_duration_since(Instant::now());
        match std::fs::read_to_string(subnet) {
            // Whole once it says its subnet; said as it is once the time
            // is up.
            Ok(said)
                if left.is_zero() || said.lines().any(|line| line.trim().starts_with(SAID)) =>
            {
                break said;
            }
            Ok(_) => watch.wait(left)?,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                if left.is_zero() {
                    return Err(Error::Unwritten {
                        path: subnet.display().to_string(),
                        waited: wait,
                    });
                }
                watch.wait(left)?;
            }
            Err(source) => {
                return Err(Error::File {
                    doing: "reading",
                    path: subnet.display().to_string(),
                    source,
                });
            }
        }
    };
    let own = own(&said, subnet, range)?;
    let failed = |doing: &'static str, path: &Path| {
        let path = path.display().to_string();
        move |source| Error::File {
            doing,
            path,
            source,
        }
    };
    // Readable by every account, as [`READABLE`] says why: the Network
    // Manager reads it to explain a pod's packet. Its mode set as it is
    // stated, whatever the unit's umask left of it.
    if let Some(directory) = written.parent() {
        #[expect(
            clippy::disallowed_methods,
            reason = "made here: the directory of the pods' record, given the mode it is stated \
                      with whatever the unit's umask left of it"
        )]
        std::fs::DirBuilder::new()
            .recursive(true)
            .create(directory)
            .and_then(|()| {
                std::fs::set_permissions(
                    directory,
                    std::fs::Permissions::from_mode(READABLE | SEARCHABLE),
                )
            })
            .map_err(failed("making", directory))?;
    }
    // Beside it first, then in its place: nftables.service, loading the
    // ruleset meanwhile, includes the whole file or none.
    replacement::replace(
        written,
        replacement::Attributes::mode(READABLE),
        replacement::Existing::Replaced,
        |mut out| out.write_all(file(own).as_bytes()),
    )
    .map_err(failed("writing", written))?;
    Ok(own)
}

/// The directory a file is in, watched for a name made, moved in or
/// written there -- or, where flannel has not made it yet, the directory
/// above it, for its making.
struct Watch {
    descriptor: std::os::fd::OwnedFd,
    directory: String,
}

/// What the kernel answered where `directory` could not be watched, or
/// waited on.
fn watching(directory: &str) -> impl Fn(atomos_syscall_process::Errno) -> Error + Copy + '_ {
    move |errno| Error::File {
        doing: "watching",
        path: directory.to_owned(),
        source: errno.into(),
    }
}

impl Watch {
    /// `path`'s directory watched.
    fn on(path: &Path) -> Result<Self, Error> {
        use atomos_syscall::fs::inotify::{self, CreateFlags, WatchFlags};
        use atomos_syscall_process::Errno;
        let directory = path.parent().unwrap_or(Path::new("/"));
        let shown = directory.display().to_string();
        let failed = watching(&shown);
        #[expect(
            clippy::disallowed_methods,
            reason = "a watch of its own of a pod's directory, granted until 04-servingusers4 takes it onto atomos-event-loop's FileWatch (ci/owners.tsv, roadmap M22.622)"
        )]
        let descriptor = inotify::init(CreateFlags::NONBLOCK).map_err(failed)?;
        let told = WatchFlags::CREATE | WatchFlags::MOVED_TO | WatchFlags::CLOSE_WRITE;
        match inotify::add_watch(&descriptor, directory, told) {
            Ok(_) => {}
            Err(Errno::NOENT) => {
                let above = directory.parent().unwrap_or(Path::new("/"));
                inotify::add_watch(&descriptor, above, told).map_err(failed)?;
            }
            Err(errno) => return Err(failed(errno)),
        }
        Ok(Self {
            descriptor,
            directory: directory.display().to_string(),
        })
    }

    /// Until something is told, or `left` has passed.
    #[expect(
        clippy::disallowed_methods,
        reason = "a wait of its own over poll(2), standing when the row came, granted until 04-servingusers4 takes it onto the event loop, by 2027-03-26 (ci/owners.tsv, decision 0149)"
    )]
    fn wait(&self, left: Duration) -> Result<(), Error> {
        use atomos_syscall::event::{PollFd, PollFlags, poll};
        let timeout = atomos_syscall::time::Timespec::from(left);
        poll(
            &mut [PollFd::new(&self.descriptor, PollFlags::IN)],
            Some(&timeout),
        )
        .map(drop)
        .map_err(watching(&self.directory))
    }
}

/// `atomos-node cluster-pods`, for the pods' `range`, from and to the
/// places [`lay`] takes, said to `journal`. Whether it was.
pub fn laid(
    range: Network,
    places: (&Path, &Path),
    wait: Duration,
    journal: &mut dyn atomos_journal::Journal,
) -> bool {
    use atomos_journal::Priority;
    match lay(range, places, wait) {
        Ok(own) => {
            crate::program::say(
                journal,
                Priority::Info,
                format!(
                    "the pods' own addresses: {own}, written to {}",
                    places.1.display()
                ),
            );
            true
        }
        Err(error) => {
            crate::program::say(journal, Priority::Error, atomos_error::said(&error));
            false
        }
    }
}

#[cfg(test)]
mod tests {
    use std::path::Path;
    use std::time::{Duration, Instant};

    use proptest::prelude::*;

    use super::{Error, Network, file, laid, lay, own, replacement};

    fn range() -> Network {
        Network::read("10.42.0.0/16").expect("a network")
    }

    #[test]
    fn a_network_is_its_address_cleared_past_its_length() {
        assert_eq!(
            Network::read("10.42.1.1/24"),
            Some(Network {
                address: std::net::Ipv4Addr::new(10, 42, 1, 0),
                length: 24
            })
        );
        assert_eq!(
            Network::read("10.42.1.1/0").map(|network| network.to_string()),
            Some("0.0.0.0/0".to_owned())
        );
        for refused in ["10.42.1.1", "10.42.1/24", "10.42.1.1/33", "10.42.1.1/x", ""] {
            assert_eq!(Network::read(refused), None, "{refused}");
        }
        assert!(range().holds(Network::read("10.42.7.0/24").expect("a network")));
        assert!(!range().holds(Network::read("10.43.7.0/24").expect("a network")));
        assert!(!range().holds(Network::read("10.0.0.0/8").expect("a network")));
    }

    #[test]
    fn the_member_s_subnet_is_flannel_s_within_the_pods_range() {
        let path = Path::new("/run/flannel/subnet.env");
        let said = "FLANNEL_NETWORK=10.42.0.0/16\nFLANNEL_SUBNET=10.42.1.1/24\n\
                    FLANNEL_MTU=1420\nFLANNEL_IPMASQ=true\n";
        let subnet = own(said, path, range()).expect("its own");
        assert_eq!(subnet.to_string(), "10.42.1.0/24");
        assert_eq!(
            file(subnet),
            "# Written by atomos-node: the addresses this member's own pods send\n\
             # from (decision 0148), as flannel says them.\n\
             flush set inet atomos pods_own\n\
             add element inet atomos pods_own { 10.42.1.0/24 }\n"
        );
        // A subnet outside the pods' range: never the set's.
        assert_eq!(
            own("FLANNEL_SUBNET=192.168.0.1/24\n", path, range())
                .expect_err("outside")
                .to_string(),
            "the member's subnet 192.168.0.0/24 is not within the pods' range 10.42.0.0/16"
        );
        // None said: refused with what the file holds.
        assert_eq!(
            own("FLANNEL_MTU=1420\n", path, range())
                .expect_err("none")
                .to_string(),
            "/run/flannel/subnet.env says no subnet as `FLANNEL_SUBNET=<address>/<length>`: \
             \"FLANNEL_MTU=1420\""
        );
        assert!(matches!(
            own("FLANNEL_SUBNET=10.42.1.1\n", path, range()),
            Err(Error::Unsaid { .. })
        ));
    }

    #[test]
    fn the_subnet_is_laid_once_flannel_wrote_it_and_said() {
        let directory = tempfile::tempdir().expect("a directory");
        let subnet = directory.path().join("subnet.env");
        let written = directory.path().join("pods/own.nft");
        // Not written in the time given: refused, said, nothing laid.
        let mut said = Vec::new();
        assert!(!laid(
            range(),
            (&subnet, &written),
            Duration::ZERO,
            &mut said
        ));
        assert_eq!(
            String::from_utf8_lossy(&said),
            format!(
                "<3>atomos-node: {} was not written within 0 s: k3s's flannel gives it once the \
                 member's node has a subnet\n",
                subnet.display()
            )
        );
        assert!(!written.exists());
        // Written: laid, in a directory of root's alone, and said.
        std::fs::write(&subnet, "FLANNEL_SUBNET=10.42.2.1/24\n").expect("written");
        let mut said = Vec::new();
        assert!(laid(
            range(),
            (&subnet, &written),
            Duration::ZERO,
            &mut said
        ));
        assert_eq!(
            String::from_utf8_lossy(&said),
            format!(
                "<6>atomos-node: the pods' own addresses: 10.42.2.0/24, written to {}\n",
                written.display()
            )
        );
        assert!(
            std::fs::read_to_string(&written)
                .expect("laid")
                .ends_with("add element inet atomos pods_own { 10.42.2.0/24 }\n")
        );
        let mode = |path: &Path| {
            use std::os::unix::fs::PermissionsExt as _;
            std::fs::metadata(path).expect("there").permissions().mode() & 0o777
        };
        // Root's to write, every account's to read: the Network Manager's
        // explanation reads it.
        assert_eq!(mode(&written), 0o644);
        assert_eq!(mode(written.parent().expect("a directory")), 0o755);
        // A subnet file that cannot be read, a directory: said as such.
        let unreadable = directory.path().join("pods");
        assert!(matches!(
            lay(range(), (&unreadable, &written), Duration::ZERO),
            Err(Error::File {
                doing: "reading",
                ..
            })
        ));
        // Nowhere to write: refused at the writing.
        let blocked = directory.path().join("blocked");
        std::fs::write(&blocked, "").expect("a file");
        assert!(matches!(
            lay(range(), (&subnet, &blocked.join("own.nft")), Duration::ZERO),
            Err(Error::File {
                doing: "making",
                ..
            })
        ));
        assert!(matches!(
            lay(range(), (&subnet, Path::new("/")), Duration::ZERO),
            Err(Error::File {
                doing: "writing",
                ..
            })
        ));
    }

    #[test]
    fn a_subnet_never_written_is_waited_for_its_whole_time_in_a_directory_not_made_yet() {
        // Flannel's directory not there: the one above it watched for its
        // making, and the whole time waited before it is refused.
        let directory = tempfile::tempdir().expect("a directory");
        let subnet = directory.path().join("flannel/subnet.env");
        let wait = Duration::from_millis(50);
        let started = Instant::now();
        assert!(matches!(
            lay(range(), (&subnet, &directory.path().join("own.nft")), wait),
            Err(Error::Unwritten { waited, .. }) if waited == wait
        ));
        assert_eq!(
            Error::Unwritten {
                path: "subnet.env".to_owned(),
                // Thirty waits of 50 ms: a part of a second.
                waited: wait * 30,
            }
            .to_string(),
            "subnet.env was not written within 1.5 s: k3s's flannel gives it once the member's \
             node has a subnet"
        );
        assert!(started.elapsed() >= wait);
        // A file there that never says its subnet: waited for as one being
        // written, the whole time, then said to say none.
        std::fs::create_dir(directory.path().join("flannel")).expect("a directory");
        std::fs::write(&subnet, "FLANNEL_NETWORK=10.42.0.0/16\n").expect("a file");
        let started = Instant::now();
        assert!(matches!(
            lay(range(), (&subnet, &directory.path().join("own.nft")), wait),
            Err(Error::Unsaid { .. })
        ));
        assert!(started.elapsed() >= wait);
        // Nowhere to watch: said as such.
        assert!(matches!(
            lay(
                range(),
                (Path::new("/nonexistent/flannel/subnet.env"), Path::new("/")),
                wait
            ),
            Err(Error::File {
                doing: "watching",
                ..
            })
        ));
    }

    #[test]
    fn a_subnet_whose_directory_is_under_a_file_is_refused_at_its_watching() {
        // Requirement: flannel's directory, where a file of that name stands
        // in the way, is refused with what the kernel answered, never waited
        // for. Technique: the one answer of inotify_add_watch(2) besides
        // ENOENT a path gives whoever runs it. Oracle: inotify_add_watch(2),
        // ENOTDIR -- a component of the path prefix is not a directory.
        let directory = tempfile::tempdir().expect("a directory");
        let blocking = directory.path().join("flannel");
        std::fs::write(&blocking, "").expect("a file");
        let watched = blocking.join("run");
        let refused = lay(
            range(),
            (
                &watched.join("subnet.env"),
                &directory.path().join("own.nft"),
            ),
            atomos_testkit::timeout::Timeout::Answer.duration(),
        )
        .expect_err("refused");
        assert_eq!(
            refused.to_string(),
            format!("watching {}", watched.display())
        );
        assert!(
            matches!(&refused, Error::File { source, .. }
                if source.kind() == std::io::ErrorKind::NotADirectory),
            "{}",
            atomos_error::said(&refused)
        );
        assert!(!directory.path().join("own.nft").exists());
    }

    #[test]
    fn a_subnet_that_appears_while_it_is_waited_for_is_taken() {
        let directory = tempfile::tempdir().expect("a directory");
        let subnet = directory.path().join("subnet.env");
        let late = subnet.clone();
        // Written while it is waited for, or before: taken either way, as
        // the watch is set before every look. First a file made and not
        // written yet, then the whole one moved into its place, as flannel
        // writes it: the first is no subnet, and waited past.
        let writer = std::thread::spawn(move || {
            std::fs::write(&late, "").expect("made");
            let beside = late.with_extension("new");
            std::fs::write(&beside, "FLANNEL_SUBNET=10.42.3.1/24\n").expect("written");
            replacement::moved(
                replacement::Name::path(&beside),
                replacement::Name::path(&late),
                replacement::Existing::Replaced,
            )
            .expect("moved into place");
        });
        let laid = lay(
            range(),
            (&subnet, &directory.path().join("own.nft")),
            atomos_testkit::timeout::Timeout::Answer.duration(),
        )
        .expect("taken");
        writer.join().expect("the writer");
        assert_eq!(laid.to_string(), "10.42.3.0/24");
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        #[test]
        fn a_network_read_back_from_what_it_says_is_itself(address: u32, length in 0_u8..=32) {
            let read = Network::read(&format!("{}/{length}", std::net::Ipv4Addr::from(address)))
                .expect("a network");
            prop_assert_eq!(Network::read(&read.to_string()), Some(read));
            prop_assert!(read.holds(read));
        }
    }
}
