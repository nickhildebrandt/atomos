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

use std::io::Write as _;
use std::net::Ipv4Addr;
use std::os::unix::fs::{DirBuilderExt as _, OpenOptionsExt as _};
use std::path::Path;
use std::time::{Duration, Instant};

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

/// How long k3s's unit has flannel waited for to write the subnet, in
/// seconds: k3s writes it once its node has one, which on the first start
/// of a member takes as long as the cluster takes to give it.
pub const WAIT_SECONDS: u64 = 120;

/// How often the subnet's file is looked for while it is waited for.
const EVERY: Duration = Duration::from_millis(500);

/// The word of flannel's file that says the member's subnet.
const SAID: &str = "FLANNEL_SUBNET=";

/// What could not be done.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// Flannel wrote no subnet in the time it was given.
    #[error(
        "{path} was not written within {seconds} s: k3s's flannel gives it once the member's node has a subnet"
    )]
    Unwritten {
        /// Where it is looked for.
        path: String,
        /// How long it was waited for.
        seconds: u64,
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
/// `subnet` waited for up to `wait`, and the member's subnet written as
/// [`file()`] at `written`.
///
/// # Errors
///
/// [`Error::Unwritten`] where flannel wrote nothing in time, the errors of
/// [`own`], and [`Error::File`] where the file cannot be read or written.
pub fn lay(
    range: Network,
    (subnet, written): (&Path, &Path),
    wait: Duration,
) -> Result<Network, Error> {
    let started = Instant::now();
    let said = loop {
        match std::fs::read_to_string(subnet) {
            Ok(said) => break said,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                if started.elapsed() >= wait {
                    return Err(Error::Unwritten {
                        path: subnet.display().to_string(),
                        seconds: wait.as_secs(),
                    });
                }
                std::thread::sleep(EVERY.min(wait));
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
    if let Some(directory) = written.parent() {
        std::fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(directory)
            .map_err(failed("making", directory))?;
    }
    // Beside it first, then in its place: nftables.service, loading the
    // ruleset meanwhile, includes the whole file or none.
    let mut beside = written.as_os_str().to_owned();
    beside.push(".new");
    let beside = std::path::PathBuf::from(beside);
    std::fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(&beside)
        .and_then(|mut out| out.write_all(file(own).as_bytes()))
        .map_err(failed("writing", &beside))?;
    std::fs::rename(&beside, written).map_err(failed("writing", written))?;
    Ok(own)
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
    use std::time::Duration;

    use proptest::prelude::*;

    use super::{Error, Network, file, laid, lay, own};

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
        assert_eq!(mode(&written), 0o600);
        assert_eq!(mode(written.parent().expect("a directory")), 0o700);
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
    fn a_subnet_that_appears_while_it_is_waited_for_is_taken() {
        let directory = tempfile::tempdir().expect("a directory");
        let subnet = directory.path().join("subnet.env");
        let late = subnet.clone();
        let writer = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(200));
            std::fs::write(late, "FLANNEL_SUBNET=10.42.3.1/24\n").expect("written");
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
        #[test]
        fn a_network_read_back_from_what_it_says_is_itself(address: u32, length in 0_u8..=32) {
            let read = Network::read(&format!("{}/{length}", std::net::Ipv4Addr::from(address)))
                .expect("a network");
            prop_assert_eq!(Network::read(&read.to_string()), Some(read));
            prop_assert!(read.holds(read));
        }
    }
}
