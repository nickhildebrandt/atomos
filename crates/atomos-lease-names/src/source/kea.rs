// SPDX-License-Identifier: Apache-2.0

//! Kea's own files as the [`Source`]: each network's Kea's lease file in
//! Kea's state directory (decision 0086), read by atomos-ingress-definition's
//! reader of them -- the one reader of Kea's format -- as Kea reads them at
//! its start, across its cleanup's renames (`.completed`, `.2`, `.1`);
//! followed by the one watch of the directory, the ingress program's too
//! ([`Directory`], inotify(7)), never by a follower of a file's tail. Every
//! file is read whole at each change: what Kea's files say is what is
//! served, whatever order Kea wrote it in.
//!
//! The one part of the program that goes with Kea: the Network Manager's
//! model's served leases replace it (roadmap M21.21).

use std::collections::BTreeMap;
use std::net::Ipv4Addr;
use std::os::fd::{AsFd as _, BorrowedFd};
use std::path::{Path, PathBuf};

use atomos_ingress_definition::leases::{self, Lease};
use atomos_syscall::fs::inotify::Directory;

use super::{Change, Source, between};

/// The leases each network's Kea serves, from its files.
#[derive(Debug)]
pub struct Kea {
    watch: Directory,
    files: Vec<PathBuf>,
    served: BTreeMap<Ipv4Addr, Lease>,
}

impl Kea {
    /// The leases of the Kea of each network of `networks`, in Kea's state
    /// directory `directory`, watched.
    ///
    /// # Errors
    ///
    /// Where the kernel watches neither the directory nor the one above it.
    pub fn on(directory: &Path, networks: &[String]) -> Result<Self, std::io::Error> {
        Ok(Self {
            watch: Directory::on(directory)?,
            files: networks
                .iter()
                .map(|network| leases::of(directory, network))
                .collect(),
            served: BTreeMap::new(),
        })
    }
}

impl Source for Kea {
    fn descriptor(&self) -> BorrowedFd<'_> {
        self.watch.as_fd()
    }

    fn changes(&mut self, now: u64) -> Result<Vec<Change>, std::io::Error> {
        self.watch.drained()?;
        let mut served = BTreeMap::new();
        for file in &self.files {
            served.extend(leases::leases(&whole(file, leases::files), now));
        }
        let changes = between(&self.served, &served);
        self.served = served;
        Ok(changes)
    }

    fn due(&self) -> Option<u64> {
        self.served.values().map(|lease| lease.end).min()
    }
}

/// How often a network's files are read before what was read is taken as
/// it is: Kea's cleanup renames them about once an hour, never twice in a
/// moment.
const READINGS: usize = 4;

/// The files of the network whose Kea writes `file`, as `listed` lists them,
/// read whole: read again where Kea's cleanup renamed one between its
/// listing and its reading -- a file listed and gone, or another list after
/// the reading -- so that no round sees a part of the leases alone and takes
/// the names of the rest back. After [`READINGS`] tries, the last reading:
/// the rename's own events wake the next round.
fn whole(file: &Path, listed: impl Fn(&Path) -> Vec<PathBuf>) -> Vec<String> {
    let mut files = listed(file);
    for _ in 1..READINGS {
        let texts = leases::load(&files);
        let again = listed(file);
        if texts.len() == files.len() && again == files {
            return texts;
        }
        files = again;
    }
    leases::load(&files)
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;
    use std::os::fd::AsRawFd as _;
    use std::path::Path;

    use atomos_ingress_definition::leases::{self, Lease};

    use super::{Kea, READINGS, whole};
    use crate::source::{Change, Source};

    const HEADER: &str = "address,hwaddr,client_id,valid_lifetime,expire,subnet_id,fqdn_fwd,\
                          fqdn_rev,hostname,state,user_context,pool_id";

    fn line(host: u8, hostname: &str, expire: u64) -> String {
        format!("192.168.10.{host},02:00:00:00:00:{host:02x},,3600,{expire},7,0,0,{hostname},0,,0")
    }

    fn lease(host: u8, hostname: &str, end: u64) -> Lease {
        Lease {
            address: Ipv4Addr::new(192, 168, 10, host),
            hardware: Some([2, 0, 0, 0, 0, host]),
            hostname: hostname.to_owned(),
            subnet: 7,
            start: end - 3600,
            end,
        }
    }

    fn readable(kea: &Kea) -> bool {
        use atomos_syscall::event::{PollFd, PollFlags, poll};
        use atomos_syscall::time::Timespec;
        let descriptor = kea.descriptor();
        let mut watched = [PollFd::new(&descriptor, PollFlags::IN)];
        poll(
            &mut watched,
            Some(&Timespec::from(std::time::Duration::ZERO)),
        )
        .is_ok_and(|ready| ready > 0)
    }

    #[test]
    fn a_file_renamed_between_its_listing_and_its_reading_is_read_again() {
        // Kea's cleanup renames `.completed` to `.1` and removes `.1` and
        // `.2`: a listing made before a rename names a file gone when it is
        // read. Read again, the leases are whole.
        let directory = tempfile::tempdir().expect("a directory");
        let file = leases::of(directory.path(), "lan");
        std::fs::write(&file, "now").expect("a file");
        let gone = directory.path().join("kea-leases4-lan.csv.completed");
        let listings = std::cell::Cell::new(0_usize);
        let listed = |file: &Path| {
            listings.set(listings.get() + 1);
            if listings.get() == 1 {
                vec![gone.clone(), file.to_path_buf()]
            } else {
                leases::files(file)
            }
        };
        assert_eq!(whole(&file, listed), ["now"]);
        assert_eq!(listings.get(), 3, "listed, listed again, and once more");
        // A listing that never settles: the last reading, after four.
        let listings = std::cell::Cell::new(0_usize);
        let restless = |file: &Path| {
            listings.set(listings.get() + 1);
            vec![gone.clone(), file.to_path_buf()]
        };
        assert_eq!(whole(&file, restless), ["now"]);
        assert_eq!(listings.get(), READINGS);
    }

    #[test]
    fn each_network_s_files_are_followed_from_a_snapshot_by_their_changes() {
        let directory = tempfile::tempdir()
            .unwrap_or_else(|error| panic!("a directory: {}", atomos_error::said(&error)));
        let kea = directory.path().join("kea");
        let mut source = Kea::on(&kea, &["lan".to_owned(), "guests".to_owned()])
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        assert!(source.descriptor().as_raw_fd() >= 0);
        // Before the first Kea made its directory: nothing served.
        assert_eq!(source.changes(1_000).ok(), Some(Vec::new()));
        assert_eq!(source.due(), None);
        let write = |name: &str, lines: &[String]| {
            std::fs::write(kea.join(name), format!("{HEADER}\n{}\n", lines.join("\n")))
                .unwrap_or_else(|error| panic!("{name}: {}", atomos_error::said(&error)));
        };
        std::fs::create_dir(&kea).unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        assert!(readable(&source), "the directory's making is seen");
        write("kea-leases4-lan.csv.2", &[line(1, "laptop", 5_000)]);
        write("kea-leases4-lan.csv", &[line(2, "phone", 4_000)]);
        write("kea-leases4-guests.csv", &[line(3, "guest", 6_000)]);
        write("kea-leases4-other.csv", &[line(4, "other", 6_000)]);
        assert_eq!(
            source.changes(1_000).ok(),
            Some(vec![
                Change::Served(lease(1, "laptop", 5_000)),
                Change::Served(lease(2, "phone", 4_000)),
                Change::Served(lease(3, "guest", 6_000)),
            ])
        );
        assert_eq!(source.due(), Some(4_000));
        assert!(!readable(&source), "drained");
        // Kea's cleanup: its whole file, the older ones gone.
        write("kea-leases4-lan.csv.completed", &[line(1, "laptop", 5_000)]);
        write("kea-leases4-lan.csv", &[line(1, "laptop", 7_000)]);
        assert!(readable(&source), "a write is seen");
        assert_eq!(
            source.changes(4_500).ok(),
            Some(vec![
                Change::Ended(Ipv4Addr::new(192, 168, 10, 2)),
                Change::Served(lease(1, "laptop", 7_000)),
            ])
        );
        assert_eq!(source.changes(4_500).ok(), Some(Vec::new()));
        // A lease ends by its time alone.
        assert_eq!(
            source.changes(6_000).ok(),
            Some(vec![Change::Ended(Ipv4Addr::new(192, 168, 10, 3))])
        );
    }
}
