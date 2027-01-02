// SPDX-License-Identifier: Apache-2.0

//! The store on a pool of ZFS's own (`pools_of_files`): what the endpoint
//! asks of ZFS -- its snapshots and their sizes and signatures, its
//! bookmarks, the filesystems below one -- and a send's holds before,
//! while and after it is written, however it ends, and the streams it
//! writes received by ZFS itself: whole, from a bookmark, and from a
//! snapshot where no bookmark is kept (`Stream::FromSnapshot`, decision
//! 0054 as the coordinator amended it 2026-12-30).
//!
//! Only a machine where `/dev/zfs` opens has these: the pooled machine,
//! which `atomos-cli`'s pooled acceptance test hands them to and runs them
//! on as root (`binding_held_where_zfs_is`). Anywhere else each returns at
//! once, having asked nothing.

/// The tests on a pool of one file of each test's own.
mod pools_of_files {
    use std::fs::File;
    use std::io::Write;
    use std::os::fd::AsFd as _;
    use std::path::{Path, PathBuf};

    use atomos_backup_moment::keeping::SIGNED;
    use atomos_testkit::run::Run;
    use atomos_testkit::timeout::Timeout;
    use atomos_zfs_model::names::{Dataset, Snapshot, UserProperty};

    use super::super::{Sent, Store, Unsent, Zfs};

    /// The bytes of the lab's one file: above the 64 MiB ZFS takes a device
    /// of at the least, and sparse.
    const FILE: u64 = 256 << 20;

    /// The lab `name` where this machine's `/dev/zfs` opens for reading and
    /// writing; none where it does not.
    fn lab(name: &str) -> Option<Lab> {
        let opens = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open("/dev/zfs")
            .is_ok();
        opens.then(|| Lab::new(name))
    }

    /// `zpool` with `arguments`, held to have done it and said nothing.
    fn zpool(arguments: &[&str]) {
        let output = Run::new("zpool")
            .args(arguments)
            .timeout(Timeout::Scenario)
            .stderr_to_stdout()
            .output()
            .expect("zpool runs");
        let said = String::from_utf8_lossy(&output.stdout);
        assert_eq!(
            (output.status.success(), said.as_ref()),
            (true, ""),
            "{arguments:?}"
        );
    }

    /// A pool of one file in a directory of the test's own, made by
    /// `zpool` -- the binding makes a pool on disks alone -- unmounted and
    /// uncompressed, destroyed when it is dropped, however the test ends.
    struct Lab {
        /// The libraries, as the endpoint asks them.
        store: Zfs,
        /// The pool's name.
        pool: String,
        /// The directory of its file and of the streams a test keeps,
        /// removed after the pool is destroyed.
        directory: tempfile::TempDir,
    }

    impl Lab {
        /// The pool `name`, named for this process too.
        fn new(name: &str) -> Self {
            let pool = format!("{name}{}", std::process::id());
            let directory = tempfile::tempdir().expect("the lab's directory");
            let file = directory.path().join("pool");
            File::create(&file)
                .and_then(|made| made.set_len(FILE))
                .expect("the pool's file");
            zpool(&[
                "create",
                "-o",
                "cachefile=none",
                "-O",
                "mountpoint=none",
                "-O",
                "compression=off",
                &pool,
                &file.to_string_lossy(),
            ]);
            let zfs = atomos_zfs::Zfs::open().expect("ZFS, where /dev/zfs opens");
            Self {
                store: Zfs(zfs),
                pool,
                directory,
            }
        }

        /// The filesystem `name` made below the pool.
        #[expect(
            clippy::disallowed_methods,
            reason = "made here: a test makes the datasets of its own pool on a lab machine"
        )]
        fn made(&self, name: &str) -> Dataset {
            let dataset = Dataset::new(&format!("{}/{name}", self.pool)).expect("a dataset's name");
            self.store
                .0
                .make(dataset.as_str(), None, &[])
                .expect("the dataset made");
            dataset
        }

        /// The snapshot `short` of `dataset` taken, with `properties`.
        fn taken(&self, dataset: &Dataset, short: &str, properties: &[(&str, &str)]) -> Snapshot {
            let snapshot = dataset.snapshot(short).expect("a snapshot's name");
            let named: Vec<(UserProperty, &str)> = properties
                .iter()
                .map(|(name, value)| (UserProperty::new(name).expect("a property"), *value))
                .collect();
            let properties: Vec<(&UserProperty, &str)> =
                named.iter().map(|(name, value)| (name, *value)).collect();
            self.store
                .0
                .snapshot(std::slice::from_ref(&snapshot), &properties)
                .expect("snapshotted");
            snapshot
        }

        /// The tags `snapshot` is held by.
        fn holds(&self, snapshot: &str) -> Vec<String> {
            let snapshot = Snapshot::new(snapshot).expect("a snapshot's name");
            self.store
                .0
                .holds(&snapshot)
                .expect("its holds")
                .into_iter()
                .map(|hold| hold.tag)
                .collect()
        }

        /// The stream `written` -- what a send wrote -- kept in the lab's
        /// file `name`.
        fn kept(&self, written: &[u8], name: &str) -> PathBuf {
            let path = self.directory.path().join(name);
            std::fs::write(&path, written).expect("the stream kept");
            path
        }

        /// The stream in the file `path` received by ZFS as `into`.
        fn received(&self, path: &Path, into: &str) {
            let into = Snapshot::new(into).expect("a snapshot's name");
            let file = File::open(path).expect("the stream's file");
            let received = self.store.0.receive(&into, &[], file.as_fd());
            assert!(received.is_ok(), "{into}: {received:?}");
        }
    }

    impl Drop for Lab {
        fn drop(&mut self) {
            zpool(&["destroy", "-f", &self.pool]);
        }
    }

    /// What a send writes into, as the connection to a client is: it
    /// keeps what it is given and, at its first write -- the stream's
    /// first bytes, sent once the snapshot is held -- reads the holds of
    /// the snapshots `watched` through ZFS's own libraries, opened anew; and
    /// refuses a write past `taking` bytes, as a client gone, where it is
    /// given a bound.
    struct Client {
        /// What it was given.
        written: Vec<u8>,
        /// The snapshots whose holds it reads at its first write.
        watched: Vec<String>,
        /// Their holds' tags then, in their order.
        holds_while: Vec<Vec<String>>,
        /// The bytes past which it takes no write, where it stops.
        taking: Option<usize>,
    }

    impl Client {
        /// A client that takes everything, reading the holds of `watched`.
        fn of(watched: &[&str]) -> Self {
            Self {
                written: Vec::new(),
                watched: watched.iter().map(|one| (*one).to_owned()).collect(),
                holds_while: Vec::new(),
                taking: None,
            }
        }
    }

    impl Write for Client {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            if self.written.is_empty() {
                let zfs = atomos_zfs::Zfs::open().expect("ZFS, opened anew");
                for snapshot in &self.watched {
                    let snapshot = Snapshot::new(snapshot).expect("a snapshot's name");
                    let tags = zfs
                        .holds(&snapshot)
                        .expect("its holds")
                        .into_iter()
                        .map(|hold| hold.tag)
                        .collect();
                    self.holds_while.push(tags);
                }
            }
            if self
                .taking
                .is_some_and(|taking| self.written.len() + bytes.len() > taking)
            {
                return Err(std::io::Error::from(std::io::ErrorKind::BrokenPipe));
            }
            self.written.extend_from_slice(bytes);
            Ok(bytes.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    /// Whether `holds` is the one hold a send takes: `atomos-send-` and the
    /// nanoseconds it was taken at.
    fn taken_by_a_send(holds: &[String]) -> bool {
        matches!(holds, [tag] if tag.strip_prefix("atomos-send-")
            .is_some_and(|nanos| !nanos.is_empty() && nanos.bytes().all(|byte| byte.is_ascii_digit())))
    }

    /// Verifies: REQ-BACKUP-6, REQ-BACKUP-212, REQ-BACKUP-216. Technique:
    /// scenario on a real pool. Oracle: ZFS itself -- what the store lists
    /// is what the pool holds: each snapshot by its name, GUID, place in
    /// the pool's history, size and signature, oldest first; the
    /// bookmarks; and the filesystems right below a dataset, none below
    /// one that is not there.
    #[test]
    fn the_store_lists_what_a_real_pool_holds() {
        let Some(lab) = lab("zendlist") else { return };
        let source = lab.made("source");
        let first = lab.taken(&source, "atomos-20261214T020000Z", &[(SIGNED, "QQ==")]);
        lab.store
            .0
            .bookmark(&first, "atomos-20261214T020000Z")
            .expect("bookmarked");
        lab.taken(&source, "atomos-20261215T020000Z", &[]);
        let snapshots = lab.store.snapshots(source.as_str()).expect("its snapshots");
        let named: Vec<(&str, Option<&str>)> = snapshots
            .iter()
            .map(|taken| (taken.short.as_str(), taken.signed.as_deref()))
            .collect();
        assert_eq!(
            named,
            [
                ("atomos-20261214T020000Z", Some("QQ==")),
                ("atomos-20261215T020000Z", None)
            ]
        );
        assert!(snapshots[0].createtxg < snapshots[1].createtxg);
        assert!(
            snapshots
                .iter()
                .all(|taken| taken.referenced > 0 && taken.dataset == source.as_str())
        );
        let marked = lab.store.bookmarks(source.as_str()).expect("its bookmarks");
        assert_eq!(marked.len(), 1);
        assert_eq!(
            (
                marked[0].short.as_str(),
                marked[0].guid,
                marked[0].createtxg
            ),
            (
                "atomos-20261214T020000Z",
                snapshots[0].guid,
                snapshots[0].createtxg
            )
        );
        assert_eq!(
            lab.store.children(&lab.pool).expect("its filesystems"),
            [source.as_str().to_owned()]
        );
        assert_eq!(
            lab.store
                .children(&format!("{}/none", lab.pool))
                .expect("none"),
            Vec::<String>::new()
        );
    }

    /// Verifies: REQ-BACKUP-208. Technique: partition on a real pool.
    /// Oracle: ZFS itself -- a filesystem encrypted under a raw key, its
    /// own encryption root, received with nothing, is sealed as a
    /// machine's raw stream leaves it; one in the clear is not, nor one
    /// that is no dataset at all (ZFS's own refusal, said).
    #[test]
    #[expect(
        clippy::disallowed_methods,
        reason = "made here: a test makes the datasets of its own pool on a lab machine"
    )]
    fn the_store_tells_a_sealed_dataset_from_one_in_the_clear() {
        let Some(lab) = lab("zendseal") else { return };
        let clear = lab.made("clear");
        let sealed = Dataset::new(&format!("{}/sealed", lab.pool)).expect("a dataset's name");
        lab.store
            .0
            .make(
                sealed.as_str(),
                Some((
                    atomos_zfs_model::encryption::Encryption::Aes256Gcm,
                    [7_u8; 32].as_slice(),
                )),
                &[],
            )
            .expect("the dataset made");
        assert_eq!(lab.store.sealed(sealed.as_str()).ok(), Some(true));
        assert_eq!(lab.store.sealed(clear.as_str()).ok(), Some(false));
        assert!(lab.store.sealed(&format!("{}/none", lab.pool)).is_err());
    }

    /// Verifies: REQ-BACKUP-157, REQ-BACKUP-216, REQ-ZFS-15. Technique:
    /// state-transition on a real pool, each send's holds before, while
    /// and after it. Oracle: ZFS itself -- a send holds the snapshot it
    /// sends, and the snapshot it starts from where it starts from one,
    /// from before the first byte the client is given, and lets both go
    /// once it ended: given whole, or cut short by its client; a hold ZFS
    /// refuses writes nothing. What it wrote is a stream ZFS receives:
    /// whole, from a bookmark, and from a snapshot, raw.
    #[test]
    fn a_send_on_a_real_pool_holds_its_snapshots_while_it_is_written_and_lets_go_however_it_ends() {
        let Some(lab) = lab("zendsend") else { return };
        let source = lab.made("source");
        let first = lab.taken(&source, "atomos-20261214T020000Z", &[]);
        lab.store
            .0
            .bookmark(&first, "atomos-20261214T020000Z")
            .expect("bookmarked");
        let second = lab.taken(&source, "atomos-20261215T020000Z", &[]);
        let (first, second) = (first.as_str().to_owned(), second.as_str().to_owned());
        let mark = format!("{}#atomos-20261214T020000Z", source.as_str());
        let copy = |name: &str, short: &str| format!("{}/{name}@{short}", lab.pool);
        assert!(lab.holds(&first).is_empty() && lab.holds(&second).is_empty());

        // Whole: the snapshot held while it is written, let go after, and
        // its stream received as a copy of its own.
        let mut client = Client::of(&[&first]);
        lab.store
            .send(&Sent::Whole(first.clone()), &mut client)
            .expect("sent whole");
        assert!(
            taken_by_a_send(&client.holds_while[0]),
            "{:?}",
            client.holds_while
        );
        assert_eq!(lab.holds(&first), Vec::<String>::new());
        let whole = lab.kept(&client.written, "whole");
        lab.received(&whole, &copy("copy", "atomos-20261214T020000Z"));
        lab.received(&whole, &copy("marked", "atomos-20261214T020000Z"));

        // From the first snapshot, where no bookmark is kept: both held,
        // under the one tag, and the step received onto the copy.
        let mut client = Client::of(&[&second, &first]);
        lab.store
            .send(
                &Sent::From {
                    from: first.clone(),
                    to: second.clone(),
                },
                &mut client,
            )
            .expect("sent from the snapshot");
        assert!(
            taken_by_a_send(&client.holds_while[0]),
            "{:?}",
            client.holds_while
        );
        assert_eq!(client.holds_while[0], client.holds_while[1]);
        assert!(lab.holds(&first).is_empty() && lab.holds(&second).is_empty());
        let step = lab.kept(&client.written, "from-snapshot");
        lab.received(&step, &copy("copy", "atomos-20261215T020000Z"));

        // From the bookmark: the snapshot held alone, and the step
        // received onto the other copy.
        let mut client = Client::of(&[&second, &first]);
        lab.store
            .send(
                &Sent::From {
                    from: mark,
                    to: second.clone(),
                },
                &mut client,
            )
            .expect("sent from the bookmark");
        assert!(
            taken_by_a_send(&client.holds_while[0]),
            "{:?}",
            client.holds_while
        );
        assert!(client.holds_while[1].is_empty(), "{:?}", client.holds_while);
        assert_eq!(lab.holds(&second), Vec::<String>::new());
        let step = lab.kept(&client.written, "from-bookmark");
        lab.received(&step, &copy("marked", "atomos-20261215T020000Z"));

        // Cut short: the client takes the stream's first bytes and goes
        // before its first record is whole; the send is the client's loss,
        // and both holds are let go.
        let mut client = Client::of(&[&second, &first]);
        client.taking = Some(16);
        let cut = lab.store.send(
            &Sent::From {
                from: first.clone(),
                to: second.clone(),
            },
            &mut client,
        );
        assert!(matches!(cut, Err(Unsent::Cut(_))), "{cut:?}");
        assert!(
            taken_by_a_send(&client.holds_while[0]),
            "{:?}",
            client.holds_while
        );
        assert!(lab.holds(&first).is_empty() && lab.holds(&second).is_empty());

        // Gone at once: the client takes not a byte; the send is its loss,
        // and the hold is let go.
        let mut client = Client::of(&[&first]);
        client.taking = Some(0);
        let gone = lab.store.send(&Sent::Whole(first.clone()), &mut client);
        assert!(matches!(gone, Err(Unsent::Cut(_))), "{gone:?}");
        assert!(client.written.is_empty() && lab.holds(&first).is_empty());

        // Refused: a snapshot ZFS cannot hold, and nothing written.
        let mut client = Client::of(&[]);
        let absent = format!("{}@atomos-20261216T020000Z", source.as_str());
        let unheld = lab.store.send(&Sent::Whole(absent), &mut client);
        assert!(matches!(unheld, Err(Unsent::Unbegun(_))), "{unheld:?}");
        assert_eq!(client.written, Vec::<u8>::new());
    }
}
