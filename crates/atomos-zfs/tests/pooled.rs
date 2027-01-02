// SPDX-License-Identifier: Apache-2.0

//! The binding on pools of its own, where ZFS is: each call and each of its
//! refusals held to what OpenZFS 2.4.5 itself answers, on disks a machine
//! hands the program to destroy (roadmap M0.358; the pooled machine of
//! roadmap M19.51 runs it as root, its scratch disks named in [`SCRATCH`]).
//! What a pool's acts decide is `atomos-pools-model`'s, tested on any
//! machine; what is here is only had where `/dev/zfs` opens.
//!
//! Each test makes its pools on the disks it is handed, under names of its
//! own, and however it ends destroys them and clears the labels of ZFS's
//! on every disk ([`Scratch`]): what else it changed stays, said where it
//! does it -- the disk whose discards it switches off, the partition tables
//! `zpool create` lays on the disks it is given whole -- and no test after
//! it depends on it. Where no disks are handed, ZFS is not here to be
//! asked: the test returns at once, having asked nothing, once it held that
//! `/dev/zfs` is not there either -- or it fails, saying how to hand them.

use std::io::{BufRead as _, BufReader};
use std::path::Path;
use std::sync::{Mutex, MutexGuard, PoisonError};

use atomos_testkit::run::{Kept, Run};
use atomos_testkit::timeout::Timeout;
use atomos_zfs::dataset::{Dataset, Property};
use atomos_zfs::pool::{BUSY_WHOLE, napped};
use atomos_zfs::{Error, Zfs};
use atomos_zfs_model::encryption::Encryption;
use atomos_zfs_model::history::Done;
use atomos_zfs_model::made::Made;
use atomos_zfs_model::nvlist::NvList;
use atomos_zfs_model::state::Device;
use atomos_zfs_model::vdev::{Top, Tree};

use common::hostid;

mod common;

/// The variable the disks are handed in by, their paths a space between:
/// five of at least 4 GiB and a sixth below the 64 MiB ZFS takes a device
/// of at the least, which hold nothing anybody keeps.
const SCRATCH: &str = "ATOMOS_ZFS_SCRATCH";

/// The pool properties every pool here is made with: 4 KiB blocks, the
/// least the pools' creating act sets, and no cache file, as the pools'
/// units ask.
const MADE: &[(&str, &str)] = &[("ashift", "12"), ("cachefile", "none")];

/// What `zfs_scan_suspend_progress`, OpenZFS's own switch for its tests,
/// is set through: a scrub started while it is 1 runs and never ends.
const SUSPENDED: &str = "/sys/module/zfs/parameters/zfs_scan_suspend_progress";

/// Scrubs held running by [`SUSPENDED`] until it is dropped, however the
/// test ends.
struct Held;

impl Held {
    /// Scrubs held from now on.
    fn on() -> Self {
        std::fs::write(SUSPENDED, "1").expect("scrubs held");
        Self
    }
}

impl Drop for Held {
    fn drop(&mut self) {
        let _ = std::fs::write(SUSPENDED, "0");
    }
}

/// The disks, had by one test at a time: the tests share them, and the
/// harness runs tests at once.
static DISKS: Mutex<()> = Mutex::new(());

/// The disks handed, and the pools made on them: each pool destroyed and
/// each disk's labels cleared when it is dropped, however the test ends,
/// and only then the disks handed to the next test.
struct Scratch {
    /// The disks, by their paths.
    disks: Vec<String>,
    /// The pools made, by their names.
    pools: Vec<String>,
    /// The disks had by this test alone, until it is dropped -- after the
    /// fields above, as Rust drops fields in their order.
    _alone: MutexGuard<'static, ()>,
}

impl Scratch {
    /// The disks handed in [`SCRATCH`]; none where the variable is not
    /// set, which only a machine without ZFS may be.
    fn handed() -> Option<Self> {
        let Some(handed) = std::env::var_os(SCRATCH) else {
            assert!(
                !Path::new("/dev/zfs").exists(),
                "this machine has ZFS: hand five disks of at least 4 GiB and one of less \
                 than 64 MiB, which nothing keeps, in {SCRATCH}; each test destroys what it \
                 makes on them"
            );
            return None;
        };
        let disks: Vec<String> = handed
            .to_string_lossy()
            .split(' ')
            .map(str::to_owned)
            .collect();
        assert!(disks.len() >= 6, "six disks are handed: {disks:?}");
        // A test that failed holding them left them cleared all the same.
        let alone = DISKS.lock().unwrap_or_else(PoisonError::into_inner);
        Some(Self {
            disks,
            pools: Vec::new(),
            _alone: alone,
        })
    }

    /// The `n`th disk.
    fn disk(&self, n: usize) -> &str {
        &self.disks[n]
    }

    /// `name`, a pool made here, to be destroyed at the end.
    fn named(&mut self, name: &str) -> String {
        self.pools.push(name.to_owned());
        name.to_owned()
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        // Each pool made here and still imported destroyed -- one exported
        // is not, and is the labels' -- and none left: a pool kept would
        // hold its disks from every test after, which would fail by what
        // it left, not by its own.
        let mut left = Vec::new();
        for pool in &self.pools {
            if zpool(&["list", "-H", "-o", "name", pool]).0 {
                let (destroyed, said) = zpool(&["destroy", "-f", pool]);
                if !destroyed {
                    left.push(format!("{pool}: {said}"));
                }
            }
        }
        for disk in &self.disks {
            // A disk without a label is said as a failure, and is cleared.
            zpool(&["labelclear", "-f", disk]);
        }
        assert!(
            left.is_empty() || std::thread::panicking(),
            "pools made here are left imported:\n{}",
            left.join("\n")
        );
    }
}

/// What `zpool` says to `arguments`, and whether it did it: the oracle's
/// own commands, and the tests' setting up and clearing away.
fn zpool(arguments: &[&str]) -> (bool, String) {
    let output = Run::new("zpool")
        .args(arguments)
        .timeout(Timeout::Scenario)
        .stderr_to_stdout()
        .output()
        .unwrap_or_else(|error| panic!("zpool {arguments:?}: {}", atomos_error::said(&error)));
    (
        output.status.success(),
        String::from_utf8_lossy(&output.stdout).into_owned(),
    )
}

/// `zpool` with `arguments`, held to have done it.
fn zpool_did(arguments: &[&str]) {
    let (did, said) = zpool(arguments);
    assert!(did, "zpool {arguments:?}:\n{said}");
}

/// What `zfs` with `arguments` says, held to have done it.
fn zfs_did(arguments: &[&str]) {
    let output = Run::new("zfs")
        .args(arguments)
        .timeout(Timeout::Scenario)
        .stderr_to_stdout()
        .output()
        .unwrap_or_else(|error| panic!("zfs {arguments:?}: {}", atomos_error::said(&error)));
    assert!(
        output.status.success(),
        "zfs {arguments:?}:\n{}",
        String::from_utf8_lossy(&output.stdout)
    );
}

/// A layout of each of `disks` alone, striped.
fn striped(disks: &[&str]) -> Tree {
    Tree {
        top: disks
            .iter()
            .map(|disk| Top::Partition((*disk).to_owned()))
            .collect(),
    }
}

/// What the person or the caller is told of `result`'s error.
fn told<T: std::fmt::Debug>(result: Result<T, Error>) -> String {
    match result {
        Ok(answered) => panic!("answered, not refused: {answered:?}"),
        Err(error) => atomos_error::said(&error),
    }
}

/// Why the pool `pool` was not let go (`let_go`), with what may hold it:
/// its datasets mounted, as `zfs mount` lists them, and the kernel's last
/// events.
fn held(pool: &str, let_go: Result<(), Error>) -> String {
    let mounts = Run::new("zfs")
        .args(["mount"])
        .timeout(Timeout::Scenario)
        .stderr_to_stdout()
        .output()
        .map_or_else(
            |error| atomos_error::said(&error),
            |output| String::from_utf8_lossy(&output.stdout).into_owned(),
        );
    let (_, events) = zpool(&["events", "-H"]);
    let last: Vec<&str> = events.lines().rev().take(30).collect();
    format!(
        "{}\nits mounts:\n{}\nthe kernel's last events, newest first:\n{}",
        told(let_go),
        mounts
            .lines()
            .filter(|line| line.contains(pool))
            .collect::<Vec<_>>()
            .join("\n"),
        last.join("\n")
    )
}

/// Waits until the kernel posts an event of `class` -- `scrub_start` -- of
/// any pool, as `zpool events -f` follows them from now, then exports
/// `pool` with `zpool export`: a person's export while an act waits for
/// its pool. The events kept so far are cleared first.
fn exported_on(class: &'static str, pool: String) -> std::thread::JoinHandle<()> {
    zpool_did(&["events", "-c"]);
    let mut events = Kept::started("zpool", ["events", "-f", "-H"]).expect("zpool events");
    std::thread::spawn(move || {
        let said = BufReader::new(events.said().expect("its output"));
        for line in said.lines() {
            if line
                .expect("an event")
                .contains(&format!("sysevent.fs.zfs.{class}"))
            {
                zpool_did(&["export", &pool]);
                events.stop();
                return;
            }
        }
        panic!("zpool events ended before {class}");
    })
}

/// Verifies: REQ-ZFS-2, REQ-ZFS-3, REQ-ZFS-7, REQ-ZFS-10. Technique:
/// equivalence partitioning of a pool's names, devices and properties,
/// each kind refused once. Oracle: OpenZFS 2.4.5 itself -- what libzfs and
/// libzutil answer -- and `zpool` of the same release, which finds the pool
/// made where it is; and `libzfs_core` in use through one library after
/// another was let go.
///
/// Verifies: ZF-9
#[test]
#[expect(
    clippy::disallowed_methods,
    reason = "made here: the binding's own test makes the scratch pool and what it holds, and changes them"
)]
fn a_pool_is_made_found_imported_and_let_go_and_each_refusal_is_said_by_zfs_s_reason() {
    let Some(mut scratch) = Scratch::handed() else {
        return;
    };
    let zfs = Zfs::open().expect("ZFS opens where it is");
    let pool = scratch.named("atomos-scratch-made");
    let first = scratch.disk(0).to_owned();
    // No device is no search, and a device's name C cannot read is none.
    assert_eq!(zfs.search(&[], 0).expect("no search"), []);
    assert_eq!(
        told(zfs.search(&["/dev/v\0db"], 0)),
        "\"/dev/v\\0db\" holds a NUL and cannot be handed to ZFS"
    );
    // A path libzutil cannot resolve fails the search, which says it by
    // libzutil's code and the kernel's reason.
    assert_eq!(
        told(zfs.search(&["/dev/null/none"], 0)),
        "looking for the pool 0 on its devices: Not a directory (LPC_BADPATH)"
    );
    // A name ZFS takes no pool by -- one that begins with no letter -- and
    // one taken.
    assert_eq!(
        told(zfs.create("1atomos", &striped(&[&first]), MADE, &[])),
        "creating the pool 1atomos: name must begin with a letter (EZFS_INVALIDNAME)"
    );
    zfs.create(&pool, &striped(&[&first]), MADE, &[])
        .expect("the pool made");
    // ZF-9: libzfs_core in use through every live library -- a second
    // opened and let go, the pool's root still there through the first.
    drop(Zfs::open().expect("a second"));
    assert!(zfs.exists(&pool).expect("asked"), "{pool} is not there");
    let taken = told(zfs.create(&pool, &striped(&[scratch.disk(1)]), MADE, &[]));
    assert!(
        taken.starts_with(&format!("creating the pool {pool}: "))
            && taken.ends_with("(EZFS_EXISTS)"),
        "{taken}"
    );
    // Opened by its name; a name no pool has is none, one ZFS takes none
    // by is refused.
    assert!(zfs.imported("atomos-none").expect("asked").is_none());
    // The state of a pool by its name: none imported is refused.
    let unread = told(zfs.state_of("atomos-none"));
    assert!(
        unread.starts_with("opening the pool atomos-none: ") && unread.ends_with("(EZFS_NOENT)"),
        "{unread}"
    );
    let refused = told(zfs.imported("1atomos"));
    assert!(
        refused.starts_with("opening the pool 1atomos: ")
            && refused.ends_with("(EZFS_INVALIDNAME)"),
        "{refused}"
    );
    let made = zfs.pool(&pool).expect("the pool opens");
    let state = made.state().expect("its state");
    assert_eq!(state.name, pool);
    assert!(made.status().is_healthy(), "{:?}", made.status().word());
    assert!(made.size().is_some_and(|size| size > 0));
    // Its history begins with its creation.
    let history = made.history().expect("its history");
    assert!(!history.is_empty(), "no history");
    made.export().expect("let go");
    // Found again on its disk alone, and imported -- never with a property
    // ZFS does not have.
    let found = zfs.search(&[&first], 0).expect("searched");
    assert_eq!(found.len(), 1, "{found:?}");
    assert_eq!(found[0].state.name, pool);
    assert_eq!(found[0].state.guid, state.guid);
    let unknown = told(zfs.import(&found[0], &[("atomos-none", "1")], hostid()));
    assert!(
        unknown.starts_with(&format!("importing the pool {pool}: "))
            && unknown.ends_with("(EZFS_BADPROP)"),
        "{unknown}"
    );
    zfs.import(&found[0], &[("cachefile", "none")], hostid())
        .expect("imported");
    let (listed, said) = zpool(&["list", "-H", "-o", "name,guid", &pool]);
    assert!(
        listed && said.trim() == format!("{pool}\t{}", state.guid),
        "zpool does not list the pool imported:\n{said}"
    );
    // Let go by its name alone, as the pools' creating act lets go a pool
    // whose look failed: a name no pool is imported by is refused, and the
    // pool's own lets it go.
    let none = told(zfs.let_go("atomos-none", BUSY_WHOLE, |_, _| {}));
    assert!(
        none.starts_with("opening the pool atomos-none: ") && none.ends_with("(EZFS_NOENT)"),
        "{none}"
    );
    zfs.let_go(&pool, BUSY_WHOLE, |step, _| napped(step))
        .expect("let go by its name");
    assert!(
        !zpool(&["list", "-H", "-o", "name", &pool]).0,
        "{pool} is still imported once let go by its name"
    );
}

/// Verifies: REQ-ZFS-8. Technique: state transition of a pool's scrub and
/// of a disk's trim -- each started, refused or waited for while one runs,
/// a scrub finished, and one cut by an export -- and equivalence partitioning of a disk,
/// taking discards or not. Oracle: OpenZFS 2.4.5 itself, the kernel's events, and the
/// kernel's own queue limit: a disk whose `discard_max_bytes` is 0 takes
/// none.
#[test]
#[expect(
    clippy::disallowed_methods,
    reason = "made here: the binding's own test makes the scratch pool and what it holds, and changes them"
)]
fn a_scrub_is_refused_while_one_runs_and_cut_by_an_export_a_trim_waited_for_and_a_disk_without_discards_is_said()
 {
    let Some(mut scratch) = Scratch::handed() else {
        return;
    };
    let zfs = Zfs::open().expect("ZFS opens where it is");
    let pool = scratch.named("atomos-scratch-kept");
    let (taking, refusing) = (scratch.disk(0).to_owned(), scratch.disk(1).to_owned());
    // The disk's queue, by the kernel's name of the node its path links to.
    let node = std::fs::canonicalize(&refusing).expect("the disk's node");
    let limit = Path::new("/sys/block")
        .join(node.file_name().expect("a node's name"))
        .join("queue/discard_max_bytes");
    // Switched off for good: the kernel of 6.12 takes no limit back but
    // noughts (EINVAL for the one it had), and the disk is the scratch's,
    // thrown away with the machine; no test after trims it.
    std::fs::write(&limit, "0").expect("discards switched off");
    zfs.create(&pool, &striped(&[&taking, &refusing]), MADE, &[])
        .expect("the pool made");
    let trimmed = zfs.pool(&pool).and_then(|kept| kept.trim());
    let trimmed = trimmed.expect("trimmed");
    assert_eq!(trimmed.trimmed, std::slice::from_ref(&taking));
    assert_eq!(trimmed.unsupported, std::slice::from_ref(&refusing));
    assert_eq!(trimmed.left, Vec::<Device>::new());
    // A trim running already, slowed to a quarter GiB a second by `zpool
    // trim -r` so that it outlasts the call: waited for as one of its own.
    zpool_did(&["trim", "-r", "256M", &pool, &taking]);
    let again = zfs
        .pool(&pool)
        .and_then(|kept| kept.trim())
        .expect("trimmed while trimming");
    assert_eq!(again.trimmed, std::slice::from_ref(&taking));
    // A scrub while one runs -- held running by OpenZFS's own switch -- is
    // refused.
    let held = Held::on();
    zpool_did(&["scrub", &pool]);
    let busy = told(zfs.pool(&pool).and_then(|kept| kept.scrub()));
    zpool_did(&["scrub", "-s", &pool]);
    drop(held);
    // One begun alone finishes and is done; the next, on the pool opened
    // while it says that one finished, held and cut by an export as a
    // person may, is never done.
    zfs.pool(&pool)
        .and_then(|kept| kept.scrub())
        .expect("scrubbed");
    let opened = zfs.pool(&pool).expect("the pool");
    let held = Held::on();
    let export = exported_on("scrub_start", pool.clone());
    let cut = told(opened.scrub());
    drop(held);
    assert!(
        busy.starts_with(&format!("scrubbing the pool {pool}: "))
            && busy.ends_with("(EZFS_SCRUBBING)"),
        "{busy}"
    );
    // The cut is refused by the wait, or -- where the wait ends unrefused,
    // as it may once the export cancels its waiters -- by the scan left
    // running, or by the pool no longer imported.
    assert!(
        cut.starts_with(&format!("waiting for the pool {pool}'s scrub: "))
            || cut.starts_with(&format!("reading the pool {pool}'s state: ")),
        "{cut}"
    );
    // Joined only once the cut is held to have come of a scrub begun: a
    // scrub refused before it began posts no event to export on.
    export.join().expect("the export");
}

/// A dataset below a pool that is not there: refused, said by the
/// kernel's reason.
#[expect(
    clippy::disallowed_methods,
    reason = "made here: the binding's own test makes the scratch pool and what it holds, and changes them"
)]
fn made_below_no_pool(zfs: &Zfs) {
    let orphan = told(zfs.make("atomos-none/plain", None, &[]));
    assert!(
        orphan.starts_with("making the dataset atomos-none/plain: ")
            && orphan.contains("os error 2"),
        "{orphan}"
    );
}

/// Below the pool `pool`, a dataset made with a reservation of its own,
/// read back as made; one the pool has no room for refuses the making
/// whole: nothing is made.
#[expect(
    clippy::disallowed_methods,
    reason = "made here: the binding's own test makes the scratch pool and what it holds, and changes them"
)]
fn made_with_a_reservation(zfs: &Zfs, pool: &str) {
    let kept = format!("{pool}/kept");
    zfs.make(&kept, None, &[Made::Refreservation(1 << 20)])
        .expect("made with its reservation");
    assert_eq!(
        zfs.dataset(&kept)
            .expect("opened")
            .property(Property::Refreservation)
            .as_deref(),
        Some("1048576")
    );
    let roomless = format!("{pool}/roomless");
    let refused = told(zfs.make(&roomless, None, &[Made::Refreservation(1 << 50)]));
    assert!(
        refused.starts_with(&format!("making the dataset {roomless}: ")),
        "{refused}"
    );
    assert!(!zfs.exists(&roomless).expect("asked"));
}

/// A history of more than 1 MiB, which libzfs reads 1 MiB at a time,
/// read whole from `pool`: each record a property of 8000 bytes set on
/// `opened`, twice over 1 MiB.
#[expect(
    clippy::disallowed_methods,
    reason = "made here: the binding's own test makes the scratch pool and what it holds, and changes them"
)]
fn read_whole_past_one_read(zfs: &Zfs, pool: &str, opened: &Dataset<'_>) {
    let filler = "x".repeat(8000);
    for round in 0..260 {
        opened
            .set("atomos:filler", &format!("{round:03}{filler}"))
            .expect("set");
    }
    let history = zfs
        .pool(pool)
        .and_then(|made| made.history())
        .expect("read whole");
    let sets = history
        .iter()
        .filter(|record| matches!(&record.what, Done::Internal { text, .. } if text.starts_with("atomos:filler=")))
        .count();
    assert_eq!(sets, 260, "every record read, across the reads of 1 MiB");
}

/// Makes `apart` apart -- never mounted, written by a receive alone,
/// each property set locally as it is made, in the one call
/// (D-20261225-0413-3: a hub's tree made once, with its properties) --
/// and sees a second making of it refused.
#[expect(
    clippy::disallowed_methods,
    reason = "made here: the binding's own test makes the scratch pool and what it holds, and changes them"
)]
fn made_apart(zfs: &Zfs, apart: &str) {
    zfs.make(apart, None, &[Made::Apart]).expect("made apart");
    let set = Run::new("zfs")
        .args([
            "get",
            "-H",
            "-o",
            "property,value,source",
            "mountpoint,readonly",
            apart,
        ])
        .timeout(Timeout::Scenario)
        .stderr_to_stdout()
        .output()
        .expect("zfs get");
    assert!(set.status.success(), "{set:?}");
    assert_eq!(
        String::from_utf8_lossy(&set.stdout),
        "mountpoint\tnone\tlocal\nreadonly\ton\tlocal\n"
    );
    assert!(
        told(zfs.make(apart, None, &[Made::Apart]))
            .starts_with(&format!("making the dataset {apart}: ")),
        "made once"
    );
}

/// Verifies: REQ-ZFS-4, REQ-ZFS-7, REQ-ZFS-11, REQ-ZFS-20. Technique: equivalence partitioning
/// and boundary values of a dataset's names, keys and properties -- a
/// user's read back, set, inherited and never set --; a
/// history longer than one read of libzfs's, 1 MiB. Oracle: OpenZFS 2.4.5
/// itself, and `zfs` of the same release.
#[test]
#[expect(
    clippy::disallowed_methods,
    reason = "made here: the binding's own test makes the scratch pool and what it holds, and changes them"
)]
fn datasets_are_made_keyed_and_set_and_each_refusal_is_said_by_zfs_s_reason() {
    let Some(mut scratch) = Scratch::handed() else {
        return;
    };
    let zfs = Zfs::open().expect("ZFS opens where it is");
    let pool = scratch.named("atomos-scratch-sets");
    let disk = scratch.disk(4).to_owned();
    zfs.create(&pool, &striped(&[&disk]), MADE, &[("mountpoint", "none")])
        .expect("the pool made");
    let plain = format!("{pool}/plain");
    let keyed = format!("{pool}/keyed");
    let key = [7_u8; atomos_zfs::WRAPPING_KEY];
    zfs.make(&plain, None, &[]).expect("made");
    assert!(zfs.exists(&plain).expect("asked"));
    assert!(!zfs.exists(&keyed).expect("asked"));
    made_apart(&zfs, &format!("{pool}/apart"));
    // A key one byte short is refused before the kernel sees it, by
    // making and by loading.
    let short = &key[..31];
    assert_eq!(
        told(zfs.make(&keyed, Some((Encryption::Aes256Gcm, short)), &[])),
        "a raw key is 31 bytes, not 32"
    );
    assert_eq!(
        told(zfs.load_key(&keyed, short)),
        "a raw key is 31 bytes, not 32"
    );
    // Below a pool that is not there, and the key of a dataset that is not.
    made_below_no_pool(&zfs);
    let unkeyed = told(zfs.load_key(&keyed, &key));
    assert!(
        unkeyed.starts_with(&format!("loading the key of {keyed}: "))
            && unkeyed.contains("os error 2"),
        "{unkeyed}"
    );
    zfs.make(&keyed, Some((Encryption::Aes256Gcm, &key)), &[])
        .expect("made with its key");
    let opened = zfs.dataset(&keyed).expect("opened");
    assert_eq!(
        opened.property(Property::KeyStatus).as_deref(),
        Some("available")
    );
    zfs_did(&["unload-key", &keyed]);
    let opened = zfs.dataset(&keyed).expect("opened");
    assert_eq!(
        opened.property(Property::KeyStatus).as_deref(),
        Some("unavailable")
    );
    zfs.load_key(&keyed, &key).expect("its key loaded");
    // A dataset that is not there is not opened.
    let none = told(zfs.dataset(&format!("{pool}/none")));
    assert!(
        none.starts_with(&format!("opening the dataset {pool}/none: "))
            && none.ends_with("(EZFS_NOENT)"),
        "{none}"
    );
    // Its properties: room read, a reservation larger than the pool has
    // room for refused for room, a user's property set.
    let room = zfs
        .dataset(&pool)
        .expect("the root")
        .room()
        .expect("its room");
    assert!(room.available > 0, "{room:?}");
    let opened = zfs.dataset(&plain).expect("opened");
    let large = told(opened.set("reservation", "1P"));
    assert!(
        large.starts_with(&format!(
            "setting reservation of {plain} to 1P: the pool has not the room for it ("
        )) && large.ends_with("size is greater than available space, EZFS_PROPSPACE)"),
        "{large}"
    );
    made_with_a_reservation(&zfs, &pool);
    opened.set("atomos:kept", "yes").expect("set");
    // Read back as the dataset is opened anew, and inherited by what is
    // below it; one never set is none.
    let reopened = zfs.dataset(&plain).expect("opened");
    assert_eq!(
        reopened
            .user_property("atomos:kept")
            .expect("read")
            .as_deref(),
        Some("yes")
    );
    assert_eq!(reopened.user_property("atomos:none").expect("read"), None);
    zfs.make(&format!("{plain}/below"), None, &[])
        .expect("made");
    let below = zfs.dataset(&format!("{plain}/below")).expect("opened");
    assert_eq!(
        below.user_property("atomos:kept").expect("read").as_deref(),
        Some("yes")
    );
    read_whole_past_one_read(&zfs, &pool, &opened);
}

/// What `zfs` with `arguments` says, held to have done it: the oracle's
/// own listing.
fn zfs_said(arguments: &[&str]) -> String {
    let output = Run::new("zfs")
        .args(arguments)
        .timeout(Timeout::Scenario)
        .output()
        .unwrap_or_else(|error| panic!("zfs {arguments:?}: {}", atomos_error::said(&error)));
    assert!(output.status.success(), "zfs {arguments:?}");
    String::from_utf8_lossy(&output.stdout).into_owned()
}

/// Verifies: REQ-ZFS-11, ZF-2 and ZF-11 for the listing of a dataset's
/// children, and M19.83 (row 3021f61746). Technique: equivalence
/// partitioning of what a pool holds -- a filesystem with a
/// `refreservation`, one below it with a `reservation`, a volume, a
/// snapshot -- each listed once, a snapshot never. Oracle: `zfs list -o
/// space -r` of OpenZFS 2.4.5 itself: each dataset's `used`,
/// `usedbysnapshots`, `usedbyrefreservation` and `reservation` as it
/// lists them; what the reservations keep unwritten, every
/// `usedbyrefreservation` and the part of the `reservation` the dataset
/// below does not take; and held, the root's `used` less that, at least
/// what every dataset holds of its own and its snapshots keep
/// (`usedbydataset`, `usedbysnapshots`) -- the pool's own metadata, which
/// the root's `used` counts too, held with it.
#[test]
#[expect(
    clippy::disallowed_methods,
    reason = "made here: the binding's own test makes the scratch pool and what it holds, and changes them"
)]
fn what_every_dataset_of_a_pool_takes_is_read_as_zfs_lists_it() {
    use atomos_zfs_model::state::{Filled, Held};

    let Some(mut scratch) = Scratch::handed() else {
        return;
    };
    let zfs = Zfs::open().expect("ZFS opens where it is");
    let pool = scratch.named("atomos-scratch-held");
    let disk = scratch.disk(4).to_owned();
    zfs.create(&pool, &striped(&[&disk]), MADE, &[("mountpoint", "none")])
        .expect("the pool made");
    let kept = format!("{pool}/kept");
    let below = format!("{kept}/below");
    let volume = format!("{kept}/volume");
    zfs.make(&kept, None, &[Made::Refreservation(8 << 20)])
        .expect("made with its refreservation");
    zfs.make(&below, None, &[]).expect("made");
    zfs.dataset(&below)
        .and_then(|dataset| dataset.set("reservation", &(16_u64 << 20).to_string()))
        .expect("its reservation set");
    zfs_did(&["create", "-V", "4M", &volume]);
    zfs_did(&["snapshot", &format!("{kept}@one")]);
    let root = zfs.dataset(&pool).expect("the root");
    let mut held = root.held().expect("what the pool takes");
    assert_eq!(held[0].name, pool, "the dataset itself first");
    held.sort_by(|a, b| a.name.cmp(&b.name));
    let listed = zfs_said(&[
        "list",
        "-Hp",
        "-r",
        "-t",
        "filesystem,volume",
        "-o",
        "name,used,usedbysnapshots,usedbyrefreservation,reservation,usedbydataset",
        &pool,
    ]);
    let number = |text: &str| -> u64 { text.parse().expect("a number of bytes") };
    let mut oracle = Vec::new();
    let (mut written, mut unwritten) = (0_u64, 0_u64);
    for line in listed.lines() {
        let [name, used, snapshots, refreserved, reservation, itself] =
            line.split('\t').collect::<Vec<_>>()[..]
        else {
            panic!("zfs listed {line:?}");
        };
        oracle.push(Held {
            name: name.to_owned(),
            used: number(used),
            snapshots: number(snapshots),
            refreserved: number(refreserved),
            reservation: number(reservation),
        });
        written += number(itself) + number(snapshots);
        unwritten += number(refreserved) + number(reservation).saturating_sub(number(used));
    }
    oracle.sort_by(|a, b| a.name.cmp(&b.name));
    assert_eq!(held, oracle);
    assert_eq!(
        held.iter().map(|one| one.name.as_str()).collect::<Vec<_>>(),
        [
            pool.as_str(),
            kept.as_str(),
            below.as_str(),
            volume.as_str()
        ]
    );
    let filled = Filled::of(
        root.room().expect("its room"),
        ("none/atomos-headroom", 0),
        &held,
    );
    assert_eq!(filled.promised, unwritten, "{filled:?}\n{listed}");
    assert!(filled.promised >= 16 << 20, "{filled:?}\n{listed}");
    assert!(filled.written >= written, "{filled:?}\n{listed}");
}

/// The variable a search without the right to override a node's mode is
/// asked in, by the device it is to look at: set, the test of
/// [`a_device_a_search_may_not_open_is_said_and_never_taken_for_no_pool`]
/// is that search alone, its answer on its standard output.
const DENIED: &str = "ATOMOS_ZFS_SEARCH_DENIED";

/// A device node's mode, put back however the test ends.
struct Moded {
    /// The node.
    node: std::path::PathBuf,
    /// Its mode before.
    mode: std::fs::Permissions,
}

impl Moded {
    /// `node`'s mode set to `mode`.
    fn set(node: std::path::PathBuf, mode: u32) -> Self {
        use std::os::unix::fs::PermissionsExt as _;
        let before = std::fs::metadata(&node).expect("its mode").permissions();
        #[expect(
            clippy::disallowed_methods,
            reason = "made here: the test gives a node it holds the mode the case asks"
        )]
        std::fs::set_permissions(&node, std::fs::Permissions::from_mode(mode)).expect("set");
        Self { node, mode: before }
    }
}

impl Drop for Moded {
    fn drop(&mut self) {
        #[expect(
            clippy::disallowed_methods,
            reason = "made here: the test gives a node it holds its mode back"
        )]
        let _ = std::fs::set_permissions(&self.node, self.mode.clone());
    }
}

/// Verifies: REQ-ZFS-6. Technique: error guessing, a device the search may
/// not open -- its node of mode 0000, the search run by root without
/// `CAP_DAC_OVERRIDE` and `CAP_DAC_READ_SEARCH`, as every unit of the pools
/// runs (`setpriv`, this test's own program run again for the search
/// alone). Oracle: libzutil itself, which sets `lpc_open_access_error` and
/// says `LPC_EACCESS` to a caller that is not root alone; and the same
/// search with the right, which finds the pool.
#[test]
#[expect(
    clippy::disallowed_methods,
    reason = "made here: the binding's own test makes the scratch pool and what it holds, and changes them"
)]
fn a_device_a_search_may_not_open_is_said_and_never_taken_for_no_pool() {
    if let Some(device) = std::env::var_os(DENIED) {
        let zfs = Zfs::open().expect("ZFS opens where it is");
        println!(
            "SEARCHED {}",
            told(zfs.search(&[&device.to_string_lossy()], 0))
        );
        return;
    }
    let Some(mut scratch) = Scratch::handed() else {
        return;
    };
    let zfs = Zfs::open().expect("ZFS opens where it is");
    let pool = scratch.named("atomos-scratch-denied");
    let disk = scratch.disk(3).to_owned();
    zfs.create(&pool, &striped(&[&disk]), MADE, &[])
        .expect("the pool made");
    zfs.pool(&pool)
        .and_then(atomos_zfs::pool::Pool::export)
        .expect("let go");
    let node = std::fs::canonicalize(&disk).expect("the disk's node");
    let moded = Moded::set(node, 0o000);
    let program = std::env::current_exe().expect("this test's program");
    let output = Run::new("setpriv")
        .args([
            "--inh-caps=-all",
            "--bounding-set=-dac_override,-dac_read_search",
            "--",
        ])
        .args([&program])
        .args([
            "--exact",
            "a_device_a_search_may_not_open_is_said_and_never_taken_for_no_pool",
            "--nocapture",
            "--test-threads=1",
        ])
        .env(DENIED, &disk)
        .timeout(Timeout::Scenario)
        .stderr_to_stdout()
        .output()
        .expect("setpriv runs");
    drop(moded);
    let said = String::from_utf8_lossy(&output.stdout);
    assert!(
        said.contains(
            "SEARCHED looking for the pool 0 on its devices: some devices require root \
             privileges (LPC_EACCESS)"
        ),
        "{said}"
    );
    // With the right, the pool is there.
    let found = zfs.search(&[&disk], 0).expect("searched");
    assert_eq!(found.len(), 1, "{found:?}");
    assert_eq!(found[0].state.name, pool);
}

/// Verifies: REQ-ZFS-2, REQ-ZFS-6. Technique: error guessing, a member
/// ZFS cannot take -- below the 64 MiB it takes a device of, held open by
/// another for itself alone, another pool's already. Oracle: OpenZFS 2.4.5
/// itself, which refuses each by its own reason, and never forces it.
#[test]
#[expect(
    clippy::disallowed_methods,
    reason = "made here: the binding's own test makes the scratch pool and what it holds, and changes them"
)]
fn a_member_too_small_held_or_another_pool_s_is_refused_by_zfs_s_reason() {
    use atomos_syscall::fs::{Mode, OFlags};
    let Some(mut scratch) = Scratch::handed() else {
        return;
    };
    let zfs = Zfs::open().expect("ZFS opens where it is");
    let pool = scratch.named("atomos-scratch-refused");
    let small = scratch.disk(5).to_owned();
    let too_small = told(zfs.create(&pool, &striped(&[&small]), MADE, &[]));
    assert_eq!(
        too_small,
        format!(
            "creating the pool {pool}: one or more devices is less than the minimum size (64M) \
             (EZFS_BADDEV)"
        )
    );
    // Held by another for itself alone, as a mounted file system's disk is.
    let held = scratch.disk(2).to_owned();
    let holder =
        atomos_syscall::fs::open(held.as_str(), OFlags::RDONLY | OFlags::EXCL, Mode::empty())
            .expect("the disk held alone");
    let busy = told(zfs.create(&pool, &striped(&[&held]), MADE, &[]));
    drop(holder);
    assert!(
        busy.starts_with(&format!("creating the pool {pool}: ")) && busy.ends_with("(EZFS_BADDEV)"),
        "{busy}"
    );
    // Another pool's, imported.
    let theirs = scratch.named("atomos-scratch-theirs-already");
    zfs.create(&theirs, &striped(&[&held]), MADE, &[])
        .expect("their pool made");
    let taken = told(zfs.create(&pool, &striped(&[&held]), MADE, &[]));
    assert!(
        taken.starts_with(&format!("creating the pool {pool}: "))
            && taken.ends_with("(EZFS_BADDEV)"),
        "{taken}"
    );
    assert!(!zfs.exists(&pool).expect("asked"), "{pool} was made");
}

/// The vdev tree of `config` as ZFS laid it out, what the oracle compares:
/// each vdev's type, parity, block shift and whether it is a log, and its
/// children's, in their order -- not their paths, GUIDs or sizes, which
/// are the disks' own.
fn shape(config: &NvList) -> String {
    fn vdev(tree: &NvList, out: &mut String) {
        use std::fmt::Write as _;
        let _ = write!(
            out,
            "[{} nparity={:?} ashift={:?} is_log={:?}",
            tree.string("type").unwrap_or("?"),
            tree.uint64("nparity"),
            tree.uint64("ashift"),
            tree.uint64("is_log"),
        );
        for child in tree.nvlists("children").unwrap_or_default() {
            vdev(child, out);
        }
        out.push(']');
    }
    let mut out = String::new();
    vdev(config.nvlist("vdev_tree").expect("a vdev tree"), &mut out);
    out
}

/// Verifies: REQ-ZFS-2 (roadmap M0.358, the RAIDZ layouts of decision
/// 0054's `survives`). Technique: differential testing against `zpool
/// create` of the same release, RAIDZ1 to RAIDZ3 on the same four
/// partitions. Oracle: the pool `zpool create -o ashift=12 <pool>
/// raidz<n> <disks>` makes, its vdev tree as the labels say it -- on the
/// first partition `zpool create` lays on each whole disk it is given,
/// where ours is then made too, so that both are of the same devices.
#[test]
#[expect(
    clippy::disallowed_methods,
    reason = "made here: the binding's own test makes the scratch pool and what it holds, and changes them"
)]
fn a_raidz_is_laid_out_as_zpool_create_lays_it_out() {
    let Some(mut scratch) = Scratch::handed() else {
        return;
    };
    let zfs = Zfs::open().expect("ZFS opens where it is");
    let ours = scratch.named("atomos-scratch-ours");
    let theirs = scratch.named("atomos-scratch-theirs");
    let disks: Vec<String> = (0..4).map(|n| scratch.disk(n).to_owned()).collect();
    // udev's name of each disk's first partition.
    let firsts: Vec<String> = disks.iter().map(|disk| format!("{disk}-part1")).collect();
    let paths: Vec<&str> = firsts.iter().map(String::as_str).collect();
    let found = |pool: &str| {
        let found = zfs.search(&paths, 0).expect("searched");
        let one = found
            .into_iter()
            .find(|one| one.state.name == pool)
            .unwrap_or_else(|| panic!("{pool} is not found on its partitions"));
        for partition in &paths {
            zpool_did(&["labelclear", "-f", partition]);
        }
        shape(&one.config)
    };
    for parity in 1..=3_u8 {
        let raidz = format!("raidz{parity}");
        let mut arguments = vec![
            "create",
            "-o",
            "ashift=12",
            "-o",
            "cachefile=none",
            // Unmounted, as ours is: libzfs's export unmounts nothing.
            "-O",
            "mountpoint=none",
            &theirs,
            &raidz,
        ];
        arguments.extend(disks.iter().map(String::as_str));
        zpool_did(&arguments);
        // Let go at once, as ours is, through the one export that waits a
        // refusal as busy out.
        let let_go = zfs.pool(&theirs).and_then(atomos_zfs::pool::Pool::export);
        assert!(
            let_go.is_ok(),
            "theirs not let go: {}",
            held(&theirs, let_go)
        );
        let their_shape = found(&theirs);
        let tree = Tree {
            top: vec![Top::Raidz {
                parity,
                members: firsts.clone(),
            }],
        };
        zfs.create(&ours, &tree, MADE, &[]).expect("ours made");
        let let_go = zfs.pool(&ours).and_then(atomos_zfs::pool::Pool::export);
        assert!(let_go.is_ok(), "ours not let go: {}", held(&ours, let_go));
        let our_shape = found(&ours);
        assert_eq!(our_shape, their_shape, "raidz{parity}");
        assert!(
            our_shape.contains(&format!("[raidz nparity=Some({parity})")),
            "{our_shape}"
        );
    }
}

/// Verifies: REQ-ZFS-4, REQ-ZFS-6. Technique: error guessing, a pool let
/// go while a dataset of it is mounted -- libzfs's export, unlike `zpool
/// export`, unmounts nothing -- held on through every wait (none slept
/// here, the clock's bound the waits handed), then held a moment and let
/// go after the first wait, and its history asked once it is let go.
/// Oracle: OpenZFS 2.4.5 itself, which refuses to export a pool a mounted
/// dataset holds as busy, never forces it untold, and reads no history of
/// a pool no longer imported; the coordinator's ruling of 2026-12-25 for
/// the waits: 10 ms first, each twice the one before, 5 s in all.
#[test]
#[expect(
    clippy::disallowed_methods,
    reason = "made here: the binding's own test makes the scratch pool and what it holds, and changes them"
)]
fn a_pool_with_a_dataset_mounted_is_not_let_go() {
    let Some(mut scratch) = Scratch::handed() else {
        return;
    };
    let zfs = Zfs::open().expect("ZFS opens where it is");
    let pool = scratch.named("atomos-scratch-busy");
    let place = tempfile::tempdir().expect("a mount point");
    let mountpoint = place.path().display().to_string();
    zfs.create(
        &pool,
        &striped(&[scratch.disk(2)]),
        MADE,
        &[("mountpoint", &mountpoint)],
    )
    .expect("the pool made");
    zfs_did(&["mount", &pool]);
    let mut waits = Vec::new();
    let lasted = told(zfs.pool(&pool).and_then(|made| {
        made.export_waiting(BUSY_WHOLE, |step, why| {
            assert!(why.is_busy(), "{}", atomos_error::said(why));
            waits.push(step.as_millis());
        })
    }));
    assert_eq!(waits, [10, 20, 40, 80, 160, 320, 640, 1280, 2450]);
    assert!(
        lasted.starts_with(
            "the pool stayed busy through 5s of asking again, /dev/zfs or a volume open in "
        ) && lasted.contains(" zed (/dev/zfs)")
            && lasted.ends_with(&format!(
                ": letting go of the pool {pool}: pool is busy (EZFS_BUSY)"
            )),
        "{lasted}"
    );
    let first = zfs.pool(&pool).expect("opened");
    let mut mounted = true;
    zfs.pool(&pool)
        .and_then(|made| {
            made.export_waiting(BUSY_WHOLE, |step, _| {
                if std::mem::take(&mut mounted) {
                    zfs_did(&["unmount", &pool]);
                }
                napped(step);
            })
        })
        .expect("let go once nothing of it is mounted");
    assert!(!mounted, "let go before it was unmounted");
    // Its history, asked through a handle opened before another let it go,
    // is refused by libzfs's reason.
    let unread = told(first.history());
    assert!(
        unread.starts_with(&format!("reading the pool {pool}'s history: ")),
        "{unread}"
    );
    // Let go through that handle too, it is refused at once by libzfs's
    // reason, which is no busy one: nothing is waited.
    let mut waited = false;
    let gone = told(first.export_waiting(BUSY_WHOLE, |_, _| waited = true));
    assert!(
        gone.starts_with(&format!("letting go of the pool {pool}: ")) && !waited,
        "{gone}"
    );
}

/// The feature set every pool of atomos is created with
/// (`atomos_config::schema::storage::COMPATIBILITY`), a file OpenZFS ships.
const SERIES: &str = "openzfs-2.4";

/// Verifies: REQ-ZFS-6. Technique: equivalence partitioning of the
/// property `compatibility`: a set OpenZFS ships, none, `off`, and a set
/// that is nowhere. Oracle: OpenZFS 2.4.5 itself -- `zpool create -o
/// compatibility=` on a disk of the test's, whose enabled features the
/// binding's list is held to, and the set's own file, whose names it
/// takes and no other -- and the module's own list of what it supports
/// (`/sys/module/zfs/features.pool`) where no set is given.
#[test]
fn a_pool_s_features_are_its_sets_as_zpool_create_reads_them() {
    let Some(mut scratch) = Scratch::handed() else {
        return;
    };
    let zfs = Zfs::open().expect("ZFS opens where it is");
    let listed = zfs.features(SERIES).expect("the series' set is read");
    let pool = scratch.named("atomos-scratch-series");
    let disk = scratch.disk(0).to_owned();
    zpool_did(&[
        "create",
        "-o",
        &format!("compatibility={SERIES}"),
        "-o",
        "cachefile=none",
        &pool,
        &disk,
    ]);
    let (asked, said) = zpool(&["get", "-H", "-o", "property,value", "all", &pool]);
    assert!(asked, "{said}");
    let mut by_zpool: Vec<String> = said
        .lines()
        .filter_map(|line| line.split_once('\t'))
        .filter(|(property, value)| property.starts_with("feature@") && *value != "disabled")
        .map(|(property, _)| property.trim_start_matches("feature@").to_owned())
        .collect();
    by_zpool.sort();
    let mut by_us = listed.clone();
    by_us.sort();
    assert_eq!(by_us, by_zpool, "the series' features");
    let file = std::fs::read_to_string(format!("/usr/share/zfs/compatibility.d/{SERIES}"))
        .expect("the series' file");
    for feature in &listed {
        assert!(
            file.lines()
                .any(|line| line.split_whitespace().any(|word| word == feature)),
            "{feature} is not in {SERIES}'s file"
        );
    }
    // No set, and `off`: every feature the module supports, each an entry
    // of its directory by its GUID or its name, as libzfs looks.
    let supported: Vec<String> = std::fs::read_dir("/sys/module/zfs/features.pool")
        .expect("the module's features")
        .map(|entry| {
            entry
                .expect("an entry")
                .file_name()
                .to_string_lossy()
                .into_owned()
        })
        .collect();
    for sets in ["", "off"] {
        let every = zfs.features(sets).expect("every feature");
        assert!(every.len() >= listed.len(), "{sets:?}: {every:?}");
        for feature in &every {
            assert!(
                supported
                    .iter()
                    .any(|entry| entry == feature || entry.ends_with(&format!(":{feature}"))),
                "{feature} is not the module's: {supported:?}"
            );
        }
    }
    // A set that is nowhere: refused by libzfs's report, as `zpool create`.
    let refused = told(zfs.features("atomos-no-such-set"));
    assert!(
        refused.starts_with("the feature sets \"atomos-no-such-set\" are not read: "),
        "{refused}"
    );
}
