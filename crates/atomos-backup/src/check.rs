// SPDX-License-Identifier: Apache-2.0

//! `atomos-backup check <pool> asked|ordered` (Q-454): what a fetch received
//! back from the hub below the pool's [`STAGING`], checked -- run as
//! root by the pool's check unit, in a mount namespace of its own, with no
//! network, given the pool's key.
//!
//! **What it proves, beyond the receive.** A raw receive writes each block
//! with the salt, IV and MAC the stream carries, and checks none: the key
//! is not loaded, and the stream's own checksums (Fletcher-4) are unkeyed,
//! so a hub that alters a block recomputes them and the receive takes it.
//! A block's MAC is checked where it is read with the pool's key, and
//! nowhere else: so the check reads every block that holds data with the
//! key loaded -- and nothing more: a hole holds no block, so no MAC, and
//! is skipped ([`crate::read`]), so that a file that only says it is large
//! costs nothing (attack-r5-1). What it proves besides, of each dataset:
//! that it is sealed -- encrypted, its own encryption root, under a raw key,
//! no property received with it but its encryption's -- and a filesystem;
//! that it is a snapshot this machine took, its GUID one a bookmark of the
//! live dataset has, or, where none has, under the machine's own
//! signature; and that it is of the moment asked, by the moment marker
//! inside its encrypted data, which the hub cannot forge.
//!
//! **Each dataset judged alone.** One that fails holds back nothing but
//! itself: it is said, and the others are judged on. Each is read on a
//! thread of its own, so that one slow to read holds back no other's
//! verdict, and each read holds at most a dataset's bound however deep or
//! wide its tree is ([`crate::read`]), so that a tree past it is refused
//! unread alone; how far each read is, it says every minute while it waits
//! ([`PROGRESS`]), and it has no time limit, which would only turn a slow
//! restore into a refused one. For the pool's restore order, the datasets
//! found whole -- every one but those refused -- are marked for it on the
//! pool's own dataset, where only root marks, and the restore puts those
//! alone in place; with none whole, nothing is marked.
//!
//! **Keys and mounts.** Every check first lets go of each key a check cut
//! short left loaded below the staging (M10.53): a stop ends the program
//! by a signal, which runs nothing of it, and ZFS loads no key twice. What
//! it mounts, read-only, without devices, set-user-ID or execution, goes
//! with its unit's mount namespace however it ends; while it runs, it lets
//! go of each mount and key as soon as that dataset's read ends.

use std::collections::BTreeMap;
use std::os::fd::OwnedFd;
use std::path::{Path, PathBuf};
use std::sync::mpsc;
use std::time::Duration;

use atomos_backup_moment::SNAPSHOT_PREFIX;
use atomos_backup_moment::keeping::{
    ALLOWED_SIGNERS, DATASETS, MARKED, MARKER_DIRECTORY, MOMENT, MOMENT_MARKER, NAMESPACE, ORDERED,
    ORDERS, PLACED, REFUSED, RESTORED, SETTINGS, SIGNED, STAGING,
};
use atomos_error::said;
use atomos_journal::message::backup::{
    RESTORE_CHECK_FAILED, RESTORE_CHECKED_FOR_ORDER, RESTORE_DATASET_LATER, RESTORE_DATASET_READ,
    RESTORE_DATASET_REFUSED, RESTORE_KEY_LET_GO, RESTORE_NOT_LET_GO, RESTORE_NOTHING_FETCHED,
    RESTORE_NOTHING_TO_CHECK, RESTORE_NOTHING_WHOLE, RESTORE_READING,
};
use atomos_journal::{Journal, Priority};
use atomos_secret::credential;
use atomos_syscall::fs::{self, Mode, OFlags};
use atomos_syscall::mount::{self, MountFlags, UnmountFlags};
use atomos_vault::administrator::{PublicKey, Signature};
use atomos_zfs::Zfs;
use atomos_zfs::dataset::Property;
use atomos_zfs_model::delegation::{Grant, Scope, Who};
use atomos_zfs_model::names::{Dataset, Snapshot};

use crate::act::Asked;
use crate::judged::{self, Known, Refusal};
use crate::listed::{self, Carried};
use crate::read::{self, Count, Ended};

/// How often the check says how far each read it waits for is.
const PROGRESS: Duration = Duration::from_secs(60);

/// The credential the pool's key is given under.
const KEY: &str = "key";

/// What `keystatus` says of a dataset whose key is loaded.
const AVAILABLE: &str = "available";

/// The properties a sealed dataset holds as received: its encryption's,
/// which a raw stream carries and no account sets.
const RECEIVED_WITH_ITS_ENCRYPTION: [&str; 6] = [
    "encryption",
    "encryptionroot",
    "keyformat",
    "keylocation",
    "pbkdf2iters",
    "pbkdf2salt",
];

/// `atomos-backup check <pool> asked|ordered`: what was fetched of `pool`
/// checked, each dataset judged alone and said in `journal`; for its
/// restore order, of the datasets it has not put in place yet, what is
/// whole marked -- without waiting for the slowest: once one is whole and
/// a minute passes in which no other read ends, the reads still going are
/// stopped and follow at a later start -- and each refused recorded on the
/// pool with its reason. 0 where every dataset is whole, where something
/// whole was marked for the order -- each other said -- or there was
/// nothing to check for the order; 1 otherwise.
pub(crate) fn checked(pool: &str, asked: Asked, journal: &mut dyn Journal) -> i32 {
    match run(pool, asked, journal) {
        Ok(code) => code,
        Err(why) => {
            journal.say(
                Priority::Error,
                &RESTORE_CHECK_FAILED,
                format!("{pool}: {why}"),
            );
            1
        }
    }
}

/// What the check knows before it judges a dataset.
struct Asking<'a> {
    /// The libraries.
    zfs: &'a Zfs,
    /// The pool.
    pool: &'a str,
    /// The machine, as its snapshots name it.
    machine: &'a str,
    /// The moment fetched, the snapshot's name.
    moment: &'a str,
    /// The pool's key.
    key: &'a [u8],
    /// The allowed signers, where the image carries them.
    signers: Option<&'a str>,
    /// Where each dataset is mounted, below it.
    mounts: &'a Path,
}

/// Where the check mounts what it reads: its unit's own `/tmp`
/// (`PrivateTmp=disconnected`), in a mount namespace of its own
/// (`PrivateMounts=yes`) -- never the host's, and never a place another
/// program shares.
const MOUNTS: &str = "/tmp";

/// The file `path` of the image's, read.
fn image_file(path: &str) -> Result<String, String> {
    std::fs::read_to_string(path).map_err(|error| format!("{path}: {}", said(&error)))
}

/// The check, its failures as a whole said by the caller.
fn run(pool: &str, asked: Asked, journal: &mut dyn Journal) -> Result<i32, String> {
    let settings = image_file(SETTINGS)?;
    let machine = listed::setting(&settings, "machine")
        .ok_or_else(|| format!("{SETTINGS} names no machine"))?;
    let list = image_file(&format!("{DATASETS}/{pool}"))?;
    let names: Vec<String> = listed::datasets(&list)?
        .into_iter()
        .filter(|dataset| dataset.pool_key)
        .map(|dataset| dataset.name)
        .collect();
    let zfs = Zfs::open().map_err(|why| said(&why))?;
    let (order, placed) = match asked {
        Asked::Asked => (None, None),
        Asked::Ordered => match ordered(&zfs, pool)? {
            Ok((order, placed)) => (Some(order), placed),
            Err(nothing) => {
                nothing_to_check(journal, nothing);
                return Ok(0);
            }
        },
    };
    // What the order put in place at an earlier start is not checked
    // again: the ones left are, as of the moment those were.
    let names: Vec<String> = match &placed {
        Some((_, done)) => names
            .into_iter()
            .filter(|name| !done.contains(name))
            .collect(),
        None => names,
    };
    if let Some(order) = &order
        && names.is_empty()
    {
        nothing_to_check(
            journal,
            format!(
                "every dataset of {pool} is in place for the restore {order}: its record \
                 follows as the machine starts"
            ),
        );
        return Ok(0);
    }
    let staged = format!("{pool}/{STAGING}");
    let moment = zfs
        .dataset(&staged)
        .and_then(|dataset| dataset.user_property(MOMENT))
        .map_err(|why| said(&why))?
        .filter(|moment| moment.starts_with(SNAPSHOT_PREFIX));
    let Some(moment) = moment else {
        journal.say(Priority::Error, &RESTORE_NOTHING_FETCHED, pool);
        return Ok(1);
    };
    if let Some((placed_at, _)) = &placed
        && *placed_at != moment
    {
        return Err(format!(
            "{staged} holds what was fetched as of {}, where the restore put the pool's other \
             datasets in place as of {}: one pool is restored to one moment",
            judged::said_moment(&moment),
            judged::said_moment(placed_at)
        ));
    }
    let_go_first(&zfs, &staged, &names, journal)?;
    raise_open_files();
    let key =
        credential::bytes(credential::directory().as_deref(), KEY).map_err(|why| said(&why))?;
    let signers = std::fs::read_to_string(ALLOWED_SIGNERS).ok();
    let mounts = PathBuf::from(format!(
        "{MOUNTS}/atomos-backup-check-{}",
        std::process::id()
    ));
    std::fs::create_dir(&mounts)
        .map_err(|error| format!("{}: {}", mounts.display(), said(&error)))?;
    let asking = Asking {
        zfs: &zfs,
        pool,
        machine,
        moment: &moment,
        key: key.expose_secret(),
        signers: signers.as_deref(),
        mounts: &mounts,
    };
    let verdicts = judged_each(&asking, &names, order.is_some(), journal);
    let _ = std::fs::remove_dir(&mounts);
    let Some(order) = order else {
        let whole = names
            .iter()
            .filter(|name| matches!(verdicts.get(*name), Some(Verdict::Whole(_))))
            .count();
        return Ok(i32::from(whole < names.len()));
    };
    for_the_order(
        &zfs,
        (pool, &staged),
        (&order, &moment),
        (&names, &verdicts),
        journal,
    )
}

/// The check's end for the restore order `order` of `pool`, its staging
/// `staged`, as of `moment`, given the datasets it checked and its
/// verdicts: each refused recorded on the pool with its reason, and what
/// is whole marked -- each other said, the order pending for it.
fn for_the_order(
    zfs: &Zfs,
    (pool, staged): (&str, &str),
    (order, moment): (&str, &str),
    (names, verdicts): (&[String], &BTreeMap<String, Verdict>),
    journal: &mut dyn Journal,
) -> Result<i32, String> {
    let whole: Vec<(String, u64)> = names
        .iter()
        .filter_map(|name| match verdicts.get(name) {
            Some(Verdict::Whole(guid)) => Some((name.clone(), *guid)),
            _ => None,
        })
        .collect();
    let refused: Vec<(String, String)> = names
        .iter()
        .filter_map(|name| match verdicts.get(name) {
            Some(Verdict::Refused(refusal)) => Some((name.clone(), refusal.to_string())),
            _ => None,
        })
        .collect();
    // Recorded first, whatever else follows: a dataset the order waits
    // for is named with its reason wherever the pool's state is said.
    #[expect(
        clippy::disallowed_methods,
        reason = "made here: the check's record of the datasets this order refused, written as \
                  this check judges them"
    )]
    zfs.dataset(pool)
        .and_then(|root| root.set(REFUSED, &judged::refused_line(order, &refused)))
        .map_err(|why| said(&why))?;
    if whole.is_empty() {
        journal.say(Priority::Error, &RESTORE_NOTHING_WHOLE, pool);
        return Ok(1);
    }
    marked(zfs, (pool, staged), (order, moment), &whole)?;
    let marked_names: Vec<&str> = whole.iter().map(|(name, _)| name.as_str()).collect();
    let left: Vec<&str> = names
        .iter()
        .map(String::as_str)
        .filter(|name| !marked_names.contains(name))
        .collect();
    journal.say(
        Priority::Notice,
        &RESTORE_CHECKED_FOR_ORDER,
        judged::ordered_line((pool, order, moment), &marked_names, &left),
    );
    // Ended well: the order's restart waits for this unit's word in its
    // runtime directory, which systemd takes away with a unit that failed
    // -- the datasets found whole are put in place, each other said above,
    // the order pending for it.
    Ok(0)
}

/// What the check decided of one dataset.
enum Verdict {
    /// Read whole: the GUID of its snapshot.
    Whole(u64),
    /// Refused, and why.
    Refused(Refusal),
    /// Read still when the reads were stopped for a restore order: neither
    /// whole nor refused, taken up at a later start.
    Later,
}

/// The restore order of `pool` the check is to check for -- the one the
/// image carries that the pool has not carried out, nor been checked for
/// -- and what it put in place at an earlier start, where it did: as of
/// which moment, and which datasets; otherwise why there is none.
fn ordered(zfs: &Zfs, pool: &str) -> Result<Result<(String, Placed), String>, String> {
    let file = format!("{ORDERS}/{pool}");
    let Ok(text) = std::fs::read_to_string(&file) else {
        return Ok(Err(format!(
            "the pool {pool} has no restore order to check for"
        )));
    };
    let Carried::Restore(order) = listed::carried(&text).map_err(|why| format!("{file}: {why}"))?
    else {
        return Ok(Err(format!(
            "the pool {pool} has no restore order to check for"
        )));
    };
    let root = zfs.dataset(pool).map_err(|why| said(&why))?;
    if root.user_property(RESTORED).map_err(|why| said(&why))? == Some(order.clone()) {
        return Ok(Err(format!(
            "the pool {pool} carried out the restore {order}"
        )));
    }
    let mark = root.user_property(ORDERED).map_err(|why| said(&why))?;
    if mark.as_deref().and_then(|mark| mark.split(' ').next()) == Some(order.as_str()) {
        return Ok(Err(format!(
            "the backups of {pool} are checked for the restore {order} already"
        )));
    }
    let record = root.user_property(PLACED).map_err(|why| said(&why))?;
    let placed = judged::placed(record.as_deref(), &order);
    Ok(Ok((order, placed)))
}

/// What a restore order put in place at an earlier start: as of which
/// moment, and which datasets.
type Placed = Option<(String, Vec<String>)>;

/// Each key a check cut short left loaded below `staged` let go of, before
/// this one loads any: of each of `names` fetched there that is its own
/// encryption root, its key loaded.
fn let_go_first(
    zfs: &Zfs,
    staged: &str,
    names: &[String],
    journal: &mut dyn Journal,
) -> Result<(), String> {
    for name in names {
        let fetched = format!("{staged}/{name}");
        if !zfs.exists(&fetched).map_err(|why| said(&why))? {
            continue;
        }
        let dataset = zfs.dataset(&fetched).map_err(|why| said(&why))?;
        let own = dataset.property(Property::EncryptionRoot).as_deref() == Some(fetched.as_str());
        let loaded = dataset.property(Property::KeyStatus).as_deref() == Some(AVAILABLE);
        if own && loaded {
            zfs.unload_key(&fetched).map_err(|why| said(&why))?;
            journal.say(
                Priority::Info,
                &RESTORE_KEY_LET_GO,
                format!("the key of {fetched}, loaded before this check began, is let go of"),
            );
        }
    }
    Ok(())
}

/// The descriptors the program may have open raised to the most it may: a
/// read holds two at a time, the directory it reads and the file, and the
/// check reads every dataset of the pool at once, as many as the pool's
/// configuration names.
fn raise_open_files() {
    use atomos_syscall_process::limit::{Resource, getrlimit, setrlimit};
    if let Ok(mut limit) = getrlimit(Resource::Nofile) {
        limit.current = limit.maximum;
        // Where it is refused, the soft limit stands, and a tree deeper
        // than it allows fails its read, said.
        let _ = setrlimit(Resource::Nofile, limit);
    }
}

/// A dataset made ready to be read: its key loaded and its snapshot
/// mounted, each let go of when it goes.
struct Opened<'a> {
    /// The libraries.
    zfs: &'a Zfs,
    /// The dataset whose key is loaded, where one is.
    loaded: Option<String>,
    /// Where its snapshot is mounted, where it is.
    mounted: Option<PathBuf>,
}

impl Opened<'_> {
    /// The mount let go of, then the key -- ZFS lets go of no key a mount
    /// holds --: what failed, each said as a line. What fails here is let
    /// go of at the latest by the next check's first step, or the end of
    /// the unit's mount namespace.
    fn let_go(&mut self) -> Vec<String> {
        let mut failed = Vec::new();
        if let Some(at) = self.mounted.take() {
            if let Err(errno) = mount::unmount(&at, UnmountFlags::NOFOLLOW) {
                failed.push(format!("{} stays mounted: {}", at.display(), said(&errno)));
            } else if let Err(error) = std::fs::remove_dir(&at) {
                failed.push(format!("{} stays: {}", at.display(), said(&error)));
            }
        }
        if let Some(dataset) = self.loaded.take()
            && let Err(why) = self.zfs.unload_key(&dataset)
        {
            failed.push(format!("the key of {dataset} stays loaded: {}", said(&why)));
        }
        failed
    }
}

impl Drop for Opened<'_> {
    /// What was not let go of already -- a dataset refused before its
    /// read -- let go of; the next check's first step says a key left.
    fn drop(&mut self) {
        let _ = self.let_go();
    }
}

/// What the check reads of a dataset, once it is ready.
struct Ready<'a> {
    /// The snapshot's GUID.
    guid: u64,
    /// How the machine knows it as its own.
    known: Known,
    /// The bytes it holds as ZFS counts them before compression.
    of: Option<u64>,
    /// Its root, open, to be read.
    root: OwnedFd,
    /// Its key and mount, let go of when it goes.
    opened: Opened<'a>,
}

/// Each of `names` judged alone, said in `journal`: the GUID of each
/// found whole, why each other was refused. For a restore order
/// (`early`), once one is whole and a minute passes in which no other read
/// ends, the reads still going are stopped: each such dataset is left for
/// a later start ([`Verdict::Later`]), so that the whole ones are put in
/// place without waiting for the slowest.
fn judged_each(
    asking: &Asking<'_>,
    names: &[String],
    early: bool,
    journal: &mut dyn Journal,
) -> BTreeMap<String, Verdict> {
    let mut verdicts = BTreeMap::new();
    let mut ready = Vec::new();
    for name in names {
        match readied(asking, name) {
            Ok(one) => ready.push((name.clone(), one)),
            Err(refusal) => {
                dataset_refused(journal, &refusal);
                verdicts.insert(name.clone(), Verdict::Refused(refusal));
            }
        }
    }
    let counts: Vec<Count> = ready.iter().map(|_| Count::default()).collect();
    let mut roots = Vec::new();
    let mut held = Vec::new();
    for (name, one) in ready {
        roots.push(one.root);
        held.push(Some((name, one.guid, one.known, one.of, one.opened)));
    }
    read_each(roots, &counts, PROGRESS, &mut |heard| match heard {
        Heard::Read(index, outcome) => {
            let Some((name, guid, known, of, mut opened)) = held[index].take() else {
                return;
            };
            for why in opened.let_go() {
                journal.say(Priority::Warning, &RESTORE_NOT_LET_GO, why);
            }
            let live = format!("{}/{name}", asking.pool);
            let count = &counts[index];
            let verdict = match outcome {
                Ok(()) => {
                    let read = judged::read_line(
                        (&name, asking.pool, asking.moment),
                        (count.files(), count.bytes()),
                        &known,
                    );
                    journal.say(Priority::Info, &RESTORE_DATASET_READ, read);
                    Verdict::Whole(guid)
                }
                Err(ended) => {
                    if let Some(refusal) = judged::unread(live, asking.moment, &ended) {
                        dataset_refused(journal, &refusal);
                        Verdict::Refused(refusal)
                    } else {
                        let far = judged::how_far(
                            &format!("{name} of {}", asking.pool),
                            count.bytes(),
                            of,
                        );
                        journal.say(Priority::Notice, &RESTORE_DATASET_LATER, far);
                        Verdict::Later
                    }
                }
            };
            verdicts.insert(name, verdict);
        }
        Heard::Waited => {
            for (index, waiting) in held.iter().enumerate() {
                if let Some((name, _, _, of, _)) = waiting {
                    let far = judged::how_far(
                        &format!("{name} of {}", asking.pool),
                        counts[index].bytes(),
                        *of,
                    );
                    journal.say(Priority::Info, &RESTORE_READING, far);
                }
            }
            // A minute in which no read ended, one whole already: what
            // still reads follows at a later start.
            let any_whole = verdicts
                .values()
                .any(|verdict| matches!(verdict, Verdict::Whole(_)));
            if early && any_whole {
                for (index, waiting) in held.iter().enumerate() {
                    if waiting.is_some() {
                        counts[index].stop();
                    }
                }
            }
        }
    });
    verdicts
}

/// What the check hears of the reads it waits for ([`read_each`]).
#[derive(Debug)]
enum Heard {
    /// The read of the dataset of this index ended so.
    Read(usize, Result<(), Ended>),
    /// A while passed in which no read ended.
    Waited,
}

/// Each of `roots` read whole on a thread of its own, counted in the
/// count of its index in `counts`: `heard` told each read's end as it
/// comes, by its index -- a read that ends, however, ends its own alone --,
/// and, after each `every` in which none ends, that it waited.
fn read_each(roots: Vec<OwnedFd>, counts: &[Count], every: Duration, heard: &mut dyn FnMut(Heard)) {
    std::thread::scope(|scope| {
        let (sender, receiver) = mpsc::channel();
        for (index, (root, count)) in roots.into_iter().zip(counts).enumerate() {
            let sender = sender.clone();
            scope.spawn(move || {
                let outcome = read::tree(root, count);
                // The receiver is the check's own loop, which waits for
                // every read.
                let _ = sender.send((index, outcome));
            });
        }
        drop(sender);
        loop {
            match receiver.recv_timeout(every) {
                Ok((index, outcome)) => heard(Heard::Read(index, outcome)),
                Err(mpsc::RecvTimeoutError::Timeout) => heard(Heard::Waited),
                Err(mpsc::RecvTimeoutError::Disconnected) => break,
            }
        }
    });
}

/// The dataset `name` of the pool judged up to its read, and made ready
/// for it: its key loaded and its snapshot mounted.
fn readied<'a>(asking: &Asking<'a>, name: &str) -> Result<Ready<'a>, Refusal> {
    let Asking { zfs, pool, .. } = *asking;
    let moment = asking.moment;
    let live = format!("{pool}/{name}");
    let fetched = format!("{pool}/{STAGING}/{name}");
    let snapshot = format!("{fetched}@{moment}");
    let failed = |doing: &str, why: &dyn std::error::Error| Refusal::Failed {
        live: live.clone(),
        why: format!("{doing}: {}", said(why)),
    };
    if !zfs
        .exists(&snapshot)
        .map_err(|why| failed("looking for it", &why))?
    {
        return Err(Refusal::NotFetched {
            live,
            moment: moment.to_owned(),
        });
    }
    let dataset = zfs
        .dataset(&fetched)
        .map_err(|why| failed("opening it", &why))?;
    let kind = dataset.property(Property::Type).unwrap_or_default();
    if kind != "filesystem" {
        return Err(Refusal::NotFilesystem { fetched, kind });
    }
    let received = dataset
        .received_properties()
        .map_err(|why| failed("reading what it was received with", &why))?;
    let sealed = dataset
        .property(Property::Encryption)
        .is_some_and(|value| value != "off")
        && dataset.property(Property::EncryptionRoot).as_deref() == Some(fetched.as_str())
        && dataset.property(Property::KeyFormat).as_deref() == Some("raw")
        && received
            .iter()
            .all(|property| RECEIVED_WITH_ITS_ENCRYPTION.contains(&property.as_str()));
    if !sealed {
        return Err(Refusal::NotSealed { fetched });
    }
    let named = Snapshot::new(&snapshot).map_err(|why| failed("naming it", &why))?;
    let taken = zfs
        .snapshot_dataset(&named)
        .map_err(|why| failed("opening its snapshot", &why))?;
    let guid: u64 = taken
        .property(Property::Guid)
        .and_then(|guid| guid.parse().ok())
        .ok_or_else(|| Refusal::Failed {
            live: live.clone(),
            why: "its GUID cannot be read".to_owned(),
        })?;
    let of = taken
        .property(Property::LogicalReferenced)
        .and_then(|bytes| bytes.parse().ok());
    let known = known(asking, (&live, &taken), guid)?;
    let mut opened = Opened {
        zfs,
        loaded: None,
        mounted: None,
    };
    zfs.load_key(&fetched, asking.key)
        .map_err(|why| match why {
            // `EACCES`: the key is not the one it was sealed under.
            atomos_zfs::Error::Kernel { code, .. }
                if std::io::Error::from_raw_os_error(code.number()).kind()
                    == std::io::ErrorKind::PermissionDenied =>
            {
                Refusal::NotItsKey { live: live.clone() }
            }
            why => failed("loading the pool's key into it", &why),
        })?;
    opened.loaded = Some(fetched);
    let at = asking.mounts.join(name);
    std::fs::create_dir(&at).map_err(|error| failed("making where it is mounted", &error))?;
    let flags = MountFlags::RDONLY | MountFlags::NOSUID | MountFlags::NODEV | MountFlags::NOEXEC;
    if let Err(errno) = mount::mount(named.as_str(), &at, "zfs", flags, "") {
        let _ = std::fs::remove_dir(&at);
        return Err(failed("mounting its snapshot", &errno));
    }
    opened.mounted = Some(at.clone());
    let root = marked_as_asked(asking, &live, &at)?;
    Ok(Ready {
        guid,
        known,
        of,
        root,
        opened,
    })
}

/// The root of the snapshot of `live` mounted at `at`, opened, held to its
/// moment marker naming the moment asked.
fn marked_as_asked(asking: &Asking<'_>, live: &str, at: &Path) -> Result<OwnedFd, Refusal> {
    let moment = asking.moment;
    let directory = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW;
    let root =
        fs::openat(fs::CWD, at, directory, Mode::empty()).map_err(|errno| Refusal::Failed {
            live: live.to_owned(),
            why: format!("opening its root: {}", said(&errno)),
        })?;
    let file = MOMENT_MARKER
        .strip_prefix(MARKER_DIRECTORY)
        .and_then(|rest| rest.strip_prefix('/'))
        .unwrap_or(MOMENT_MARKER);
    let read =
        read::marker(&root, (MARKER_DIRECTORY, file), judged::MARKER_READ).map_err(|unread| {
            Refusal::Unread {
                live: live.to_owned(),
                moment: moment.to_owned(),
                why: said(&unread),
            }
        })?;
    let expected = judged::marker_line(asking.machine, live, moment);
    judged::marker(&expected, &read).map_err(|named| match named {
        Some(named) => Refusal::OtherMoment {
            live: live.to_owned(),
            moment: moment.to_owned(),
            named,
        },
        None => Refusal::NoMarker {
            live: live.to_owned(),
            moment: moment.to_owned(),
        },
    })?;
    Ok(root)
}

/// How the machine knows the snapshot `taken` of `live`, its GUID `guid`:
/// by a bookmark of the live dataset, or, where none has it, by its own
/// signature over it.
fn known(
    asking: &Asking<'_>,
    (live, taken): (&str, &atomos_zfs::dataset::Dataset<'_>),
    guid: u64,
) -> Result<Known, Refusal> {
    let moment = asking.moment.to_owned();
    let marks = match Dataset::new(live) {
        Ok(named) if asking.zfs.exists(live).unwrap_or(false) => asking
            .zfs
            .bookmarks(&named)
            .map_err(|why| Refusal::Failed {
                live: live.to_owned(),
                why: format!("listing its bookmarks: {}", said(&why)),
            })?,
        _ => Vec::new(),
    };
    let unknown = match judged::bookmarked(guid, &marks) {
        Ok(behind) => {
            return Ok(Known::Bookmarked {
                live: live.to_owned(),
                behind,
            });
        }
        Err(unknown) => unknown,
    };
    let unsigned = || Refusal::Unsigned {
        live: live.to_owned(),
        moment: moment.clone(),
        unknown,
    };
    let signed = taken
        .user_property(SIGNED)
        .ok()
        .flatten()
        .ok_or_else(unsigned)?;
    let armoured = judged::armoured(&signed).ok_or_else(unsigned)?;
    let unsigned_because = |why: String| Refusal::UnderNoSignature {
        live: live.to_owned(),
        moment: moment.clone(),
        unknown,
        why,
    };
    let signature = Signature::read(&armoured).map_err(|why| unsigned_because(said(&why)))?;
    let entry = asking
        .signers
        .and_then(|signers| listed::signer(signers, asking.machine))
        .ok_or_else(|| unsigned_because(format!("{ALLOWED_SIGNERS} names no key of its")))?;
    let key = PublicKey::read(entry).map_err(|why| unsigned_because(said(&why)))?;
    if signature.signer() != &key {
        return Err(unsigned_because("it is another key's".to_owned()));
    }
    let message = judged::signed_message(asking.machine, live, asking.moment, guid);
    signature
        .verify(NAMESPACE, message.as_bytes())
        .map_err(|why| unsigned_because(said(&why)))?;
    Ok(Known::Signed {
        live: live.to_owned(),
        unknown,
    })
}

/// What the check found whole, `whole`, marked for the restore `order` of
/// the moment `moment` on the pool `pool`'s own dataset, where only root
/// marks -- beyond the reach of the account that fetched, whose every
/// grant on `staged`, the staging, is taken back until the next start --,
/// and word left for the restart.
fn marked(
    zfs: &Zfs,
    (pool, staged): (&str, &str),
    (order, moment): (&str, &str),
    whole: &[(String, u64)],
) -> Result<(), String> {
    let staging = Dataset::new(staged).map_err(|why| said(&why))?;
    let granted = zfs.granted(&staging).map_err(|why| said(&why))?;
    for grant in granted.iter().filter(|grant| grant.on == staged) {
        let Who::User(uid) = grant.who else {
            continue;
        };
        let scope = match grant.mark {
            'l' => Scope::Local,
            'd' => Scope::Descendants,
            _ => continue,
        };
        let Ok(uid) = u32::try_from(uid) else {
            continue;
        };
        let Ok(taken) = Grant::new(uid, scope, grant.permissions) else {
            continue;
        };
        zfs.unallow(&staging, &taken).map_err(|why| said(&why))?;
    }
    let root = zfs.dataset(pool).map_err(|why| said(&why))?;
    #[expect(
        clippy::disallowed_methods,
        reason = "made here: the check's mark of the order it judged, written as it ends"
    )]
    root.set(ORDERED, &judged::mark_line(order, moment, whole))
        .map_err(|why| said(&why))?;
    let word = format!("{MARKED}/{pool}");
    std::fs::write(&word, b"").map_err(|error| format!("{word}: {}", said(&error)))
}

/// Says that there is nothing to check for the pool's restore order, as
/// information: `why` what -- the one place the message is said
/// (C-WARNINGS-2).
#[track_caller]
fn nothing_to_check(journal: &mut dyn Journal, why: impl std::fmt::Display) {
    journal.say(Priority::Info, &RESTORE_NOTHING_TO_CHECK, why);
}

/// Says that a dataset fetched back from the hub is refused, an error:
/// `refusal` which and why -- the one place the message is said
/// (C-WARNINGS-2).
#[track_caller]
fn dataset_refused(journal: &mut dyn Journal, refusal: impl std::fmt::Display) {
    journal.say(Priority::Error, &RESTORE_DATASET_REFUSED, refusal);
}

#[cfg(test)]
mod tests {
    use std::os::fd::OwnedFd;

    use atomos_testkit::timeout::Timeout;

    use super::{Heard, read_each};
    use crate::read::tests::made::{chain, unchained, written};
    use crate::read::{Count, Ended, Passed};

    fn opened(path: &std::path::Path) -> OwnedFd {
        OwnedFd::from(std::fs::File::open(path).expect("opened"))
    }

    /// Decision 0058, each dataset judged alone, and the bound of a
    /// dataset's read (restorewalkbound). Scenario: two trees read side by
    /// side as the check reads a pool's datasets, the first a person's
    /// chain of 255-byte names one level deeper than a dataset's read
    /// takes, the second a file. Oracle: each read's end heard by its own
    /// index -- the first refused at its depth, the second whole and its
    /// file read: the tree past its bound held back nothing but its own
    /// read. Escape: ESC-110.
    #[test]
    fn a_tree_past_its_bound_ends_its_own_read_alone_beside_one_read_whole() {
        let deep = tempfile::tempdir().expect("a directory");
        let whole = tempfile::tempdir().expect("another");
        let name = "d".repeat(255);
        let (bottom, _) = chain(opened(deep.path()), &name, 3_856, None);
        written(&opened(whole.path()), "file", b"whole");
        let counts = [Count::default(), Count::default()];
        let mut heard = Vec::new();
        read_each(
            vec![opened(deep.path()), opened(whole.path())],
            &counts,
            Timeout::Answer.duration(),
            &mut |ended| heard.push(ended),
        );
        // A while that passed with no read ended, under a loaded machine,
        // is no end of a read.
        let mut read: Vec<(usize, Result<(), Ended>)> = heard
            .into_iter()
            .filter_map(|heard| match heard {
                Heard::Read(index, outcome) => Some((index, outcome)),
                Heard::Waited => None,
            })
            .collect();
        read.sort_by_key(|(index, _)| *index);
        let [(0, Err(Ended::Beyond(beyond))), (1, Ok(()))] = read.as_slice() else {
            panic!("{read:?}");
        };
        assert_eq!((beyond.passed, beyond.at.depth), (Passed::Deeper, 3_856));
        assert_eq!((counts[1].files(), counts[1].bytes()), (1, 5));
        unchained(bottom, &name, 3_856, None);
    }
}
