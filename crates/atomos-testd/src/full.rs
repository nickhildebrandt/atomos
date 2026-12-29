// SPDX-License-Identifier: Apache-2.0

//! A full disk (Q-265): what a machine is to come back from once a place it
//! writes to is full -- the root's writable layer, which every machine has,
//! and each pool, where it has one. Each filled in turn, as root, with what
//! does not compress, until a write is refused; held full a moment, for what
//! runs to meet it; then emptied. Told on the daemon's line, `full`, as a
//! disturbance, after which every claim that held is asked again.
//!
//! Only the file system a place is, never the ESP or anything mounted from
//! the image itself: the writable layer is the overlay the root is, and
//! every pool ZFS has imported (decision 0054), filled once -- through the
//! first dataset of it that a configuration declares, or, where it declares
//! none, through a dataset of the daemon's own, `<pool>/atomos-full`, made
//! for the fill and destroyed after it, whether the fill held or not. Its
//! name is atomos's, which a configuration's never is (atomos-config refuses
//! one beginning `atomos-`). atomos's own datasets, named `atomos-` (the
//! journal's, the device vault's, the kept state's), each keep a
//! reservation (Q-287, decision 0094): a file written there would take the
//! room that is theirs before it took the pool's, which is what the
//! disturbance shows they keep.
//!
//! A pool's place is emptied once the pool has written what emptied it:
//! OpenZFS counts the blocks of a removed file free only when the
//! transaction group the removal is in is written, so the pool is synced
//! (`zpool sync`), and what a destroyed dataset of the daemon's leaves to
//! free is waited out (`zpool wait -t free`). Before that a pool just
//! emptied is as full as it was, and the next dataset made on it is
//! refused. That holds of a file ZFS frees at once, one of at most
//! `zfs_delete_blocks` blocks of its size; a larger one it frees after, in
//! the background, past any sync, and a fill that wrote one is said as not
//! emptied, never as done.
//!
//! And a pool held full is watched (Q-296, roadmap M19.61): its room watch,
//! `atomos-pool-room-<pool>`, started once while nothing more can be
//! written, has to fail by its act's own exit and say at the journal's
//! warning level how full the pool is -- the one time the warning is not a
//! promise but a fact. Once the pool is emptied and has settled, the watch
//! is started once more and has to pass: what it watches came back, and the
//! watch with it. Each step waits for an event -- the unit's own end, the
//! journal written (`journalctl --sync`), the pool's transaction groups
//! written -- and none is asked again: the settled pool holds every block
//! the fill took free again, so a watch that still fails then is a failure,
//! not a wait cut short. Each is said as it ends, a line of its own kind,
//! `TESTD room <step> <pool>`, or after a tab why not ([`Room`]):
//! [`Step::Watched`], [`Step::Emptied`], [`Step::Again`].

use std::os::unix::fs::MetadataExt as _;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use atomos_error::said;
use atomos_journal::Priority;
use atomos_mounts::Mount;
use atomos_test_world::said::{Full, Room, Step};

use crate::answer::{PATIENCE, output_within};
use crate::journal::{self, Line};

/// How the room watch's run ends where its act failed: by its own exit
/// (systemd's `Result=exit-code`), and `atomos-pools` exits 1 where the act
/// failed (its crate's documentation), as systemd keeps it in the unit's
/// `ExecMainStatus` -- never by systemd's ending it, its limit passed
/// (`timeout`) or a signal (`signal`).
const FAILED: (&str, &str) = ("exit-code", "1");

/// What each place is filled with, a mebibyte at a time: drawn once from the
/// policy's randomness, which no compression makes smaller -- lz4's in a
/// pool, zRAM's where the writable layer is swapped out.
const CHUNK: usize = 1 << 20;

/// How long a place is held full, for what runs to meet it.
const HELD: Duration = Duration::from_secs(5);

/// How long one place may take to fill: past it, a place this large is not
/// one a test fills.
const FILLING: Duration = Duration::from_mins(5);

/// The file a place is filled with, at its root.
const FILE: &str = ".atomos-full";

/// The prefix of atomos's own datasets, which the configuration's never
/// carry (atomos-config refuses such a name).
const OWN: &str = "atomos-";

/// The dataset the daemon makes on a pool no dataset of the configuration's
/// is mounted from, below the pool's name.
const MADE: &str = "atomos-full";

/// Where a dataset the daemon makes is mounted, below the pool's name.
const MADE_AT: &str = "/run/atomos-full";

/// The programs the places are found, made, emptied and watched by, and
/// the ZFS module's parameter that bounds a file it frees at once: what a
/// test stands in for.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Programs<'a> {
    pub(crate) zpool: &'a str,
    pub(crate) zfs: &'a str,
    pub(crate) delete_blocks: &'a str,
    pub(crate) systemctl: &'a str,
    pub(crate) journalctl: &'a str,
}

/// The machine's own.
const MACHINE: Programs<'static> = Programs {
    zpool: "zpool",
    zfs: "zfs",
    delete_blocks: "/sys/module/zfs/parameters/zfs_delete_blocks",
    systemctl: "systemctl",
    journalctl: "journalctl",
};

/// A place that fills: what it is called, where it is mounted, the dataset
/// the daemon makes to fill it through, where it makes one, and the pool it
/// is on, where it is one's.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Place {
    pub(crate) name: String,
    pub(crate) at: PathBuf,
    pub(crate) made: Option<String>,
    pub(crate) pool: Option<String>,
}

/// Each place that fills: the writable layer, `upper`, at `/`, and each pool
/// ZFS lists ([`pools`]) -- once each.
fn places(programs: Programs<'_>) -> Vec<Place> {
    places_in(
        &atomos_mounts::table().unwrap_or_default(),
        &pools(programs),
    )
}

/// The pools ZFS has imported, by name, as `zpool list` lists them: none
/// where it lists none, or there is no `zpool` -- a machine without a pool.
/// A pool it could not list is the host's to find missing: it compares the
/// pools filled with the pools the configuration declares.
fn pools(programs: Programs<'_>) -> Vec<String> {
    output_within(&[programs.zpool, "list", "-H", "-o", "name"], PATIENCE)
        .ok()
        .filter(|ran| ran.worked)
        .map_or_else(Vec::new, |ran| {
            ran.printed
                .lines()
                .map(str::trim)
                .filter(|name| !name.is_empty())
                .map(str::to_owned)
                .collect()
        })
}

/// [`places`], of a mount table and the pools imported: the root's overlay,
/// and each pool through the mount point of the first dataset of it the
/// configuration declares, or through one of the daemon's own.
fn places_in(mounts: &[Mount], pools: &[String]) -> Vec<Place> {
    let mut out: Vec<Place> = mounts
        .iter()
        .filter(|mount| mount.kind == "overlay" && mount.point == Path::new("/"))
        .take(1)
        .map(|_| Place {
            name: "upper".to_owned(),
            at: PathBuf::from("/"),
            made: None,
            pool: None,
        })
        .collect();
    for pool in pools {
        let declared = mounts.iter().find(|mount| {
            mount.kind == "zfs"
                && mount
                    .source
                    .to_string_lossy()
                    .split_once('/')
                    .is_some_and(|(of, dataset)| of == pool && !dataset.starts_with(OWN))
        });
        out.push(match declared {
            Some(mount) => Place {
                name: format!("pool {pool} at {}", mount.point.display()),
                at: mount.point.clone(),
                made: None,
                pool: Some(pool.clone()),
            },
            None => Place {
                name: format!("pool {pool} through {pool}/{MADE}"),
                at: Path::new(MADE_AT).join(pool),
                made: Some(format!("{pool}/{MADE}")),
                pool: Some(pool.clone()),
            },
        });
    }
    out
}

/// `fill` done at `place` -- where the daemon makes the dataset it is
/// filled through, that dataset made, mounted at the place, and destroyed
/// after, whether `fill` held or not: what `fill` answered, or why the
/// dataset could not be made, or was not destroyed.
fn through(
    programs: Programs<'_>,
    place: &Place,
    fill: impl FnOnce() -> Result<u64, String>,
) -> Result<u64, String> {
    match place.made.as_deref() {
        None => fill(),
        Some(dataset) => {
            let mountpoint = format!("mountpoint={}", place.at.display());
            let made = output_within(
                &[programs.zfs, "create", "-o", &mountpoint, dataset],
                PATIENCE,
            )?;
            if !made.worked {
                return Err(format!(
                    "{dataset} could not be made to fill the pool through: {}",
                    crate::answer::shorten(made.said.trim())
                ));
            }
            let filling = fill();
            let destroyed = output_within(&[programs.zfs, "destroy", dataset], PATIENCE)?;
            match filling {
                Ok(_) if !destroyed.worked => Err(format!(
                    "filled, and {dataset} not destroyed again: {}",
                    crate::answer::shorten(destroyed.said.trim())
                )),
                filling => filling,
            }
        }
    }
}

/// `pool` settled once a place of it is emptied: the transaction group
/// that emptied it written (`zpool sync`), from which on the blocks of the
/// file removed count as free, and what a dataset destroyed left to free
/// freed (`zpool wait -t free`) -- each within [`FILLING`], what writing it
/// was given: nothing, or why it did not settle.
fn settled(programs: Programs<'_>, pool: &str) -> Result<(), String> {
    for asked in [
        &[programs.zpool, "sync", pool][..],
        &[programs.zpool, "wait", "-t", "free", pool],
    ] {
        let ran = output_within(asked, FILLING)?;
        if !ran.worked {
            return Err(format!(
                "emptied, and `zpool {}` of {pool} refused: {}",
                asked[1],
                crate::answer::shorten(ran.said.trim())
            ));
        }
    }
    Ok(())
}

/// How many blocks of a file's size ZFS frees at once on its removal, as
/// the module's parameter at `parameter` says: a larger file it frees after,
/// in the background -- or why that is not known.
fn freed_at_once(parameter: &str) -> Result<u64, String> {
    let read = std::fs::read_to_string(parameter)
        .map_err(|error| format!("{parameter}: {}", said(&error)))?;
    read.trim()
        .parse()
        .map_err(|_| format!("{parameter}: not a count of blocks: {}", read.trim()))
}

/// Whether a file of `written` bytes in blocks of `block` bytes, as its
/// stat said, was one ZFS freed at once on its removal, with `blocks` the
/// most it frees so ([`freed_at_once`]): nothing, or that it was larger, or
/// why its block size is not known.
fn freed_with_removal(
    written: u64,
    block: Result<u64, std::io::Error>,
    blocks: u64,
) -> Result<(), String> {
    let block = block.map_err(|error| {
        format!(
            "{written} bytes in, emptied, and its block size not read: {}",
            said(&error)
        )
    })?;
    if written > block.saturating_mul(blocks) {
        return Err(format!(
            "{written} bytes in, emptied, and larger than what ZFS frees at once, \
             {blocks} blocks of {block} bytes: it frees the rest after, in the background"
        ));
    }
    Ok(())
}

/// `at` filled until a write is refused, `full` done once it is, held
/// full, and emptied: how many bytes it took -- or why it was not filled,
/// or, where it is a pool's with ZFS freeing at most `at_once` blocks at
/// once, not freed with its removal ([`freed_with_removal`]).
pub(crate) fn filled(
    at: &Path,
    at_once: Option<u64>,
    full: &mut dyn FnMut(),
) -> Result<u64, String> {
    let file = at.join(FILE);
    let mut opened = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&file)
        .map_err(|error| format!("{}: {}", file.display(), said(&error)))?;
    let met = until_full(&mut opened, FILLING);
    met_full(&opened, &met, full);
    #[expect(
        clippy::disallowed_methods,
        reason = "the place held full for HELD, the time what runs is given to meet a full \
                  disk: the duration is the disturbance itself, and no event ends it"
    )]
    std::thread::sleep(HELD);
    emptied(opened, &file, met, at_once)
}

/// Where `opened` was filled as `met` says and is full: what it took
/// written down, and `full` done while it is.
fn met_full(opened: &std::fs::File, met: &Result<u64, String>, full: &mut dyn FnMut()) {
    if met.is_ok() {
        let _ = opened.sync_all();
        full();
    }
}

/// `file`, `opened` and filled as `met` says, closed and removed: the bytes
/// it took -- or why it was not full, or not removed, or, with ZFS freeing
/// at most `at_once` blocks of its size at once, not freed with its removal
/// ([`freed_with_removal`]). Removed whether it was full or not.
fn emptied(
    opened: std::fs::File,
    file: &Path,
    met: Result<u64, String>,
    at_once: Option<u64>,
) -> Result<u64, String> {
    let block = opened.metadata().map(|metadata| metadata.blksize());
    drop(opened);
    let removed = std::fs::remove_file(file);
    let written = met?;
    removed.map_err(|error| format!("full, and not emptied again: {}", said(&error)))?;
    at_once.map_or(Ok(()), |blocks| freed_with_removal(written, block, blocks))?;
    Ok(written)
}

/// `out` written a [`CHUNK`] at a time until a write is refused for want of
/// space (`ENOSPC`, [`std::io::ErrorKind::StorageFull`]), and nothing else:
/// how many bytes it took -- or, where a write is refused otherwise, writes
/// nothing, or `limit` passes first, why it is not full.
fn until_full(out: &mut impl std::io::Write, limit: Duration) -> Result<u64, String> {
    let mut chunk = vec![0_u8; CHUNK];
    atomos_cryptography::random::public(&mut chunk)
        .map_err(|error| format!("no randomness to fill it with: {}", said(&error)))?;
    let started = Instant::now();
    let mut written: u64 = 0;
    loop {
        match out.write(&chunk) {
            Ok(0) => return Err(format!("{written} bytes in, a write wrote nothing")),
            Ok(count) => written += count as u64,
            Err(error) if error.kind() == std::io::ErrorKind::StorageFull => return Ok(written),
            Err(error) => {
                return Err(format!(
                    "{written} bytes in, a write was refused: {}",
                    said(&error)
                ));
            }
        }
        if started.elapsed() >= limit {
            return Err(format!(
                "not full after {} s, {written} bytes in",
                limit.as_secs()
            ));
        }
    }
}

/// The room watch of `pool`, as its unit is called.
fn room_unit(pool: &str) -> String {
    format!("atomos-pool-room-{pool}.service")
}

/// How the last run of `unit` ended, as systemd keeps it, asked within
/// `patience`: its result (`Result`), its main process's exit status
/// (`ExecMainStatus`) and the run (`InvocationID`), each empty where systemd
/// names none -- or why it was not read.
fn ended(programs: Programs<'_>, unit: &str, patience: Duration) -> Result<[String; 3], String> {
    let properties = output_within(
        &[
            programs.systemctl,
            "show",
            "--property=Result,ExecMainStatus,InvocationID",
            unit,
        ],
        patience,
    )?;
    if !properties.worked {
        return Err(format!(
            "how {unit} ended was not read: {}",
            crate::answer::shorten(properties.said.trim())
        ));
    }
    Ok(["Result", "ExecMainStatus", "InvocationID"].map(|name| {
        properties
            .printed
            .lines()
            .find_map(|line| line.strip_prefix(name)?.strip_prefix('='))
            .unwrap_or_default()
            .trim()
            .to_owned()
    }))
}

/// The room watch of `pool` started once while the pool is full (Q-296),
/// each program it asks given `patience`: its unit failed, by its act's own
/// exit ([`FAILED`]), and a line its unit said since a cursor taken before
/// the start says at the journal's warning level -- read at it or above,
/// the act saying it at warning alone -- how full the pool is: read by its
/// unit after that cursor, its lines of no unit beside
/// ([`journal::said_since`]), never by
/// the run's invocation, which a stream journald takes up once the run has
/// ended does not carry (decision 0256 §1, measurement 0523). The lines are
/// read once, after `journalctl --sync`, which returns once every line
/// written before it was asked is in the journal (systemd 257's
/// journalctl(1)): the run's process wrote its lines before it ended. Or
/// why that is not so.
fn watched(programs: Programs<'_>, pool: &str, patience: Duration) -> Result<(), String> {
    let unit = room_unit(pool);
    let cursor = journal::cursor(programs.journalctl, patience).map_err(|why| {
        format!(
            "its room watch, {unit}, was not started, as the journal's end before it was not \
             read: {why}"
        )
    })?;
    let ran = output_within(&[programs.systemctl, "start", &unit], patience)?;
    if ran.worked {
        return Err(format!("its room watch, {unit}, passed on the full pool"));
    }
    let [result, status, run] = ended(programs, &unit, patience)
        .map_err(|why| format!("its room watch, {unit}, failed, and {why}"))?;
    if (result.as_str(), status.as_str()) != FAILED || run.is_empty() {
        return Err(format!(
            "its room watch, {unit}, failed as {result:?} with exit status {status:?} of its \
             run {run:?}, not by its act's exit {}: {}",
            FAILED.1,
            crate::answer::shorten(ran.said.trim())
        ));
    }
    let asking = journal::Asking {
        journalctl: programs.journalctl,
        systemctl: programs.systemctl,
        ..journal::Asking::machine()
    };
    let said = journal::said_since(
        asking,
        &unit,
        (cursor.as_str(), Some(Priority::Warning)),
        patience,
    )
    .map_err(|why| {
        format!("its room watch, {unit}, failed, and its warning was not read: {why}")
    })?;
    let warning = Line::Holding(vec![format!("the pool {pool} is "), "% full".to_owned()]);
    if said.lines().any(|line| warning.is(line)) {
        return Ok(());
    }
    let said = said.trim();
    Err(format!(
        "its room watch, {unit}, failed without its warning: it said no line {warning} at the \
         warning level or above since its start, but {}",
        if said.is_empty() {
            "nothing".to_owned()
        } else {
            crate::answer::shorten(said)
        }
    ))
}

/// The room watch of `pool` started once more once the pool settled
/// ([`settled`]), within `patience`: it passes, as the room the fill took
/// is free again -- or why not, with how systemd says its run ended
/// ([`ended`]): a second failure is a failure, as the settled pool has
/// every block the fill took free, never a wait cut short. A start that
/// failed without a run of its own -- a unit it needs failed -- is said as
/// that, never as the last run's end, which systemd still shows.
fn passes_again(programs: Programs<'_>, pool: &str, patience: Duration) -> Result<(), String> {
    let unit = room_unit(pool);
    let [_, _, before] = ended(programs, &unit, patience)
        .map_err(|why| format!("its room watch, {unit}, was not started again, as {why}"))?;
    let ran = output_within(&[programs.systemctl, "start", &unit], patience)?;
    if ran.worked {
        return Ok(());
    }
    let said = crate::answer::shorten(ran.said.trim());
    let [result, status, run] = ended(programs, &unit, patience).map_err(|why| {
        format!(
            "its room watch, {unit}, still failed once the pool was emptied and settled, and \
             {why}"
        )
    })?;
    if run == before {
        return Err(format!(
            "its room watch, {unit}, did not run again once the pool was emptied and settled: \
             {said}"
        ));
    }
    Err(format!(
        "its room watch, {unit}, still failed once the pool was emptied and settled, as \
         {result:?} with exit status {status:?}: {said}"
    ))
}

/// `step` of the pool `pool` said to `out` as it `ended` ([`Room`]):
/// `TESTD room <step> <pool>`, or after a tab why not. Whether it held.
fn stepped(
    out: &mut dyn std::io::Write,
    step: Step,
    pool: &str,
    ended: &Result<(), String>,
) -> bool {
    let room = Room {
        step,
        pool: pool.to_owned(),
        why: ended.clone().err(),
    };
    let _ = writeln!(out, "{}", room.written());
    ended.is_ok()
}

/// Every place filled in turn, each said as the bytes it took or why not
/// -- a pool's steps before it, each as it ends ([`Room`]) -- and that
/// every place was after the last ([`Full`]), said into `transcript`.
pub(crate) fn fill_each(transcript: &crate::transcript::Transcript) {
    each_filled(MACHINE, &places(MACHINE), &mut transcript.lines());
}

/// [`fill_each`], of `places`, by `programs`, said to `out`.
fn each_filled(programs: Programs<'_>, places: &[Place], out: &mut impl std::io::Write) {
    for place in places {
        let filled = one_filled(programs, place, out);
        let _ = writeln!(out, "{}", told(place, filled).written());
    }
    let _ = writeln!(out, "{}", Full::Done.written());
    let _ = out.flush();
}

/// What is said of `place`, filled: the bytes it took, or why not.
fn told(place: &Place, filled: Result<u64, String>) -> Full {
    let place = place.name.clone();
    match filled {
        Ok(bytes) => Full::Filled { place, bytes },
        Err(why) => Full::Unfilled { place, why },
    }
}

/// `place` filled through a dataset of the daemon's where it makes one --
/// a pool's watched while it is full, and again once it settled
/// ([`watched_through`]), each step said to `out`: the bytes it took, or
/// why not -- a pool's never where what ZFS frees at once is not known.
fn one_filled(
    programs: Programs<'_>,
    place: &Place,
    out: &mut dyn std::io::Write,
) -> Result<u64, String> {
    let Some(pool) = place.pool.as_deref() else {
        return through(programs, place, || filled(&place.at, None, &mut || {}));
    };
    let at_once = freed_at_once(programs.delete_blocks)?;
    watched_through(programs, (place, pool), out, |full| {
        filled(&place.at, Some(at_once), full)
    })
}

/// `fill` done at `place`, a place of the pool `pool` ([`through`]), and
/// the pool's steps, each said to `out` as it ends ([`stepped`]): its room
/// watch started once `fill` found it full ([`Step::Watched`]); the pool settled
/// once `fill` emptied it, whether it was full or not ([`Step::Emptied`]); and the
/// watch started again once it settled, where it was watched full
/// ([`Step::Again`]). What `fill` answered, or why the place was not filled.
fn watched_through(
    programs: Programs<'_>,
    (place, pool): (&Place, &str),
    out: &mut dyn std::io::Write,
    fill: impl FnOnce(&mut dyn FnMut()) -> Result<u64, String>,
) -> Result<u64, String> {
    let (mut tried, mut asked_full) = (false, false);
    let filling = through(programs, place, || {
        tried = true;
        fill(&mut || {
            asked_full = true;
            stepped(out, Step::Watched, pool, &watched(programs, pool, PATIENCE));
        })
    });
    if tried && stepped(out, Step::Emptied, pool, &settled(programs, pool)) && asked_full {
        stepped(
            out,
            Step::Again,
            pool,
            &passes_again(programs, pool, PATIENCE),
        );
    }
    filling
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;
    use std::time::Duration;

    use super::{
        Place, Programs, each_filled, filled, freed_at_once, freed_with_removal, met_full,
        one_filled, passes_again, places, places_in, pools, through, watched, watched_through,
    };
    use crate::journal::tests::counting;

    #[test]
    fn the_places_that_fill_are_the_root_s_overlay_and_every_pool_once_through_a_dataset() {
        // Partitions of the mount table: the root's overlay, the ESP, a
        // pool's own datasets -- reserved, and mounted first -- then two of
        // the configuration's on the same pool, a second pool, a pool's root
        // with no dataset, a pool with atomos's own datasets alone, and a
        // memory file system. The pools as ZFS lists them, by name.
        let mounts = atomos_mounts::read(
            b"\
22 1 0:21 / / rw,relatime - overlay overlay rw,lowerdir=/lower,upperdir=/upper/upper
28 22 0:25 / /boot/efi rw - vfat /dev/vda1 rw
29 22 0:40 / /var/log/journal rw - zfs data/atomos-journal rw
30 22 0:41 / /var/lib/atomos-keyring rw - zfs data/atomos-keyring rw
31 22 0:42 / /srv/data rw - zfs data/srv rw
32 22 0:43 / /srv/home rw - zfs data/home rw
33 22 0:44 / /srv/other rw - zfs more/other rw
34 22 0:45 / /mnt/root rw - zfs tank rw
35 22 0:46 / /var/lib/atomos-state rw - zfs backups/atomos-state rw
36 22 0:22 / /tmp rw - tmpfs tmpfs rw
",
        )
        .expect("a mount table");
        let pools = ["backups", "data", "more", "tank"].map(str::to_owned);
        let place = |name: &str, at: &str, pool: Option<&str>| Place {
            name: name.to_owned(),
            at: PathBuf::from(at),
            made: None,
            pool: pool.map(str::to_owned),
        };
        let made = |pool: &str| Place {
            name: format!("pool {pool} through {pool}/atomos-full"),
            at: PathBuf::from(format!("/run/atomos-full/{pool}")),
            made: Some(format!("{pool}/atomos-full")),
            pool: Some(pool.to_owned()),
        };
        assert_eq!(
            places_in(&mounts, &pools),
            [
                place("upper", "/", None),
                made("backups"),
                place("pool data at /srv/data", "/srv/data", Some("data")),
                place("pool more at /srv/other", "/srv/other", Some("more")),
                made("tank"),
            ]
        );
        // No pool imported: the writable layer alone.
        assert_eq!(places_in(&mounts, &[]), [place("upper", "/", None)]);
    }

    /// `zpool` and `zfs` stood in for by `zpool` and `zfs`, and the ZFS
    /// module's parameter, `systemctl` and `journalctl` by paths no machine
    /// has: a test never reaches the host's own services.
    fn with_zfs<'a>(zpool: &'a str, zfs: &'a str) -> Programs<'a> {
        Programs {
            zpool,
            zfs,
            delete_blocks: "/nonexistent/zfs_delete_blocks",
            systemctl: "/nonexistent/systemctl",
            journalctl: "/nonexistent/journalctl",
        }
    }

    /// The pool the steps' tests watch, and its room watch's unit.
    const POOL: &str = "data";
    const UNIT: &str = "atomos-pool-room-data.service";

    /// What systemctl 257 says where a unit it started failed.
    const FAILED_JOB: &str = "Job for atomos-pool-room-data.service failed because the control \
                              process exited with error code.";

    /// What `atomos-pools room` says at the warning level of a pool at or
    /// past nine tenths (Q-296), as `journalctl --output=cat` prints it.
    const WARNED: &str = "atomos-pools: the pool data is 100 % full";

    /// Stand-ins for the programs a pool's steps ask, in a directory of
    /// their own, each writing `<program> <arguments>` as a line of one log
    /// before it does what its script says.
    struct Standing {
        directory: tempfile::TempDir,
        zpool: String,
        systemctl: String,
        journalctl: String,
    }

    impl Standing {
        /// `zpool` ending its `sync` with `synced` and its `wait` with
        /// `waited`; `systemctl` doing `systemctl`; and `journalctl` ending
        /// `--sync` with `journal_synced`, its end at [`CURSOR`], and
        /// printing `warned` as the unit's lines since it at the warning
        /// level -- and no line of no unit.
        fn new(
            (synced, waited): (u8, u8),
            systemctl: &str,
            (journal_synced, warned): (u8, &str),
        ) -> Self {
            let directory = tempfile::tempdir().expect("a directory");
            let log = directory.path().join("asked").display().to_string();
            let program = |name: &str, script: &str| -> String {
                let path = directory.path().join(name);
                atomos_testkit::executable::write(
                    &path,
                    format!(
                        "#!/bin/sh\nrun=\"${{0%/*}}/{name}.runs\"\n\
                         n=$(($(cat \"$run\" 2>/dev/null || echo 0) + 1))\necho $n > \"$run\"\n\
                         echo \"{name} $*\" >> '{log}'\n{script}\n"
                    ),
                    0o755,
                );
                path.display().to_string()
            };
            let zpool = program(
                "zpool",
                &format!(
                    "case \"$1\" in sync) echo stuck >&2; exit {synced} ;; \
                     wait) echo suspended >&2; exit {waited} ;; esac"
                ),
            );
            let systemctl = program("systemctl", systemctl);
            let journalctl = program(
                "journalctl",
                &format!(
                    "case \"$*\" in --sync) echo 'not written' >&2; exit {journal_synced} ;; \
                     *--show-cursor*) echo '-- cursor: {CURSOR}' ;; *--output=json*) ;; \
                     *) printf '%s\\n' '{warned}' ;; esac"
                ),
            );
            Self {
                directory,
                zpool,
                systemctl,
                journalctl,
            }
        }

        /// The programs of the machine, these stood in for.
        fn programs(&self) -> Programs<'_> {
            Programs {
                systemctl: &self.systemctl,
                journalctl: &self.journalctl,
                ..with_zfs(&self.zpool, "zfs")
            }
        }

        /// Each program asked, a line each, in order.
        fn asked(&self) -> String {
            std::fs::read_to_string(self.directory.path().join("asked")).unwrap_or_default()
        }
    }

    /// The run of the room watch's unit `systemctl show` names, as
    /// systemd 257 prints its `InvocationID`.
    const RUN: &str = "0d6ad1c4b3b14f1b9a2e5c8d7f6e5a41";

    /// The journal's end before the watch was started, as
    /// `journalctl --show-cursor` prints it after `-- cursor: `.
    const CURSOR: &str = "s=4c1f0e9a;i=2b7";

    /// `systemctl show`'s answer of a run that ended as `result` with
    /// `status`: `RUN`, followed by the count of the starts [`starting`]
    /// counted, a run of its own for each -- and of the unit's user, none,
    /// as a unit without `User=` runs as root.
    fn show_answer(result: &str, status: &str) -> String {
        format!(
            "show) case \"$*\" in *--property=User*) ;; *) printf \
             'Result={result}\\nExecMainStatus={status}\\nInvocationID={RUN}%s\\n' \
             \"$(cat \"${{0%/*}}/starts\" 2>/dev/null)\" ;; esac ;;"
        )
    }

    /// What the watch's warning is read by once it failed, a line each, as
    /// [`Standing`] logs them: the journal written, the unit's own lines
    /// since [`CURSOR`] at the warning level or above, the names and
    /// processes its lines were said under, its user, and the lines of no
    /// unit since the cursor that may be its own (`journal::said_since`).
    fn warning_read() -> String {
        format!(
            "journalctl --sync\n\
             journalctl --boot --quiet --output=cat --unit={UNIT} --after-cursor={CURSOR} \
             --priority=4\n\
             journalctl --boot --quiet --all --output=json \
             --output-fields=SYSLOG_IDENTIFIER,_PID,_UID,_SYSTEMD_UNIT --unit={UNIT}\n\
             systemctl show {UNIT} --property=User --value\n\
             journalctl --boot --after-cursor={CURSOR} --quiet --all --output=json \
             --output-fields=MESSAGE,MESSAGE_ID,PRIORITY,SYSLOG_IDENTIFIER,_PID,_UID,_SYSTEMD_UNIT \
             --priority=4 _TRANSPORT=journal _TRANSPORT=syslog _TRANSPORT=stdout \
             SYSLOG_IDENTIFIER=atomos-pool-room-data\n"
        )
    }

    /// What the watch asks of the journal before it is started: the
    /// journal written, and its end read ([`CURSOR`]).
    const CURSOR_READ: &str = "journalctl --sync\n\
                               journalctl --quiet --show-cursor --lines=1 --output=cat\n";

    /// A `systemctl start` that counts its starts apart from its other
    /// verbs, each a run of its own ([`show_answer`]), then does `then`.
    fn starting(then: &str) -> String {
        format!(
            "start) s=$(($(cat \"${{0%/*}}/starts\" 2>/dev/null || echo 0) + 1)); \
             echo $s > \"${{0%/*}}/starts\"; {then} ;;"
        )
    }

    /// A `systemctl` whose `start` of the room watch fails with the act's
    /// exit on its first `failing` starts, counted apart from its other
    /// verbs, and passes after: as a full pool's room watch does once the
    /// pool is emptied.
    fn failing_first(failing: u8) -> String {
        format!(
            "case \"$1\" in {} {} esac",
            starting(&format!(
                "[ \"$s\" -le {failing} ] || exit 0; echo '{FAILED_JOB}' >&2; exit 1"
            )),
            show_answer("exit-code", "1")
        )
    }

    /// The place of `pool` the configuration declares, at `at`.
    fn declared(at: &str) -> Place {
        Place {
            name: format!("pool {POOL} at {at}"),
            at: PathBuf::from(at),
            made: None,
            pool: Some(POOL.to_owned()),
        }
    }

    /// [`watched_through`] at `place` by `standing`'s programs, the fill
    /// finding the place full where `full` says and answering `answered`:
    /// what it answered, and the lines it said.
    fn stepped_through(
        standing: &Standing,
        place: &Place,
        (full, answered): (bool, Result<u64, String>),
    ) -> (Result<u64, String>, Vec<String>) {
        let mut out = Vec::new();
        let filling = watched_through(standing.programs(), (place, POOL), &mut out, |found| {
            if full {
                found();
            }
            answered
        });
        let said = String::from_utf8(out).expect("UTF-8");
        (filling, said.lines().map(str::to_owned).collect())
    }

    /// Verifies: REQ-ZFS-19. Technique: state-transition. Oracle: specification.
    #[test]
    fn a_full_pool_s_watch_fails_with_its_warning_and_passes_once_the_pool_is_emptied() {
        // State transitions of the pool: full, the watch failing with the
        // act's exit, 1, and saying at the warning level how full it is
        // (Q-296's nine tenths reached); emptied and settled; the watch
        // passing again. Each said as it ends, in that order.
        let standing = Standing::new((0, 0), &failing_first(1), (0, WARNED));
        let (filling, said) = stepped_through(&standing, &declared("/srv/home"), (true, Ok(5)));
        assert_eq!(filling, Ok(5));
        assert_eq!(
            said,
            [
                "TESTD room watched data",
                "TESTD room emptied data",
                "TESTD room again data"
            ]
        );
        // The journal's end read before the watch started while full; its
        // run and how it ended asked; its warning read after journald
        // wrote its lines, only its unit's since that end and only at the
        // warning level or above, never by its run; the pool synced and
        // its frees waited for before the watch is started again.
        assert_eq!(
            standing.asked(),
            format!(
                "{CURSOR_READ}\
                 systemctl start {UNIT}\n\
                 systemctl show --property=Result,ExecMainStatus,InvocationID {UNIT}\n\
                 {}\
                 zpool sync data\n\
                 zpool wait -t free data\n\
                 systemctl show --property=Result,ExecMainStatus,InvocationID {UNIT}\n\
                 systemctl start {UNIT}\n",
                warning_read()
            )
        );
    }

    /// [`watched`] of `data` by stand-ins whose `systemctl start` ends with
    /// `started`, whose `systemctl show` answers `show`, whose
    /// `journalctl --sync` ends with `synced`, and whose journal says
    /// `warned` at the warning level.
    fn a_watch(started: u8, show: &str, synced: u8, warned: &str) -> Result<(), String> {
        let standing = Standing::new(
            (0, 0),
            &format!(
                "case \"$1\" in start) echo '{FAILED_JOB}' >&2; exit {started} ;; {show} esac"
            ),
            (synced, warned),
        );
        watched(
            standing.programs(),
            POOL,
            atomos_testkit::timeout::Timeout::Start.duration(),
        )
    }

    /// Verifies: REQ-ZFS-19. Technique: partition. Oracle: specification.
    #[test]
    fn a_full_pool_s_watch_that_passes_fails_otherwise_or_does_not_warn_is_said_as_a_failure() {
        // What systemctl said, as a failure says it: cut short.
        let said = crate::answer::shorten(FAILED_JOB);
        assert_eq!(
            a_watch(1, &show_answer("exit-code", "1"), 0, WARNED),
            Ok(())
        );
        // State partitions of the watch on a full pool: passing; failing
        // by another exit than its act's -- a crash, or systemd's own
        // refusal to run it --, ended by systemd -- its limit passed, a
        // signal -- or with no run systemd names; failing where how it
        // ended cannot be read; failing with its act's exit and saying
        // nothing of the pool's room at the warning level; not started
        // where the journal cannot be written to read its end before it.
        let why =
            a_watch(0, &show_answer("success", "0"), 0, WARNED).expect_err("passed while full");
        assert_eq!(
            why,
            format!("its room watch, {UNIT}, passed on the full pool")
        );
        for (result, status) in [
            ("exit-code", "101"),
            ("exit-code", "203"),
            ("timeout", "15"),
            ("signal", "1"),
            ("", ""),
        ] {
            let why = a_watch(1, &show_answer(result, status), 0, WARNED)
                .expect_err("not the act's exit");
            assert_eq!(
                why,
                format!(
                    "its room watch, {UNIT}, failed as {result:?} with exit status {status:?} of \
                     its run {RUN:?}, not by its act's exit 1: {said}"
                )
            );
        }
        let why = a_watch(
            1,
            "show) printf 'Result=exit-code\\nExecMainStatus=1\\n' ;;",
            0,
            WARNED,
        )
        .expect_err("no run");
        assert_eq!(
            why,
            format!(
                "its room watch, {UNIT}, failed as \"exit-code\" with exit status \"1\" of its \
                 run \"\", not by its act's exit 1: {said}"
            )
        );
        let why = a_watch(
            1,
            "show) echo 'Failed to connect to bus' >&2; exit 1 ;;",
            0,
            WARNED,
        )
        .expect_err("its end not read");
        assert_eq!(
            why,
            format!(
                "its room watch, {UNIT}, failed, and how {UNIT} ended was not read: Failed to \
                 connect to bus"
            )
        );
        let warning = "holding [\"the pool data is \", \"% full\"] at the warning level or above \
                       since its start";
        let why = a_watch(1, &show_answer("exit-code", "1"), 0, "").expect_err("no warning");
        assert_eq!(
            why,
            format!(
                "its room watch, {UNIT}, failed without its warning: it said no line {warning}, \
                 but nothing"
            )
        );
        // A line of another pool's room is none of this one's.
        let other = "atomos-pools: the pool more is 100 % full";
        let why = a_watch(1, &show_answer("exit-code", "1"), 0, other).expect_err("not its pool");
        assert_eq!(
            why,
            format!(
                "its room watch, {UNIT}, failed without its warning: it said no line {warning}, \
                 but {other}"
            )
        );
        let why = a_watch(1, &show_answer("exit-code", "1"), 1, WARNED).expect_err("not written");
        assert!(
            why.starts_with(&format!(
                "its room watch, {UNIT}, was not started, as the journal's end before it was not \
                 read: "
            )) && why.ends_with(
                " --sync exited with exit status: 1, so a line journald has not written yet \
                 would not be read: not written"
            ),
            "{why}"
        );
        // Said on its line as it ends, and the pool emptied, settled and
        // watched again all the same.
        let standing = Standing::new((0, 0), &failing_first(0), (0, WARNED));
        let (filling, said) = stepped_through(&standing, &declared("/srv/home"), (true, Ok(5)));
        assert_eq!(filling, Ok(5));
        assert_eq!(
            said,
            [
                format!("TESTD room watched data\tits room watch, {UNIT}, passed on the full pool"),
                "TESTD room emptied data".to_owned(),
                "TESTD room again data".to_owned()
            ]
        );
    }

    /// Verifies: REQ-ZFS-19. Technique: partition. Oracle: specification.
    #[test]
    fn a_watch_that_does_not_pass_again_is_said_within_its_bound() {
        // What systemctl said, as a failure says it: cut short.
        let said = crate::answer::shorten(FAILED_JOB);
        // Partitions of the watch on the settled pool: still failing by its
        // act's exit, said with how systemd says its run ended and what
        // systemctl said; never ending, ended and said at its bound.
        let standing = Standing::new((0, 0), &failing_first(u8::MAX), (0, WARNED));
        let again = format!(
            "its room watch, {UNIT}, still failed once the pool was emptied and settled, as \
             \"exit-code\" with exit status \"1\": {said}"
        );
        assert_eq!(
            passes_again(
                standing.programs(),
                POOL,
                atomos_testkit::timeout::Timeout::Start.duration()
            ),
            Err(again.clone())
        );
        let (filling, lines) = stepped_through(&standing, &declared("/srv/home"), (true, Ok(5)));
        assert_eq!(filling, Ok(5));
        assert_eq!(
            lines.last().map(String::as_str),
            Some(format!("TESTD room again data\t{again}").as_str())
        );
        let hanging = Standing::new(
            (0, 0),
            &format!(
                "case \"$1\" in start) exec sleep 600 ;; {} esac",
                show_answer("exit-code", "1")
            ),
            (0, WARNED),
        );
        let why = passes_again(hanging.programs(), POOL, Duration::from_millis(100))
            .expect_err("never ends");
        assert!(
            why.ends_with(&format!("start {UNIT} did not answer within 0 seconds")),
            "{why}"
        );
        // A watch that hangs is ended by its unit's own limit first
        // (atomos-modules' `LOOK_LIMIT`, within the daemon's patience), and
        // said as systemd ended it, `timeout` -- where systemctl's own words
        // of it are cut before they say so.
        let limited = Standing::new(
            (0, 0),
            &format!(
                "case \"$1\" in {} {} esac",
                starting(&format!(
                    "echo 'Job for {UNIT} failed because a timeout was exceeded.' >&2; exit 1"
                )),
                show_answer("timeout", "15")
            ),
            (0, WARNED),
        );
        let why = passes_again(limited.programs(), POOL, crate::answer::PATIENCE)
            .expect_err("ended by its limit");
        assert!(
            why.contains("emptied and settled, as \"timeout\" with exit status \"15\": "),
            "{why}"
        );
        // A start that failed without a run of its own -- a unit it needs
        // failed -- said as that, not as the run before, which systemd
        // still shows as failed by the act.
        let dependency = format!("A dependency job for {UNIT} failed. See 'journalctl -xe'.");
        let unrun = Standing::new(
            (0, 0),
            &format!(
                "case \"$1\" in start) echo \"{dependency}\" >&2; exit 1 ;; {} esac",
                show_answer("exit-code", "1")
            ),
            (0, WARNED),
        );
        assert_eq!(
            passes_again(unrun.programs(), POOL, crate::answer::PATIENCE),
            Err(format!(
                "its room watch, {UNIT}, did not run again once the pool was emptied and \
                 settled: {}",
                crate::answer::shorten(&dependency)
            ))
        );
        // And where systemctl cannot say how it ended: before the start, and
        // after it.
        let unasked = Standing::new(
            (0, 0),
            "case \"$1\" in start) exit 1 ;; show) echo 'Failed to connect to bus' >&2; exit 1 ;; \
             esac",
            (0, WARNED),
        );
        assert_eq!(
            passes_again(unasked.programs(), POOL, crate::answer::PATIENCE),
            Err(format!(
                "its room watch, {UNIT}, was not started again, as how {UNIT} ended was not \
                 read: Failed to connect to bus"
            ))
        );
        let unasked_after = Standing::new(
            (0, 0),
            &format!(
                "case \"$1\" in {} show) [ ! -f \"${{0%/*}}/starts\" ] || {{ echo 'Failed to \
                 connect to bus' >&2; exit 1; }}; echo InvocationID={RUN} ;; esac",
                starting("exit 1")
            ),
            (0, WARNED),
        );
        assert_eq!(
            passes_again(unasked_after.programs(), POOL, crate::answer::PATIENCE),
            Err(format!(
                "its room watch, {UNIT}, still failed once the pool was emptied and settled, and \
                 how {UNIT} ended was not read: Failed to connect to bus"
            ))
        );
    }

    /// `Stopped::WithinSeconds`' bound, as the looks' units say it
    /// (`TimeoutStopSec=5s`, atomos-modules' tests of the storage module).
    const STOPPED_WITHIN: u64 = 5;

    /// The room watch's own limit, and systemd's stop past it -- `SIGTERM`,
    /// `SIGKILL` once the stop's bound passed, and as long again before it
    /// gives up -- end it before the daemon stops waiting for it, so that a
    /// watch that hangs is said by systemd's end of it.
    const _: () = assert!(
        atomos_modules::storage::LOOK_LIMIT.as_secs() + 2 * STOPPED_WITHIN
            < crate::answer::PATIENCE.as_secs()
    );

    /// Verifies: REQ-ZFS-19. Technique: state-transition, partition. Oracle: specification.
    #[test]
    fn a_pool_settles_once_it_was_filled_and_is_watched_again_only_full_and_settled() {
        let place = declared("/srv/home");
        // Not full: not watched, the pool settled, and nothing watched again.
        let standing = Standing::new((0, 0), &failing_first(1), (0, WARNED));
        let (filling, said) = stepped_through(
            &standing,
            &place,
            (false, Err("not full after 300 s, 5 bytes in".to_owned())),
        );
        assert_eq!(filling, Err("not full after 300 s, 5 bytes in".to_owned()));
        assert_eq!(said, ["TESTD room emptied data"]);
        assert_eq!(
            standing.asked(),
            "zpool sync data\nzpool wait -t free data\n"
        );
        // The pool not synced: said, not waited for, and the watch not
        // started again; not done freeing: said, and not started again.
        for (settling, why, asked) in [
            (
                (1, 0),
                "emptied, and `zpool sync` of data refused: stuck",
                "zpool sync data\n",
            ),
            (
                (0, 1),
                "emptied, and `zpool wait` of data refused: suspended",
                "zpool sync data\nzpool wait -t free data\n",
            ),
        ] {
            let standing = Standing::new(settling, &failing_first(1), (0, WARNED));
            let (filling, said) = stepped_through(&standing, &place, (true, Ok(5)));
            assert_eq!(filling, Ok(5));
            assert_eq!(
                said,
                [
                    "TESTD room watched data".to_owned(),
                    format!("TESTD room emptied data\t{why}")
                ]
            );
            assert!(
                standing
                    .asked()
                    .ends_with(&format!("{}{asked}", warning_read()))
            );
        }
        // A dataset of the daemon's not made: nothing filled, so nothing
        // settled or said.
        let (_refusing, zfs) = counting("zfs", "echo refused >&2; exit 1");
        let standing = Standing::new((0, 0), &failing_first(1), (0, WARNED));
        let made = Place {
            made: Some("data/atomos-full".to_owned()),
            ..place
        };
        let mut out = Vec::new();
        let programs = Programs {
            zfs: &zfs,
            ..standing.programs()
        };
        let filling = watched_through(programs, (&made, POOL), &mut out, |_| Ok(5));
        assert!(filling.is_err());
        assert_eq!(out, Vec::<u8>::new());
        assert_eq!(standing.asked(), "");
    }

    /// Verifies: REQ-ZFS-19. Technique: partition. Oracle: specification.
    #[test]
    fn a_place_found_full_is_written_down_and_its_watch_asked_and_one_not_full_is_not() {
        let temporary = tempfile::tempfile().expect("a file");
        for (met, asked) in [(Ok(5), true), (Err("not full".to_owned()), false)] {
            let mut done = false;
            met_full(&temporary, &met, &mut || done = true);
            assert_eq!(done, asked, "{met:?}");
        }
    }

    #[test]
    fn the_pools_are_those_zpool_lists_and_none_where_it_lists_none() {
        // Partitions of `zpool list`: two pools; refusing; not there.
        let (_listing, zpool) = counting(
            "zpool",
            "[ \"$*\" = 'list -H -o name' ] || exit 2\nprintf 'data\\nmore\\n'",
        );
        assert_eq!(pools(with_zfs(&zpool, "zfs")), ["data", "more"]);
        let (_refusing, zpool) = counting("zpool", "echo 'no pools' >&2; exit 1");
        assert_eq!(pools(with_zfs(&zpool, "zfs")), Vec::<String>::new());
        let gone = tempfile::tempdir().expect("a directory");
        let zpool = gone.path().join("zpool").display().to_string();
        assert_eq!(pools(with_zfs(&zpool, "zfs")), Vec::<String>::new());
    }

    /// [`through`] at the place `place`, its `zfs` stood in for by one
    /// that ends its `create` with `created` and its `destroy` with
    /// `destroyed`, and the fill answering `fill`: what it answered,
    /// whether the fill was done, and each `zfs` asked, a line each.
    fn made_through(
        place: &Place,
        (created, destroyed): (u8, u8),
        fill: Result<u64, String>,
    ) -> (Result<u64, String>, bool, String) {
        let (asked, zfs) = counting(
            "zfs",
            &format!(
                "echo \"$*\" >> \"${{0%/*}}/asked\"\n\
                 case \"$1\" in create) echo refused >&2; exit {created} ;; \
                 destroy) echo busy >&2; exit {destroyed} ;; esac"
            ),
        );
        let mut done = false;
        let answered = through(with_zfs("zpool", &zfs), place, || {
            done = true;
            fill
        });
        let said = std::fs::read_to_string(asked.path().join("asked")).unwrap_or_default();
        (answered, done, said)
    }

    #[test]
    fn the_pools_the_machine_has_are_places_to_fill_each_through_a_dataset() {
        // This machine's own mount table, and a pool `zpool` lists that no
        // dataset of it is mounted from: filled through the daemon's own.
        let (_listing, zpool) = counting("zpool", "echo atomos-test-none-such");
        let found = places(with_zfs(&zpool, "zfs"));
        assert_eq!(
            found.last().and_then(|place| place.made.as_deref()),
            Some("atomos-test-none-such/atomos-full"),
            "{found:?}"
        );
    }

    /// Verifies: REQ-ZFS-19. Technique: partition. Oracle: specification.
    #[test]
    fn each_place_is_said_filled_or_with_why_and_the_last_line_says_done() {
        // Three places that cannot be filled: one whose dataset the daemon
        // cannot make, a pool's and the writable layer not there at all.
        // Each said with why, in order, and nothing filled -- the pool
        // whose fill was tried settled, and said so before it, and nothing
        // watched.
        let (_refusing, zfs) = counting("zfs", "echo 'permission denied' >&2; exit 1");
        let standing = Standing::new((0, 0), &failing_first(1), (0, WARNED));
        let gone = tempfile::tempdir().expect("a directory");
        let at = |name: &str| gone.path().join(name).display().to_string();
        let places = [
            Place {
                name: "pool tank through tank/atomos-full".to_owned(),
                at: gone.path().join("tank"),
                made: Some("tank/atomos-full".to_owned()),
                pool: Some("tank".to_owned()),
            },
            declared(&at("data")),
            Place {
                name: "upper".to_owned(),
                at: gone.path().join("upper"),
                made: None,
                pool: None,
            },
        ];
        let parameter = gone.path().join("zfs_delete_blocks");
        std::fs::write(&parameter, "20480\n").expect("written");
        let parameter = parameter.display().to_string();
        let mut out = Vec::new();
        let programs = Programs {
            delete_blocks: &parameter,
            zfs: &zfs,
            ..standing.programs()
        };
        each_filled(programs, &places, &mut out);
        let said = String::from_utf8(out).expect("UTF-8");
        let lines: Vec<&str> = said.lines().collect();
        assert_eq!(lines.len(), 5, "{said}");
        assert_eq!(
            lines[0],
            "TESTD full pool tank through tank/atomos-full\ttank/atomos-full could not be made \
             to fill the pool through: permission denied"
        );
        assert_eq!(lines[1], "TESTD room emptied data");
        assert!(
            lines[2].starts_with(&format!("TESTD full pool data at {}\t", at("data"))),
            "{said}"
        );
        assert!(lines[2].contains(".atomos-full"), "{said}");
        assert!(lines[3].starts_with("TESTD full upper\t"), "{said}");
        assert!(lines[3].contains(".atomos-full"), "{said}");
        assert_eq!(lines[4], "TESTD full done");
        assert_eq!(
            standing.asked(),
            "zpool sync data\nzpool wait -t free data\n"
        );
    }

    #[test]
    fn a_dataset_the_daemon_makes_to_fill_a_pool_is_destroyed_whether_the_fill_held_or_not() {
        let place = Place {
            name: "pool tank through tank/atomos-full".to_owned(),
            at: PathBuf::from("/run/atomos-full/tank"),
            made: Some("tank/atomos-full".to_owned()),
            pool: Some("tank".to_owned()),
        };
        let both = "create -o mountpoint=/run/atomos-full/tank tank/atomos-full\n\
                    destroy tank/atomos-full\n";
        // State partition of the fill: held, refused.
        assert_eq!(
            made_through(&place, (0, 0), Ok(5)),
            (Ok(5), true, both.to_owned())
        );
        assert_eq!(
            made_through(&place, (0, 0), Err("not full".to_owned())),
            (Err("not full".to_owned()), true, both.to_owned())
        );
        // The dataset not made: nothing filled, nothing destroyed.
        let (answered, done, said) = made_through(&place, (1, 0), Ok(5));
        assert_eq!(
            answered,
            Err("tank/atomos-full could not be made to fill the pool through: refused".to_owned())
        );
        assert!(!done);
        assert_eq!(said.lines().count(), 1, "{said}");
        // Filled, and not destroyed again: said.
        let (answered, _, _) = made_through(&place, (0, 1), Ok(5));
        assert_eq!(
            answered,
            Err("filled, and tank/atomos-full not destroyed again: busy".to_owned())
        );
        // A pool filled through a dataset the configuration declares: no
        // dataset made.
        let declared = Place {
            made: None,
            ..place
        };
        assert_eq!(
            made_through(&declared, (1, 1), Ok(7)),
            (Ok(7), true, String::new())
        );
    }

    #[test]
    fn what_zfs_frees_at_once_is_read_from_its_module_s_parameter() {
        // Partitions of the parameter: a count; not there; not a count.
        let directory = tempfile::tempdir().expect("a directory");
        let parameter = directory.path().join("zfs_delete_blocks");
        std::fs::write(&parameter, "20480\n").expect("written");
        let parameter = parameter.display().to_string();
        assert_eq!(freed_at_once(&parameter), Ok(20480));
        std::fs::write(&parameter, "many\n").expect("written");
        assert_eq!(
            freed_at_once(&parameter),
            Err(format!("{parameter}: not a count of blocks: many"))
        );
        let gone = format!("{}/gone", directory.path().display());
        let why = freed_at_once(&gone).expect_err("not there");
        assert!(why.starts_with(&format!("{gone}: ")), "{why}");
    }

    #[test]
    fn a_file_larger_than_what_zfs_frees_at_once_is_said_and_never_emptied() {
        // Boundary values of the bound, 20480 blocks of 128 KiB: at it,
        // freed with the removal; a byte past it, said. A bound past what
        // a count holds is no bound. A block size the stat did not give:
        // the stat's own error said.
        let block = 128 * 1024;
        let bound = block * 20480;
        assert_eq!(freed_with_removal(bound, Ok(block), 20480), Ok(()));
        assert_eq!(
            freed_with_removal(bound + 1, Ok(block), 20480),
            Err(format!(
                "{} bytes in, emptied, and larger than what ZFS frees at once, 20480 blocks \
                 of 131072 bytes: it frees the rest after, in the background",
                bound + 1
            ))
        );
        assert_eq!(freed_with_removal(u64::MAX, Ok(u64::MAX), 2), Ok(()));
        let why = freed_with_removal(5, Err(std::io::Error::from_raw_os_error(9)), 20480)
            .expect_err("no block size");
        assert!(
            why.starts_with("5 bytes in, emptied, and its block size not read: "),
            "{why}"
        );
    }

    /// Verifies: REQ-ZFS-19. Technique: partition. Oracle: specification.
    #[test]
    fn a_pool_s_place_is_not_filled_where_what_zfs_frees_at_once_is_not_known() {
        // The module's parameter not there: nothing made, filled or asked.
        let (asked, zfs) = counting("zfs", "exit 0");
        let place = Place {
            name: "pool tank through tank/atomos-full".to_owned(),
            at: PathBuf::from("/run/atomos-full/tank"),
            made: Some("tank/atomos-full".to_owned()),
            pool: Some("tank".to_owned()),
        };
        let mut out = Vec::new();
        let why = one_filled(with_zfs("zpool", &zfs), &place, &mut out).expect_err("not known");
        assert!(why.starts_with("/nonexistent/zfs_delete_blocks: "), "{why}");
        assert!(!asked.path().join("runs").exists());
        assert_eq!(out, Vec::<u8>::new());
    }

    #[test]
    fn a_place_that_is_already_filled_is_said() {
        // Its file there already: another fill of it, which is not this one.
        let temporary = tempfile::Builder::new()
            .prefix("atomos-full-")
            .tempdir()
            .expect("a directory of the test's own");
        let at = temporary.path();
        std::fs::write(at.join(super::FILE), b"").expect("written");
        let mut full = false;
        let why = filled(at, None, &mut || full = true).expect_err("there already");
        assert!(why.contains(".atomos-full"), "{why}");
        assert!(!full);
    }

    #[test]
    fn a_filled_file_is_removed_whether_it_was_full_or_not_and_said_where_zfs_frees_it_later() {
        let temporary = tempfile::tempdir().expect("a directory");
        // `file` made and opened with `bytes` in it, then emptied as the
        // fill `met` says: what it answered, and whether the file is gone.
        let removed_after = |bytes: &[u8], met: Result<u64, String>, at_once: Option<u64>| {
            let file = temporary.path().join(super::FILE);
            std::fs::write(&file, bytes).expect("written");
            let opened = std::fs::File::open(&file).expect("opened");
            let answered = super::emptied(opened, &file, met, at_once);
            (answered, !file.exists())
        };
        // Partitions: full, in a place that is no pool's; full, within what
        // ZFS frees at once; full, and larger than that -- no blocks at all;
        // not full. Removed in each.
        assert_eq!(removed_after(b"full", Ok(4), None), (Ok(4), true));
        assert_eq!(removed_after(b"full", Ok(4), Some(20480)), (Ok(4), true));
        let (answered, gone) = removed_after(b"full", Ok(4), Some(0));
        let why = answered.expect_err("larger than nothing");
        assert!(
            why.starts_with(
                "4 bytes in, emptied, and larger than what ZFS frees at once, 0 blocks"
            ),
            "{why}"
        );
        assert!(gone);
        assert_eq!(
            removed_after(b"", Err("not full".to_owned()), Some(20480)),
            (Err("not full".to_owned()), true)
        );
        // Full, and gone already: not emptied by this fill.
        let file = temporary.path().join(super::FILE);
        std::fs::write(&file, b"full").expect("written");
        let opened = std::fs::File::open(&file).expect("opened");
        std::fs::remove_file(&file).expect("removed");
        let why = super::emptied(opened, &file, Ok(4), None).expect_err("gone already");
        assert!(why.starts_with("full, and not emptied again: "), "{why}");
    }

    /// A writer that takes `room` bytes and then answers as `then`.
    struct Disk {
        room: u64,
        then: fn() -> std::io::Result<usize>,
    }

    impl std::io::Write for Disk {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            if self.room == 0 {
                return (self.then)();
            }
            let taken = self.room.min(bytes.len() as u64);
            self.room -= taken;
            Ok(usize::try_from(taken).expect("a chunk's length"))
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn a_place_is_full_where_a_write_is_refused_for_want_of_space_and_nothing_else() {
        let long = Duration::MAX;
        // Partitions of how the last write ends: ENOSPC (28) is full, at the
        // bytes taken before it -- a chunk and a half, the half a short
        // write; any other refusal, a write of nothing, and a place that
        // takes everything until the limit are not.
        let room = (super::CHUNK + super::CHUNK / 2) as u64;
        let mut disk = Disk {
            room,
            then: || Err(std::io::Error::from_raw_os_error(28)),
        };
        assert_eq!(super::until_full(&mut disk, long), Ok(room));
        let mut disk = Disk {
            room,
            then: || Err(std::io::Error::from_raw_os_error(5)),
        };
        let why = super::until_full(&mut disk, long).expect_err("an I/O error is not full");
        assert!(
            why.starts_with(&format!("{room} bytes in, a write was refused: ")),
            "{why}"
        );
        let mut disk = Disk {
            room: 0,
            then: || Ok(0),
        };
        assert_eq!(
            super::until_full(&mut disk, long),
            Err("0 bytes in, a write wrote nothing".to_owned())
        );
        let mut endless = Disk {
            room: u64::MAX,
            then: || Ok(0),
        };
        let why = super::until_full(&mut endless, Duration::ZERO).expect_err("never full");
        assert!(why.starts_with("not full after 0 s, "), "{why}");
    }
}
