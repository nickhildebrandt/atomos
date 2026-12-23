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
//! journal's, the runtime vault's, the kept state's), each keep a
//! reservation (Q-287, decision 0094): a file written there would take the
//! room that is theirs before it took the pool's, which is what the
//! disturbance shows they keep.
//!
//! And a pool held full is watched (Q-296): its room watch,
//! `atomos-pool-room-<pool>`, run once while nothing more can be written,
//! has to fail and say so at the journal's warning level -- the one time the
//! warning is not a promise but a fact. And once the pool is emptied, run
//! again until it passes: what it watches came back, and the watch with it.

use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use atomos_error::said;
use atomos_mounts::Mount;

use crate::answer::{PATIENCE, output_within};
use crate::journal::{self, Line};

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

/// How long the room watch's warning may take to be in the journal once its
/// unit failed: journald reads the unit's stream after the unit ends.
const WATCHED: Duration = Duration::from_secs(10);

/// How long a pool's room watch may go on failing once the pool is emptied:
/// ZFS gives back what a removed file took only once the transaction group
/// that freed it is written, every 5 s at the most (`zfs_txg_timeout`), and
/// a few more for a pool that writes much.
const EMPTIED: Duration = Duration::from_secs(30);

/// How far apart the room watch is run again on an emptied pool: no more
/// than three times in any 10 s, the start on the full pool among them --
/// systemd starts a unit five times in 10 s (`StartLimitBurst=`,
/// `StartLimitIntervalSec=`), and the daemon's next round starts it once
/// more.
const AGAIN: Duration = Duration::from_secs(4);

/// The dataset the daemon makes on a pool no dataset of the configuration's
/// is mounted from, below the pool's name.
const MADE: &str = "atomos-full";

/// Where a dataset the daemon makes is mounted, below the pool's name.
const MADE_AT: &str = "/run/atomos-full";

/// The programs the places are found, made, filled and watched by: what a
/// test stands in for.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Programs<'a> {
    pub(crate) systemctl: &'a str,
    pub(crate) journalctl: &'a str,
    pub(crate) zpool: &'a str,
    pub(crate) zfs: &'a str,
}

/// The machine's own.
const MACHINE: Programs<'static> = Programs {
    systemctl: "systemctl",
    journalctl: "journalctl",
    zpool: "zpool",
    zfs: "zfs",
};

/// A place that fills: what it is called, where it is mounted, the pool it
/// is, whose room watch is asked while it is full, and the dataset the
/// daemon makes to fill it through, where it makes one.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Place {
    pub(crate) name: String,
    pub(crate) at: PathBuf,
    pub(crate) pool: Option<String>,
    pub(crate) made: Option<String>,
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
            pool: None,
            made: None,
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
                pool: Some(pool.clone()),
                made: None,
            },
            None => Place {
                name: format!("pool {pool} through {pool}/{MADE}"),
                at: Path::new(MADE_AT).join(pool),
                pool: Some(pool.clone()),
                made: Some(format!("{pool}/{MADE}")),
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
    let Some(dataset) = place.made.as_deref() else {
        return fill();
    };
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
    let bytes = filling?;
    if !destroyed.worked {
        return Err(format!(
            "filled, and {dataset} not destroyed again: {}",
            crate::answer::shorten(destroyed.said.trim())
        ));
    }
    Ok(bytes)
}

/// `at` filled until a write is refused; while it is full, `full` asked of
/// it; held full, and emptied: how many bytes it took -- or why it was not
/// filled, or what `full` said.
pub(crate) fn filled(at: &Path, full: impl FnOnce() -> Result<(), String>) -> Result<u64, String> {
    let file = at.join(FILE);
    let mut opened = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&file)
        .map_err(|error| format!("{}: {}", file.display(), said(&error)))?;
    let met = until_full(&mut opened, FILLING).and_then(|written| {
        let _ = opened.sync_all();
        full().map(|()| written)
    });
    std::thread::sleep(HELD);
    drop(opened);
    let removed = std::fs::remove_file(&file);
    let written = met?;
    removed.map_err(|error| format!("full, and not emptied again: {}", said(&error)))?;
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

/// The room watch of `pool` run once while the pool is full (Q-296): its
/// unit failed, and a line its process wrote -- not one systemd wrote of
/// it -- after it was started, says at the journal's warning level how full
/// the pool is, within `within` of its end. Or why that is not so.
pub(crate) fn watched(programs: Programs<'_>, pool: &str, within: Duration) -> Result<(), String> {
    let unit = format!("atomos-pool-room-{pool}.service");
    let cursor = journal::cursor(programs.journalctl, PATIENCE)?;
    let ran = output_within(&[programs.systemctl, "start", &unit], PATIENCE)?;
    if ran.worked {
        return Err(format!(
            "its room watch, {unit}, passed on the full pool: {}",
            crate::answer::shorten(ran.said.trim())
        ));
    }
    let after = format!("--after-cursor={cursor}");
    let only = format!("_SYSTEMD_UNIT={unit}");
    journal::says(
        programs.journalctl,
        &[
            "--quiet",
            "--output=cat",
            "--priority=warning..warning",
            &only,
            &after,
        ],
        &Line::Holding(vec![format!("the pool {pool} is "), "% full".to_owned()]),
        within,
        PATIENCE,
    )
    .map_err(|why| format!("its room watch, {unit}, failed without its warning: {why}"))
}

/// The room watch of `pool` run again once the pool is emptied, `every`
/// apart, until it passes -- or why it still failed `within` after the
/// first run.
pub(crate) fn passes_again(
    programs: Programs<'_>,
    pool: &str,
    (within, every): (Duration, Duration),
) -> Result<(), String> {
    let unit = format!("atomos-pool-room-{pool}.service");
    let started = Instant::now();
    loop {
        let ran = output_within(&[programs.systemctl, "start", &unit], PATIENCE)?;
        if ran.worked {
            return Ok(());
        }
        if started.elapsed() >= within {
            return Err(format!(
                "its room watch, {unit}, still failed {} s after the pool was emptied: {}",
                within.as_secs(),
                crate::answer::shorten(ran.said.trim())
            ));
        }
        std::thread::sleep(every);
    }
}

/// Every place filled in turn -- a pool watched while it is full, and again
/// once it is emptied -- each said as `TESTD full <place> <bytes>`, or with
/// why after a tab, and `TESTD full done` after the last.
pub(crate) fn fill_each() {
    let mut out = std::io::stdout().lock();
    each_filled(MACHINE, &places(MACHINE), &mut out);
}

/// [`fill_each`], of `places`, by `programs`, said to `out`.
fn each_filled(programs: Programs<'_>, places: &[Place], out: &mut impl std::io::Write) {
    for place in places {
        let _ = match one_filled(programs, place) {
            Ok(bytes) => writeln!(out, "TESTD full {} {bytes}", place.name),
            Err(why) => writeln!(out, "TESTD full {}\t{why}", place.name),
        };
    }
    let _ = writeln!(out, "TESTD full done");
    let _ = out.flush();
}

/// `place` filled through a dataset of the daemon's where it makes one,
/// its pool's room watch asked while it is full, and asked again once it
/// is emptied until it passes: the bytes it took, or why not.
fn one_filled(programs: Programs<'_>, place: &Place) -> Result<u64, String> {
    let pool = place.pool.as_deref();
    let bytes = through(programs, place, || {
        filled(&place.at, || {
            pool.map_or(Ok(()), |pool| watched(programs, pool, WATCHED))
        })
    })?;
    pool.map_or(Ok(bytes), |pool| {
        passes_again(programs, pool, (EMPTIED, AGAIN)).map(|()| bytes)
    })
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;
    use std::time::Duration;

    use super::{
        Place, Programs, each_filled, filled, passes_again, places, places_in, pools, through,
        watched,
    };
    use crate::journal::tests::{counting, runs};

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
            pool: pool.map(str::to_owned),
            made: None,
        };
        let made = |pool: &str| Place {
            name: format!("pool {pool} through {pool}/atomos-full"),
            at: PathBuf::from(format!("/run/atomos-full/{pool}")),
            pool: Some(pool.to_owned()),
            made: Some(format!("{pool}/atomos-full")),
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

    /// The programs of the machine, but `zpool` and `zfs` stood in for by
    /// `zpool` and `zfs`.
    fn with_zfs<'a>(zpool: &'a str, zfs: &'a str) -> Programs<'a> {
        Programs {
            systemctl: "systemctl",
            journalctl: "journalctl",
            zpool,
            zfs,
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

    #[test]
    fn each_place_is_said_filled_or_with_why_and_the_last_line_says_done() {
        // Two places that cannot be filled: one whose dataset the daemon
        // cannot make, one not there at all. Each said with why, in order,
        // and nothing filled.
        let (_refusing, zfs) = counting("zfs", "echo 'permission denied' >&2; exit 1");
        let gone = tempfile::tempdir().expect("a directory");
        let places = [
            Place {
                name: "pool tank through tank/atomos-full".to_owned(),
                at: gone.path().join("tank"),
                pool: Some("tank".to_owned()),
                made: Some("tank/atomos-full".to_owned()),
            },
            Place {
                name: "upper".to_owned(),
                at: gone.path().join("upper"),
                pool: None,
                made: None,
            },
        ];
        let mut out = Vec::new();
        each_filled(with_zfs("zpool", &zfs), &places, &mut out);
        let said = String::from_utf8(out).expect("UTF-8");
        let lines: Vec<&str> = said.lines().collect();
        assert_eq!(lines.len(), 3, "{said}");
        assert_eq!(
            lines[0],
            "TESTD full pool tank through tank/atomos-full\ttank/atomos-full could not be made \
             to fill the pool through: permission denied"
        );
        assert!(lines[1].starts_with("TESTD full upper\t"), "{said}");
        assert!(lines[1].contains(".atomos-full"), "{said}");
        assert_eq!(lines[2], "TESTD full done");
    }

    #[test]
    fn a_dataset_the_daemon_makes_to_fill_a_pool_is_destroyed_whether_the_fill_held_or_not() {
        let place = Place {
            name: "pool tank through tank/atomos-full".to_owned(),
            at: PathBuf::from("/run/atomos-full/tank"),
            pool: Some("tank".to_owned()),
            made: Some("tank/atomos-full".to_owned()),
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
    fn a_place_that_is_already_filled_is_said() {
        // Its file there already: another fill of it, which is not this one.
        let temporary = tempfile::Builder::new()
            .prefix("atomos-full-")
            .tempdir()
            .expect("a directory of the test's own");
        let at = temporary.path();
        std::fs::write(at.join(super::FILE), b"").expect("written");
        let why = filled(at, || Ok(())).expect_err("there already");
        assert!(why.contains(".atomos-full"), "{why}");
    }

    /// A room watch as the machine runs it, its programs stood in for:
    /// `systemctl` exiting `started`, and `journalctl` printing the cursor
    /// on its first run and then `said` -- as `--output=cat` prints the
    /// unit's lines at the warning level, read once. What [`watched`]
    /// answered, and the arguments the second `journalctl` was given.
    fn a_watch(started: u8, said: &str) -> (Result<(), String>, String) {
        let (_systemctl, systemctl) = counting("systemctl", &format!("exit {started}"));
        let (journal, journalctl) = counting(
            "journalctl",
            &format!(
                "if [ \"$n\" = 1 ]; then echo '-- cursor: s=1'; exit 0; fi\n\
                 echo \"$*\" > \"${{0%/*}}/asked\"\nprintf '%b' '{said}'"
            ),
        );
        let answered = watched(
            Programs {
                systemctl: &systemctl,
                journalctl: &journalctl,
                zpool: "zpool",
                zfs: "zfs",
            },
            "data",
            Duration::ZERO,
        );
        let asked = std::fs::read_to_string(journal.path().join("asked")).unwrap_or_default();
        (answered, asked)
    }

    #[test]
    fn a_full_pool_s_watch_that_fails_and_warns_is_what_full_means() {
        let (answered, asked) = a_watch(1, "the pool data is 100 % full\\n");
        assert_eq!(answered, Ok(()));
        // Only the unit's lines, after the cursor taken before it started,
        // and only those at the warning level.
        assert_eq!(
            asked.trim(),
            "--quiet --output=cat --priority=warning..warning \
             _SYSTEMD_UNIT=atomos-pool-room-data.service --after-cursor=s=1"
        );
    }

    #[test]
    fn a_full_pool_s_watch_that_passes_or_says_nothing_at_the_warning_level_is_refused() {
        // State partition: the watch passes on a full pool.
        let (answered, _) = a_watch(0, "the pool data is 72 % full\\n");
        let why = answered.expect_err("passed while full");
        assert!(
            why.starts_with(
                "its room watch, atomos-pool-room-data.service, passed on the full pool"
            ),
            "{why}"
        );
        // It fails, and says nothing of the pool's room at the warning level
        // -- a failure of another kind.
        let (answered, _) = a_watch(1, "zpool: no such pool\\n");
        let why = answered.expect_err("no warning");
        assert!(
            why.starts_with(
                "its room watch, atomos-pool-room-data.service, failed without its warning"
            ),
            "{why}"
        );
    }

    /// [`passes_again`] where `systemctl` fails its first `failing` starts
    /// and passes the rest, given `within`: what it answered, and how often
    /// the unit was started.
    fn again(failing: u8, within: Duration) -> (Result<(), String>, String) {
        let (started, systemctl) = counting(
            "systemctl",
            &format!("if [ \"$n\" -le {failing} ]; then echo 'Job for it failed.' >&2; exit 1; fi"),
        );
        let answered = passes_again(
            Programs {
                systemctl: &systemctl,
                journalctl: "journalctl",
                zpool: "zpool",
                zfs: "zfs",
            },
            "data",
            (within, Duration::ZERO),
        );
        (answered, runs(&started))
    }

    #[test]
    fn an_emptied_pool_s_watch_is_run_again_until_it_passes_and_no_longer() {
        // Boundary values of the starts before it passes: none, two.
        for failing in [0, 2] {
            let (answered, started) = again(failing, Duration::MAX);
            assert_eq!(answered, Ok(()));
            assert_eq!(started, (failing + 1).to_string());
        }
        // Still failing when the time is up: refused, with what systemctl
        // said.
        let (answered, started) = again(u8::MAX, Duration::ZERO);
        assert_eq!(
            answered,
            Err(
                "its room watch, atomos-pool-room-data.service, still failed 0 s after the \
                 pool was emptied: Job for it failed."
                    .to_owned()
            )
        );
        assert_eq!(started, "1");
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
