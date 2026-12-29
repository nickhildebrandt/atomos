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

use std::os::unix::fs::MetadataExt as _;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use atomos_error::said;
use atomos_mounts::Mount;

use crate::answer::{PATIENCE, output_within};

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

/// The programs the places are found, made and emptied by, and the ZFS
/// module's parameter that bounds a file it frees at once: what a test
/// stands in for.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Programs<'a> {
    pub(crate) zpool: &'a str,
    pub(crate) zfs: &'a str,
    pub(crate) delete_blocks: &'a str,
}

/// The machine's own.
const MACHINE: Programs<'static> = Programs {
    zpool: "zpool",
    zfs: "zfs",
    delete_blocks: "/sys/module/zfs/parameters/zfs_delete_blocks",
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
/// after, whether `fill` held or not -- and, where the place is a pool's,
/// the pool [`settled`] after, whether it held or not: what `fill`
/// answered, or why the dataset could not be made, or was not destroyed,
/// or the pool did not settle.
fn through(
    programs: Programs<'_>,
    place: &Place,
    fill: impl FnOnce() -> Result<u64, String>,
) -> Result<u64, String> {
    let filling = match place.made.as_deref() {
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
    };
    let settled = place
        .pool
        .as_deref()
        .map_or(Ok(()), |pool| settled(programs, pool));
    let bytes = filling?;
    settled?;
    Ok(bytes)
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

/// `at` filled until a write is refused, held full, and emptied: how many
/// bytes it took -- or why it was not filled, or, where it is a pool's
/// with ZFS freeing at most `at_once` blocks at once, not freed with its
/// removal ([`freed_with_removal`]).
pub(crate) fn filled(at: &Path, at_once: Option<u64>) -> Result<u64, String> {
    let file = at.join(FILE);
    let mut opened = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&file)
        .map_err(|error| format!("{}: {}", file.display(), said(&error)))?;
    let met = until_full(&mut opened, FILLING).inspect(|_| {
        let _ = opened.sync_all();
    });
    #[expect(
        clippy::disallowed_methods,
        reason = "the place held full for HELD, the time what runs is given to meet a full \
                  disk: the duration is the disturbance itself, and no event ends it"
    )]
    std::thread::sleep(HELD);
    emptied(opened, &file, met, at_once)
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

/// Every place filled in turn, each said on the daemon's line as `TESTD full
/// <place> <bytes>`, or with why after a tab, and `TESTD full done` after
/// the last.
pub(crate) fn fill_each() {
    each_filled(MACHINE, &places(MACHINE), &mut crate::said::line);
}

/// [`fill_each`], of `places`, by `programs`, each line said by `say`.
fn each_filled(programs: Programs<'_>, places: &[Place], say: &mut impl FnMut(&str)) {
    for place in places {
        say(&match one_filled(programs, place) {
            Ok(bytes) => format!("TESTD full {} {bytes}", place.name),
            Err(why) => format!("TESTD full {}\t{why}", place.name),
        });
    }
    say("TESTD full done");
}

/// `place` filled through a dataset of the daemon's where it makes one:
/// the bytes it took, or why not -- a pool's never where what ZFS frees at
/// once is not known.
fn one_filled(programs: Programs<'_>, place: &Place) -> Result<u64, String> {
    let at_once = match place.pool {
        Some(_) => Some(freed_at_once(programs.delete_blocks)?),
        None => None,
    };
    through(programs, place, || filled(&place.at, at_once))
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;
    use std::time::Duration;

    use super::{
        Place, Programs, each_filled, filled, freed_at_once, freed_with_removal, one_filled,
        places, places_in, pools, through,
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

    /// The programs of the machine, but `zpool` and `zfs` stood in for by
    /// `zpool` and `zfs`, and the ZFS module's parameter by a path no
    /// machine has.
    fn with_zfs<'a>(zpool: &'a str, zfs: &'a str) -> Programs<'a> {
        Programs {
            zpool,
            zfs,
            delete_blocks: "/nonexistent/zfs_delete_blocks",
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
    /// `destroyed`, its `zpool` by one that ends its `sync` with `synced`
    /// and its `wait` with `waited`, and the fill answering `fill`: what it
    /// answered, whether the fill was done, and each program asked, a line
    /// each.
    fn made_through(
        place: &Place,
        (created, destroyed, synced, waited): (u8, u8, u8, u8),
        fill: Result<u64, String>,
    ) -> (Result<u64, String>, bool, String) {
        let (asked, zfs) = counting(
            "zfs",
            &format!(
                "echo \"zfs $*\" >> \"${{0%/*}}/asked\"\n\
                 case \"$1\" in create) echo refused >&2; exit {created} ;; \
                 destroy) echo busy >&2; exit {destroyed} ;; esac"
            ),
        );
        let log = asked.path().join("asked");
        let (_settling, zpool) = counting(
            "zpool",
            &format!(
                "echo \"zpool $*\" >> '{}'\n\
                 case \"$1\" in sync) echo stuck >&2; exit {synced} ;; \
                 wait) echo suspended >&2; exit {waited} ;; esac",
                log.display()
            ),
        );
        let mut done = false;
        let answered = through(with_zfs(&zpool, &zfs), place, || {
            done = true;
            fill
        });
        let said = std::fs::read_to_string(log).unwrap_or_default();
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
                made: Some("tank/atomos-full".to_owned()),
                pool: Some("tank".to_owned()),
            },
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
        let mut lines: Vec<String> = Vec::new();
        let programs = Programs {
            delete_blocks: &parameter,
            ..with_zfs("zpool", &zfs)
        };
        each_filled(programs, &places, &mut |line| {
            lines.push(line.to_owned());
        });
        let said = lines.join("\n");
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
            made: Some("tank/atomos-full".to_owned()),
            pool: Some("tank".to_owned()),
        };
        let made = "zfs create -o mountpoint=/run/atomos-full/tank tank/atomos-full\n\
                    zfs destroy tank/atomos-full\n";
        let settled = "zpool sync tank\nzpool wait -t free tank\n";
        let all = format!("{made}{settled}");
        // State partition of the fill: held, refused -- the pool settled
        // after either.
        assert_eq!(
            made_through(&place, (0, 0, 0, 0), Ok(5)),
            (Ok(5), true, all.clone())
        );
        assert_eq!(
            made_through(&place, (0, 0, 0, 0), Err("not full".to_owned())),
            (Err("not full".to_owned()), true, all.clone())
        );
        // The dataset not made: nothing filled, destroyed or settled.
        let (answered, done, said) = made_through(&place, (1, 0, 0, 0), Ok(5));
        assert_eq!(
            answered,
            Err("tank/atomos-full could not be made to fill the pool through: refused".to_owned())
        );
        assert!(!done);
        assert_eq!(said.lines().count(), 1, "{said}");
        // Filled, and not destroyed again: said, and the pool settled.
        assert_eq!(
            made_through(&place, (0, 1, 0, 0), Ok(5)),
            (
                Err("filled, and tank/atomos-full not destroyed again: busy".to_owned()),
                true,
                all.clone()
            )
        );
        // The pool not synced: said, and not waited for; not done freeing:
        // said. A fill that failed is said before either.
        assert_eq!(
            made_through(&place, (0, 0, 1, 0), Ok(5)),
            (
                Err("emptied, and `zpool sync` of tank refused: stuck".to_owned()),
                true,
                format!("{made}zpool sync tank\n")
            )
        );
        assert_eq!(
            made_through(&place, (0, 0, 0, 1), Ok(5)),
            (
                Err("emptied, and `zpool wait` of tank refused: suspended".to_owned()),
                true,
                all
            )
        );
        assert_eq!(
            made_through(&place, (0, 0, 1, 0), Err("not full".to_owned())).0,
            Err("not full".to_owned())
        );
        // A pool filled through a dataset the configuration declares: no
        // dataset made, the pool settled.
        let declared = Place {
            made: None,
            ..place
        };
        assert_eq!(
            made_through(&declared, (1, 1, 0, 0), Ok(7)),
            (Ok(7), true, settled.to_owned())
        );
        // The writable layer, which is no pool's: nothing asked.
        let upper = Place {
            pool: None,
            ..declared
        };
        assert_eq!(
            made_through(&upper, (1, 1, 1, 1), Ok(7)),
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
        let why = one_filled(with_zfs("zpool", &zfs), &place).expect_err("not known");
        assert!(why.starts_with("/nonexistent/zfs_delete_blocks: "), "{why}");
        assert!(!asked.path().join("runs").exists());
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
        let why = filled(at, None).expect_err("there already");
        assert!(why.contains(".atomos-full"), "{why}");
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
        // Endless: no room counted, every write taken whole.
        let mut endless = Disk {
            room: 0,
            then: || Ok(super::CHUNK),
        };
        assert_eq!(
            super::until_full(&mut endless, Duration::ZERO),
            Err(format!("not full after 0 s, {} bytes in", super::CHUNK))
        );
    }

    /// Set where a test of these runs itself again, as the part that
    /// stands where the test asked.
    const AGAIN: &str = "ATOMOS_TESTD_FULL_AGAIN";

    /// The test `name` of these run again in a process of its own, `AGAIN`
    /// set, by `timeout` and the program and arguments of `through` -- its
    /// one test, and passed.
    fn itself_again(name: &str, through: &[&str]) {
        let out = atomos_testkit::run::command("timeout")
            .arg("90")
            .args(through)
            .arg(std::env::current_exe().expect("the test's own binary"))
            .args([
                "--exact",
                &format!("full::tests::{name}"),
                "--nocapture",
                "--test-threads=1",
            ])
            .env(AGAIN, "1")
            .output()
            .expect("timeout is installed");
        let said = format!(
            "{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(out.status.success(), "{said}");
        assert!(said.contains("test result: ok. 1 passed"), "{said}");
    }

    /// The room of the test's own file system: four chunks.
    const ROOM: u64 = 4 * super::CHUNK as u64;

    #[test]
    fn a_place_filled_until_the_system_refuses_is_said_with_the_bytes_it_took() {
        // Requirement: a place is filled until a write is refused for want
        // of space, held full, emptied, and said with the bytes it took
        // (Q-265). Technique: boundary, on a file system of the kernel's
        // own -- a tmpfs of `ROOM` bytes, mounted in a user and mount
        // namespace of the test's own, as root of which it may mount one
        // (`unshare(1)`; a process of several threads is refused one, so
        // the test runs itself again there). Oracle: tmpfs(5) -- `size=`
        // is the bytes it holds -- and the place as it was before, empty.
        if std::env::var_os(AGAIN).is_none() {
            itself_again(
                "a_place_filled_until_the_system_refuses_is_said_with_the_bytes_it_took",
                &["unshare", "--map-root-user", "--mount"],
            );
            return;
        }
        let room = tempfile::tempdir().expect("a directory");
        atomos_syscall::mount::mount(
            "atomos-testd-full",
            room.path(),
            "tmpfs",
            atomos_syscall::mount::MountFlags::NOSUID | atomos_syscall::mount::MountFlags::NODEV,
            format!("mode=0700,size={ROOM}").as_str(),
        )
        .expect("the room mounted");
        let places = [Place {
            name: "upper".to_owned(),
            at: room.path().to_owned(),
            made: None,
            pool: None,
        }];
        let mut lines: Vec<String> = Vec::new();
        each_filled(with_zfs("zpool", "zfs"), &places, &mut |line| {
            lines.push(line.to_owned());
        });
        let left = std::fs::read_dir(room.path())
            .expect("the room read")
            .count();
        // A mount point is not removed: the room gone before its directory.
        let _ = atomos_syscall::mount::unmount(
            room.path(),
            atomos_syscall::mount::UnmountFlags::DETACH,
        );
        assert_eq!(
            lines,
            [
                format!("TESTD full upper {ROOM}"),
                "TESTD full done".to_owned()
            ]
        );
        assert_eq!(left, 0, "the place emptied again");
    }

    /// A filter that answers the kernel's randomness, `getrandom(2)`, and
    /// every file opened, `openat(2)` -- where else randomness is read from
    /// -- as a kernel without either does, `ENOSYS`, and lets every other
    /// call run.
    fn without_randomness() -> [atomos_syscall::seccomp::Instruction; 5] {
        use atomos_syscall::seccomp::{Action, Instruction, SystemCall};
        let number = |name: &str| {
            name.parse::<SystemCall>()
                .expect("a call of x86-64")
                .number()
        };
        [
            Instruction::load_system_call(),
            Instruction::jump_if_equal(number("getrandom"), 1, 0),
            Instruction::jump_if_equal(number("openat"), 0, 1),
            Instruction::give(Action::Unsupported),
            Instruction::give(Action::Allow),
        ]
    }

    #[test]
    fn a_place_is_not_filled_where_there_is_no_randomness_to_fill_it_with() {
        // Requirement: a place is filled with the policy's randomness, and
        // where the machine gives none, nothing is written and why is said.
        // Technique: fault injection -- the test's thread, in a run of its
        // own, filtered (seccomp(2), no new privileges first) so that the
        // kernel refuses it randomness and every file it could read some
        // from. Oracle: the refusal said, and the place untouched.
        if std::env::var_os(AGAIN).is_none() {
            itself_again(
                "a_place_is_not_filled_where_there_is_no_randomness_to_fill_it_with",
                &[],
            );
            return;
        }
        atomos_syscall::thread::set_no_new_privs(true).expect("no new privileges");
        atomos_syscall::seccomp::seccomp_set_mode_filter(&without_randomness())
            .expect("the filter installed");
        // A place of a few bytes, which a fill with randomness would write
        // and then find taking nothing more.
        let mut place = [0_u8; 16];
        let mut written: &mut [u8] = &mut place;
        let why = super::until_full(&mut written, Duration::MAX).expect_err("no randomness");
        assert!(why.starts_with("no randomness to fill it with: "), "{why}");
        assert_eq!(place, [0_u8; 16], "nothing written");
    }
}
