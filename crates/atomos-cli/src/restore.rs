// SPDX-License-Identifier: Apache-2.0

//! `atomos restore` (Q-300, M10.7): the operator's one way to a restore. It
//! writes a restore order of a machine's pools beside the machine's keys,
//! which the machine's next image carries -- built and pushed by `atomos
//! publish`, or put on the machine by `atomos install` -- so that the
//! order is exactly as authentic as the image: signed and verified the way
//! an update or an installation is, with no way into a machine of its own.
//!
//! As the machine starts with the order, it fetches the pool's backups of
//! one moment from its hub -- the moment `--at` names, or its own newest
//! that the hub holds of every dataset, by the order it took them in --
//! holds each to being a snapshot it took and
//! reads it whole with the pool's key, starts again, and, before anything
//! of the pool's key is mounted, puts them in the place of the live
//! datasets, which it keeps aside, never mounted, until `--confirm`
//! ([`backup`](../../atomos-modules/src/backup/mod.rs)).

use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::time::SystemTime;

use atomos_backup_moment::{FIRST_YEAR, Moment};
use atomos_config::schema::Config;
use atomos_config::schema::backup::{ORDER_FILE, Order, REPLACED};
use atomos_error::{Context as _, Error};
use atomos_output::Output;
use atomos_syscall_process::replacement::{Attributes, Existing, replace};

use crate::command_line::arguments::RestoreArguments as Arguments;
use crate::reading;

/// `atomos restore`, as the command line asks it.
///
/// # Errors
///
/// As [`ordered`].
pub(crate) fn command(arguments: &Arguments, output: &Output) -> Result<(), Error> {
    let asked = Asked {
        config: arguments.config.as_deref(),
        pools: &arguments.pool,
        at: arguments.at.as_deref(),
        confirm: arguments.confirm,
        keys: arguments.keys.as_deref(),
    };
    ordered(&asked, SystemTime::now(), output).map(|_| ())
}

/// What the command line asked.
pub(crate) struct Asked<'a> {
    /// The machine.
    pub(crate) config: Option<&'a Path>,
    /// The pools, or every pool of the machine a restore puts something
    /// back of where none is named.
    pub(crate) pools: &'a [String],
    /// The moment, `YYYYMMDDTHHMMSSZ`, or the newest where none is named.
    pub(crate) at: Option<&'a str>,
    /// Whether it confirms the restore carried out last, rather than
    /// ordering one.
    pub(crate) confirm: bool,
    /// The machine's keys directory, where it is not the project's.
    pub(crate) keys: Option<&'a Path>,
}

/// `atomos restore`: the orders `asked` says written beside the machine's
/// keys, named for `now`, in place of the pools' orders there before.
/// Answers the file.
///
/// # Errors
///
/// A configuration that is not one machine of a project, a machine no hub
/// backs up, a pool it does not have, a moment that is none, a confirmation
/// with no restore order to confirm, or a file that cannot be read or
/// written.
pub(crate) fn ordered(
    asked: &Asked<'_>,
    now: SystemTime,
    output: &Output,
) -> Result<PathBuf, Error> {
    let places = reading::places(asked.config)?;
    let [place] = places.as_slice() else {
        return Err(Error::message(format!(
            "a restore is of one machine, and this names {}: name the machine",
            places.len()
        )));
    };
    let reading::Place::Machine { project, name, .. } = place else {
        return Err(Error::message(
            "a restore is of a machine of a project: name the machine's file",
        ));
    };
    let config = project.alone(name, output)?.machine.config;
    let Some(hub) = config.backup.as_ref().and_then(|backup| backup.to.as_ref()) else {
        return Err(Error::message(format!(
            "{name} is backed up by no hub, so there is nothing to restore it from: a pool that \
             `holds: [backups]` at its site makes one (Q-454)"
        )));
    };
    let (pools, at) = chosen(&config, asked, name)?;
    let keys = asked.keys.map_or_else(|| place.keys(), Path::to_path_buf);
    let file = keys.join(ORDER_FILE);
    let mut orders = carried(&file)?;
    let stamp = atomos_engine::moment::stamped(now);
    let order: Moment = stamp.parse().map_err(|_| {
        Error::message(format!(
            "the clock says {stamp}, which no moment of the backup's is -- they are of the \
             years {FIRST_YEAR} to 9999: set the clock right, and order again"
        ))
    })?;
    let mut said = Vec::new();
    for pool in &pools {
        let earlier = orders.iter().position(|known| known.pool() == pool);
        let new = if asked.confirm {
            let Some(Order::Restore { order, .. }) = earlier.map(|index| &orders[index]) else {
                return Err(Error::message(format!(
                    "{} holds no restore of the pool {pool} to confirm: `atomos restore` \
                     without --confirm orders one",
                    file.display()
                )));
            };
            said.push(format!(
                "It confirms the restore {order} of the pool {pool}: what that kept \
                 aside in {pool}/{REPLACED} is destroyed"
            ));
            Order::Confirm {
                pool: pool.clone(),
                order: order.clone(),
            }
        } else {
            if let Some(Order::Restore {
                order: unconfirmed, ..
            }) = earlier.map(|index| &orders[index])
            {
                said.push(format!(
                    "It takes the place of the restore {unconfirmed} of the pool {pool}: where \
                     {name} carried that one out, confirm it first (--confirm), or {name} keeps \
                     what it replaced and waits"
                ));
            }
            said.push(format!(
                "The order {order} restores the pool {pool} of {name} {}, from {}'s backups",
                at.as_ref().map_or_else(
                    || "as the newest backup of every dataset the machine took holds it".to_owned(),
                    |at| format!("as it was at {at}")
                ),
                hub.name
            ));
            Order::Restore {
                pool: pool.clone(),
                order: order.clone(),
                moment: at.clone(),
            }
        };
        match earlier {
            Some(index) => orders[index] = new,
            None => orders.push(new),
        }
    }
    written(&keys, &file, &orders)?;
    for line in said {
        output.note(&line);
    }
    told(asked, name, &pools, &file, output);
    Ok(file)
}

/// The pools `asked` names of `name`'s `config`, or, where it names none,
/// every pool that holds a dataset a restore puts back
/// ([`Config::restored`]) -- refused where there is none, or where a named
/// one holds none (REQ-BACKUP-162) -- and the moment it names, where it
/// names one: a moment of the backup's ([`Moment`]).
fn chosen(
    config: &Config,
    asked: &Asked<'_>,
    name: &str,
) -> Result<(Vec<String>, Option<Moment>), Error> {
    // A restore puts back the datasets of the pool's own key alone
    // (REQ-BACKUP-162): a pool that holds none has nothing to restore.
    let restorable = |pool: &str| !config.restored(pool).is_empty();
    let pools: Vec<String> = if asked.pools.is_empty() {
        config
            .pools
            .iter()
            .map(|pool| pool.name.value.clone())
            .filter(|pool| restorable(pool))
            .collect()
    } else {
        asked.pools.to_vec()
    };
    if pools.is_empty() {
        return Err(Error::message(format!(
            "{name} has no pool a restore puts anything back of: each of its datasets is opened by \
         the early key, and a restore puts back the datasets of a pool's own key alone \
         (REQ-BACKUP-162)"
        )));
    }
    for pool in &pools {
        if !config.pools.iter().any(|known| &known.name.value == pool) {
            return Err(Error::message(format!(
                "{name} has no pool called {pool:?}: it has {}",
                config
                    .pools
                    .iter()
                    .map(|known| known.name.value.as_str())
                    .collect::<Vec<_>>()
                    .join(", ")
            )));
        }
        if !restorable(pool) {
            return Err(Error::message(format!(
                "{name}'s pool {pool} holds no dataset a restore puts back: each of its datasets is \
             opened by the early key, and a restore puts back the datasets of a pool's own key \
             alone (REQ-BACKUP-162)"
            )));
        }
    }
    let Some(at) = asked.at else {
        return Ok((pools, None));
    };
    if asked.confirm {
        return Err(Error::message(
            "--at names the moment a restore puts back, and --confirm orders none",
        ));
    }
    let moment = at.parse().map_err(|_| {
        Error::message(format!(
            "{at:?} is not a moment as a backup's snapshot names one: YYYYMMDDTHHMMSSZ, in UTC, \
             as `atomos restore` and the hub's list say them -- 20261214T020000Z"
        ))
    })?;
    Ok((pools, Some(moment)))
}

/// The orders `file` holds, none where there is no such file.
fn carried(file: &Path) -> Result<Vec<Order>, Error> {
    let before = match std::fs::read_to_string(file) {
        Ok(text) => text,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => String::new(),
        Err(error) => return Err(error).with_context(|| format!("reading {}", file.display())),
    };
    let mut orders = Vec::new();
    for (index, line) in before.lines().enumerate() {
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        orders.push(Order::read(line).map_err(|unordered| {
            Error::message(format!(
                "line {} of {} is no restore order: {}; take it away, and order again",
                index + 1,
                file.display(),
                atomos_error::said(&unordered)
            ))
        })?);
    }
    Ok(orders)
}

/// Where the orders are, what carries them to `name`, and -- for a restore
/// -- what `name` does with them as it starts.
fn told(asked: &Asked<'_>, name: &str, pools: &[String], file: &Path, output: &Output) {
    output.note(&format!(
        "It is in {}, and the next image of {name} carries it: `atomos publish`, or `atomos \
         build`, then `atomos install`",
        file.display()
    ));
    if !asked.confirm {
        output.note(&format!(
            "As it starts, {name} fetches the backups, holds each to being a snapshot it took and \
             reads it whole, starts again and puts them in place; what they replace stays in {}, \
             never mounted, until `atomos restore --confirm`",
            pools
                .iter()
                .map(|pool| format!("{pool}/{REPLACED}"))
                .collect::<Vec<_>>()
                .join(" and ")
        ));
    }
}

/// `orders` written as `file` in `keys`, whole or not at all, and durable
/// ([`replace`]): no secret, readable by all as it was.
fn written(keys: &Path, file: &Path, orders: &[Order]) -> Result<(), Error> {
    std::fs::create_dir_all(keys).with_context(|| format!("creating {}", keys.display()))?;
    let mut text = String::from(
        "# Written by atomos restore: the restore orders the next image carries (Q-300).\n",
    );
    for order in orders {
        text.push_str(&order.line());
        text.push('\n');
    }
    replace(
        file,
        Attributes::mode(0o644),
        Existing::Replaced,
        |mut written| written.write_all(text.as_bytes()),
    )
    .with_context(|| format!("writing {}", file.display()))
}

#[cfg(test)]
mod tests {
    use std::path::{Path, PathBuf};
    use std::time::{Duration, UNIX_EPOCH};

    use atomos_output::Output;

    use super::{Asked, ordered};

    /// A project of a hub, `keeper`, and a machine it pulls, `files`, whose
    /// pool is `data` -- in a directory of the test's own; that directory,
    /// and the machine's file.
    fn backed_up() -> (tempfile::TempDir, PathBuf) {
        backed_up_with(
            "    encrypted: true\n    datasets:\n      - name: srv\n        path: /srv\n",
        )
    }

    /// [`backed_up`], the lines below `files`'s pool `data` said as
    /// `pools`.
    fn backed_up_with(pools: &str) -> (tempfile::TempDir, PathBuf) {
        let temporary = tempfile::Builder::new()
            .prefix("atomos-cli-restore-")
            .tempdir()
            .expect("a directory of the test's own");
        let at = temporary.path();
        std::fs::write(
            at.join("atomos.project.yaml"),
            "name: office\nsites:\n  - name: berlin\n    timezone: Europe/Berlin\nnetworks:\n  \
             - name: lab\n    range: 10.9.0.0/24\n    internet: none\nmachines:\n  - name: \
             keeper\n    instances: one\n  - name: files\n    instances: one\n",
        )
        .expect("a project");
        for (machine, address, pool) in [
            ("keeper", "10.9.0.2", "    holds: [backups]\n"),
            ("files", "10.9.0.20", pools),
        ] {
            std::fs::write(
                at.join(format!("{machine}.atomos.yaml")),
                format!(
                    "networks:\n  - network: lab\n    address: {address}\nvault:\n  unlock: \
                     passphrase\npools:\n  - name: data\n    disks: 2\n{pool}"
                ),
            )
            .expect("a machine");
        }
        let machine = at.join("files.atomos.yaml");
        atomos_config::recommended::write(&machine).expect("its choices written");
        (temporary, machine)
    }

    /// What `asked` of the machine at `machine` writes, at the moment
    /// `seconds` after 1970, the keys in `keys`.
    fn run(
        machine: &Path,
        keys: &Path,
        asked: (&[String], Option<&str>, bool),
        seconds: u64,
    ) -> Result<String, atomos_error::Error> {
        let (pools, at, confirm) = asked;
        let file = ordered(
            &Asked {
                config: Some(machine),
                pools,
                at,
                confirm,
                keys: Some(keys),
            },
            UNIX_EPOCH + Duration::from_secs(seconds),
            &Output::new(false),
        )?;
        Ok(std::fs::read_to_string(file).expect("written"))
    }

    #[test]
    fn a_restore_is_ordered_for_the_next_image_and_confirmed_by_a_second_order() {
        let (directory, machine) = backed_up();
        let keys = directory.path().join("keys");
        let written = run(
            &machine,
            &keys,
            (&[], Some("20261214T020000Z"), false),
            1_797_330_600,
        )
        .expect("ordered");
        assert_eq!(
            written,
            "# Written by atomos restore: the restore orders the next image carries (Q-300).\n\
             restore data 20261215T103000Z 20261214T020000Z\n"
        );
        // A newer order of the pool takes the place of the one before.
        let written = run(
            &machine,
            &keys,
            (&["data".to_owned()], None, false),
            1_797_330_660,
        )
        .expect("ordered");
        assert!(
            written.ends_with("\nrestore data 20261215T103100Z newest\n"),
            "{written}"
        );
        // Its confirmation names the restore it confirms.
        let written = run(&machine, &keys, (&[], None, true), 1_797_331_000).expect("confirmed");
        assert!(
            written.ends_with("\nconfirm data 20261215T103100Z\n"),
            "{written}"
        );
        // And there is nothing left to confirm.
        let said = format!(
            "{:#}",
            run(&machine, &keys, (&[], None, true), 1_797_331_100).expect_err("confirmed")
        );
        assert!(
            said.contains("holds no restore of the pool data to confirm"),
            "{said}"
        );
    }

    /// Verifies: REQ-BACKUP-215. Requirement: a restore is ordered of the
    /// pools a restore puts something back of alone -- those that hold a
    /// dataset of their own key --, and one of a pool that holds none, or
    /// of a machine whose every pool holds none, is refused before anything
    /// is written. Technique: partition -- a pool of the early key's
    /// datasets alone beside one with a dataset of its own key, named and
    /// not, and a machine of the first alone. Oracle: specification
    /// (REQ-BACKUP-162: a restore puts back the datasets of the pool's own
    /// key alone).
    #[test]
    fn a_restore_is_ordered_only_of_a_pool_a_restore_puts_something_back_of() {
        let (directory, machine) = backed_up_with(
            "    encrypted: true\n    holds: [state]\n  - name: tank\n    disks: 2\n    \
             encrypted: true\n    datasets:\n      - name: srv\n        path: /srv\n",
        );
        let keys = directory.path().join("keys");
        let refused = format!(
            "{:#}",
            run(
                &machine,
                &keys,
                (&["data".to_owned()], None, false),
                1_797_330_600
            )
            .expect_err("nothing to restore of data")
        );
        assert!(
            refused.contains(
                "files's pool data holds no dataset a restore puts back: each of its datasets is \
                 opened by the early key"
            ),
            "{refused}"
        );
        assert!(!keys.exists(), "nothing written");
        let written =
            run(&machine, &keys, (&[], None, false), 1_797_330_600).expect("ordered of tank");
        assert!(
            written.ends_with(" (Q-300).\nrestore tank 20261215T103000Z newest\n"),
            "{written}"
        );
        // The studio's router's form (the fixture `backup-router`): its one
        // pool keeps the early key's datasets alone.
        let directory = tempfile::Builder::new()
            .prefix("atomos-cli-restore-")
            .tempdir()
            .expect("a directory of the test's own");
        let fixture = Path::new(env!("CARGO_MANIFEST_DIR")).join("data/machines/backup-router");
        // The fixture's machines name where pushed versions reach them from;
        // this copy admits no administrator who pushes, so that is left out.
        for file in [
            "atomos.project.yaml",
            "keeper.atomos.yaml",
            "router.atomos.yaml",
        ] {
            let text = std::fs::read_to_string(fixture.join(file))
                .expect("the fixture")
                .replace("updates:\n  reachable_from: [servers]\n", "");
            std::fs::write(directory.path().join(file), text).expect("copied");
        }
        let router = directory.path().join("router.atomos.yaml");
        let keys = directory.path().join("keys");
        let refused = format!(
            "{:#}",
            run(&router, &keys, (&[], None, false), 1_797_330_600).expect_err("no pool")
        );
        assert!(
            refused.contains("router has no pool a restore puts anything back of"),
            "{refused}"
        );
        assert!(!keys.exists(), "nothing written");
    }

    #[test]
    fn a_restore_that_cannot_be_carried_out_is_refused_before_anything_is_written() {
        let (directory, machine) = backed_up();
        let keys = directory.path().join("keys");
        for ((pools, at, confirm), said) in [
            (
                (vec!["tank".to_owned()], None, false),
                "files has no pool called \"tank\": it has data",
            ),
            (
                (Vec::new(), Some("yesterday"), false),
                "is not a moment as a backup's snapshot names one",
            ),
            (
                (Vec::new(), Some("20261299T020000Z"), false),
                "is not a moment as a backup's snapshot names one",
            ),
            (
                (Vec::new(), Some("19691231T235959Z"), false),
                "is not a moment as a backup's snapshot names one",
            ),
            (
                (Vec::new(), Some("00000101T000000Z"), false),
                "is not a moment as a backup's snapshot names one",
            ),
            (
                (Vec::new(), Some("20261214T020000Z"), true),
                "--confirm orders none",
            ),
        ] {
            let refused = format!(
                "{:#}",
                run(&machine, &keys, (&pools, at, confirm), 1_797_330_600).expect_err(said)
            );
            assert!(refused.contains(said), "{refused}");
        }
        assert!(!keys.exists(), "nothing written");
        // A clock past the last year a moment is written in: said, and
        // nothing written.
        let refused = format!(
            "{:#}",
            run(&machine, &keys, (&[], None, false), 253_402_300_800).expect_err("year 10000")
        );
        assert!(
            refused
                .contains("the clock says 100000101T000000Z, which no moment of the backup's is"),
            "{refused}"
        );
        assert!(!keys.exists(), "nothing written");
        // The hub: nothing backs it up.
        let hub = machine.with_file_name("keeper.atomos.yaml");
        let refused = format!(
            "{:#}",
            run(&hub, &keys, (&[], None, false), 1).expect_err("a hub")
        );
        assert!(
            refused.contains("keeper is backed up by no hub"),
            "{refused}"
        );
        // A file there that holds no order: said, and left alone.
        std::fs::create_dir_all(&keys).expect("a keys directory");
        std::fs::write(keys.join("restore.order"), "restore everything\n").expect("written");
        let refused = format!(
            "{:#}",
            run(&machine, &keys, (&[], None, false), 1).expect_err("no order")
        );
        assert!(refused.contains("line 1 of"), "{refused}");
        // One that cannot be read.
        std::fs::remove_file(keys.join("restore.order")).expect("removed");
        std::fs::create_dir(keys.join("restore.order")).expect("a folder");
        let refused = format!(
            "{:#}",
            run(&machine, &keys, (&[], None, false), 1).expect_err("unread")
        );
        assert!(refused.starts_with("reading "), "{refused}");
        // One that cannot be written: said, and nothing written. Root writes
        // into any directory: only where this is not root.
        std::fs::remove_dir(keys.join("restore.order")).expect("removed");
        if !atomos_syscall::process::geteuid().is_root() {
            use std::os::unix::fs::PermissionsExt as _;

            #[expect(
                clippy::disallowed_methods,
                reason = "made here: the test closes the directory it made to provoke a refusal"
            )]
            std::fs::set_permissions(&keys, std::fs::Permissions::from_mode(0o500))
                .expect("read-only");
            let refused = format!(
                "{:#}",
                run(&machine, &keys, (&[], None, false), 1).expect_err("unwritten")
            );
            #[expect(
                clippy::disallowed_methods,
                reason = "made here: the test opens its own directory again for cleanup"
            )]
            std::fs::set_permissions(&keys, std::fs::Permissions::from_mode(0o700))
                .expect("writable again");
            assert!(refused.starts_with("writing "), "{refused}");
            assert!(!keys.join("restore.order").exists(), "nothing written");
        }
    }

    #[test]
    fn a_restore_is_of_one_machine_of_a_project() {
        let (directory, machine) = backed_up();
        let keys = directory.path().join("keys");
        let project = machine.with_file_name("atomos.project.yaml");
        let refused = format!(
            "{:#}",
            run(&project, &keys, (&[], None, false), 1).expect_err("a project")
        );
        assert!(refused.contains("a restore is of one machine"), "{refused}");
        // An image: no machine of a project.
        let image = directory.path().join("gw.img");
        std::fs::write(&image, [0; 1024]).expect("an image");
        let refused = format!(
            "{:#}",
            run(&image, &keys, (&[], None, false), 1).expect_err("an image")
        );
        assert!(
            refused.contains("a restore is of a machine of a project"),
            "{refused}"
        );
    }
}
