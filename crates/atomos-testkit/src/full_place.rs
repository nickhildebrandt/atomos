// SPDX-License-Identifier: Apache-2.0

//! A program's kept place with no room left (startsonfullplace): a file
//! system of a test's own, laid with what the program keeps there while it
//! has room, then filled to its last block and its last inode, on which the
//! program is started and asked one thing it holds. A program that only
//! reads what is there at its start starts on it; one that writes at every
//! start does not, and its test names the write the file system refused.
//!
//! **The file system** is tmpfs, mounted in a user and a mount namespace
//! of the test process's own (`user_namespaces(7)`, `tmpfs(5)`): what a
//! test process may mount without a privilege of the machine's, and gone
//! with the process. It is filled by its own limits, set again once what is
//! kept is laid: `size=` to the blocks it holds and `nr_inodes=` to the
//! names, so that a block more -- a byte past a file's last page -- and a
//! new name -- a file, a directory, a replacement's staging -- are refused
//! with `ENOSPC`, as a full ext4 and a dataset whose quota is met refuse
//! them. What tmpfs does not do is write on a sync; on the file systems
//! that do, a sync of what nothing changed and a name taken away answer
//! none on a full place as on any other (measurement 0595, held by
//! `atomos-cli`'s test of the pooled machine on a dataset, ext4 and FAT).
//! So what a start that writes nothing does on this place, it does on
//! those. What tmpfs takes that a copy-on-write file system at its quota
//! refuses: a file written again in place within the pages it holds, or
//! cut short and written again -- never the one replacement's write, by
//! which every kept file of atomos's is written (CONTRIBUTING §5d rule 52),
//! and which needs a new name; a start that wrote in place would be green
//! here and red on OpenZFS, and is review's to find.
//!
//! **The proof it is full**, asked before each program: the kit's own page
//! beside the place (`control`) takes no byte more, and no new name is
//! taken beside it -- both refused with `ENOSPC`.
//!
//! **How a program uses it:** its own `harness = false` target
//! `full_place`, whose `main` is [`run`], handed a [`Row`] for each place
//! the program keeps -- its name as the test's, the laying and the start,
//! by the library's function the program's `main` calls for the steps of
//! its start that touch the place, never a reader beside them -- and a test
//! that the rows are the table's ([`held_by`]): a program's
//! library is its own targets' alone (CONTRIBUTING §5d rule 4), so the
//! rule is the kit's and each row its program's. The table whole is held
//! by the kit's own target `full_places`. `run` enters the namespaces on the one thread
//! there is, mounts, lays and fills the place of each row the run chooses,
//! gives up the capabilities the user namespace gave, and hands the rows,
//! each a test, to the harness of decision 0104 -- a row's place laid,
//! filled and proven full before its program starts on it, and never
//! started where it could not be. What holds the namespace's capabilities
//! to the end is one thread, made before they are given up, which takes
//! the places' mounts away once the tests ran; no test's thread holds one,
//! so that a program started there holds no more than it would on the
//! machine.

use std::io::Write as _;
use std::os::unix::fs::DirBuilderExt as _;
use std::os::unix::fs::FileExt as _;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::{Arc, mpsc};

use atomos_syscall::mount::{MountFlags, UnmountFlags};
use atomos_syscall_process::Errno;
use atomos_syscall_process::thread::UnshareFlags;
use atomos_test_harness::{Failed, Threads, Trial};

use crate::namespaces::{Failure, Test, capabilities_given_up, failed, mapped};

/// A program started on its kept place with no room left: the test's name,
/// what it keeps laid while there is room, and the start on the full place
/// with the one thing asked of it.
#[derive(Debug, Clone, Copy)]
pub struct Row {
    /// The test's name: the program, and the place it keeps.
    pub name: &'static str,
    /// What the program keeps there, laid in the place it is handed --
    /// by the program's own writer where it has a public one, a start of
    /// it with room, or else as that writer writes it -- while the place
    /// has room; panics where it could not be.
    pub laid: fn(&Path),
    /// The program started on the place it is handed, now full, by the
    /// library's function its `main` calls for the steps of its start that
    /// touch the place -- never a reader beside them, which a write put
    /// into the start would pass by -- and asked one thing of what was
    /// laid: panics where it does not start or does not hold what was
    /// laid.
    pub served: fn(&Path),
}

/// The room a place has while what it keeps is laid: more than any
/// program's state a row lays.
const ROOM: &str = "mode=0700,size=64m,nr_inodes=4096";

/// What a place is mounted as, where the mounts are listed.
const SOURCE: &str = "atomos-full-place";

/// The directory below the mount a row's program is handed: its place.
const PLACE: &str = "place";

/// The kit's own file beside the place, one page whole, which a byte more
/// would take a block more for: the proof the file system is full.
const CONTROL: &str = "control";

/// The name the proof asks the file system to take beside the place.
const ANOTHER: &str = "another";

/// A block of tmpfs: a page.
const PAGE: usize = 4096;

/// A row's place: the mount and the place below it, made and filled; or
/// why it could not be.
type Made = Result<PathBuf, Unmade>;

/// Why a row's place could not be made, or is not full.
#[derive(Debug, Clone, thiserror::Error)]
enum Unmade {
    /// The run's namespaces could not be entered, nor its mounts made.
    #[error("{step}: {why}")]
    Unentered {
        /// What was asked.
        step: String,
        /// What the kernel answered.
        why: String,
    },
    /// A step of making it failed.
    #[error("{step}")]
    Step {
        /// The step.
        step: &'static str,
        /// What the kernel answered.
        #[source]
        why: Arc<std::io::Error>,
    },
    /// The row's laying panicked, with these words.
    #[error("what the row keeps was not laid: {0}")]
    Unlaid(String),
    /// The file system took what a full one refuses.
    #[error("{0} was taken: the place is not full")]
    Taken(&'static str),
    /// The file system refused what a full one refuses, otherwise.
    #[error("{step} was refused, but not for want of room: the place is not full")]
    Otherwise {
        /// What was asked of it.
        step: &'static str,
        /// What it answered.
        #[source]
        why: Arc<std::io::Error>,
    },
}

/// What turns a failure of `step` into an [`Unmade`].
fn unmade<E: Into<std::io::Error>>(step: &'static str) -> impl FnOnce(E) -> Unmade {
    move |why| Unmade::Step {
        step,
        why: Arc::new(why.into()),
    }
}

/// The `main` of a `harness = false` target whose `rows` each start their
/// program on a place of their own with no room left, beside `tests` run
/// as they are: libtest's arguments read, the namespaces entered and each
/// chosen row's place laid and filled -- unless the tests are only listed
/// -- and all run by the harness, a row failing with the reason where its
/// place could not be made, never started on another.
pub fn run(rows: &[Row], tests: &[Test]) -> ExitCode {
    let mut held = None;
    let status = atomos_test_harness::main(Threads::Asked, |arguments| {
        let chosen: Vec<&Row> = rows
            .iter()
            .filter(|row| !arguments.lists() && arguments.chooses(row.name))
            .collect();
        let entered = if chosen.is_empty() {
            Ok(Places::none())
        } else {
            entered(&chosen)
        };
        let made = places_of(&entered, &chosen);
        held = entered.ok();
        rows.iter()
            .map(|row| {
                let (name, served) = (row.name, row.served);
                let place = made
                    .iter()
                    .find(|(made, _)| *made == name)
                    .map(|(_, place)| place.clone());
                Trial::test(name, move || served_on(place, served))
            })
            .chain(tests.iter().map(|test| {
                let body = test.body;
                Trial::test(test.name, move || {
                    body();
                    Ok(())
                })
            }))
            .collect()
    });
    drop(held);
    status
}

/// Each of the `chosen` rows' places as [`entered`] made them; where the
/// namespaces could not be entered, each row holding why.
fn places_of(entered: &Result<Places, Failure>, chosen: &[&Row]) -> Vec<(&'static str, Made)> {
    match entered {
        Ok(places) => places.made.clone(),
        Err(why) => chosen
            .iter()
            .map(|row| {
                let unentered = Unmade::Unentered {
                    step: why.step.clone(),
                    why: why.why.clone(),
                };
                (row.name, Err(unentered))
            })
            .collect(),
    }
}

/// A row's test: its program `served` on its `place`, once the place is
/// made and proven full; failed with why where it is not, the program not
/// started.
fn served_on(place: Option<Made>, served: fn(&Path)) -> Result<(), Failed> {
    let Some(place) = place else {
        return Err(Failed::from("its place was not made"));
    };
    let place = place.map_err(|why| Failed::from(atomos_error::said(&why)))?;
    full(&place).map_err(|why| Failed::from(atomos_error::said(&why)))?;
    served(&place);
    Ok(())
}

/// The rows' places, each mounted below a directory of the run's own, and
/// the thread that holds the namespace's capabilities to take the mounts
/// away again.
struct Places {
    /// Each chosen row's place, by the row's name.
    made: Vec<(&'static str, Made)>,
    /// Each chosen row's mount, its place made or not: all taken away at
    /// the end, one never mounted refused as nothing to take.
    mounts: Vec<PathBuf>,
    /// The mounts' directory, removed once they are taken away.
    directory: Option<tempfile::TempDir>,
    /// The thread that takes the mounts away, told the mounts by this.
    keeper: Option<(mpsc::Sender<Vec<PathBuf>>, std::thread::JoinHandle<()>)>,
}

impl Places {
    /// No place: nothing chosen, or only listed.
    const fn none() -> Self {
        Self {
            made: Vec::new(),
            mounts: Vec::new(),
            directory: None,
            keeper: None,
        }
    }
}

impl Drop for Places {
    fn drop(&mut self) {
        if let Some((told, keeper)) = self.keeper.take() {
            // A keeper gone has nothing left to take away: the process's
            // mounts end with it.
            let _gone = told.send(std::mem::take(&mut self.mounts));
            let _ended = keeper.join();
        }
        drop(self.directory.take());
    }
}

/// The calling process, which has no other thread yet, given a user and a
/// mount namespace of its own, its user and group mapped to themselves;
/// the thread that keeps the namespace's capabilities to the end made;
/// each of `rows`' places mounted, laid and filled; and the capabilities
/// given up.
///
/// # Errors
///
/// [`Failure`] at the step that failed: the namespaces, the directory of
/// the mounts, the keeper, or the capabilities given up. A row whose place
/// could not be made holds why, and the others are made.
fn entered(rows: &[&Row]) -> Result<Places, Failure> {
    mapped(UnshareFlags::NEWNS, "a user and a mount namespace")?;
    let directory = tempfile::Builder::new()
        .prefix("atomos-full-places-")
        .tempdir()
        .map_err(failed("the mounts' directory"))?;
    let (told, asked) = mpsc::channel::<Vec<PathBuf>>();
    let keeper = std::thread::Builder::new()
        .name("full-places".to_owned())
        .spawn(move || {
            for mount in asked.recv().unwrap_or_default() {
                // A mount that cannot be taken away ends with the process.
                let _kept = atomos_syscall::mount::unmount(&mount, UnmountFlags::DETACH);
            }
        })
        .map_err(failed("the thread that takes the mounts away"))?;
    let mounts: Vec<PathBuf> = rows
        .iter()
        .map(|row| directory.path().join(row.name))
        .collect();
    let made = rows
        .iter()
        .zip(&mounts)
        .map(|(row, mount)| (row.name, made(row, mount)))
        .collect();
    let places = Places {
        made,
        mounts,
        directory: Some(directory),
        keeper: Some((told, keeper)),
    };
    capabilities_given_up()?;
    Ok(places)
}

/// `row`'s place made below `mount`: tmpfs mounted there with [`ROOM`],
/// what the row keeps laid in [`PLACE`] below it, the kit's [`CONTROL`]
/// page written beside it, and the file system filled ([`filled`]). The
/// place; its mount, whether the place could be made or not, is taken away
/// with the others' once the tests ran ([`Places`]).
///
/// # Errors
///
/// What failed: the mount, the laying -- a panic's words -- or the
/// filling.
fn made(row: &Row, mount: &Path) -> Made {
    std::fs::create_dir(mount).map_err(unmade("the mount's directory made"))?;
    atomos_syscall::mount::mount(SOURCE, mount, "tmpfs", MountFlags::empty(), ROOM)
        .map_err(unmade("tmpfs mounted"))?;
    laid(row, mount)
}

/// What `row` keeps laid in [`PLACE`] below `mount`, the kit's [`CONTROL`]
/// page written beside it, and the file system at `mount` filled. The
/// place.
///
/// # Errors
///
/// What failed: the place, the laying -- a panic's words -- the page, or
/// the filling.
fn laid(row: &Row, mount: &Path) -> Made {
    let place = mount.join(PLACE);
    // A program's own alone, as every place it keeps its state in is made
    // (the person's Secret Service refuses one that is not).
    std::fs::DirBuilder::new()
        .mode(0o700)
        .create(&place)
        .map_err(unmade("the place made"))?;
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| (row.laid)(&place)))
        .map_err(|panic| Unmade::Unlaid(words(&*panic)))?;
    std::fs::write(mount.join(CONTROL), [0_u8; PAGE]).map_err(unmade("the kit's page"))?;
    filled(mount).map_err(unmade("filled"))?;
    Ok(place)
}

/// What a panic said: its message where it is text.
fn words(panic: &(dyn std::any::Any + Send)) -> String {
    panic
        .downcast_ref::<String>()
        .cloned()
        .or_else(|| panic.downcast_ref::<&str>().map(|said| (*said).to_owned()))
        .unwrap_or_else(|| "a panic without words".to_owned())
}

/// The tmpfs at `mount` given as much room as it holds and as many names
/// as it has: no block and no name more.
///
/// # Errors
///
/// What the kernel answered asked its room, or mounting it anew.
fn filled(mount: &Path) -> Result<(), Errno> {
    let room = atomos_syscall::fs::statvfs(mount)?;
    let blocks = room.f_blocks.saturating_sub(room.f_bfree);
    let names = room.f_files.saturating_sub(room.f_ffree);
    atomos_syscall::mount::mount_remount(
        mount,
        format!(
            "size={},nr_inodes={names}",
            blocks.saturating_mul(room.f_frsize)
        )
        .as_str(),
    )
}

/// Whether the file system `place` is on is full: the kit's page beside
/// it refuses a byte more, and the directory a new name, each with
/// `ENOSPC`.
///
/// # Errors
///
/// What the file system took, or answered otherwise.
fn full(place: &Path) -> Result<(), Unmade> {
    let mount = place.parent().unwrap_or(place);
    let control = std::fs::OpenOptions::new()
        .write(true)
        .open(mount.join(CONTROL))
        .map_err(unmade("the kit's page opened"))?;
    let refused = |step: &'static str, answer: std::io::Result<()>| match answer {
        Err(why) if Errno::from_io_error(&why) == Some(Errno::NOSPC) => Ok(()),
        Err(why) => Err(Unmade::Otherwise {
            step,
            why: Arc::new(why),
        }),
        Ok(()) => Err(Unmade::Taken(step)),
    };
    refused(
        "a byte past the kit's page",
        control.write_all_at(b"x", u64::try_from(PAGE).unwrap_or(u64::MAX)),
    )?;
    refused(
        "a name beside the place",
        std::fs::File::create_new(mount.join(ANOTHER)).and_then(|mut file| file.write_all(b"x")),
    )
}

/// That the rows [`KEPT`] names for `program` are `rows`, each once: what
/// each program's own target asks, so that a row of the table its program
/// does not start, and a row it starts that the table does not name, are
/// found.
///
/// # Panics
///
/// Where they are not, naming the first row of either that is not the
/// other's.
pub fn held_by(program: &str, rows: &[Row]) {
    let named: Vec<&str> = KEPT
        .iter()
        .filter(|kept| kept.program == program)
        .filter_map(|kept| match kept.held {
            Held::Row(name) => Some(name),
            Held::Machine(_) | Held::OnActsAlone(_) => None,
        })
        .collect();
    let here: Vec<&str> = rows.iter().map(|row| row.name).collect();
    for name in &named {
        assert!(
            here.contains(name),
            "the table's row {name} is not {program}'s"
        );
    }
    for name in &here {
        assert!(
            named.contains(name),
            "{program}'s row {name} is not the table's"
        );
    }
    let mut once = here.clone();
    once.sort_unstable();
    once.dedup();
    assert_eq!(
        once.len(),
        here.len(),
        "{program} names a row twice: {here:?}"
    );
}

/// Where a row's client is sent, were it to ask: a port of the loopback
/// nothing listens on, so that a row gone wrong asks nobody outside.
pub const NOWHERE: &str = "https://127.0.0.1:1/";

/// Now, in seconds since 1970: the moment a row lays what its program
/// keeps at, and starts it at.
#[must_use]
pub fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::SystemTime::UNIX_EPOCH)
        .map_or(0, |since| since.as_secs())
}

/// That `journal` holds nothing said at the error level or above: a start
/// that went on after a write refused says it at the warning level.
///
/// # Errors
///
/// What was said at the error level, each entry's text.
pub fn nothing_erred(journal: &atomos_journal::Recording) -> Result<(), Vec<String>> {
    let erred: Vec<String> = journal
        .entries
        .iter()
        .filter(|entry| entry.priority <= atomos_journal::Priority::Error)
        .map(|entry| entry.text.clone())
        .collect();
    if erred.is_empty() { Ok(()) } else { Err(erred) }
}

/// Where a program keeps what outlives its start.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Place {
    /// A unit's state directory, its name below `/var/lib` as the state
    /// model names it (`atomos_config::state`): a `StateDirectory=`, or a
    /// path below it a unit reaches otherwise.
    State(&'static str),
    /// A unit's cache directory, its name below `/var/cache`
    /// (`CacheDirectory=`).
    Cache(&'static str),
    /// A place of the person's home, its path below the home
    /// (`.local/state/atomos-compositor`).
    Home(&'static str),
    /// A directory the program is told, not a unit's: its path.
    Told(&'static str),
    /// atomos's own directory on the ESP (`atomos_syscall_process::kept::ESP`).
    Esp,
    /// A pool: its datasets and their properties.
    Pool,
}

/// How what a program keeps at a place is held to a start on it with no
/// room left.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Held {
    /// By the row of this name, in the program's own target
    /// `full_place` ([`run`], [`held_by`]).
    Row(&'static str),
    /// By a test of a machine's, named by its path in `atomos-cli`'s
    /// target `qemu`: what only a machine gives -- the ESP PID 1 mounts,
    /// a pool the machine imports.
    Machine(&'static str),
    /// By none, for the reason given: the program writes there only by an
    /// act asked of it -- a unit's timer, a person's change, an
    /// administrator's push -- which stores and is refused on a full place
    /// as it should be, and nothing at its start.
    OnActsAlone(&'static str),
}

/// A program of atomos's that keeps what outlives its start at a place,
/// and how a start on that place with no room left is held.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Kept {
    /// The program, as atomos's table of programs names it
    /// (`atomos_programs::PROGRAMS`).
    pub program: &'static str,
    /// Where it keeps it.
    pub place: Place,
    /// How its start there with no room left is held.
    pub held: Held,
}

/// The test of a machine whose ESP and pool are full -- the pool's free
/// room taken, what its datasets' reservations hold aside theirs still, as
/// on any machine -- which it starts on again: `atomos-cli`'s, of its
/// target `qemu`.
pub const MACHINE: &str =
    "pools::a_move_onto_a_filled_place_is_refused_and_a_machine_starts_on_full_places";

/// Every place a service of atomos's keeps what outlives its start, and
/// how its start on it with no room left is held: each service of the
/// table of programs is here or in [`KEEPS_NOTHING`], and every kept place
/// the state model and the home's places name is here or another's
/// program's (the targets' tests hold both).
pub const KEPT: &[Kept] = &[
    Kept {
        program: "atomos-backup",
        place: Place::Pool,
        held: Held::OnActsAlone(
            "its directory in each dataset and its moment are written by the acts its units \
             ask -- mark, moment, check -- and by nothing at a start",
        ),
    },
    Kept {
        program: "atomos-exchange-rates",
        place: Place::Cache("atomos-exchange-rates"),
        held: Held::Row("atomos_exchange_rates_answers_from_a_full_cache"),
    },
    Kept {
        program: "atomos-feeds",
        place: Place::State("atomos-feeds"),
        held: Held::Row("atomos_feeds_keeps_its_fresh_feeds_on_a_full_place"),
    },
    Kept {
        program: "atomos-forecasts",
        place: Place::Cache("atomos-forecasts"),
        held: Held::Row("atomos_forecasts_starts_on_a_full_cache"),
    },
    Kept {
        program: "atomos-init",
        place: Place::Esp,
        held: Held::Machine(MACHINE),
    },
    Kept {
        program: "atomos-keyring",
        place: Place::State("atomos-keyring"),
        held: Held::Row("atomos_keyring_opens_its_device_vault_on_a_full_place"),
    },
    Kept {
        program: "atomos-location",
        place: Place::State("atomos-location"),
        held: Held::Row("atomos_location_keeps_its_offset_on_a_full_place"),
    },
    Kept {
        program: "atomos-login",
        place: Place::State("atomos-persons"),
        held: Held::Row("atomos_login_opens_a_person_s_record_on_a_full_place"),
    },
    Kept {
        program: "atomos-network-manager",
        place: Place::State("atomos-network-manager"),
        held: Held::Row("atomos_network_manager_lists_its_profiles_on_a_full_place"),
    },
    Kept {
        program: "atomos-node",
        place: Place::State("atomos-node"),
        held: Held::Row("atomos_node_ships_from_its_cursor_on_a_full_place"),
    },
    Kept {
        program: "atomos-node",
        place: Place::State("atomos-node-metrics"),
        held: Held::Row("atomos_node_opens_its_metrics_buffer_on_a_full_place"),
    },
    Kept {
        program: "atomos-node",
        place: Place::Told("/var/lib/rancher/k3s"),
        held: Held::Row("atomos_node_finds_the_cluster_s_authorities_on_a_full_place"),
    },
    Kept {
        program: "atomos-operations",
        place: Place::Home(".local/state/atomos/operations"),
        held: Held::Row("atomos_operations_recovers_its_journals_on_a_full_home"),
    },
    Kept {
        program: "atomos-pools",
        place: Place::Pool,
        held: Held::Machine(MACHINE),
    },
    Kept {
        program: "atomos-power",
        place: Place::State("atomos-power"),
        held: Held::Row("atomos_power_remembers_its_profile_on_a_full_place"),
    },
    Kept {
        program: "atomos-printd",
        place: Place::State("atomos-printd"),
        held: Held::Row("atomos_printd_starts_its_spool_on_a_full_place"),
    },
    Kept {
        program: "atomos-scand",
        place: Place::State("atomos-scand"),
        held: Held::Row("atomos_scand_knows_a_confirmed_scanner_on_a_full_place"),
    },
    Kept {
        program: "atomos-secret-service",
        place: Place::Home(".local/share/atomos-secret-service"),
        held: Held::Row("atomos_secret_service_serves_its_secrets_from_a_full_home"),
    },
    Kept {
        program: "atomos-secret-service",
        place: Place::Home(".local/share/atomos-secret-service"),
        held: Held::Row("atomos_secret_service_sweeps_a_stopped_start_s_copies_on_a_full_home"),
    },
    Kept {
        program: "atomos-setup",
        place: Place::Esp,
        held: Held::OnActsAlone(
            "the disks it installs are written once a person confirmed the installation, and \
             nothing at its start",
        ),
    },
    Kept {
        program: "atomos-test-setup",
        place: Place::Esp,
        held: Held::OnActsAlone(
            "a test machine's first start seals its places, and a breaker's act lowers or \
             restores its counter: only in test images, and nothing at a start after the first",
        ),
    },
    Kept {
        program: "atomos-time",
        place: Place::State("systemd/timesync"),
        held: Held::Row("atomos_time_reads_its_saved_clock_on_a_full_place"),
    },
    Kept {
        program: "atomos-update",
        place: Place::Esp,
        held: Held::OnActsAlone(
            "a version is written when an administrator pushes it and the brake's ledger by the \
             brake's timer; its starts write under /run alone",
        ),
    },
    Kept {
        program: "atomos-clocks-alarms",
        place: Place::Home(".local/state/atomos-clocks"),
        held: Held::Row("atomos_clocks_alarms_rings_its_kept_alarms_on_a_full_home"),
    },
    Kept {
        program: "atomos-compositor",
        place: Place::Home(".local/state/atomos-compositor"),
        held: Held::Row("atomos_compositor_places_its_kept_windows_on_a_full_home"),
    },
    Kept {
        program: "atomos-notifications",
        place: Place::Home(".local/state/atomos/notifications"),
        held: Held::Row("atomos_notifications_keeps_its_record_on_a_full_home"),
    },
    Kept {
        program: "atomos-search",
        place: Place::Home(".cache/atomos/search"),
        held: Held::Row("atomos_search_finds_by_its_kept_names_on_a_full_home"),
    },
];

/// Every service of atomos's that keeps nothing that outlives its start,
/// and why: what it holds is in memory or under `/run`, or it only reads
/// what others keep.
pub const KEEPS_NOTHING: &[(&str, &str)] = &[
    (
        "atomos-bus-launch",
        "it starts the broker on the socket it is handed and writes no file",
    ),
    (
        "atomos-clipboard-history",
        "what was copied stays in its memory alone",
    ),
    (
        "atomos-connection-table",
        "it writes its settings under /run alone, read from /etc",
    ),
    ("atomos-console-host", "it writes no file"),
    (
        "atomos-device-signer",
        "its keys are its caller's; it asks the TPM alone",
    ),
    (
        "atomos-document-store",
        "its documents and their grants are in its memory",
    ),
    (
        "atomos-dyndns",
        "the address it last told is in its memory alone",
    ),
    ("atomos-greeter", "it writes no file"),
    ("atomos-hotplug", "what it refused is under /run alone"),
    (
        "atomos-ingress",
        "its programs' statements are under /run alone",
    ),
    ("atomos-instance-listener", "it writes no file"),
    (
        "atomos-lease-names",
        "the names it told the resolver are rebuilt at every start (REBUILT)",
    ),
    (
        "atomos-node-health",
        "its last reading is in its runtime directory, under /run",
    ),
    ("atomos-polkit-agent", "it writes no file"),
    (
        "atomos-portal",
        "it writes to the person's trash only as a caller asks, and keeps nothing",
    ),
    ("atomos-realtime", "it sets scheduling alone"),
    ("atomos-reflect", "it reads its table alone"),
    (
        "atomos-search-feed",
        "it passes the file system's events on and writes nothing",
    ),
    (
        "atomos-session-manager",
        "its inhibitions are in its memory",
    ),
    (
        "atomos-settingsd",
        "its sockets are in the runtime directory alone",
    ),
    (
        "atomos-shell",
        "it reads the person's settings and writes nothing",
    ),
    (
        "atomos-testd",
        "a test image's daemon: its record of a start is under /run",
    ),
    (
        "atomos-trial-generator",
        "a generator's drop-ins, under /run",
    ),
    (
        "atomos-unbound-reload",
        "it asks Unbound to reload and writes nothing",
    ),
    ("atomos-wake", "its timers are in its memory"),
];

#[cfg(test)]
mod tests {
    use std::path::Path;

    use atomos_journal::{Priority, Recorded, Recording};

    use super::{
        ANOTHER, CONTROL, PAGE, PLACE, Places, Row, Unmade, full, held_by, laid, nothing_erred,
        places_of, served_on, words,
    };
    use crate::namespaces::Failure;

    /// A row whose program must not start: its place is not one to start
    /// on.
    fn never_served(_place: &Path) {
        panic!("a program was started on a place that was not made full");
    }

    /// A row whose laying panics with words of its own.
    const UNLAID: Row = Row {
        name: "a_row_whose_laying_panics",
        laid: |_place| panic!("the laying's own words"),
        served: never_served,
    };

    /// A directory standing for a row's mount, its place made below it.
    fn mount() -> tempfile::TempDir {
        let mount = tempfile::tempdir().expect("a directory of the test's own");
        std::fs::create_dir(mount.path().join(PLACE)).expect("the place made");
        mount
    }

    /// The kit's page beside `mount`'s place standing for one no byte more
    /// fits in: the kernel's device that refuses every write for want of
    /// room (`full(4)`).
    fn refusing_page(mount: &Path) {
        std::os::unix::fs::symlink("/dev/full", mount.join(CONTROL)).expect("the page linked");
    }

    #[test]
    fn rows_whose_namespaces_were_not_entered_each_hold_why() {
        let failure = Failure {
            step: "a user and a mount namespace".to_owned(),
            why: "Operation not permitted".to_owned(),
        };
        let made = places_of(&Err(failure), &[&UNLAID]);
        assert!(
            matches!(made.as_slice(), [(name, Err(Unmade::Unentered { step, why }))]
                if *name == UNLAID.name
                    && step == "a user and a mount namespace"
                    && why == "Operation not permitted"),
            "{made:?}"
        );
        let none = places_of(&Ok(Places::none()), &[&UNLAID]);
        assert!(matches!(none.as_slice(), []), "{none:?}");
    }

    #[test]
    fn a_row_whose_place_was_not_made_fails_with_why_and_starts_nothing() {
        let unmade = served_on(None, never_served)
            .err()
            .map(|failed| failed.message().to_owned());
        assert_eq!(unmade.as_deref(), Some("its place was not made"));
        let unlaid = served_on(
            Some(Err(Unmade::Unlaid("its words".to_owned()))),
            never_served,
        )
        .err()
        .map(|failed| failed.message().to_owned());
        assert_eq!(
            unlaid.as_deref(),
            Some("what the row keeps was not laid: its words")
        );
    }

    #[test]
    fn a_row_whose_place_is_not_full_fails_and_starts_nothing() {
        let mount = mount();
        std::fs::write(mount.path().join(CONTROL), [0_u8; PAGE]).expect("the page written");
        let place = mount.path().join(PLACE);
        let taken = served_on(Some(Ok(place)), never_served)
            .err()
            .map(|failed| failed.message().to_owned());
        assert_eq!(
            taken.as_deref(),
            Some("a byte past the kit's page was taken: the place is not full")
        );
    }

    #[test]
    fn a_place_without_the_kit_s_page_is_not_proven_full() {
        let mount = mount();
        let unproven = full(&mount.path().join(PLACE));
        assert!(
            matches!(
                unproven,
                Err(Unmade::Step {
                    step: "the kit's page opened",
                    ..
                })
            ),
            "{unproven:?}"
        );
    }

    #[test]
    fn a_place_that_takes_a_new_name_is_not_full() {
        let mount = mount();
        refusing_page(mount.path());
        let taken = full(&mount.path().join(PLACE));
        assert!(
            matches!(taken, Err(Unmade::Taken("a name beside the place"))),
            "{taken:?}"
        );
    }

    #[test]
    fn a_new_name_refused_but_not_for_want_of_room_is_no_proof() {
        let mount = mount();
        refusing_page(mount.path());
        std::fs::create_dir(mount.path().join(ANOTHER)).expect("the name taken already");
        let refused = full(&mount.path().join(PLACE));
        assert!(
            matches!(
                refused,
                Err(Unmade::Otherwise {
                    step: "a name beside the place",
                    ..
                })
            ),
            "{refused:?}"
        );
    }

    #[test]
    fn a_laying_that_panics_is_said_with_its_words_and_nothing_is_filled() {
        let mount = tempfile::tempdir().expect("a directory of the test's own");
        let unlaid = laid(&UNLAID, mount.path());
        assert!(
            matches!(&unlaid, Err(Unmade::Unlaid(words)) if words == "the laying's own words"),
            "{unlaid:?}"
        );
        assert!(!mount.path().join(CONTROL).exists());
    }

    #[test]
    fn a_panic_s_words_are_its_text_or_said_to_be_none() {
        let formatted: Box<dyn std::any::Any + Send> = Box::new(String::from("formatted"));
        let literal: Box<dyn std::any::Any + Send> = Box::new("literal");
        let other: Box<dyn std::any::Any + Send> = Box::new(7_u8);
        assert_eq!(words(&*formatted), "formatted");
        assert_eq!(words(&*literal), "literal");
        assert_eq!(words(&*other), "a panic without words");
    }

    #[test]
    fn a_program_the_table_holds_by_its_machine_alone_has_no_row() {
        held_by("atomos-init", &[]);
    }

    #[test]
    fn what_was_said_at_the_error_level_is_named_and_a_warning_is_not() {
        let said = |priority, text: &str| Recorded {
            priority,
            message: None,
            text: text.to_owned(),
            fields: Vec::new(),
            personal: Vec::new(),
            line: None,
            audit: false,
        };
        let journal = Recording {
            entries: vec![
                said(Priority::Warning, "a write refused, the start gone on"),
                said(Priority::Error, "the start ended"),
            ],
        };
        assert_eq!(
            nothing_erred(&journal),
            Err(vec!["the start ended".to_owned()])
        );
        let warned = Recording {
            entries: vec![said(
                Priority::Warning,
                "a write refused, the start gone on",
            )],
        };
        assert_eq!(nothing_erred(&warned), Ok(()));
    }
}
