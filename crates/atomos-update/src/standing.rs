// SPDX-License-Identifier: Apache-2.0

//! The machine's table of standing, as the updater installs it and reads it
//! (decisions 0379 items 9 and 15 and 0415 item 6, as amended on
//! 2026-12-31).
//!
//! **Installed at every start** (`atomos-update standing`): a project
//! without a plane keeps its admission register in its store, and its
//! command line compiles the register's logged entries into the one table
//! of standing as it builds each image, which the image carries at
//! [`CARRIED`] -- the table, never the register's log, whose grants name the
//! administrators' keys (D-20261230-0023). The machine installs it at
//! [`PATH`], where every reader of standing on the machine reads it,
//! through the register's one install
//! ([`atomos_register::answer::answered`]): written whole, and never over a
//! table of a later moment -- an image fallen back to carries the table it
//! was built with, which would lift what the later one withdrew. A table
//! that is not installed leaves the last good one, and is said with its age
//! and its reason, never enforced (0379 item 8).
//!
//! **Kept across starts** ([`Keeping`]; the coordinator's ruling 1 (a) on
//! the block's review, 2026-12-31): the table lies in a kept place, so that
//! a fallback to an older version keeps the later table and the last good
//! one outlives a restart -- [`atomos_revocation::standing::DIRECTORY`] a
//! dataset of the state model on a machine with a pool
//! (`atomos_config::state::STANDING`), and on one without, a copy on the ESP
//! ([`crate::esp::STANDING`]). The ESP is a FAT partition nothing signs, so
//! its copy is never laid back as it is: where it is of a later moment
//! than the image's table, it only takes away from that table -- the rows
//! both hold, as the image's table holds them, and the keys either locks,
//! at the image's moment ([`restricted`]), the image's own locks held
//! before any of the ESP's where the two together lock more keys than a
//! table holds. A copy planted there can lock more and lift nothing the
//! signed image's table locks; but one of a far later moment withholds
//! rows from every later image's table -- and is never replaced by one --
//! until it is taken away by hand, so each start it restricts says so, with
//! its moment (`standing-restricted`; 0379 item 8: said, not hidden).
//!
//! **Read by the brake before a version is judged** ([`locked`]): no act
//! signed by a key the register holds suspended, removed or locked counts
//! (0379 items 3 and 9; brakeadmins' rule 4, a suspended key signs nothing),
//! so the brake's executor ([`crate::braked`]) refuses a version such a key
//! signed before a byte of it is written. The signer's own key alone is
//! asked of the table: no act of atomos needs a second administrator's
//! approval (D-20261227-1912; the brake's consent goes with
//! 01-onepermbrake3). The key is found in the table's one list of locked
//! keys by the SHA-256 of its SSH wire encoding -- its fingerprint's digest
//! -- as the register's answers write it. A machine with no table -- a
//! project that keeps no register, or a machine before its first install --
//! has nothing locked to refuse by; a table that does not read refuses every
//! version until a start installs one again.

use atomos_cryptography::digest::{Standard, standard};
use atomos_cryptography::tls::revocation::Moment;
use atomos_register::answer::{self, Answered, Unheld};
use atomos_revocation::standing::{Locked, MOST, PATH, Table};
use atomos_vault::administrator::PublicKey;

use crate::esp::Esp;
use crate::machine::{self, Machine};

/// Where the image of a project without a plane carries the table of
/// standing its command line compiled as it built the image.
pub const CARRIED: &str = "/usr/share/atomos/revocation/project";

/// Where a machine's table of standing outlives a start.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Keeping {
    /// In its own place, [`atomos_revocation::standing::DIRECTORY`]: the state model's dataset on the
    /// machine's pool.
    Place,
    /// On the ESP, as a machine without a pool keeps it
    /// ([`crate::esp::STANDING`]): its locks held over the image's table at
    /// every start where it is of a later moment ([`restricted`]), and the
    /// image's table kept there once it is the later.
    Esp,
}

/// What a start made of the machine's table of standing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Started {
    /// The table the image carries installed, or why not; none where the
    /// image carries none.
    pub answered: Option<Answered>,
    /// Why the table that answers could not be kept on the ESP, where it is
    /// kept there: a later start answers with the one the ESP still holds.
    pub unkept: Option<String>,
    /// How the later table the ESP keeps restricted the image's, where it
    /// did: what the start says.
    pub restricted: Option<Restriction>,
}

/// How a later table the ESP keeps restricted the image's ([`restricted`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Restriction {
    /// The ESP's table's moment.
    pub kept: Moment,
    /// The image's table's moment, which the table installed keeps.
    pub image: Moment,
    /// How many of the image's rows it withheld: those the ESP's table does
    /// not hold.
    pub withheld: usize,
    /// How many of the ESP's locks were left out, as the two together lock
    /// more keys than a table holds: the image's own are held first.
    pub unheld: usize,
}

/// The table the image carries installed on `machine`, kept as `keeping`
/// says, as of `now` in milliseconds since the epoch where a clock reads:
/// the image's table, restricted by the one the ESP keeps where that is of
/// a later moment ([`restricted`]), installed where it is of no earlier
/// moment than the one at [`PATH`]; then, on the ESP, the image's table kept
/// there where it was installed and the ESP holds an earlier one or none.
#[must_use]
pub fn carried(machine: &Machine, keeping: Keeping, now: Option<u64>) -> Started {
    let table = machine.path(PATH.trim_start_matches('/'));
    let esp = Esp::at(&machine.path(machine::ESP));
    let on_the_esp = (keeping == Keeping::Esp)
        .then(|| answer::held(&esp.standing()).ok().flatten())
        .flatten();
    let path = machine.path(CARRIED.trim_start_matches('/'));
    let mut restriction = None;
    let (answered, keep) = match answer::held(&path) {
        Ok(None) => (None, None),
        Ok(Some(image)) => {
            let answering = match &on_the_esp {
                Some(kept) if kept.moment() > image.moment() => {
                    let (table, how) = restricted(&image, kept);
                    restriction = how;
                    table
                }
                _ => image.clone(),
            };
            let answered = answer::answered(Ok(answering), &table, now);
            let later = on_the_esp
                .as_ref()
                .is_none_or(|kept| kept.moment() < image.moment());
            let installed = matches!(answered, Answered::Installed(_));
            (Some(answered), (installed && later).then_some(image))
        }
        Err(error) => (
            Some(answer::answered(
                Err(format!(
                    "the image's table does not read: {}",
                    atomos_error::said(&error)
                )),
                &table,
                now,
            )),
            None,
        ),
    };
    let unkept = match (keeping, keep) {
        (Keeping::Esp, Some(image)) => esp
            .keep_standing(&image.write())
            .err()
            .map(|error| atomos_error::said(&error)),
        _ => None,
    };
    Started {
        answered,
        unkept,
        restricted: restriction,
    }
}

/// The image's table `image`, signed with the image, restricted by `kept`,
/// a later one the ESP keeps, which nothing signs: the rows both hold, as
/// `image` holds them, and the keys either locks, at `image`'s moment -- so
/// that a fallback keeps what a later version locked, and a table planted
/// on the ESP lifts nothing `image` locks and adds no row. Where the two
/// together lock more keys than a table holds, every key `image` locks is
/// held and as many of `kept`'s as there is room for; `image` itself where
/// the two hold nothing together. With how it restricted `image`, or none
/// where `image` itself is what answers.
#[must_use]
pub fn restricted(image: &Table, kept: &Table) -> (Table, Option<Restriction>) {
    restricted_within(image, kept, MOST)
}

/// As [`restricted`], the locked keys held to `most`.
fn restricted_within(image: &Table, kept: &Table, most: usize) -> (Table, Option<Restriction>) {
    // Both tables' rows and locked keys are sorted by their digests.
    let rows: Vec<_> = image
        .rows()
        .iter()
        .filter(|row| {
            kept.rows()
                .binary_search_by(|held| held.subject.cmp(&row.subject))
                .is_ok()
        })
        .copied()
        .collect();
    let mut beside: Vec<Locked> = kept
        .locked()
        .iter()
        .filter(|locked| {
            image
                .locked()
                .binary_search_by(|held| held.digest.cmp(&locked.digest))
                .is_err()
        })
        .copied()
        .collect();
    let room = most.saturating_sub(image.locked().len());
    let unheld = beside.len().saturating_sub(room);
    beside.truncate(room);
    let locked: Vec<Locked> = image.locked().iter().copied().chain(beside).collect();
    let how = Restriction {
        kept: kept.moment(),
        image: image.moment(),
        withheld: image.rows().len() - rows.len(),
        unheld,
    };
    // Held within the bound above, a table fails only where it would hold
    // nothing -- no row both hold and no key either locks: then `image`,
    // which holds nothing either but its rows, is what answers, restricted
    // by nothing.
    match Table::new(image.moment(), &rows, &locked) {
        Ok(table) => (table, Some(how)),
        Err(_) => (image.clone(), None),
    }
}

/// The machine's table of standing, where it holds one.
///
/// # Errors
///
/// [`Unheld`]: a table that cannot be read, or is no table.
pub fn held(machine: &Machine) -> Result<Option<Table>, Unheld> {
    answer::held(&machine.path(PATH.trim_start_matches('/')))
}

/// The lock `table` holds on `key`, where it holds one.
#[must_use]
pub fn locked(table: &Table, key: &PublicKey) -> Option<Locked> {
    let digest = standard(Standard::OpenSshFingerprint, &key.blob());
    table
        .locked()
        .iter()
        .find(|locked| locked.digest == digest)
        .copied()
}

#[cfg(test)]
mod tests {
    use atomos_cryptography::tls::revocation::Moment;
    use atomos_revocation::standing::{Kind, Locked, PATH, Public, Role, Row, Table};

    use super::{CARRIED, Keeping, Restriction, carried, restricted, restricted_within};
    use crate::esp::STANDING;
    use crate::machine::{ESP, Machine};

    /// A table of `moment` standing the keys `[byte; 32]` of `rows` and
    /// locking those of `locked`.
    fn table(moment: u64, rows: &[u8], locked: &[u8]) -> Table {
        let rows: Vec<Row> = rows
            .iter()
            .map(|byte| Row {
                subject: [*byte; 32],
                kind: Kind::Device,
                role: Role::Endpoint,
                public: Public::Unnamed,
            })
            .collect();
        let locked: Vec<Locked> = locked
            .iter()
            .map(|byte| Locked {
                digest: [*byte; 32],
                act: [*byte; 32],
            })
            .collect();
        Table::new(Moment(moment), &rows, &locked).expect("a table")
    }

    /// The first bytes of `table`'s locked keys.
    fn locks(table: &Table) -> Vec<u8> {
        table
            .locked()
            .iter()
            .map(|locked| locked.digest[0])
            .collect()
    }

    /// Verifies: REQ-REVOCATION-35. Technique: boundary. Oracle:
    /// specification (the review of fix round 1, finding 2: where the
    /// image's locks and the ESP's later ones together pass the bound, no
    /// lock the signed image's table holds is lifted).
    ///
    /// At the bound, every key the image's table locks is held and as many
    /// of the ESP's as there is room for, the rest counted; under it, all of
    /// both. A restriction that fell back to the image's table at the bound
    /// would drop every lock of the ESP's; one that held the ESP's first
    /// would let a planted table push the image's own locks out.
    #[test]
    fn at_the_bound_every_lock_of_the_image_s_table_is_held_first() {
        let image = table(10, &[1, 2], &[5, 6]);
        let kept = table(20, &[1], &[7, 8, 9]);
        let (within, how) = restricted_within(&image, &kept, 5);
        assert_eq!(locks(&within), [5, 6, 7, 8, 9]);
        assert_eq!(
            how,
            Some(Restriction {
                kept: Moment(20),
                image: Moment(10),
                withheld: 1,
                unheld: 0,
            })
        );
        let (bounded, how) = restricted_within(&image, &kept, 3);
        assert_eq!(locks(&bounded), [5, 6, 7]);
        assert_eq!(bounded.moment(), Moment(10));
        assert_eq!(how.map(|how| how.unheld), Some(2));
        let (full, how) = restricted_within(&image, &kept, 2);
        assert_eq!(locks(&full), [5, 6]);
        assert_eq!(how.map(|how| how.unheld), Some(3));
    }

    /// Verifies: REQ-REVOCATION-35. Technique: boundary. Oracle:
    /// specification (the review of fix round 3, finding 3: what the start
    /// says is what was installed).
    ///
    /// Where the image's table and a later one the ESP keeps hold no row
    /// together and lock nothing, the image's table answers whole, and no
    /// restriction is returned to be said. A restriction counted before
    /// that fallback would say the image's two rows withheld while both
    /// stand.
    #[test]
    fn a_later_table_that_leaves_nothing_restricts_nothing() {
        let image = table(10, &[1, 2], &[]);
        let planted = table(u64::MAX, &[9], &[]);
        let (answers, how) = restricted(&image, &planted);
        assert_eq!(answers, image);
        assert_eq!(how, None);
    }

    /// Verifies: REQ-REVOCATION-35. Technique: fault-injection. Oracle:
    /// specification (0379 item 8, said, not hidden; the review of fix
    /// round 1, finding 1).
    ///
    /// A table planted on the ESP of a far later moment withholds the
    /// image's rows, and the start returns how, with its moment, for the
    /// program to say; one of an earlier moment restricts nothing and is
    /// replaced by the image's. A start that said nothing would leave the
    /// machine answering from a table cut down without anybody told.
    #[test]
    fn a_later_table_on_the_esp_that_restricts_the_image_s_is_said() {
        let root = tempfile::tempdir().expect("a directory");
        let machine = Machine::under(root.path());
        let write = |path: &std::path::Path, bytes: &[u8]| {
            std::fs::create_dir_all(path.parent().expect("a directory")).expect("made");
            std::fs::write(path, bytes).expect("written");
        };
        let image = table(10, &[1, 2], &[5]);
        write(
            &machine.path(CARRIED.trim_start_matches('/')),
            &image.write(),
        );
        std::fs::create_dir_all(
            machine
                .path(PATH.trim_start_matches('/'))
                .parent()
                .expect("a directory"),
        )
        .expect("made");
        let esp = machine.path(ESP).join(STANDING);
        write(&esp, &table(u64::MAX, &[9], &[]).write());
        let started = carried(&machine, Keeping::Esp, Some(11));
        assert_eq!(
            started.restricted,
            Some(Restriction {
                kept: Moment(u64::MAX),
                image: Moment(10),
                withheld: 2,
                unheld: 0,
            })
        );
        write(&esp, &table(1, &[], &[6]).write());
        let started = carried(&machine, Keeping::Esp, Some(11));
        assert_eq!(started.restricted, None);
        assert_eq!(std::fs::read(&esp).expect("kept"), image.write());
    }
}
