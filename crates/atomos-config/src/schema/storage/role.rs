// SPDX-License-Identifier: Apache-2.0

//! What a pool is to its machine ([`Role`]) and what becomes of it in each
//! state it may be in ([`State`]): one table, [`POLICIES`], which the
//! pool's creation reads its `failmode` from ([`Role::failmode`]) and the
//! storage module's page shows as it is ([`rendered`]) -- each cell with
//! the record that decides it.

/// What a pool is to its machine, by what the configuration says of it:
/// the one list each state a pool may be in is answered for
/// ([`POLICIES`]), and the pool's `failmode` with it. A pool's role is the
/// first of these that holds of it ([`crate::schema::Config::role`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Role {
    /// On disks anybody can take out (`external`, Q-370), whatever it
    /// holds: what is taken out is gone at once, and comes back, if it
    /// does, as a person puts it in.
    External,
    /// The machine's own state (decision 0100: its one pool, or the one
    /// that says `holds: [state]`): its journal, its device vault, what its
    /// services keep.
    State,
    /// Its site's backups (`holds: [backups]`, Q-454): the machine is the
    /// site's hub.
    Backups,
    /// Any other: datasets a configuration declares.
    Data,
}

impl Role {
    /// Every role, in the order a pool takes the first that holds.
    pub const ALL: [Self; 4] = [Self::External, Self::State, Self::Backups, Self::Data];

    /// The first role that holds of a pool: on disks anybody can take out
    /// where it is `external`, else the machine's state where it keeps it
    /// (`state`), else its site's backups where it holds them (`backups`),
    /// else a pool of data.
    #[must_use]
    pub fn of(external: bool, state: bool, backups: bool) -> Self {
        if external {
            Self::External
        } else if state {
            Self::State
        } else if backups {
            Self::Backups
        } else {
            Self::Data
        }
    }

    /// The word the table says it by.
    #[must_use]
    pub fn word(self) -> &'static str {
        match self {
            Self::External => "external",
            Self::State => "state",
            Self::Backups => "backups",
            Self::Data => "data",
        }
    }

    /// What the pool does where every copy of a block it is to write is
    /// gone, a whole top-level device lost (`failmode`, zpoolprops(7)):
    /// set once, where the pool is created, beside every pool's
    /// [`super::POOL_PROPERTIES`]. A pool on disks anybody can take out
    /// answers the writes asked after with an error (`continue`), so that a
    /// disk taken out under a write leaves every program that touches the
    /// pool an error to answer, and the machine its shutdown, rather than
    /// all of them waiting for a disk that may never come back (Q-370);
    /// every other waits (`wait`, OpenZFS's default), so that a device that
    /// comes back -- a cable, a controller reset -- loses no write a
    /// program was told was done, and the operator resumes the pool (`zpool
    /// clear`; decision 0054: atomos clears nothing by itself). Never
    /// `panic`: no pool's failure takes the machine with it (Q-499,
    /// "failure is local"); a cluster's node that another replaces is
    /// roadmap M23's to define. Measured (measurement 0529): both suspend
    /// the pool; `wait` holds its writers until it is cleared, `continue`
    /// tells them at once.
    #[must_use]
    pub fn failmode(self) -> &'static str {
        match self {
            Self::External => "continue",
            Self::State | Self::Backups | Self::Data => "wait",
        }
    }
}

/// A state a pool may be in, beside being well.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum State {
    /// A member is not there as the machine starts.
    MemberAbsent,
    /// A member is there and answers each write with an error (archreview
    /// r14's device failing).
    MemberFailing,
    /// Every copy of a block it is to write is gone: a whole top-level
    /// device taken out while it runs.
    WritesLost,
    /// Its datasets have filled the room its headroom leaves them.
    Full,
    /// The key of an encrypted pool does not load.
    KeyNotLoaded,
    /// The vault, which derives every key but the early one, is not open.
    VaultShut,
}

impl State {
    /// Every state, in the table's order.
    pub const ALL: [Self; 6] = [
        Self::MemberAbsent,
        Self::MemberFailing,
        Self::WritesLost,
        Self::Full,
        Self::KeyNotLoaded,
        Self::VaultShut,
    ];

    /// How the table heads it.
    #[must_use]
    pub fn heading(self) -> &'static str {
        match self {
            Self::MemberAbsent => "A member absent at the start",
            Self::MemberFailing => "A member's writes failing",
            Self::WritesLost => "A member taken out under a writer",
            Self::Full => "Full",
            Self::KeyNotLoaded => "Its key not loaded",
            Self::VaultShut => "The vault not open",
        }
    }
}

/// What becomes of a pool of each role in each state, a row each in
/// [`Role::ALL`]'s order, a cell each in [`State::ALL`]'s, each naming the
/// record that decides it.
pub const POLICIES: [(Role, [&str; 6]); 4] = [
    (
        Role::External,
        [
            MEMBER_ABSENT,
            NOT_MEASURED_FAILING,
            "`continue`: the pool suspended, each write after it answered with an error at \
             once and what the cache holds still read, so that no program hangs on the disk \
             and the machine can still shut down (Q-370, measurement 0529)",
            FULL,
            KEY_NOT_LOADED,
            VAULT_SHUT,
        ],
    ),
    (
        Role::State,
        [
            MEMBER_ABSENT,
            "as on `data` by OpenZFS's own rule, not measured on this role from outside: a disk \
             that fails every write fails the probe after it too, and the pool is suspended, \
             `wait` holding its writers; one whose bad sectors are not its labels' answers the \
             probe, the pool stays online and is never suspended, and its writers are held \
             (roadmap M19.81); with OpenZFS's own injector, which spares the probe, it was \
             degraded, not suspended, and the machine ran out of memory (measurement 0529, \
             roadmap M19.71)",
            WAITS,
            "as for `data`; the journal's, the device vault's and each place's reservation \
             keep writing (Q-287, decision 0094)",
            "as for `data`; the journal's and the device vault's datasets open by the early \
             key, which the vault does not derive (Q-399)",
            "the journal's and the device vault's datasets open by the early key; every other \
             stays shut (Q-399, Q-369)",
        ],
    ),
    (
        Role::Backups,
        [
            MEMBER_ABSENT,
            NOT_MEASURED_FAILING,
            WAITS,
            "as for `data`; each machine it pulls fills its share of nine tenths of the room \
             the headroom leaves, and nobody else's (Q-454, roadmap M10.24, Q-509)",
            KEY_NOT_LOADED,
            VAULT_SHUT,
        ],
    ),
    (
        Role::Data,
        [
            MEMBER_ABSENT,
            "every write failing from outside, as a disk fails: OpenZFS's probe of the disk \
             after a failed write fails too, so the pool is suspended at once and `wait` holds \
             its writers; the kernel's memory stays where it was; once the disk is whole, `zpool \
             clear` and the writers go on. About one write in three failing likewise, within two \
             seconds. Bad sectors failing, not the labels': the probe passes, the pool stays \
             online and is never suspended, so `failmode` is never asked, and a block laid on a \
             bad sector is written there again without end while its writers wait (roadmap \
             M19.81); the kernel's memory stayed where it was, at the emulated disk's pace, \
             under `wait`, for four minutes. Under OpenZFS's own injector, which spares the \
             probe, the same writing again filled the memory; what it keeps there is not pinned, \
             and a disk failing faster than the emulated one is not measured (measurement 0529, \
             roadmap M19.71)",
            WAITS,
            FULL,
            KEY_NOT_LOADED,
            VAULT_SHUT,
        ],
    ),
];

/// A member absent, for every role.
const MEMBER_ABSENT: &str = "imported without it once it has been missing for ten seconds, never \
                             forced, said at the error level; its health check fails until it is \
                             back and resilvered (decision 0054, roadmap M19.46)";

/// A member's writes failing, on a pool where it is not measured.
const NOT_MEASURED_FAILING: &str = "as on `data` by OpenZFS's own rule, not measured on this role: \
                                    a disk that fails every write fails the probe after it too, \
                                    the pool is suspended and its `failmode` decides; one whose \
                                    bad sectors are not its labels' answers the probe, the pool \
                                    stays online and is never suspended, so `failmode` is never \
                                    asked and its writers are held, under `continue` too \
                                    (measurement 0529, roadmap M19.71, M19.81)";

/// A member taken out under a writer, for a pool that waits.
const WAITS: &str = "`wait`: the pool suspended, each write and each read it cannot answer waits \
                     until the device is back and the operator resumes the pool, `zpool clear`, \
                     and goes on; atomos clears nothing (decision 0054, measurement 0529)";

/// Full, for every pool.
const FULL: &str = "the room watch warns from nine tenths held of what its datasets hold and \
                    may still write beside the headroom, the part of each reservation its \
                    dataset has not written counted in neither: where snapshots keep some of it, \
                    which deleting does not free, naming first the oldest its backup sent, to \
                    destroy, otherwise what is no longer needed, to delete, and more disks; \
                    last, as a weakening a person takes on, `zfs set refreservation=none \
                    <pool>/atomos-headroom` and the bytes it gives, with the command that gives \
                    them back (Q-296, Q-509, archreview R28-9); where its reservations keep nine \
                    tenths of its room unwritten, it says what they keep and what is left, and \
                    more disk (M19.83)";

/// Its key not loaded, for every encrypted pool.
const KEY_NOT_LOADED: &str = "its datasets stay shut and what keeps its state there does not \
                              start; nothing else stops (Q-499, roadmap M7.34)";

/// The vault not open, for every encrypted pool but the state pool.
const VAULT_SHUT: &str = "its key, which the vault derives, is not given: its datasets stay shut \
                          (Q-369)";

/// The table as the storage module's page shows it: a row each of
/// [`POLICIES`], a column each of [`State::ALL`] after the role.
#[must_use]
pub fn rendered() -> String {
    let mut table = String::from("| Role |");
    for state in State::ALL {
        table.push(' ');
        table.push_str(state.heading());
        table.push_str(" |");
    }
    table.push_str("\n| --- |");
    table.push_str(&" --- |".repeat(State::ALL.len()));
    for (role, cells) in POLICIES {
        table.push_str("\n| `");
        table.push_str(role.word());
        table.push_str("`, `failmode=");
        table.push_str(role.failmode());
        table.push_str("` |");
        for cell in cells {
            table.push(' ');
            table.push_str(cell);
            table.push_str(" |");
        }
    }
    table.push('\n');
    table
}

#[cfg(test)]
mod tests {
    use super::{POLICIES, Role, State, rendered};

    /// Verifies: archreview-r14 item 2 (each pool's role, the first that
    /// holds of it). Technique: decision table over `external`, the state
    /// and the backups, every combination. Oracle: specification (a disk
    /// taken out decides how a pool fails, whatever it holds; the state
    /// before the backups).
    #[test]
    fn a_pool_takes_the_first_role_that_holds_of_it() {
        // (external, state, backups) and the role.
        for (says, role) in [
            ((false, false, false), Role::Data),
            ((false, false, true), Role::Backups),
            ((false, true, false), Role::State),
            ((false, true, true), Role::State),
            ((true, false, false), Role::External),
            ((true, false, true), Role::External),
            ((true, true, false), Role::External),
            ((true, true, true), Role::External),
        ] {
            assert_eq!(Role::of(says.0, says.1, says.2), role, "{says:?}");
        }
        assert_eq!(Role::of(false, false, true).word(), "backups");
    }

    /// Verifies: Q-370, Q-499 and decision 0054 (each pool's `failmode`
    /// by its role). Technique: equivalence partitioning over every role.
    /// Oracle: specification (`continue` where a disk anybody can take out
    /// is taken, `wait` elsewhere, `panic` nowhere).
    #[test]
    fn a_pool_on_disks_anybody_can_take_out_answers_errors_and_every_other_waits() {
        let modes = Role::ALL.map(|role| (role.word(), role.failmode()));
        assert_eq!(
            modes,
            [
                ("external", "continue"),
                ("state", "wait"),
                ("backups", "wait"),
                ("data", "wait"),
            ]
        );
    }

    /// Verifies: the role and state table (archreview-r14 item 2): every
    /// role answered in every state, each cell naming its record, and the
    /// storage module's page showing the table as it is. Technique:
    /// combinatorial (every role by every state). Oracle: specification
    /// (each cell cites a decision, a question or a roadmap row) and the
    /// page itself.
    #[test]
    fn every_role_is_answered_in_every_state_by_its_record_and_the_page_shows_it() {
        assert_eq!(POLICIES.map(|(role, _)| role), Role::ALL);
        for (role, cells) in POLICIES {
            for (state, cell) in State::ALL.iter().zip(cells) {
                assert!(
                    ["Q-", "decision ", "roadmap M"]
                        .iter()
                        .any(|record| cell.contains(record)),
                    "{} in {:?} names no record: {cell}",
                    role.word(),
                    state
                );
            }
        }
        let page = include_str!("../../../../../docs/modules/storage.md");
        assert!(
            page.contains(&rendered()),
            "docs/modules/storage.md shows the table of roles and states as it is:\n{}",
            rendered()
        );
    }
}
