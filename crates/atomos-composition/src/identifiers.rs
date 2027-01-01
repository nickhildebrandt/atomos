// SPDX-License-Identifier: Apache-2.0

//! The identifiers the accounts' owner gives (roadmap M3.140): every
//! account and group a machine's modules contribute to the accounts'
//! aggregate gets its numbers here, once, by one function -- [`allocate`]
//! -- which the realisers read through their view (`account:<name>`,
//! `group:<name>`) and the accounts' composer writes.
//!
//! **An identifier once given stays** (the coordinator's F-B (a), recorded
//! on Q-125 and Q-328): a file on a pool, a backup, a mounted file system
//! holds its owner as a number, so an account whose number moved would
//! find its files owned by another. Q-125 alone does not hold that -- its
//! next free number on a collision, given in the order of the names, moved
//! an existing account in 128 of 2,000 measured insertions (the
//! primitivesplan study §2.9). So the project's lock list keeps every
//! identifier given ([`Kept`]), and an allocation takes, in this order:
//!
//! 1. the identifier the lock list keeps for the name;
//! 2. the one Q-125 derives from the name ([`derived`]), where it is free;
//! 3. the next free one after it in the account's range, round to the
//!    range's start -- and a range with none free is an error naming the
//!    range ([`Unallocated::Full`]), never an endless probe.
//!
//! The base's fixed table is the one the accounts' owner carries
//! ([`crate::accounts_owner::owner`]): [`allocate`] reads it from the
//! owner, so that the identifiers and the databases are of one table.
//!
//! What is taken is everything the base's fixed table holds, every number
//! the lock list keeps -- for accounts this machine no longer has too: an
//! account removed keeps its number reserved until the project drops its
//! line -- and every fixed identifier a contribution declares. The ranges
//! are Debian's, inclusive (Debian policy 9.2.2): 100 to 999 for what runs,
//! 1000 to 59999 for people ([`Class::range`]).

use std::collections::BTreeMap;
use std::fmt;
use std::ops::RangeInclusive;

use atomos_accounts::sysusers;
use atomos_objects::Name;

use crate::accounts_owner::{Untabled, table};
use crate::realise::Identifiers;
use crate::resource::{Account, Class, Group, Identifier, Owns};

/// The range of the groups a module contributes: they are the system's.
pub const GROUPS: RangeInclusive<u32> = Class::System.range();

impl Class {
    /// The identifiers an account of the class is given from: 100 to 999
    /// for a service's, 1000 to 59999 for a person's, both ends included,
    /// as Debian's policy (9.2.2) and every Debian-derived system arrange
    /// them.
    #[must_use]
    pub const fn range(self) -> RangeInclusive<u32> {
        match self {
            Self::System => 100..=999,
            Self::Person => 1000..=59_999,
        }
    }
}

/// The identifier a name leads to in `range` (Q-125): the first eight bytes
/// of its SHA-256, as a big-endian number, modulo the range's length, from
/// the range's start. An empty range holds none; it gives its start.
///
/// A digest rather than a count, so that nothing about any other account
/// goes into it; this one, because a change of it would give every account
/// of every project that has no line in its lock list yet another number.
#[must_use]
pub fn derived(name: &str, range: &RangeInclusive<u32>) -> u32 {
    let digest = atomos_cryptography::digest::content(name.as_bytes());
    let mut first = [0u8; 8];
    first.copy_from_slice(&digest[..8]);
    let length = u64::from(range.end().saturating_sub(*range.start())) + 1;
    // The remainder is less than the length, so the sum is at most the
    // range's end: a u32 holds both.
    let offset = u32::try_from(u64::from_be_bytes(first) % length).unwrap_or(0);
    range.start() + offset
}

/// The identifiers the project's lock list keeps (F-B (a)): each account's
/// and each group's, by name, the account's own group's beside its own --
/// each number one name's alone, among the user identifiers and among the
/// group identifiers, an account's own group's among the latter: what is
/// kept is given to that name and taken from every other, so two names at
/// one number could never both be given theirs ([`Doubled`]).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Kept {
    /// Each account's identifiers, by its name.
    accounts: BTreeMap<Name, Identifiers>,
    /// Each group's identifier, by its name.
    groups: BTreeMap<Name, u32>,
    /// Each user identifier kept, with its name.
    uids: BTreeMap<u32, Name>,
    /// Each group identifier kept, with its name: an account's own group's
    /// or a group's.
    gids: BTreeMap<u32, Name>,
}

atomos_error::error! {
    /// One number kept for two names.
    #[error(
        "{name} and {holder} are both kept at the {what} identifier {identifier}: the lock list keeps \
         a number for one name alone"
    )]
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct Doubled {
        /// `user` or `group`.
        pub what: &'static str,
        /// The name to be kept.
        pub name: Name,
        /// The name the number is kept for already.
        pub holder: Name,
        /// The number.
        pub identifier: u32,
    }
}

impl Kept {
    /// The same, keeping `identifiers` for the account `name` as well --
    /// where it keeps none for it already: what is kept stays.
    ///
    /// # Errors
    ///
    /// [`Doubled`] where it keeps either number for another name.
    pub fn account(mut self, name: Name, identifiers: Identifiers) -> Result<Self, Doubled> {
        if self.accounts.contains_key(&name) {
            return Ok(self);
        }
        if let Some(holder) = self.uids.get(&identifiers.uid) {
            return Err(doubled("user", &name, holder, identifiers.uid));
        }
        self.unheld(identifiers.gid, &name)?;
        self.keep_account(name, identifiers);
        Ok(self)
    }

    /// The same, keeping `gid` for the group `name` as well -- where it
    /// keeps none for it already.
    ///
    /// # Errors
    ///
    /// [`Doubled`] where it keeps `gid` for another name.
    pub fn group(mut self, name: Name, gid: u32) -> Result<Self, Doubled> {
        if self.groups.contains_key(&name) {
            return Ok(self);
        }
        self.unheld(gid, &name)?;
        self.keep_group(name, gid);
        Ok(self)
    }

    /// Refused where it keeps the group identifier `gid` for a name other
    /// than `name`.
    fn unheld(&self, gid: u32, name: &Name) -> Result<(), Doubled> {
        match self.gids.get(&gid) {
            Some(holder) if holder != name => Err(doubled("group", name, holder, gid)),
            _ => Ok(()),
        }
    }

    /// Keep `identifiers` for the account `name`.
    fn keep_account(&mut self, name: Name, identifiers: Identifiers) {
        self.uids.insert(identifiers.uid, name.clone());
        self.gids.insert(identifiers.gid, name.clone());
        self.accounts.insert(name, identifiers);
    }

    /// Keep `gid` for the group `name`.
    fn keep_group(&mut self, name: Name, gid: u32) {
        self.gids.insert(gid, name.clone());
        self.groups.insert(name, gid);
    }

    /// Every account's identifiers, by name.
    #[must_use]
    pub fn accounts(&self) -> &BTreeMap<Name, Identifiers> {
        &self.accounts
    }

    /// Every group's identifier, by name.
    #[must_use]
    pub fn groups(&self) -> &BTreeMap<Name, u32> {
        &self.groups
    }

    /// Whether it keeps nothing.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.accounts.is_empty() && self.groups.is_empty()
    }

    /// What it keeps, and what `other` keeps beside it: where both keep a
    /// name, this one's identifiers stand.
    ///
    /// # Errors
    ///
    /// [`Doubled`] where `other` keeps for a name a number this one keeps
    /// for another.
    pub fn with(&self, other: &Self) -> Result<Self, Doubled> {
        let mut kept = self.clone();
        for (name, identifiers) in &other.accounts {
            kept = kept.account(name.clone(), *identifiers)?;
        }
        for (name, gid) in &other.groups {
            kept = kept.group(name.clone(), *gid)?;
        }
        Ok(kept)
    }
}

impl Kept {
    /// What it keeps that `earlier` does not keep as it does: each name new,
    /// or at another number -- a part of what it keeps, so each number one
    /// name's still.
    #[must_use]
    pub fn beyond(&self, earlier: &Self) -> Self {
        let mut beyond = Self::default();
        for (name, identifiers) in &self.accounts {
            if earlier.accounts.get(name) != Some(identifiers) {
                beyond.keep_account(name.clone(), *identifiers);
            }
        }
        for (name, gid) in &self.groups {
            if earlier.groups.get(name) != Some(gid) {
                beyond.keep_group(name.clone(), *gid);
            }
        }
        beyond
    }
}

/// The refusal of keeping `identifier` for `name` where `holder` has it.
fn doubled(what: &'static str, name: &Name, holder: &Name, identifier: u32) -> Doubled {
    Doubled {
        what,
        name: name.clone(),
        holder: holder.clone(),
        identifier,
    }
}

/// An account or a group given another number than the one its name leads
/// to (Q-125), because another has that one: said at build time, so that a
/// person reads why the number is not the one the name derives.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Displaced {
    /// `user` or `group`.
    pub what: &'static str,
    /// The account or the group.
    pub name: Name,
    /// The number its name leads to.
    pub derived: u32,
    /// The number it was given.
    pub given: u32,
    /// Who has the derived one: an entry of the base's fixed table, a name
    /// the lock list keeps it for, or another contribution.
    pub holder: String,
}

impl fmt::Display for Displaced {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            formatter,
            "{} has the {} identifier {}, not {}, the one its name leads to, which {} has",
            self.name, self.what, self.given, self.derived, self.holder
        )
    }
}

atomos_error::error! {
    /// Why the identifiers cannot be given.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum Unallocated {
        /// Every identifier of a range is taken.
        #[error(
            "every {what} identifier from {} to {} is taken, so {name} gets none: the project's lock \
             list keeps a removed account's identifier until its line is dropped",
            range.start(),
            range.end()
        )]
        Full {
            /// `user` or `group`.
            what: &'static str,
            /// The range.
            range: RangeInclusive<u32>,
            /// The account or group that gets none.
            name: Name,
        },
        /// A name the base's fixed table makes, contributed again.
        #[error(
            "{name} is made by the base's fixed table, at {identifier}: a module needs it rather \
             than making it again"
        )]
        Made {
            /// The name.
            name: Name,
            /// Its identifier in the table.
            identifier: u32,
        },
        /// A name contributed as an account and as a group: the account's own
        /// group takes the account's name.
        #[error(
            "{name} is contributed as an account and as a group, and an account's own group takes \
             the account's name"
        )]
        Own {
            /// The name.
            name: Name,
        },
        /// A fixed identifier other than the one the lock list keeps for the
        /// name.
        #[error(
            "{name} is to have the {what} identifier {identifier}, and the project's lock list keeps \
             {kept} for it: an identifier given stays until the project drops its line"
        )]
        Changed {
            /// `user` or `group`.
            what: &'static str,
            /// The account or group.
            name: Name,
            /// The identifier it is to have.
            identifier: u32,
            /// The one the lock list keeps.
            kept: u32,
        },
        /// A number the lock list would keep for two names.
        #[error("the identifiers given cannot all be kept")]
        Kept(#[source] Doubled),
        /// The owner's table, unread.
        #[error("the accounts' owner carries no table to give identifiers around")]
        Table(#[source] Untabled),
        /// A name, or a fixed identifier, no account database holds.
        #[error("{name} cannot be written into the account databases")]
        Unwritable {
            /// The account or group.
            name: Name,
            /// Why.
            #[source]
            error: sysusers::Error,
        },
        /// One name contributed twice, differently.
        #[error(
            "{name} is contributed twice, differently: one contribution of a name, or the same again"
        )]
        Twice {
            /// The name.
            name: Name,
        },
        /// A fixed identifier that is another's already.
        #[error("{name} is to have the {what} identifier {identifier}, which {holder} has")]
        Taken {
            /// `user` or `group`.
            what: &'static str,
            /// The account or group that asks for it.
            name: Name,
            /// The identifier.
            identifier: u32,
            /// Who has it: an entry of the base's fixed table, a name the lock
            /// list keeps it for, or another contribution.
            holder: String,
        },
    }
}

/// What one allocation gave.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Allocation {
    /// Each contributed account's identifiers, by its name.
    pub accounts: BTreeMap<Name, Identifiers>,
    /// Each contributed group's identifier, by its name.
    pub groups: BTreeMap<Name, u32>,
    /// What the lock list keeps from now on: what it kept, and every
    /// identifier given here that it did not.
    pub kept: Kept,
    /// Each account and group given another number than its name leads
    /// to, in the order they were given: what the build says.
    pub displaced: Vec<Displaced>,
}

/// The numbers taken, of one kind -- user or group identifiers -- each
/// with who has it.
#[derive(Debug)]
struct Holders {
    /// `user` or `group`.
    what: &'static str,
    /// Each number taken, with who has it.
    by: BTreeMap<u32, String>,
}

impl Holders {
    /// None taken, of the kind `what`.
    fn of(what: &'static str) -> Self {
        Self {
            what,
            by: BTreeMap::new(),
        }
    }

    /// Hold `identifier` for `holder` where nobody holds it yet.
    fn hold(&mut self, identifier: u32, holder: &str) {
        self.by
            .entry(identifier)
            .or_insert_with(|| holder.to_owned());
    }

    /// Take `identifier` for `name`: refused where another has it.
    fn take(&mut self, identifier: u32, name: &Name) -> Result<(), Unallocated> {
        match self.by.get(&identifier) {
            Some(holder) if holder != name.text() => Err(Unallocated::Taken {
                what: self.what,
                name: name.clone(),
                identifier,
                holder: holder.clone(),
            }),
            _ => {
                self.hold(identifier, name.text());
                Ok(())
            }
        }
    }

    /// Whether nobody has `identifier`.
    fn free(&self, identifier: u32) -> bool {
        !self.by.contains_key(&identifier)
    }

    /// The first number from `from` on, round to the start of `range`,
    /// that nobody has -- from the range's start where `from` lies outside
    /// it; refused, naming `name`, where the range has none.
    fn first_free(
        &self,
        range: &RangeInclusive<u32>,
        from: u32,
        name: &Name,
    ) -> Result<u32, Unallocated> {
        let from = if range.contains(&from) {
            from
        } else {
            *range.start()
        };
        (from..=*range.end())
            .chain(*range.start()..from)
            .find(|identifier| self.free(*identifier))
            .ok_or_else(|| Unallocated::Full {
                what: self.what,
                range: range.clone(),
                name: name.clone(),
            })
    }
}

/// The identifiers of every account and group of `accounts` and `groups`
/// -- the contributions to the accounts' aggregate -- around the base's
/// fixed table the accounts' owner `owner` carries and what the project's
/// lock list keeps, `kept`.
///
/// The same contributions, table and lock list give the same identifiers,
/// in whatever order the contributions come -- a contribution made twice
/// alike is one: what the lock list keeps and
/// what contributions fix first, then the accounts and then the groups in
/// the order of their names. An account's own group is given the account's
/// number where no group has it, and the next free one after it otherwise,
/// as every tool that makes accounts does.
///
/// # Errors
///
/// [`Unallocated::Table`] for an owner whose table does not read,
/// [`Unallocated::Twice`] for a name contributed twice differently,
/// [`Unallocated::Unwritable`] for a name or a fixed identifier the
/// databases cannot hold, [`Unallocated::Made`] for a name the base's table
/// makes,
/// [`Unallocated::Own`] for a name contributed as an account and a group,
/// [`Unallocated::Taken`] for a fixed identifier another has,
/// [`Unallocated::Changed`] for one other than the lock list keeps, and
/// [`Unallocated::Full`] for a range with no identifier left.
pub fn allocate<'a>(
    owner: &Owns,
    kept: &Kept,
    accounts: impl IntoIterator<Item = &'a Account>,
    groups: impl IntoIterator<Item = &'a Group>,
) -> Result<Allocation, Unallocated> {
    let (_, fixed) = table(owner).map_err(Unallocated::Table)?;
    let accounts = once(accounts.into_iter().collect(), |account| &account.name)?;
    let groups = once(groups.into_iter().collect(), |group| &group.name)?;
    unmade(&fixed, &accounts, &groups)?;
    let mut numbers = Numbers::taken(&fixed, kept);
    for account in &accounts {
        if let Identifier::Fixed(uid) = account.uid {
            numbers.uids.take(uid, &account.name)?;
        }
    }
    for group in &groups {
        if let Identifier::Fixed(gid) = group.gid {
            numbers.gids.take(gid, &group.name)?;
        }
    }
    let mut allocation = Allocation {
        kept: kept.clone(),
        ..Allocation::default()
    };
    for account in accounts {
        let identifiers = numbers.account(account, kept.accounts.get(&account.name))?;
        allocation
            .accounts
            .insert(account.name.clone(), identifiers);
        let kept = allocation.kept.account(account.name.clone(), identifiers);
        allocation.kept = kept.map_err(Unallocated::Kept)?;
    }
    for group in groups {
        let gid = numbers.group(group, kept.groups.get(&group.name).copied())?;
        allocation.groups.insert(group.name.clone(), gid);
        let kept = allocation.kept.group(group.name.clone(), gid);
        allocation.kept = kept.map_err(Unallocated::Kept)?;
    }
    allocation.displaced = numbers.displaced;
    Ok(allocation)
}

/// `contributions` in the order of their names, each once: a contribution
/// made twice alike is one, a name contributed twice differently refused.
fn once<T: Ord>(
    mut contributions: Vec<&T>,
    name: impl Fn(&T) -> &Name,
) -> Result<Vec<&T>, Unallocated> {
    contributions.sort_by(|one, other| name(one).cmp(name(other)).then_with(|| one.cmp(other)));
    contributions.dedup();
    match contributions
        .windows(2)
        .find(|pair| name(pair[0]) == name(pair[1]))
    {
        Some(pair) => Err(Unallocated::Twice {
            name: name(pair[0]).clone(),
        }),
        None => Ok(contributions),
    }
}

/// Refuse a contribution of a name the databases cannot hold or the base's
/// table makes, of a fixed identifier Linux reserves, or of one name as an
/// account and as a group.
fn unmade(
    fixed: &sysusers::Accounts,
    accounts: &[&Account],
    groups: &[&Group],
) -> Result<(), Unallocated> {
    let made = |name: &Name, identifier: Option<u32>| match identifier {
        Some(identifier) => Err(Unallocated::Made {
            name: name.clone(),
            identifier,
        }),
        None => Ok(()),
    };
    let unwritable = |name: &Name, error| Unallocated::Unwritable {
        name: name.clone(),
        error,
    };
    let written = |name: &Name, identifier: Identifier| {
        sysusers::admitted_name(name.text()).map_err(|error| unwritable(name, error))?;
        match identifier {
            Identifier::Fixed(fixed) => {
                sysusers::admitted_id(fixed).map_err(|error| unwritable(name, error))
            }
            Identifier::Allocated => Ok(()),
        }
    };
    for account in accounts {
        written(&account.name, account.uid)?;
        made(&account.name, fixed.uid(account.name.text()))?;
        made(&account.name, fixed.gid(account.name.text()))?;
        if groups.iter().any(|group| group.name == account.name) {
            return Err(Unallocated::Own {
                name: account.name.clone(),
            });
        }
    }
    for group in groups {
        written(&group.name, group.gid)?;
        made(&group.name, fixed.gid(group.name.text()))?;
    }
    Ok(())
}

/// The user and the group identifiers taken as an allocation goes on.
struct Numbers {
    uids: Holders,
    gids: Holders,
    /// Each name given another number than its own, as given.
    displaced: Vec<Displaced>,
}

impl Numbers {
    /// What the base's table `fixed` holds and what the lock list keeps,
    /// `kept` -- an identifier it keeps is its name's, whether the machine
    /// has the name or not: one removed keeps it reserved.
    fn taken(fixed: &sysusers::Accounts, kept: &Kept) -> Self {
        let (mut uids, mut gids) = (Holders::of("user"), Holders::of("group"));
        for user in fixed.users() {
            uids.hold(user.id, &format!("{} of the base's fixed table", user.name));
        }
        for group in fixed.groups() {
            gids.hold(
                group.id,
                &format!("{} of the base's fixed table", group.name),
            );
        }
        for (name, identifiers) in &kept.accounts {
            uids.hold(identifiers.uid, name.text());
            gids.hold(identifiers.gid, name.text());
        }
        for (name, gid) in &kept.groups {
            gids.hold(*gid, name.text());
        }
        Self {
            uids,
            gids,
            displaced: Vec::new(),
        }
    }

    /// The identifiers of `account`, of which the lock list keeps `kept`.
    fn account(
        &mut self,
        account: &Account,
        kept: Option<&Identifiers>,
    ) -> Result<Identifiers, Unallocated> {
        let name = &account.name;
        let range = account.class.range();
        let identifiers = match (kept, account.uid) {
            (Some(kept), Identifier::Fixed(uid)) if kept.uid != uid => {
                return Err(changed("user", name, uid, kept.uid));
            }
            // What the lock list keeps is the name's, unless the base's
            // table has come to hold it since.
            (Some(kept), _) => {
                self.uids.take(kept.uid, name)?;
                self.gids.take(kept.gid, name)?;
                *kept
            }
            (None, uid) => {
                let uid = match uid {
                    Identifier::Fixed(uid) => uid,
                    Identifier::Allocated => self.allocated(true, name, &range)?,
                };
                let gid = if self.gids.free(uid) {
                    uid
                } else {
                    self.gids.first_free(&range, uid, name)?
                };
                Identifiers { uid, gid }
            }
        };
        self.uids.hold(identifiers.uid, name.text());
        self.gids.hold(identifiers.gid, name.text());
        Ok(identifiers)
    }

    /// The number `name`'s own leads to in `range`, among the user
    /// identifiers where `user` and the group identifiers otherwise, where it
    /// is free, and the next free one otherwise -- which is said.
    fn allocated(
        &mut self,
        user: bool,
        name: &Name,
        range: &RangeInclusive<u32>,
    ) -> Result<u32, Unallocated> {
        let holders = if user { &self.uids } else { &self.gids };
        let own = derived(name.text(), range);
        let given = holders.first_free(range, own, name)?;
        if given != own {
            self.displaced.push(Displaced {
                what: holders.what,
                name: name.clone(),
                derived: own,
                given,
                holder: holders.by.get(&own).cloned().unwrap_or_default(),
            });
        }
        Ok(given)
    }

    /// The identifier of `group`, of which the lock list keeps `kept`.
    fn group(&mut self, group: &Group, kept: Option<u32>) -> Result<u32, Unallocated> {
        let name = &group.name;
        let gid = match (kept, group.gid) {
            (Some(kept), Identifier::Fixed(gid)) if kept != gid => {
                return Err(changed("group", name, gid, kept));
            }
            (Some(kept), _) => {
                self.gids.take(kept, name)?;
                kept
            }
            (None, Identifier::Fixed(gid)) => gid,
            (None, Identifier::Allocated) => self.allocated(false, name, &GROUPS)?,
        };
        self.gids.hold(gid, name.text());
        Ok(gid)
    }
}

/// The refusal of `name`'s fixed `identifier` where the lock list keeps
/// another, `kept`, for it.
fn changed(what: &'static str, name: &Name, identifier: u32, kept: u32) -> Unallocated {
    Unallocated::Changed {
        what,
        name: name.clone(),
        identifier,
        kept,
    }
}
