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
//! 2. the one the name leads to ([`own`]), where it is free;
//! 3. the next free one after it in the range atomos hands out
//!    ([`Class::handed`]), round to that range's start -- and a range with
//!    none free is an error naming the range ([`Unallocated::Full`]), never
//!    an endless probe.
//!
//! The base is what the tree's four databases hold before the accounts'
//! composer adds to them ([`atomos_accounts::tables::Tables`]): Debian's
//! base, every account a package's maintainer script made, or what layer
//! zero wrote from its recipes' declarations -- the identifiers and the
//! databases are of one table.
//!
//! What is taken is everything the base holds, every number
//! the lock list keeps -- for accounts this machine no longer has too: an
//! account removed keeps its number reserved until the project drops its
//! line -- and every fixed identifier a contribution declares. The ranges
//! are Debian's, inclusive (Debian policy 9.2.2): 100 to 999 for what runs,
//! 1000 to 59999 for people ([`Class::range`]).
//!
//! **What atomos hands out itself starts at 200** ([`HANDED_FROM`], the
//! coordinator's ruling of 2026-12-30): a package's maintainer script takes
//! the lowest free number from 100 (`adduser`, `systemd-sysusers`), so the
//! packages' accounts and atomos's own meet only after a hundred of the
//! former -- and a number the lock list keeps that a package's account has
//! come to hold is refused, naming the remedy ([`Unallocated::Packaged`]).

use std::collections::BTreeMap;
use std::fmt;
use std::ops::RangeInclusive;

use atomos_accounts::sysusers;
use atomos_accounts::tables::Tables;
use atomos_objects::Name;

use crate::realise::Identifiers;
use crate::resource::{Account, Class, Group, Identifier};

/// The first number atomos hands out itself to a service's account or a
/// group: below it, from 100, are the packages' accounts'.
pub const HANDED_FROM: u32 = 200;

/// The range the groups a module contributes are given numbers in: the
/// system's, from [`HANDED_FROM`].
pub const GROUPS: RangeInclusive<u32> = Class::System.handed();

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

    /// The identifiers atomos hands out itself to an account of the class:
    /// a person's whole range, and a service's from [`HANDED_FROM`] to
    /// 999 -- the numbers below it are the packages'.
    #[must_use]
    pub const fn handed(self) -> RangeInclusive<u32> {
        match self {
            Self::System => HANDED_FROM..=999,
            Self::Person => self.range(),
        }
    }
}

/// The number `name` leads to as an account or a group of `class` (Q-125):
/// the one it is derived ([`derived`]) in the class's range where that is
/// one atomos hands out ([`Class::handed`]), else the one it is derived in
/// the range handed out -- so a name keeps the number it had before
/// atomos's own started at [`HANDED_FROM`] wherever that number lies above
/// it, and no other name's number moves.
#[must_use]
pub fn own(name: &str, class: Class) -> u32 {
    let (range, handed) = (class.range(), class.handed());
    let derived_in_range = derived(name, &range);
    if handed.contains(&derived_in_range) {
        derived_in_range
    } else {
        derived(name, &handed)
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

/// One number kept for two names.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error(
    "{name} and {holder} are both kept at the {what} identifier {identifier}: the lock list keeps \
     a number for one name alone"
)]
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

/// A line that says no identifier kept ([`Kept::with_line`]).
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Unkept {
    /// A line that is none.
    #[error(
        "{0:?} is no identifier the lock list keeps: `account <name> <uid> <gid>` or `group \
         <name> <gid>`"
    )]
    Line(String),
    /// One number kept for two names.
    #[error("the identifiers kept do not hold together")]
    Doubled(#[source] Doubled),
}

impl Kept {
    /// Each identifier it keeps as one line: every account's,
    /// `account <name> <uid> <gid>`, then every group's,
    /// `group <name> <gid>`, each in the order of the names.
    #[must_use]
    pub fn lines(&self) -> Vec<String> {
        self.accounts
            .iter()
            .map(|(name, Identifiers { uid, gid })| format!("account {name} {uid} {gid}"))
            .chain(
                self.groups
                    .iter()
                    .map(|(name, gid)| format!("group {name} {gid}")),
            )
            .collect()
    }

    /// The same, keeping what `line`, as [`Kept::lines`] writes it, says
    /// as well.
    ///
    /// # Errors
    ///
    /// [`Unkept::Line`] for a line that is none, [`Unkept::Doubled`] for a
    /// number it keeps for another name.
    pub fn with_line(self, line: &str) -> Result<Self, Unkept> {
        let unread = || Unkept::Line(line.to_owned());
        let name = |text: &str| Name::read(text).map_err(|_| unread());
        let number = |text: &str| text.parse::<u32>().map_err(|_| unread());
        match line.split(' ').collect::<Vec<_>>()[..] {
            ["account", account, uid, gid] => self.account(
                name(account)?,
                Identifiers {
                    uid: number(uid)?,
                    gid: number(gid)?,
                },
            ),
            ["group", group, gid] => self.group(name(group)?, number(gid)?),
            _ => return Err(unread()),
        }
        .map_err(Unkept::Doubled)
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
    /// Who has the derived one: an account or a group the image has, a
    /// name the lock list keeps it for, or another contribution.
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

/// Why the identifiers cannot be given.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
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
    /// A name the image has already, contributed again: an account or a
    /// group of its base or of a package.
    #[error(
        "the image already has an account or a group called {name}, with id {identifier}: two \
         of one name are the same only by coincidence, so a module needs the one there rather \
         than making it again"
    )]
    Made {
        /// The name.
        name: Name,
        /// Its identifier in the image.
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
    /// A number the lock list keeps for a name that an account or a group
    /// of the image's -- one a package's maintainer script made -- has come
    /// to hold.
    #[error(
        "the project's lock list keeps the {what} identifier {identifier} for {name}, and the \
         image's {holder} has it now, which a package made: drop the lock list's line of {name} \
         so that it is given another, and give that one the files its old number owns on each \
         machine"
    )]
    Packaged {
        /// `user` or `group`.
        what: &'static str,
        /// The account or group the lock list keeps it for.
        name: Name,
        /// The identifier.
        identifier: u32,
        /// The image's account or group that has it.
        holder: String,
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
        /// Who has it: an account or a group the image has, a name the
        /// lock list keeps it for, or another contribution.
        holder: String,
    },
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
    /// Each number the image's databases hold, with the name holding it.
    image: BTreeMap<u32, String>,
}

impl Holders {
    /// None taken, of the kind `what`.
    fn of(what: &'static str) -> Self {
        Self {
            what,
            by: BTreeMap::new(),
            image: BTreeMap::new(),
        }
    }

    /// Hold `identifier` for the image's `holder`, an account or a group
    /// its databases have.
    fn hold_the_image_s(&mut self, identifier: u32, holder: &str) {
        self.hold(identifier, &format!("the image's {holder}"));
        self.image
            .entry(identifier)
            .or_insert_with(|| holder.to_owned());
    }

    /// Take `identifier`, which the lock list keeps for `name`: refused,
    /// naming the remedy, where the image's databases hold it
    /// ([`Unallocated::Packaged`]).
    fn keep(&mut self, identifier: u32, name: &Name) -> Result<(), Unallocated> {
        match self.image.get(&identifier) {
            Some(holder) => Err(Unallocated::Packaged {
                what: self.what,
                name: name.clone(),
                identifier,
                holder: holder.clone(),
            }),
            None => self.take(identifier, name),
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
/// -- the contributions to the accounts' aggregate -- around what the
/// image's databases hold before them, `base`, and what the project's lock
/// list keeps, `kept`.
///
/// The same contributions, base and lock list give the same identifiers,
/// in whatever order the contributions come -- a contribution made twice
/// alike is one: what the lock list keeps and
/// what contributions fix first, then the accounts and then the groups in
/// the order of their names. An account's own group is given the account's
/// number where no group has it, and the next free one after it otherwise,
/// as every tool that makes accounts does.
///
/// # Errors
///
/// [`Unallocated::Twice`] for a name contributed twice differently,
/// [`Unallocated::Unwritable`] for a name or a fixed identifier the
/// databases cannot hold, [`Unallocated::Made`] for a name the base has
/// as an account or a group,
/// [`Unallocated::Own`] for a name contributed as an account and a group,
/// [`Unallocated::Taken`] for a fixed identifier another has,
/// [`Unallocated::Changed`] for one other than the lock list keeps, and
/// [`Unallocated::Full`] for a range with no identifier left.
pub fn allocate<'a>(
    base: &Tables,
    kept: &Kept,
    accounts: impl IntoIterator<Item = &'a Account>,
    groups: impl IntoIterator<Item = &'a Group>,
) -> Result<Allocation, Unallocated> {
    let accounts = once(accounts.into_iter().collect(), |account| &account.name)?;
    let groups = once(groups.into_iter().collect(), |group| &group.name)?;
    unmade(base, &accounts, &groups)?;
    let mut numbers = Numbers::taken(base, kept);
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

/// Refuse a contribution of a name the databases cannot hold or the base
/// has as an account or a group -- an account's own group takes its name
/// --, of a fixed identifier Linux reserves, or of one name as an account
/// and as a group.
fn unmade(base: &Tables, accounts: &[&Account], groups: &[&Group]) -> Result<(), Unallocated> {
    let made = |name: &Name| {
        let had = base
            .user(name.text())
            .map(|entry| entry.uid)
            .or_else(|| base.group(name.text()).map(|entry| entry.gid));
        match had {
            Some(identifier) => Err(Unallocated::Made {
                name: name.clone(),
                identifier,
            }),
            None => Ok(()),
        }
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
        made(&account.name)?;
        if groups.iter().any(|group| group.name == account.name) {
            return Err(Unallocated::Own {
                name: account.name.clone(),
            });
        }
    }
    for group in groups {
        written(&group.name, group.gid)?;
        made(&group.name)?;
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
    /// What the image's databases hold before the contributions, `base`,
    /// and what the lock list keeps, `kept` -- an identifier it keeps is
    /// its name's, whether the machine has the name or not: one removed
    /// keeps it reserved.
    fn taken(base: &Tables, kept: &Kept) -> Self {
        let (mut uids, mut gids) = (Holders::of("user"), Holders::of("group"));
        for user in base.users() {
            uids.hold_the_image_s(user.uid, user.name);
        }
        for group in base.groups() {
            gids.hold_the_image_s(group.gid, group.name);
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
        let range = account.class.handed();
        let identifiers = match (kept, account.uid) {
            (Some(kept), Identifier::Fixed(uid)) if kept.uid != uid => {
                return Err(changed("user", name, uid, kept.uid));
            }
            // What the lock list keeps is the name's, unless the base has
            // come to hold it since -- a package's account made after it.
            (Some(kept), _) => {
                self.uids.keep(kept.uid, name)?;
                self.gids.keep(kept.gid, name)?;
                *kept
            }
            (None, uid) => {
                let uid = match uid {
                    Identifier::Fixed(uid) => uid,
                    Identifier::Allocated => self.allocated(true, name, account.class)?,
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

    /// The number `name` leads to as one of `class` ([`own`]), among the
    /// user identifiers where `user` and the group identifiers otherwise,
    /// where it is free, and the next free one the class is handed
    /// otherwise -- which is said.
    fn allocated(&mut self, user: bool, name: &Name, class: Class) -> Result<u32, Unallocated> {
        let holders = if user { &self.uids } else { &self.gids };
        let own = own(name.text(), class);
        let given = holders.first_free(&class.handed(), own, name)?;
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
                self.gids.keep(kept, name)?;
                kept
            }
            (None, Identifier::Fixed(gid)) => gid,
            (None, Identifier::Allocated) => self.allocated(false, name, Class::System)?,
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
