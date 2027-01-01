// SPDX-License-Identifier: Apache-2.0

//! Follows `zfs`: `include/libzfs.h`, `module/zfs/dsl_deleg.c`,
//! `module/zfs/zfs_ioctl.c`; read and written anew, no line translated: only
//! the powers atomos grants can be written.
//!
//! ZFS's delegation of its powers to a user -- `zfs allow` -- as data: the
//! permissions atomos grants, a grant of them to one account on a dataset,
//! the list `zfs_set_fsacl()` (`<libzfs.h>`, OpenZFS 2.4.5) takes for it,
//! and the list `zfs_get_fsacl()` answers read back, so that what was
//! granted is compared with what was meant (`dsl_deleg_set()`,
//! `dsl_deleg_get()`, `module/zfs/dsl_deleg.c`).
//!
//! **What is insecure is not a permission here.** [`Permission`] names the
//! ten powers the backup's accounts take (roadmap M10.24) and no other:
//! not `send`, which sends a dataset decrypted, nor `send:raw`, which sends
//! one that is not encrypted at all -- only `send:encrypted`, by which the
//! kernel refuses any stream but ciphertext (`zfs_secpolicy_send_impl()`,
//! `module/zfs/zfs_ioctl.c`); not `receive`, which rolls a dataset back
//! and destroys what it holds (`receive -F`) -- only `receive:append`; not
//! `rollback`, `rename`, `allow`, `load-key` or `change-key`. A grant of
//! anything else cannot be written.

use std::fmt;

use crate::nvlist::{NvList, Value};

/// A power of ZFS's atomos delegates (`ZFS_DELEG_PERM_*`,
/// `<sys/dsl_deleg.h>`), in the order of its word.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Permission {
    /// `bookmark`: make a bookmark of a snapshot.
    Bookmark,
    /// `create`: make a dataset below; a receive that makes one needs it.
    Create,
    /// `destroy`: destroy a snapshot or a bookmark.
    Destroy,
    /// `hold`: hold a snapshot.
    Hold,
    /// `mount`: asked by ZFS beside `snapshot`, `destroy` and `receive`; on
    /// Linux only root mounts.
    Mount,
    /// `receive:append`: receive a snapshot after the newest one, never
    /// with force.
    ReceiveAppend,
    /// `release`: let go of a hold.
    Release,
    /// `send:encrypted`: send an encrypted dataset raw, and nothing else.
    SendEncrypted,
    /// `snapshot`: take a snapshot.
    Snapshot,
    /// `userprop`: set a user property.
    UserProp,
}

/// Every permission, in order.
const EVERY: [Permission; 10] = [
    Permission::Bookmark,
    Permission::Create,
    Permission::Destroy,
    Permission::Hold,
    Permission::Mount,
    Permission::ReceiveAppend,
    Permission::Release,
    Permission::SendEncrypted,
    Permission::Snapshot,
    Permission::UserProp,
];

impl Permission {
    /// Its word, as `zfs allow` and the kernel name it.
    #[must_use]
    pub const fn word(self) -> &'static str {
        match self {
            Self::Bookmark => "bookmark",
            Self::Create => "create",
            Self::Destroy => "destroy",
            Self::Hold => "hold",
            Self::Mount => "mount",
            Self::ReceiveAppend => "receive:append",
            Self::Release => "release",
            Self::SendEncrypted => "send:encrypted",
            Self::Snapshot => "snapshot",
            Self::UserProp => "userprop",
        }
    }

    /// The permission of the word `word`; none for a word that is no
    /// permission atomos grants.
    #[must_use]
    pub fn named(word: &str) -> Option<Self> {
        EVERY
            .into_iter()
            .find(|permission| permission.word() == word)
    }

    /// Its bit in a [`Permissions`].
    const fn bit(self) -> u16 {
        1 << self as u16
    }
}

/// A set of permissions, said in the order of their words, joined by
/// commas, as `zfs allow` lists them: `hold,release,send:encrypted`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct Permissions(u16);

impl Permissions {
    /// The set of `permissions`.
    #[must_use]
    pub const fn of(permissions: &[Permission]) -> Self {
        let mut bits = 0;
        let mut at = 0;
        while at < permissions.len() {
            bits |= permissions[at].bit();
            at += 1;
        }
        Self(bits)
    }

    /// Whether it holds `permission`.
    #[must_use]
    pub const fn holds(self, permission: Permission) -> bool {
        self.0 & permission.bit() != 0
    }

    /// Whether it holds none.
    #[must_use]
    pub const fn is_empty(self) -> bool {
        self.0 == 0
    }

    /// Whether it holds any permission `other` holds.
    #[must_use]
    pub const fn meets(self, other: Self) -> bool {
        self.0 & other.0 != 0
    }

    /// Its permissions, in order.
    pub fn iter(self) -> impl Iterator<Item = Permission> {
        EVERY
            .into_iter()
            .filter(move |permission| self.holds(*permission))
    }
}

impl fmt::Display for Permissions {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        for (at, permission) in self.iter().enumerate() {
            if at > 0 {
                formatter.write_str(",")?;
            }
            formatter.write_str(permission.word())?;
        }
        Ok(())
    }
}

/// Where a grant holds: on the dataset itself, on the datasets below it,
/// or on both -- `zfs allow -l`, `-d`, or neither.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Scope {
    /// On the dataset itself (`ZFS_DELEG_LOCAL`, `l`).
    Local,
    /// On the datasets below it (`ZFS_DELEG_DESCENDENT`, `d`).
    Descendants,
    /// On both.
    Both,
}

impl Scope {
    /// The marks of a grant's keys it writes, `l`, `d` or both.
    fn marks(self) -> &'static [char] {
        match self {
            Self::Local => &['l'],
            Self::Descendants => &['d'],
            Self::Both => &['l', 'd'],
        }
    }
}

/// A grant of permissions to one user, by its ID, on a dataset.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Grant {
    /// The user's ID.
    user: u32,
    /// Where it holds.
    scope: Scope,
    /// What it grants.
    permissions: Permissions,
}

/// A grant of no permission, which ZFS refuses (`zfs_deleg_verify_nvlist()`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("a grant of no permission")]
pub struct Empty;

impl Grant {
    /// `permissions` granted to the user of the ID `user`, where `scope`
    /// says.
    ///
    /// # Errors
    ///
    /// [`Empty`] for no permission.
    pub fn new(user: u32, scope: Scope, permissions: Permissions) -> Result<Self, Empty> {
        if permissions.is_empty() {
            return Err(Empty);
        }
        Ok(Self {
            user,
            scope,
            permissions,
        })
    }

    /// The user's ID.
    #[must_use]
    pub fn user(&self) -> u32 {
        self.user
    }

    /// Where it holds.
    #[must_use]
    pub fn scope(&self) -> Scope {
        self.scope
    }

    /// What it grants.
    #[must_use]
    pub fn permissions(&self) -> Permissions {
        self.permissions
    }

    /// The list `zfs_set_fsacl()` takes for it: a key for the user and
    /// each place it holds -- `ul$<ID>`, `ud$<ID>` (`zfs_deleg_whokey()`,
    /// `module/zcommon/zfs_deleg.c`) -- each a list of the permissions'
    /// words.
    #[must_use]
    pub fn list(&self) -> NvList {
        let permissions = self
            .permissions
            .iter()
            .fold(NvList::new(), |list, permission| {
                list.with(permission.word(), Value::Boolean)
            });
        self.scope.marks().iter().fold(NvList::new(), |list, mark| {
            list.with(
                &format!("u{mark}${}", self.user),
                Value::NvList(permissions.clone()),
            )
        })
    }

    /// Whether `granted`, what ZFS answered for the dataset it was set on,
    /// holds it exactly: for the user and each place it holds, these
    /// permissions and no other word.
    #[must_use]
    pub fn is_held_by(&self, granted: &[Granted]) -> bool {
        self.scope.marks().iter().all(|mark| {
            granted.iter().any(|entry| {
                entry.who == Who::User(u64::from(self.user))
                    && entry.mark == *mark
                    && entry.permissions == self.permissions
                    && entry.foreign.is_empty()
            })
        })
    }

    /// Whether `granted`, what ZFS answered for the dataset it was taken
    /// away from, holds none of it: for the user, in no place it named,
    /// any of these permissions.
    #[must_use]
    pub fn is_gone_from(&self, granted: &[Granted]) -> bool {
        !granted.iter().any(|entry| {
            entry.who == Who::User(u64::from(self.user))
                && self.scope.marks().contains(&entry.mark)
                && entry.permissions.meets(self.permissions)
        })
    }
}

/// Whom a grant ZFS answered is to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Who {
    /// A user, by its ID (`u`).
    User(u64),
    /// A group, by its ID (`g`).
    Group(u64),
    /// Everyone (`e`).
    Everyone,
    /// A key of another kind -- a set, a creator's -- as ZFS answered it.
    Other(String),
}

/// A grant ZFS answered for a dataset.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Granted {
    /// The dataset it was set on: the one asked, or one above it.
    pub on: String,
    /// Whom it is to.
    pub who: Who,
    /// Where it holds: `l`, the dataset itself, `d`, those below it, `-`
    /// for a key of neither.
    pub mark: char,
    /// The permissions of it atomos names.
    pub permissions: Permissions,
    /// Its words atomos does not grant, as ZFS answered them.
    pub foreign: Vec<String>,
}

/// Why `zfs_get_fsacl()`'s answer was not read.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("the permissions ZFS answered hold {name} as no list")]
pub struct Unlisted {
    /// The pair that is no list.
    pub name: String,
}

/// The grants `answer`, what `zfs_get_fsacl()` answers -- by each dataset
/// that has any, from the one asked up to its pool's root, a list by key
/// of lists of permissions' words -- holds.
///
/// # Errors
///
/// [`Unlisted`] for a dataset's or a key's pair that is no list.
pub fn read(answer: &NvList) -> Result<Vec<Granted>, Unlisted> {
    let mut granted = Vec::new();
    for (on, keys) in answer.pairs() {
        let Value::NvList(keys) = keys else {
            return Err(Unlisted { name: on.clone() });
        };
        for (key, words) in keys.pairs() {
            let Value::NvList(words) = words else {
                return Err(Unlisted { name: key.clone() });
            };
            let mut permissions = Permissions::default();
            let mut foreign = Vec::new();
            for (word, _) in words.pairs() {
                match Permission::named(word) {
                    Some(permission) => permissions.0 |= permission.bit(),
                    None => foreign.push(word.clone()),
                }
            }
            let (who, mark) = whom(key);
            granted.push(Granted {
                on: on.clone(),
                who,
                mark,
                permissions,
                foreign,
            });
        }
    }
    Ok(granted)
}

/// Whom the key `key` names and where it holds: `<kind><mark>$<ID>`.
fn whom(key: &str) -> (Who, char) {
    let mut characters = key.chars();
    let (kind, mark, separator) = (characters.next(), characters.next(), characters.next());
    let rest = characters.as_str();
    let number = (!rest.is_empty() && rest.bytes().all(|b| b.is_ascii_digit()))
        .then(|| rest.parse::<u64>().ok())
        .flatten();
    let who = match (kind, separator, number) {
        (Some('u'), Some('$'), Some(id)) => Who::User(id),
        (Some('g'), Some('$'), Some(id)) => Who::Group(id),
        (Some('e'), Some('$'), None) if rest.is_empty() => Who::Everyone,
        _ => Who::Other(key.to_owned()),
    };
    (who, mark.unwrap_or('-'))
}

#[cfg(test)]
mod tests {
    use proptest::prelude::{prop, proptest};

    use super::{EVERY, Empty, Grant, Permission, Permissions, Scope, Unlisted, Who, read};
    use crate::nvlist::{NvList, Value};

    /// Verifies: REQ-ZFS-17. Technique: exhaustive. Oracle: specification.
    ///
    /// Each permission by the word of `ZFS_DELEG_PERM_*` (OpenZFS 2.4.5's
    /// `<sys/dsl_deleg.h>`), and the words of the powers atomos never
    /// grants named by none.
    #[test]
    fn each_permission_is_named_by_its_word_and_the_insecure_by_none() {
        let words: Vec<&str> = EVERY.iter().map(|p| p.word()).collect();
        assert_eq!(
            words,
            [
                "bookmark",
                "create",
                "destroy",
                "hold",
                "mount",
                "receive:append",
                "release",
                "send:encrypted",
                "snapshot",
                "userprop"
            ]
        );
        for permission in EVERY {
            assert_eq!(Permission::named(permission.word()), Some(permission));
        }
        for insecure in [
            "send",
            "send:raw",
            "receive",
            "rollback",
            "rename",
            "allow",
            "load-key",
            "change-key",
            "clone",
            "promote",
        ] {
            assert_eq!(Permission::named(insecure), None, "{insecure}");
        }
    }

    /// Verifies: REQ-ZFS-17. Technique: partition. Oracle: specification.
    ///
    /// A set said as `zfs allow` lists it -- in the order of the words,
    /// joined by commas -- whatever order it was made in; the backup's
    /// sets as M10.24 records them.
    #[test]
    fn a_set_is_said_as_zfs_allow_lists_it() {
        let sends = Permissions::of(&[
            Permission::SendEncrypted,
            Permission::Release,
            Permission::Hold,
        ]);
        assert_eq!(sends.to_string(), "hold,release,send:encrypted");
        assert!(sends.holds(Permission::Hold) && !sends.holds(Permission::Destroy));
        assert_eq!(Permissions::default().to_string(), "");
        assert!(Permissions::default().is_empty());
        assert_eq!(
            Permissions::of(&EVERY).to_string(),
            "bookmark,create,destroy,hold,mount,receive:append,release,send:encrypted,snapshot,userprop"
        );
    }

    /// Verifies: REQ-ZFS-17. Technique: partition. Oracle: specification.
    ///
    /// The list `zfs_set_fsacl()` takes, as `zfs allow -u` builds it
    /// (`zfs_deleg_whokey()`: `ul$<ID>`, `ud$<ID>`) for each scope; a grant
    /// of nothing refused, as the kernel refuses it.
    #[test]
    fn a_grant_is_written_by_user_key_and_scope_as_zfs_allow_writes_it() {
        let permissions = Permissions::of(&[Permission::Hold, Permission::SendEncrypted]);
        let words = Value::NvList(
            NvList::new()
                .with("hold", Value::Boolean)
                .with("send:encrypted", Value::Boolean),
        );
        let local = Grant::new(1000, Scope::Local, permissions).expect("a grant");
        assert_eq!(
            (local.user(), local.scope(), local.permissions()),
            (1000, Scope::Local, permissions)
        );
        assert_eq!(local.list(), NvList::new().with("ul$1000", words.clone()));
        let below = Grant::new(7, Scope::Descendants, permissions).expect("a grant");
        assert_eq!(below.list(), NvList::new().with("ud$7", words.clone()));
        let both = Grant::new(7, Scope::Both, permissions).expect("a grant");
        assert_eq!(
            both.list(),
            NvList::new()
                .with("ul$7", words.clone())
                .with("ud$7", words)
        );
        assert_eq!(
            Grant::new(7, Scope::Both, Permissions::default()),
            Err(Empty)
        );
    }

    /// Verifies: REQ-ZFS-17. Technique: partition. Oracle: specification.
    ///
    /// `dsl_deleg_get()`'s answer -- by dataset, by key, by word -- read
    /// for each kind of key; a grant held where the answer is it exactly,
    /// and not where a permission or a scope is missing or a word more is
    /// granted.
    #[test]
    fn a_grant_read_back_is_held_only_where_it_is_exactly_what_was_meant() {
        let permissions = Permissions::of(&[Permission::Hold, Permission::Release]);
        let grant = Grant::new(1000, Scope::Both, permissions).expect("a grant");
        let words = |extra: Option<&str>| {
            let list = NvList::new()
                .with("hold", Value::Boolean)
                .with("release", Value::Boolean);
            Value::NvList(match extra {
                Some(word) => list.with(word, Value::Boolean),
                None => list,
            })
        };
        let answer = |extra| {
            NvList::new().with(
                "data/srv",
                Value::NvList(
                    NvList::new()
                        .with("ul$1000", words(None))
                        .with("ud$1000", words(extra)),
                ),
            )
        };
        let exact = read(&answer(None)).expect("read");
        assert!(grant.is_held_by(&exact));
        let widened = read(&answer(Some("send"))).expect("read");
        assert_eq!(widened[1].foreign, vec!["send".to_owned()]);
        assert!(!grant.is_held_by(&widened));
        let only_local = Grant::new(1000, Scope::Local, permissions).expect("a grant");
        assert!(only_local.is_held_by(&widened));
        let narrower =
            Grant::new(1000, Scope::Both, Permissions::of(&[Permission::Hold])).expect("a grant");
        assert!(!narrower.is_held_by(&exact));
        let another = Grant::new(1001, Scope::Local, permissions).expect("a grant");
        assert!(!another.is_held_by(&exact));
        let kinds = NvList::new().with(
            "data",
            Value::NvList(
                NvList::new()
                    .with("gd$5", words(None))
                    .with("el$", words(None))
                    .with("s-$@set", words(None))
                    .with("ul$x", words(None)),
            ),
        );
        let read_kinds = read(&kinds).expect("read");
        let whom: Vec<(Who, char)> = read_kinds.iter().map(|g| (g.who.clone(), g.mark)).collect();
        assert_eq!(
            whom,
            [
                (Who::Group(5), 'd'),
                (Who::Everyone, 'l'),
                (Who::Other("s-$@set".to_owned()), '-'),
                (Who::Other("ul$x".to_owned()), 'l'),
            ]
        );
        assert!(read_kinds.iter().all(|granted| granted.on == "data"));
        assert_eq!(
            read(&NvList::new().with("data", Value::Uint64(1))),
            Err(Unlisted {
                name: "data".to_owned()
            })
        );
        assert_eq!(
            read(&NvList::new().with(
                "data",
                Value::NvList(NvList::new().with("ul$1", Value::Boolean))
            )),
            Err(Unlisted {
                name: "ul$1".to_owned()
            })
        );
    }

    /// Verifies: REQ-ZFS-17. Technique: partition. Oracle: specification.
    ///
    /// A grant taken away is gone from `dsl_deleg_get()`'s answer only
    /// where the user holds none of its permissions in any place it names:
    /// one permission left, in either place, keeps it; another user's, a
    /// place it did not name, and permissions it did not hold leave it
    /// gone.
    #[test]
    fn a_grant_taken_away_is_gone_only_where_none_of_it_is_held_any_more() {
        let permissions = Permissions::of(&[Permission::Hold, Permission::Release]);
        let grant = Grant::new(1000, Scope::Both, permissions).expect("a grant");
        let answer = |key: &str, word: &str| {
            read(
                &NvList::new().with(
                    "data/srv",
                    Value::NvList(
                        NvList::new()
                            .with(key, Value::NvList(NvList::new().with(word, Value::Boolean))),
                    ),
                ),
            )
            .expect("read")
        };
        assert!(grant.is_gone_from(&[]));
        assert!(!grant.is_gone_from(&answer("ul$1000", "hold")));
        assert!(!grant.is_gone_from(&answer("ud$1000", "release")));
        assert!(grant.is_gone_from(&answer("ul$1001", "hold")));
        assert!(grant.is_gone_from(&answer("ul$1000", "send")));
        assert!(grant.is_gone_from(&answer("gl$1000", "hold")));
        let local = Grant::new(1000, Scope::Local, permissions).expect("a grant");
        assert!(local.is_gone_from(&answer("ud$1000", "hold")));
        assert!(!local.is_gone_from(&answer("ul$1000", "hold")));
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// Verifies: REQ-ZFS-17. Technique: property. Oracle: relation.
        ///
        /// Any grant written, answered as the kernel keeps it under the
        /// dataset, reads back as held.
        #[test]
        fn any_grant_written_reads_back_as_held(user in 0_u32..70_000, bits in 1_u16..1024, scope in prop::sample::select(vec![Scope::Local, Scope::Descendants, Scope::Both])) {
            let permissions = Permissions::of(&EVERY.into_iter().filter(|p| bits & p.bit() != 0).collect::<Vec<_>>());
            let grant = Grant::new(user, scope, permissions).expect("a grant");
            let answer = NvList::new().with("pool/a", Value::NvList(grant.list()));
            assert!(grant.is_held_by(&read(&answer).expect("read")));
        }

        /// Verifies: REQ-ZFS-17. Technique: property. Oracle: relation.
        ///
        /// Any grant written is not gone from what holds it, and is gone
        /// from an answer of none.
        #[test]
        fn any_grant_written_is_not_gone_until_nothing_holds_it(user in 0_u32..70_000, bits in 1_u16..1024, scope in prop::sample::select(vec![Scope::Local, Scope::Descendants, Scope::Both])) {
            let permissions = Permissions::of(&EVERY.into_iter().filter(|p| bits & p.bit() != 0).collect::<Vec<_>>());
            let grant = Grant::new(user, scope, permissions).expect("a grant");
            let answer = NvList::new().with("pool/a", Value::NvList(grant.list()));
            assert!(!grant.is_gone_from(&read(&answer).expect("read")));
            assert!(grant.is_gone_from(&read(&NvList::new()).expect("read")));
        }
    }
}
