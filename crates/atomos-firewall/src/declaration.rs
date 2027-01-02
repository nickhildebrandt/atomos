// SPDX-License-Identifier: Apache-2.0

//! What the build declares of the table the owner holds: the table's
//! family and name, and each set with the users whose programs may ask for
//! its elements -- the build's expectation, which the owner declares to the
//! kernel, reads back against, and admits requests by.
//!
//! **One writer a set's elements answer to.** A set a program may ask for
//! is one the kernel and the owner alone change: never `dynamic` -- a rule
//! that adds elements as packets pass would add behind the owner's
//! read-back -- and never `interval`, whose ranges are written whole by the
//! feeds' loader, not element by element; nor `constant`, which the kernel
//! keeps as the ruleset gave it. A declaration that lists writers for such
//! a set is refused where it is made ([`Declaration::new`]), so no request
//! can reach one.
//!
//! **Bounded, and as the kernel keeps it.** A set with writers declares
//! the most elements it holds, so that no writer grows the owner's memory
//! without end; and every set is declared as `nf_tables` takes it and
//! reads it back the same -- a default timeout only on a set that takes
//! timeouts and is not constant, in whole seconds (the kernel keeps it in
//! its ticks), and neither a timeout nor a size of nought, which the kernel
//! keeps as none.

use std::collections::{BTreeMap, BTreeSet};

use atomos_netlink::nftables::TableName;
use atomos_netlink::nftables::sets::Set;

/// A set the build declares, and the users that may ask for its elements.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Declared {
    /// The set, as the kernel is to hold it.
    pub set: Set,
    /// The users, by their numbers, whose programs may ask the owner to
    /// add or take its elements; none for a set the owner alone fills.
    pub writers: BTreeSet<u32>,
}

/// Why a declaration cannot be the owner's.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Refusal {
    /// A set declared twice.
    #[error("set {0:?} is declared twice")]
    Twice(String),
    /// A set some program may ask for that the kernel or the ruleset
    /// changes too, or whose elements are ranges.
    #[error("set {0:?} has writers, and is dynamic, constant or of ranges")]
    Unwritable(String),
    /// A writer that is root: root asks through the typed emergency
    /// requests, never as a set's writer.
    #[error("set {0:?} names root among its writers")]
    Root(String),
    /// A set with writers that declares no most elements it holds.
    #[error("set {0:?} has writers and no size")]
    Unbounded(String),
    /// A size of nought, which the kernel keeps as none.
    #[error("set {0:?} has a size of nought")]
    Size(String),
    /// A default timeout the kernel refuses or does not keep as declared:
    /// on a set that takes no timeouts or is constant, of nought, or not
    /// whole milliseconds, which the kernel counts it in.
    #[error("set {0:?} has a timeout the kernel does not keep as declared")]
    Timeout(String),
    /// Flags the kernel refuses together: a constant set whose elements
    /// time out.
    #[error("set {0:?} is constant and its elements time out")]
    Flags(String),
}

/// The table the owner holds and its sets, by name.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Declaration {
    table: TableName,
    sets: BTreeMap<String, Declared>,
}

impl Declaration {
    /// The declaration of `table` with `sets`.
    ///
    /// # Errors
    ///
    /// [`Refusal`] for a set declared twice, a set with writers that is
    /// dynamic, constant or of ranges or has no size, root among a set's
    /// writers, and a set the kernel would refuse or keep otherwise than
    /// declared.
    pub fn new(table: TableName, sets: Vec<Declared>) -> Result<Self, Refusal> {
        let mut by_name = BTreeMap::new();
        for declared in sets {
            let name = declared.set.name.clone();
            let set = &declared.set;
            if set.flags.constant && set.flags.timeout {
                return Err(Refusal::Flags(name));
            }
            if let Some(timeout) = set.timeout
                && (!set.flags.timeout
                    || timeout.is_zero()
                    || !timeout.subsec_nanos().is_multiple_of(1_000_000))
            {
                return Err(Refusal::Timeout(name));
            }
            match set.size {
                Some(0) => return Err(Refusal::Size(name)),
                None if !declared.writers.is_empty() => return Err(Refusal::Unbounded(name)),
                _ => {}
            }
            if !declared.writers.is_empty() {
                let flags = declared.set.flags;
                if flags.dynamic || flags.constant || flags.interval {
                    return Err(Refusal::Unwritable(name));
                }
                if declared.writers.contains(&0) {
                    return Err(Refusal::Root(name));
                }
            }
            if by_name.insert(name.clone(), declared).is_some() {
                return Err(Refusal::Twice(name));
            }
        }
        Ok(Self {
            table,
            sets: by_name,
        })
    }

    /// The table.
    #[must_use]
    pub fn table(&self) -> &TableName {
        &self.table
    }

    /// The set named `name`, where the build declared one.
    #[must_use]
    pub fn set(&self, name: &str) -> Option<&Declared> {
        self.sets.get(name)
    }

    /// Every set, by name.
    pub fn sets(&self) -> impl Iterator<Item = &Declared> {
        self.sets.values()
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;
    use std::time::Duration;

    use atomos_netlink::nftables::sets::{Field, Flags, Key, Set};
    use atomos_netlink::nftables::{TableFamily, TableName};

    use super::{Declaration, Declared, Refusal};

    fn declared(name: &str, flags: Flags, writers: &[u32]) -> Declared {
        Declared {
            set: Set {
                name: name.to_owned(),
                key: Key::of(Field::Ipv4),
                flags,
                timeout: None,
                size: Some(64),
                gc_interval: None,
            },
            writers: writers.iter().copied().collect::<BTreeSet<_>>(),
        }
    }

    fn atomos() -> TableName {
        TableName {
            family: TableFamily::Inet,
            name: "atomos".to_owned(),
        }
    }

    /// Verifies: REQ-FIREWALL-229. Technique: partition. Oracle:
    /// specification, the one writer a set's elements answer to.
    /// A set with writers is neither dynamic, constant nor of ranges, and
    /// root is no writer; a set the owner alone fills may be any of them;
    /// a name is declared once.
    #[test]
    fn a_set_with_writers_is_one_the_owner_alone_changes() {
        for flags in [
            Flags {
                dynamic: true,
                ..Flags::default()
            },
            Flags {
                constant: true,
                ..Flags::default()
            },
            Flags {
                interval: true,
                ..Flags::default()
            },
        ] {
            assert_eq!(
                Declaration::new(atomos(), vec![declared("s", flags, &[1000])]),
                Err(Refusal::Unwritable("s".to_owned()))
            );
            assert!(Declaration::new(atomos(), vec![declared("s", flags, &[])]).is_ok());
        }
        assert_eq!(
            Declaration::new(atomos(), vec![declared("s", Flags::default(), &[0])]),
            Err(Refusal::Root("s".to_owned()))
        );
        assert_eq!(
            Declaration::new(
                atomos(),
                vec![
                    declared("s", Flags::default(), &[]),
                    declared("s", Flags::default(), &[])
                ]
            ),
            Err(Refusal::Twice("s".to_owned()))
        );
        let timed = Flags {
            timeout: true,
            ..Flags::default()
        };
        let declaration =
            Declaration::new(atomos(), vec![declared("attested", timed, &[1000, 1001])])
                .expect("a declaration");
        assert_eq!(declaration.table(), &atomos());
        assert_eq!(declaration.sets().count(), 1);
        assert!(declaration.set("attested").is_some() && declaration.set("steer").is_none());
        for refusal in [
            Refusal::Twice("s".to_owned()),
            Refusal::Unwritable("s".to_owned()),
            Refusal::Root("s".to_owned()),
            Refusal::Unbounded("s".to_owned()),
            Refusal::Size("s".to_owned()),
            Refusal::Timeout("s".to_owned()),
            Refusal::Flags("s".to_owned()),
        ] {
            assert!(refusal.to_string().contains("\"s\""));
        }
    }

    /// Verifies: REQ-FIREWALL-229. Technique: boundary. Oracle:
    /// specification, `nf_tables_newset`: the kernel refuses a constant set
    /// whose elements time out and a default timeout on a set that takes
    /// none, keeps a timeout in its ticks and a nought as none.
    /// A set with writers declares its size, of at least one; a default
    /// timeout is whole seconds, at least one, on a set that takes
    /// timeouts and is not constant.
    #[test]
    fn a_set_is_declared_bounded_and_as_the_kernel_keeps_it() {
        // A second in the milliseconds the kernel's attribute says a set's
        // timeout in.
        const SECOND: u64 = 1000;
        let timed = Flags {
            timeout: true,
            ..Flags::default()
        };
        let with = |flags: Flags, timeout: Option<Duration>, size: Option<u32>, writers: &[u32]| {
            let mut set = declared("s", flags, writers);
            set.set.timeout = timeout;
            set.set.size = size;
            Declaration::new(atomos(), vec![set]).map(|_| ())
        };
        let refused = |refusal: fn(String) -> Refusal| Err(refusal("s".to_owned()));
        assert_eq!(
            with(timed, None, None, &[1000]),
            refused(Refusal::Unbounded)
        );
        assert_eq!(with(timed, None, None, &[]), Ok(()));
        assert_eq!(with(timed, None, Some(0), &[]), refused(Refusal::Size));
        assert_eq!(with(timed, None, Some(1), &[1000]), Ok(()));
        // A millisecond, the kernel's unit, and a microsecond either side
        // of it.
        let second = Duration::from_millis(SECOND);
        let millisecond = second / 1000;
        let microsecond = millisecond / 1000;
        let short = millisecond
            .checked_sub(microsecond)
            .expect("a millisecond is longer");
        for timeout in [Duration::ZERO, short, millisecond + microsecond] {
            assert_eq!(
                with(timed, Some(timeout), None, &[]),
                refused(Refusal::Timeout),
                "{timeout:?}"
            );
        }
        for timeout in [millisecond, second + millisecond, second] {
            assert_eq!(with(timed, Some(timeout), None, &[]), Ok(()), "{timeout:?}");
        }
        assert_eq!(
            with(Flags::default(), Some(second), None, &[]),
            refused(Refusal::Timeout)
        );
        let constant_timed = Flags {
            constant: true,
            timeout: true,
            ..Flags::default()
        };
        assert_eq!(
            with(constant_timed, None, None, &[]),
            refused(Refusal::Flags)
        );
    }
}
