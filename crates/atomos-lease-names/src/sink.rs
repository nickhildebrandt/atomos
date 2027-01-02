// SPDX-License-Identifier: Apache-2.0

//! The names told to the resolver: Unbound, over its control socket, by
//! atomos's own client (decision 0313) -- each name's records added as data
//! Unbound answers itself (`local_datas`), and a name's records taken away
//! again (`local_datas_remove`) once the name is given no more or given to
//! another address. Never a byte of Kea's: every record is of a name the
//! policy built and of an address Kea leased.
//!
//! Unbound forgets what it was told whenever it reads its configuration
//! again -- a reload, a start -- and is told everything again then
//! ([`tell`]'s `whole`): the program is reloaded after the resolver's own
//! reload is done (`Type=notify-reload`, ordered after it), and starts after
//! the resolver is ready, so that what it tells reaches the resolver that
//! reads no configuration again before its next reload.

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::time::Duration;

use atomos_dns::name::Name;
use atomos_unbound_control::command::{Command, Data, Record};
use atomos_unbound_control::reply::Reply;

use crate::policy::Named;

/// How long a name told may be kept by whoever asked: five minutes, as
/// every name the resolver answers for a network (`atomos_modules::unbound::TTL`
/// is this), so that a renumbered machine is found again within a coffee.
pub const TTL: u32 = 300;

/// How long the resolver is given to take one command and answer it: a
/// moment for a resolver that answers, and a bound for one that hangs.
pub const PATIENCE: Duration = Duration::from_secs(10);

/// What the names are told to: Unbound, or a test's stand-in.
pub trait Resolver {
    /// `command` given, and the resolver's answer.
    ///
    /// # Errors
    ///
    /// Where it was not given or its answer not read.
    fn tell(&mut self, command: &Command) -> Result<Reply, atomos_unbound_control::Error>;
}

/// Unbound, at its control socket.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Unbound {
    /// Its control socket.
    pub socket: PathBuf,
}

impl Resolver for Unbound {
    fn tell(&mut self, command: &Command) -> Result<Reply, atomos_unbound_control::Error> {
        atomos_unbound_control::tell(&self.socket, command, PATIENCE)
    }
}

/// Why the resolver was not told.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// The command was not given, or its answer not read.
    #[error("the resolver was not told the names of the leases")]
    Unreached(#[from] atomos_unbound_control::Error),
    /// The resolver refused it.
    #[error("the resolver refused the names of the leases: {said}")]
    Refused {
        /// What it said.
        said: String,
    },
}

/// The records `named` is answered by, each name's together: a name given,
/// at its lease's address; an alias, at its machine's; and a lease's
/// address, by its name.
#[must_use]
pub fn records(named: &Named) -> BTreeMap<Name, Vec<Record>> {
    let mut out: BTreeMap<Name, Vec<Record>> = BTreeMap::new();
    let mut add = |name: Name, data: Data| {
        out.entry(name.clone()).or_default().push(Record {
            name,
            ttl: TTL,
            data,
        });
    };
    for (name, holder) in &named.holders {
        add(name.clone(), Data::A(holder.address));
        add(Name::reverse(holder.address), Data::Ptr(name.clone()));
    }
    for (alias, address) in &named.aliases {
        add(alias.clone(), Data::A(*address));
    }
    out
}

/// `resolver` told `wanted`, where it holds `told` of the program's: each
/// name of `told` it is to answer differently or no more taken away, then
/// each name of `wanted` it does not hold as wanted added -- every one,
/// where it holds none any more (`whole`: it read its configuration again).
///
/// How a round is told is a promise to atomos-testd's name claims
/// (`name-refused`, `name-held`, its `probe::names`): what the round takes
/// back in one `local_datas_remove`, then every record it gives or gives
/// anew in one `local_datas`, in the names' order ([`Name`]'s, label by
/// label from the root) -- and the rounds follow Kea's file in the order
/// of its lines ([`crate::program`]). The prober judges a client's name
/// once the resolver answers the name of a witness -- a client of its own
/// that asked after that client, for a name of the same domain that sorts
/// after the one asked for -- and the round that named the witness, or
/// one before it, told the client's name first. Told name by name, or out
/// of that order, a witness could be answered before a name wrongly given,
/// and a name claim would hold on a router that gives the name away; a test
/// below holds the order.
///
/// # Errors
///
/// [`Error`], at the first command not done; what came before stays told.
pub fn tell(
    resolver: &mut dyn Resolver,
    told: &BTreeMap<Name, Vec<Record>>,
    wanted: &BTreeMap<Name, Vec<Record>>,
    whole: bool,
) -> Result<(), Error> {
    let gone: Vec<Name> = told
        .iter()
        .filter(|(name, records)| wanted.get(*name) != Some(*records))
        .map(|(name, _)| name.clone())
        .collect();
    if !gone.is_empty() {
        given(resolver, &Command::LocalDatasRemove(gone))?;
    }
    let new: Vec<Record> = wanted
        .iter()
        .filter(|(name, records)| whole || told.get(*name) != Some(*records))
        .flat_map(|(_, records)| records.iter().cloned())
        .collect();
    if !new.is_empty() {
        given(resolver, &Command::LocalDatas(new))?;
    }
    Ok(())
}

/// `command` given to `resolver`, and done.
fn given(resolver: &mut dyn Resolver, command: &Command) -> Result<(), Error> {
    match resolver.tell(command)? {
        Reply::Done => Ok(()),
        Reply::Said(said) | Reply::Refused(said) => Err(Error::Refused { said }),
    }
}

#[cfg(test)]
mod tests {
    use std::collections::{BTreeMap, BTreeSet};
    use std::net::Ipv4Addr;

    use atomos_dns::name::Name;
    use atomos_unbound_control::command::{Command, Data, Record};
    use atomos_unbound_control::reply::Reply;

    use super::{Error, Resolver, TTL, records, tell};
    use crate::policy::{Holder, Named};

    fn name(text: &str) -> Name {
        text.parse()
            .unwrap_or_else(|error| panic!("{text}: {}", atomos_error::said(&error)))
    }

    /// A resolver that keeps what it is told and answers with `reply`.
    #[derive(Debug, Default)]
    struct Kept {
        commands: Vec<Command>,
        reply: Option<Reply>,
        unreached: bool,
    }

    impl Resolver for Kept {
        fn tell(&mut self, command: &Command) -> Result<Reply, atomos_unbound_control::Error> {
            if self.unreached {
                return Err(atomos_unbound_control::Error::Unanswered {
                    within: std::time::Duration::ZERO,
                });
            }
            self.commands.push(command.clone());
            Ok(self.reply.clone().unwrap_or(Reply::Done))
        }
    }

    fn a(text: &str, host: u8) -> Record {
        Record {
            name: name(text),
            ttl: TTL,
            data: Data::A(Ipv4Addr::new(192, 168, 10, host)),
        }
    }

    fn ptr(host: u8, text: &str) -> Record {
        Record {
            name: name(&format!("{host}.10.168.192.in-addr.arpa")),
            ttl: TTL,
            data: Data::Ptr(name(text)),
        }
    }

    fn named(holders: &[(&str, u8)], aliases: &[(&str, u8)]) -> Named {
        Named {
            holders: holders
                .iter()
                .map(|(text, host)| {
                    (
                        name(text),
                        Holder {
                            address: Ipv4Addr::new(192, 168, 10, *host),
                            hardware: None,
                        },
                    )
                })
                .collect(),
            aliases: aliases
                .iter()
                .map(|(text, host)| (name(text), Ipv4Addr::new(192, 168, 10, *host)))
                .collect(),
            refusals: BTreeSet::new(),
        }
    }

    #[test]
    fn a_name_is_answered_by_its_address_its_aliases_by_the_same_and_the_address_by_it() {
        let records = records(&named(
            &[("desk.lan.example.com", 100)],
            &[("desk.example.com", 100)],
        ));
        assert_eq!(
            records,
            BTreeMap::from([
                (name("desk.example.com"), vec![a("desk.example.com", 100)]),
                (
                    name("desk.lan.example.com"),
                    vec![a("desk.lan.example.com", 100)]
                ),
                (
                    name("100.10.168.192.in-addr.arpa"),
                    vec![ptr(100, "desk.lan.example.com")]
                ),
            ])
        );
    }

    #[test]
    fn only_what_changed_is_told_and_everything_once_the_resolver_forgot() {
        let before = records(&named(
            &[
                ("desk.lan.example.com", 100),
                ("laptop.lan.example.com", 101),
            ],
            &[],
        ));
        // The laptop moved to another address; a phone came.
        let after = records(&named(
            &[
                ("desk.lan.example.com", 100),
                ("laptop.lan.example.com", 102),
                ("phone.lan.example.com", 103),
            ],
            &[],
        ));
        let mut resolver = Kept::default();
        assert!(tell(&mut resolver, &before, &after, false).is_ok());
        assert_eq!(
            resolver.commands,
            [
                Command::LocalDatasRemove(vec![
                    name("101.10.168.192.in-addr.arpa"),
                    name("laptop.lan.example.com"),
                ]),
                Command::LocalDatas(vec![
                    ptr(102, "laptop.lan.example.com"),
                    ptr(103, "phone.lan.example.com"),
                    a("laptop.lan.example.com", 102),
                    a("phone.lan.example.com", 103),
                ]),
            ]
        );
        // Nothing changed: nothing told.
        let mut resolver = Kept::default();
        assert!(tell(&mut resolver, &after, &after, false).is_ok());
        assert_eq!(resolver.commands, Vec::<Command>::new());
        // The resolver forgot: every record told again.
        let mut resolver = Kept::default();
        assert!(tell(&mut resolver, &after, &after, true).is_ok());
        assert_eq!(
            resolver.commands,
            [Command::LocalDatas(
                after.values().flatten().cloned().collect()
            )]
        );
    }

    /// Verifies: M5.296 (the prober's name claims judged at the router's
    /// naming of a witness). Requirement: a round's records reach the
    /// resolver in one telling after what it takes back, in the names'
    /// order -- the order atomos-testd's witness leans on. Technique: a
    /// round that takes a name back, gives a name, moves one and names a
    /// witness beside a name of the domain above, told by a resolver that
    /// keeps its commands. Oracle: [`tell`]'s description.
    #[test]
    fn a_round_is_told_in_one_telling_after_what_it_takes_back_in_the_names_order() {
        let before = records(&named(
            &[
                ("desk.lan.example.com", 100),
                ("laptop.lan.example.com", 101),
            ],
            &[],
        ));
        // The desk gone, the laptop moved, a client asking for a name
        // that was wrongly given, and the witness that asked after it.
        let after = records(&named(
            &[
                ("laptop.lan.example.com", 102),
                ("wpad.lan.example.com", 103),
                ("zz-witness-0a1b2c3d4e5f.lan.example.com", 104),
            ],
            &[("mail.example.com", 103)],
        ));
        let mut resolver = Kept::default();
        assert!(tell(&mut resolver, &before, &after, false).is_ok());
        let [
            Command::LocalDatasRemove(removed),
            Command::LocalDatas(added),
        ] = &resolver.commands[..]
        else {
            panic!(
                "not one taking back and one telling: {:?}",
                resolver.commands
            )
        };
        assert_eq!(
            removed,
            &[
                name("100.10.168.192.in-addr.arpa"),
                name("101.10.168.192.in-addr.arpa"),
                name("desk.lan.example.com"),
                name("laptop.lan.example.com"),
            ]
        );
        // Every record in the names' order, the witness's after the name
        // given under its domain -- and the domain above's `mail` after
        // both, label by label from the root, though its text sorts first.
        assert!(
            added.is_sorted_by(|one, next| one.name <= next.name),
            "{added:?}"
        );
        let at = |text: &str| {
            added
                .iter()
                .position(|record| record.name == name(text) && matches!(record.data, Data::A(_)))
                .unwrap_or_else(|| panic!("{text} is not told: {added:?}"))
        };
        let witness = at("zz-witness-0a1b2c3d4e5f.lan.example.com");
        assert!(at("wpad.lan.example.com") < witness);
        assert!(at("laptop.lan.example.com") < witness);
        assert!(witness < at("mail.example.com"));
        assert_eq!(added.len(), 7, "{added:?}");
    }

    #[test]
    fn a_command_not_done_is_said_and_ends_the_telling() {
        let after = records(&named(&[("desk.lan.example.com", 100)], &[]));
        let mut refusing = Kept {
            reply: Some(Reply::Refused("error out of memory\n".to_owned())),
            ..Kept::default()
        };
        let refused = tell(&mut refusing, &BTreeMap::new(), &after, false);
        assert!(
            matches!(&refused, Err(Error::Refused { said }) if said == "error out of memory\n"),
            "{refused:?}"
        );
        let mut saying = Kept {
            reply: Some(Reply::Said("added 1 datas\n".to_owned())),
            ..Kept::default()
        };
        let said = tell(&mut saying, &after, &BTreeMap::new(), false);
        assert!(matches!(said, Err(Error::Refused { .. })), "{said:?}");
        assert_eq!(saying.commands.len(), 1, "nothing after the first");
        let mut unreached = Kept {
            unreached: true,
            ..Kept::default()
        };
        let unreachable = tell(&mut unreached, &BTreeMap::new(), &after, false);
        assert!(
            matches!(unreachable, Err(Error::Unreached(_))),
            "{:?}",
            unreachable.map_err(|error| atomos_error::said(&error))
        );
    }
}
