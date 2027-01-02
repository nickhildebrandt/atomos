// SPDX-License-Identifier: Apache-2.0

//! The owner's socket: the table taken -- created owned and persistent, or
//! adopted where an earlier owner left it --, every declared set declared
//! in the same transaction, and both read back against the declaration;
//! then each admitted change applied as one transaction and read back.
//!
//! **What the kernel holds is what is read back, never what was sent.**
//! A change is answered held only where the set's dump, asked after the
//! commit, holds every element added and none taken away; the table is
//! taken only where a dump says it is owned by this socket's port and
//! persistent, and holds every declared set as declared ([`Drift`]).
//!
//! The socket never waits: `nf_tables` answers a batch within the
//! `sendmsg` that carries it and each part of a dump within the receive
//! before it, so an answer missing when it is read is a fault said at once
//! ([`Failed::Unanswered`]), never waited for. Its buffers are made as
//! large as each transaction and its answers need before it is sent
//! ([`Room`]): within the system's ceilings by any process, beyond them
//! forced by the owner's `CAP_NET_ADMIN` ([`Failed::Room`]). A dump the
//! kernel says it changed meanwhile is asked again
//! ([`atomos_netlink::redumped`]).
//!
//! **The orphan's window.** Between the owner's exit and its adoption the
//! kernel guards the table no more: another socket may change it or adopt
//! it first. A take that finds the table owned by another socket says so,
//! with that socket's port ([`Failed::Adopted`]). The program closes the
//! window: it keeps its socket in systemd's file-descriptor store and
//! takes the table on it again at its next start ([`Owner::take_on`]), so
//! that the socket that owns the table never closes while the machine
//! runs (M21.59).
//!
//! **Drift, said.** Beside the declared table and its sets ([`drift`]),
//! every other table of the namespace is drift ([`undeclared`]): a program
//! with `CAP_NET_ADMIN` may make a table of its own beside the owner's,
//! which the kernel's ownership does not refuse ([`Owner::report`]).

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use std::time::Duration;

use atomos_netlink::flags::DUMP;
use atomos_netlink::nftables::batch::{Batch, Ownership, Refused, Room, Transaction, Unwritable};
use atomos_netlink::nftables::rules::{Dump, Listed, Position, ReadChain, ReadObject};
use atomos_netlink::nftables::sets::{Elements, Held, Read, Set, SetElements, Sets};
use atomos_netlink::nftables::{NfTables, Table, TableName, Tables};
use atomos_netlink::{Answer, Heard, Interrupted, Payload, Readable, Requests};
use atomos_syscall::net::netlink::{NETFILTER, SocketAddrNetlink, Switch};
use atomos_syscall::net::sockopt;
use atomos_syscall::net::{RecvFlags, Waiting};
use atomos_syscall_process::Errno;
use atomos_terminal_text::Foreign;

use crate::admission::Admitted;
use crate::compile::Compiled;
use crate::declaration::Declaration;
use crate::load::{self, Kernel, Plan};

/// The most bytes one datagram of an answer holds: a dump's part, as the
/// kernel fills one (`NLMSG_GOODSIZE` of a large page), or a refusal that
/// echoes its request's header alone.
const DATAGRAM: usize = 64 * 1024;

/// How the kernel's packet filter differs from the declaration: the
/// declared table and its sets ([`drift`]), and a table of the namespace
/// no one declared ([`undeclared`]).
///
/// Said to a person by its `Display`, a sentence of its own; a name the
/// kernel holds -- which another socket may have written -- quoted in
/// atomos's one form ([`Foreign::quoted`]); several joined by a semicolon
/// ([`said`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Drift {
    /// The table is not there.
    NoTable,
    /// The table is not owned by this socket, or not persistent.
    NotOwned,
    /// The table is dormant: its chains see no packet.
    Dormant,
    /// A declared set is not there.
    Missing(String),
    /// A declared set is there declared otherwise.
    Otherwise(String),
    /// A set is there that the build did not declare.
    Undeclared(String),
    /// A chain of the ruleset not there as it declares it, or one there
    /// that it does not declare.
    Chain(String),
    /// A chain whose rules are not the ruleset's, in its order.
    Rules(String),
    /// An object of the ruleset not there as it declares it, or one there
    /// that it does not declare.
    Object(String),
    /// A set that does not hold the elements the ruleset gives it.
    Elements(String),
    /// A table of the namespace that the build did not declare: made by
    /// another program with `CAP_NET_ADMIN`, which the owner's table does
    /// not keep from making its own.
    Table {
        /// The table.
        table: TableName,
        /// The netlink port of the socket that owns it, where one does.
        owner: Option<u32>,
    },
}

impl fmt::Display for Drift {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let quoted = |name: &str| Foreign::new(name.as_bytes()).quoted();
        match self {
            Self::NoTable => formatter.write_str("the declared table is not there"),
            Self::NotOwned => formatter
                .write_str("the declared table is not owned by the owner's socket and persistent"),
            Self::Dormant => {
                formatter.write_str("the declared table is dormant: its chains see no packet")
            }
            Self::Missing(set) => {
                write!(formatter, "the declared set {} is not there", quoted(set))
            }
            Self::Otherwise(set) => write!(
                formatter,
                "set {} is there declared otherwise than the build declares it",
                quoted(set)
            ),
            Self::Undeclared(set) => write!(
                formatter,
                "set {} is there and the build does not declare it",
                quoted(set)
            ),
            Self::Chain(chain) => write!(
                formatter,
                "chain {} is not there as the ruleset declares it",
                quoted(chain)
            ),
            Self::Rules(chain) => write!(
                formatter,
                "the rules of chain {} are not the ruleset's",
                quoted(chain)
            ),
            Self::Object(object) => write!(
                formatter,
                "object {} is not there as the ruleset declares it",
                quoted(object)
            ),
            Self::Elements(set) => write!(
                formatter,
                "set {} does not hold the elements the ruleset gives it",
                quoted(set)
            ),
            Self::Table { table, owner } => {
                write!(
                    formatter,
                    "table {} {} is there and the build does not declare it",
                    table.family.word(),
                    quoted(&table.name)
                )?;
                match owner {
                    Some(port) => write!(formatter, ", owned by the socket of port {port}"),
                    None => Ok(()),
                }
            }
        }
    }
}

/// `drift` said as one text: each difference's sentence, joined by a
/// semicolon.
#[must_use]
pub fn said(drift: &[Drift]) -> String {
    drift
        .iter()
        .map(ToString::to_string)
        .collect::<Vec<_>>()
        .join("; ")
}

/// Why the owner could not do what it was asked.
#[derive(Debug, thiserror::Error)]
pub enum Failed {
    /// The socket could not be made, bound or used.
    #[error("the owner's socket failed")]
    Socket(#[source] Errno),
    /// The socket's buffers could not be made to hold a transaction and
    /// its answers: beyond the system's ceilings, without `CAP_NET_ADMIN`
    /// of the machine.
    #[error("the owner's socket cannot hold the transaction")]
    Room(#[source] Errno),
    /// A change could not be written: a name `nf_tables` does not hold, a
    /// value too long.
    #[error("a change could not be written")]
    Unwritable(#[from] Unwritable),
    /// The kernel refused the transaction.
    #[error(transparent)]
    Refused(#[from] Refused),
    /// The table is owned by another socket, which adopted it while it
    /// was orphaned.
    #[error("the table is owned by the socket of port {port}")]
    Adopted {
        /// The owning socket's netlink port.
        port: u32,
    },
    /// The kernel's answer to a dump could not be read, or ended in a
    /// refusal.
    #[error("the kernel's dump could not be read")]
    Dump(#[source] atomos_netlink::Error),
    /// The kernel changed what it dumped during every dump asked.
    #[error(transparent)]
    Interrupted(#[from] Interrupted),
    /// An answer had not come when it was read.
    #[error("the kernel's answer had not come when it was read")]
    Unanswered,
    /// An admitted change of a set the owner's declaration does not hold
    /// as it was admitted: no such set, no writers, or elements not of its
    /// key.
    #[error(
        "set {} is not declared as the change was admitted",
        Foreign::new(.0.as_bytes()).quoted()
    )]
    Undeclared(String),
    /// What the kernel holds after the take is not the declaration.
    #[error("the kernel's table is not the declaration: {}", said(.0))]
    NotHeld(Vec<Drift>),
    /// What the set holds after a change is not what it was to hold.
    #[error("set {} does not hold what was committed", Foreign::new(.0.as_bytes()).quoted())]
    NotApplied(String),
}

/// The owner: its socket, its requests' numbers and the declaration.
#[derive(Debug)]
pub struct Owner {
    socket: OwnedFd,
    requests: Requests,
    declaration: Declaration,
    /// The ruleset loaded, where the take loaded one: what the table's
    /// chains, rules, objects and sets' elements are held to.
    ruleset: Option<Compiled>,
    /// The port of the socket that owned the table as the take found it.
    found: Option<u32>,
}

impl Owner {
    /// The table of `declaration` taken on a new socket: created owned and
    /// persistent, or adopted from an earlier owner, its sets declared in
    /// the same transaction -- an adopted set declared as it is keeps its
    /// elements -- and read back.
    ///
    /// # Errors
    ///
    /// [`Failed`]: the socket; [`Failed::Adopted`] where another socket
    /// owns the table; the kernel's refusal -- `EOPNOTSUPP` where the table
    /// was declared without an owner, `EEXIST` where a set is there
    /// declared otherwise --; and [`Failed::NotHeld`] where the read-back
    /// differs from the declaration.
    pub fn take(declaration: Declaration) -> Result<Self, Failed> {
        Self::take_on(Self::opened()?, declaration)
    }

    /// A new socket of `nf_tables`, bound to a port the kernel chooses:
    /// the socket [`Owner::take_on`] takes the table on, and which the
    /// program keeps in systemd's file-descriptor store, so that its next
    /// start takes the table on the same socket.
    ///
    /// # Errors
    ///
    /// [`Failed::Socket`] where the socket cannot be made or bound.
    pub fn opened() -> Result<OwnedFd, Failed> {
        let socket = atomos_syscall::net::netlink::socket(NETFILTER, Waiting::Returns)
            .map_err(Failed::Socket)?;
        atomos_syscall::net::bind(&socket, &SocketAddrNetlink::new(0, 0))
            .map_err(Failed::Socket)?;
        Ok(socket)
    }

    /// The table of `declaration` taken on `socket`, a socket of
    /// `nf_tables` bound already -- one [`Owner::opened`] made, kept across
    /// a restart in systemd's file-descriptor store --: as
    /// [`Owner::take`] takes it on a new one. A socket that owns the table
    /// already declares it again, and holds it throughout: the table is
    /// never an orphan between the two owners.
    ///
    /// # Errors
    ///
    /// As [`Owner::take`]; [`Failed::Socket`] where `socket` is no socket
    /// of `nf_tables`, or what it holds unread cannot be taken away.
    pub fn take_on(socket: OwnedFd, declaration: Declaration) -> Result<Self, Failed> {
        Self::take_loading(socket, declaration, None)
    }

    /// The table of `declaration` taken on `socket` as [`Owner::take_on`]
    /// takes it, with `ruleset` loaded in the same transaction: a table of
    /// its name no socket owns -- one nft loaded -- taken away and made
    /// again owned; the sets there as declared kept with their elements,
    /// and only the chains, rules, objects and sets that differ made again
    /// ([`load::plan`]); then the whole read back against the ruleset.
    ///
    /// # Errors
    ///
    /// As [`Owner::take_on`]; [`Failed::NotHeld`] where the read-back
    /// differs from the ruleset.
    pub fn take_loading(
        socket: OwnedFd,
        declaration: Declaration,
        ruleset: Option<Compiled>,
    ) -> Result<Self, Failed> {
        if sockopt::socket_protocol(&socket).map_err(Failed::Socket)? != Some(NETFILTER) {
            return Err(Failed::Socket(Errno::PROTONOSUPPORT));
        }
        let address = atomos_syscall::net::getsockname(&socket).map_err(Failed::Socket)?;
        SocketAddrNetlink::try_from(address).map_err(Failed::Socket)?;
        // What an earlier owner on the socket left unread -- it ended
        // between a request and its answer -- would be read as the answer
        // to a request of the same number: taken away first.
        let mut buffer = vec![0; DATAGRAM];
        let ended = loop {
            if let Err(errno) = atomos_syscall::net::recv(&socket, &mut buffer, RecvFlags::DONTWAIT)
            {
                break errno;
            }
        };
        // Nothing more queued; any other answer -- an overrun of the
        // queue (`ENOBUFS`) -- is the socket's, said, and the next start
        // finds it cleared.
        (ended == Errno::AGAIN)
            .then_some(())
            .ok_or(Failed::Socket(ended))?;
        for switch in [
            Switch::ExtendedAcknowledgement,
            Switch::CappedAcknowledgement,
        ] {
            atomos_syscall::net::netlink::set_switch(&socket, switch, true)
                .map_err(Failed::Socket)?;
        }
        let mut owner = Self {
            socket,
            requests: Requests::default(),
            declaration,
            ruleset: None,
            found: None,
        };
        let held = owner.table()?;
        owner.found = held.as_ref().and_then(|held| held.owner);
        // A table no socket owns that is not persistent is one another
        // program loaded -- nft, from nftables.service --: taken away, and
        // made again owned, in the same transaction, where a ruleset is
        // loaded; a take of the sets alone is refused it (`EOPNOTSUPP`).
        // An orphan, which an owner left persistent, says no owner either,
        // and is adopted.
        let unowned = ruleset.is_some()
            && held
                .as_ref()
                .is_some_and(|held| !held.owned && !held.persist);
        let kernel = match (&ruleset, &held) {
            (Some(ruleset), Some(_)) if !unowned => owner.kernel(ruleset)?,
            _ => Kernel::default(),
        };
        let table = owner.declaration.table().clone();
        let sets = owner
            .declaration
            .sets()
            .map(|declared| declared.set.clone())
            .collect::<Vec<_>>();
        let mut batch = Batch::new(&mut owner.requests);
        if unowned {
            batch.delete_table(&table)?;
        }
        batch.table(&table, Ownership::OwnedPersistent)?;
        match &ruleset {
            Some(ruleset) => loading(&mut batch, &table, ruleset, &load::plan(ruleset, &kernel))?,
            None => {
                for set in &sets {
                    batch.declare(&table, set)?;
                }
            }
        }
        let transaction = batch.ended();
        match owner.commit(&transaction) {
            Err(Failed::Refused(refused))
                if refused.error().errno() == Some(Errno::PERM.raw_os_error()) =>
            {
                // The adopter's port, where the table can be read; the
                // refusal as the kernel said it where it cannot.
                let owner = owner.table().ok().flatten().and_then(|held| held.owner);
                return Err(owner.map_or(Failed::Refused(refused), |port| Failed::Adopted { port }));
            }
            answered => answered?,
        }
        owner.ruleset = ruleset;
        let drift = owner.drift()?;
        if drift.is_empty() {
            Ok(owner)
        } else {
            Err(Failed::NotHeld(drift))
        }
    }

    /// The port of the socket that owned the table as the take found it,
    /// before it was declared: the owner's own where a socket kept across
    /// a restart held it throughout; none where the table was not there or
    /// was an orphan.
    #[must_use]
    pub const fn found(&self) -> Option<u32> {
        self.found
    }

    /// The netlink port of the owner's socket: the table's owner as the
    /// kernel names it.
    ///
    /// # Errors
    ///
    /// [`Failed::Socket`] where the socket's address cannot be read.
    pub fn port(&self) -> Result<u32, Failed> {
        let address = atomos_syscall::net::getsockname(&self.socket).map_err(Failed::Socket)?;
        SocketAddrNetlink::try_from(address)
            .map(|address| address.port())
            .map_err(Failed::Socket)
    }

    /// The owner's socket, which the program hands systemd to keep.
    #[must_use]
    pub fn socket(&self) -> BorrowedFd<'_> {
        self.socket.as_fd()
    }

    /// The declaration the owner holds the table to.
    #[must_use]
    pub fn declaration(&self) -> &Declaration {
        &self.declaration
    }

    /// How the kernel's table differs from the declaration ([`drift`]).
    ///
    /// # Errors
    ///
    /// [`Failed`] where the socket or the kernel's dumps fail.
    pub fn drift(&mut self) -> Result<Vec<Drift>, Failed> {
        let port = self.port()?;
        let held = self.table()?;
        // A table that is not there has no sets to ask for.
        let request = Sets::of(self.declaration.table()).map_err(Unwritable::from)?;
        let dumped = held.is_some().then(|| self.dumped(&request));
        let sets: Vec<Read> = dumped.transpose()?.unwrap_or_default();
        let mut found = drift(&self.declaration, port, held.as_ref(), sets);
        if let Some(ruleset) = self.ruleset.take() {
            // No table (none but the owner takes it away): nothing held.
            let kernel = held
                .as_ref()
                .map_or(Ok(Kernel::default()), |_| self.kernel(&ruleset));
            let differences = kernel.map(|kernel| load::differences(&ruleset, &kernel));
            self.ruleset = Some(ruleset);
            found.extend(differences?);
        }
        Ok(found)
    }

    /// The ruleset the owner loaded, where it loaded one.
    #[must_use]
    pub fn ruleset(&self) -> Option<&Compiled> {
        self.ruleset.as_ref()
    }

    /// What the kernel holds of the table, as its dumps say it, with the
    /// elements of the sets `ruleset` gives elements or declares constant
    /// and of the rules' own sets.
    fn kernel(&mut self, ruleset: &Compiled) -> Result<Kernel, Failed> {
        let table = self.declaration.table().clone();
        let chains: Vec<ReadChain> =
            self.dumped(&Dump::chains(&table).map_err(Unwritable::from)?)?;
        let chains = chains
            .into_iter()
            .filter_map(|chain| match chain {
                ReadChain::Chain {
                    table: of, chain, ..
                } => (of == table.name).then(|| (chain.name.clone(), Some(chain))),
                ReadChain::Foreign { table: of, name } => {
                    (of == table.name).then_some((name, None))
                }
            })
            .collect();
        let rules: Vec<Listed> = self.dumped(&Dump::rules(&table).map_err(Unwritable::from)?)?;
        let objects: Vec<ReadObject> =
            self.dumped(&Dump::objects(&table).map_err(Unwritable::from)?)?;
        let objects = objects
            .into_iter()
            .map(|object| match object {
                ReadObject::Object { named, .. } => (
                    named.name.clone(),
                    named.object.kind().number(),
                    Some(named),
                ),
                ReadObject::Foreign { name, kind, .. } => (name, kind, None),
            })
            .collect();
        let sets: Vec<Read> = self.dumped(&Sets::of(&table).map_err(Unwritable::from)?)?;
        let sets: Vec<(String, Option<Set>)> = sets
            .into_iter()
            .filter_map(|set| match set {
                Read::Set { set, .. } => Some((set.name.clone(), Some(set))),
                Read::Foreign { name, .. } => Some((name, None)),
                Read::Anonymous { .. } => None,
            })
            .collect();
        let mut elements = BTreeMap::new();
        for name in Kernel::asked(ruleset, &sets, &rules) {
            let held = self
                .held(&name)?
                .into_iter()
                .map(|held| held.element)
                .collect();
            elements.insert(name, held);
        }
        Ok(Kernel {
            chains,
            rules,
            objects,
            sets,
            elements,
        })
    }

    /// `admitted` applied as one transaction -- its elements taken away,
    /// then those added -- and read back: every element added held, every
    /// element taken away and not added again gone.
    ///
    /// # Errors
    ///
    /// [`Failed::Undeclared`] for a change of a set the declaration does
    /// not hold as admitted; the kernel's refusal -- `ENFILE` where the set
    /// is full --; and [`Failed::NotApplied`] where the read-back differs.
    pub fn apply(&mut self, admitted: &Admitted) -> Result<(), Failed> {
        let set = admitted.set();
        let declared = self
            .declaration
            .set(set)
            .filter(|declared| !declared.writers.is_empty())
            .ok_or_else(|| Failed::Undeclared(set.to_owned()))?;
        let length = declared.set.key.length();
        let default = declared.set.timeout;
        if admitted
            .add()
            .iter()
            .chain(admitted.remove())
            .any(|element| element.key.len() != length || element.ends)
        {
            return Err(Failed::Undeclared(set.to_owned()));
        }
        let table = self.declaration.table().clone();
        let mut batch = Batch::new(&mut self.requests);
        batch
            .remove(&table, set, admitted.remove())?
            .add(&table, set, admitted.add())?;
        let transaction = batch.ended();
        self.commit(&transaction)?;
        let held = self.held(set)?;
        answered(applied(admitted, default, &held), set)
    }

    /// The keys of the elements `set` holds.
    ///
    /// # Errors
    ///
    /// [`Failed`] where the socket or the kernel's dump fails.
    pub fn elements(&mut self, set: &str) -> Result<Vec<Vec<u8>>, Failed> {
        Ok(self
            .held(set)?
            .into_iter()
            .map(|held| held.element.key)
            .collect())
    }

    /// The elements `set` holds, each with its timeout and what it has
    /// left, as the kernel's dump says them.
    fn held(&mut self, set: &str) -> Result<Vec<Held>, Failed> {
        let lists: Vec<Elements> = self
            .dumped(&SetElements::of(self.declaration.table(), set).map_err(Unwritable::from)?)?;
        Ok(lists.into_iter().flat_map(|list| list.elements).collect())
    }

    /// How the kernel's packet filter differs from the declaration: the
    /// declared table's drift ([`Owner::drift`]), then every table of the
    /// namespace no one declared ([`undeclared`]).
    ///
    /// # Errors
    ///
    /// [`Failed`] where the socket or the kernel's dumps fail.
    pub fn report(&mut self) -> Result<Vec<Drift>, Failed> {
        let mut drift = self.drift()?;
        let tables = self.tables()?;
        drift.extend(undeclared(&self.declaration, &tables));
        Ok(drift)
    }

    /// Every table of the namespace, of every family, as the kernel's dump
    /// says it.
    ///
    /// # Errors
    ///
    /// [`Failed`] where the socket or the kernel's dump fails.
    pub fn tables(&mut self) -> Result<Vec<Table>, Failed> {
        let tables: Vec<NfTables> = self.dumped(&Tables)?;
        Ok(tables
            .into_iter()
            .map(|NfTables::Table(held)| held)
            .collect())
    }

    /// The declared table as the kernel's dump says it, where it is there.
    fn table(&mut self) -> Result<Option<Table>, Failed> {
        let table = self.declaration.table().clone();
        Ok(self
            .tables()?
            .into_iter()
            .find(|held| held.family == table.family && held.name == table.name))
    }

    /// `transaction` sent in one datagram, on buffers made to hold it and
    /// its answers, and its answer read to its end.
    #[expect(
        clippy::disallowed_methods,
        reason = "asks the kernel's packet filter over netlink, the firewall owner's own family (ci/raw-datagram-senders.tsv)"
    )]
    fn commit(&mut self, transaction: &Transaction) -> Result<(), Failed> {
        self.make_room(transaction.room())?;
        atomos_syscall::net::sendto(
            &self.socket,
            transaction.bytes(),
            &SocketAddrNetlink::new(0, 0),
        )
        .map_err(Failed::Socket)?;
        let mut answer = transaction.answer();
        let mut buffer = vec![0; DATAGRAM];
        loop {
            let size = self.received(&mut buffer)?;
            if answer.read(&buffer[..size])? == Heard::Acknowledged {
                return Ok(());
            }
        }
    }

    /// The socket's buffers made to hold `room`: kept as they are where
    /// they do, asked within the system's ceilings, forced beyond them.
    fn make_room(&self, room: Room) -> Result<(), Failed> {
        let socket = &self.socket;
        widened(
            room.send,
            || sockopt::socket_send_buffer_size(socket),
            |size| sockopt::set_socket_send_buffer_size(socket, size),
            |size| sockopt::set_socket_send_buffer_size_forced(socket, size),
        )
        .and_then(|()| {
            widened(
                room.receive,
                || sockopt::socket_recv_buffer_size(socket),
                |size| sockopt::set_socket_recv_buffer_size(socket, size),
                |size| sockopt::set_socket_recv_buffer_size_forced(socket, size),
            )
        })
        .map_err(Failed::Room)
    }

    /// Every message of the dump `request` asks, asked again where the
    /// kernel changed what it dumped meanwhile.
    fn dumped<Q: Payload, T: Readable>(&mut self, request: &Q) -> Result<Vec<T>, Failed> {
        atomos_netlink::redumped(|| self.dumped_once(request))
    }

    /// Every message of one dump `request` asks, and the answer that read
    /// them.
    #[expect(
        clippy::disallowed_methods,
        reason = "asks the kernel's packet filter over netlink, the firewall owner's own family (ci/raw-datagram-senders.tsv)"
    )]
    fn dumped_once<Q: Payload, T: Readable>(
        &mut self,
        request: &Q,
    ) -> Result<(Vec<T>, Answer), Failed> {
        let request = self.requests.framed(request, DUMP);
        atomos_syscall::net::sendto(&self.socket, request.bytes(), &SocketAddrNetlink::new(0, 0))
            .map_err(Failed::Socket)?;
        let mut answer = request.answer();
        let mut buffer = vec![0; DATAGRAM];
        let mut read = Vec::new();
        loop {
            let size = self.received(&mut buffer)?;
            if answer
                .read(&buffer[..size], |message| read.push(message))
                .map_err(Failed::Dump)?
                == Heard::Dumped
            {
                return Ok((read, answer));
            }
        }
    }

    /// One datagram of an answer, which the kernel queued before it is
    /// read.
    fn received(&self, buffer: &mut [u8]) -> Result<usize, Failed> {
        atomos_syscall::net::recv(&self.socket, buffer, RecvFlags::empty())
            .map(|(size, _)| size)
            .map_err(unread)
    }
}

/// `ruleset` loaded into `table` by `batch` as `plan` says: what it takes
/// away first -- rules, chains, objects, sets --, then every set declared
/// and those `plan` fills given their elements, every object and chain
/// declared, and the rules of the chains `plan` places, each in its order.
fn loading(
    batch: &mut Batch<'_>,
    table: &TableName,
    ruleset: &Compiled,
    plan: &Plan,
) -> Result<(), Failed> {
    for (chain, handle) in &plan.delete_rules {
        batch.delete_rule(table, chain, *handle)?;
    }
    for chain in &plan.delete_chains {
        batch.delete_chain(table, chain)?;
    }
    for (kind, object) in &plan.delete_objects {
        batch.delete_object(table, *kind, object)?;
    }
    for set in &plan.delete_sets {
        batch.delete_set(table, set)?;
    }
    for (set, elements) in &ruleset.sets {
        batch.declare(table, set)?;
        if plan.fill.contains(&set.name) {
            batch.add(table, &set.name, elements)?;
        }
    }
    for object in &ruleset.objects {
        batch.object(table, object)?;
    }
    for chain in &ruleset.chains {
        batch.chain(table, chain)?;
    }
    for rule in &ruleset.rules {
        if plan.place.contains(&rule.chain) {
            batch.rule(table, rule, Position::Last)?;
        }
    }
    Ok(())
}

/// The answer to a change of `set` whose read-back was `held` or not.
///
/// # Errors
///
/// [`Failed::NotApplied`] where it was not.
fn answered(held: bool, set: &str) -> Result<(), Failed> {
    if held {
        Ok(())
    } else {
        Err(Failed::NotApplied(set.to_owned()))
    }
}

/// What a receive's `errno` says: an answer that had not come where the
/// socket would have waited (`EAGAIN`), else the socket's fault.
fn unread(errno: Errno) -> Failed {
    if errno == Errno::AGAIN {
        Failed::Unanswered
    } else {
        Failed::Socket(errno)
    }
}

/// A buffer of `needed` bytes as the kernel keeps it: `kept` where it
/// holds them; else asked of half -- the kernel keeps twice --, within the
/// system's ceiling; else forced.
///
/// # Errors
///
/// The errno of the force refused, or of the buffer not read or not set.
fn widened(
    needed: usize,
    kept: impl Fn() -> Result<usize, Errno>,
    asked: impl Fn(usize) -> Result<(), Errno>,
    forced: impl Fn(usize) -> Result<(), Errno>,
) -> Result<(), Errno> {
    if kept()? >= needed {
        return Ok(());
    }
    let size = needed.div_ceil(2);
    asked(size)?;
    if kept()? >= needed {
        return Ok(());
    }
    forced(size)
}

/// How `held` -- the declared table as the kernel's dump says it, none
/// where it is not there -- and its `sets` differ from `declaration` for
/// the owner of `port`: whether the table is there, owned by `port` and
/// persistent, and not dormant; each
/// declared set there as declared; no set there the build did not
/// declare, but for a rule's anonymous sets, which go with their rules.
#[must_use]
pub fn drift(
    declaration: &Declaration,
    port: u32,
    held: Option<&Table>,
    sets: Vec<Read>,
) -> Vec<Drift> {
    let Some(held) = held else {
        return vec![Drift::NoTable];
    };
    let mut drift = Vec::new();
    if !(held.owned && held.persist && held.owner == Some(port)) {
        drift.push(Drift::NotOwned);
    }
    if held.dormant {
        drift.push(Drift::Dormant);
    }
    let mut seen = BTreeSet::new();
    for set in sets {
        let (name, kernel) = match set {
            Read::Set { set, .. } => (set.name.clone(), Some(set)),
            Read::Foreign { name, .. } => (name, None),
            Read::Anonymous { .. } => continue,
        };
        match declaration.set(&name) {
            None => drift.push(Drift::Undeclared(name.clone())),
            Some(declared) if kernel.as_ref() != Some(&declared.set) => {
                drift.push(Drift::Otherwise(name.clone()));
            }
            Some(_) => {}
        }
        seen.insert(name);
    }
    drift.extend(
        declaration
            .sets()
            .filter(|declared| !seen.contains(&declared.set.name))
            .map(|declared| Drift::Missing(declared.set.name.clone())),
    );
    drift
}

/// Every table of `tables`, the namespace's as the kernel's dump says
/// them, that is not `declaration`'s, said as drift with its owner's port.
#[must_use]
pub fn undeclared(declaration: &Declaration, tables: &[Table]) -> Vec<Drift> {
    let declared = declaration.table();
    tables
        .iter()
        .filter(|held| !(held.family == declared.family && held.name == declared.name))
        .map(|held| Drift::Table {
            table: TableName {
                family: held.family,
                name: held.name.clone(),
            },
            owner: held.owner,
        })
        .collect()
}

/// Whether `held`, the elements a set holds after `admitted` was
/// committed, is what it was to hold: every key added there, with the
/// timeout it was added with -- the last asked for a key added twice --,
/// every key taken away and not added again gone. The kernel says an
/// element's timeout, or leaves it unsaid where it is the set's `default`;
/// a key added with no timeout of its own may keep whatever it had.
#[must_use]
pub fn applied(admitted: &Admitted, default: Option<Duration>, held: &[Held]) -> bool {
    let kept = held
        .iter()
        .map(|held| (held.element.key.as_slice(), held.element.timeout))
        .collect::<BTreeMap<_, _>>();
    let added = admitted
        .add()
        .iter()
        .map(|element| (element.key.as_slice(), element.timeout))
        .collect::<BTreeMap<_, _>>();
    added.iter().all(|(key, asked)| {
        kept.get(key).is_some_and(|timeout| match asked {
            None => true,
            Some(asked) => {
                *timeout == Some(*asked) || (timeout.is_none() && default == Some(*asked))
            }
        })
    }) && admitted.remove().iter().all(|element| {
        added.contains_key(element.key.as_slice()) || !kept.contains_key(element.key.as_slice())
    })
}

#[cfg(test)]
mod tests {
    use std::cell::Cell;
    use std::collections::BTreeSet;
    use std::time::Duration;

    use atomos_firewall_interface::call::{Change, Element};
    use atomos_netlink::nftables::sets::{Field, Flags, Held, Key, Read, Set};
    use atomos_netlink::nftables::{Table, TableFamily, TableName};
    use atomos_syscall_process::Errno;

    use super::{Drift, Failed, answered, applied, drift, undeclared, unread, widened};
    use crate::admission::admitted;
    use crate::declaration::{Declaration, Declared};

    const AGENT: u32 = 990;

    fn set(name: &str) -> Set {
        Set {
            name: name.to_owned(),
            key: Key::of(Field::Ipv4),
            flags: Flags::default(),
            timeout: None,
            size: Some(8),
            gc_interval: None,
        }
    }

    fn declaration() -> Declaration {
        Declaration::new(
            TableName {
                family: TableFamily::Inet,
                name: "atomos".to_owned(),
            },
            ["steer", "admin"]
                .into_iter()
                .map(|name| Declared {
                    set: set(name),
                    writers: if name == "steer" {
                        BTreeSet::from([AGENT])
                    } else {
                        BTreeSet::new()
                    },
                })
                .collect(),
        )
        .expect("a declaration")
    }

    fn held(port: u32) -> Table {
        Table {
            family: TableFamily::Inet,
            name: "atomos".to_owned(),
            dormant: false,
            owned: true,
            persist: true,
            chains: 0,
            handle: 1,
            owner: Some(port),
        }
    }

    fn read(set: Set) -> Read {
        Read::Set {
            table: "atomos".to_owned(),
            set,
        }
    }

    /// Verifies: REQ-FIREWALL-231. Technique: partition. Oracle:
    /// specification, each way the kernel's table differs.
    /// The table as declared has no drift; one owned by another port, not
    /// owned, not persistent or dormant, a declared set missing or there
    /// otherwise, a set no one declared -- of a key atomos writes or not --
    /// are each said; a rule's anonymous set is no drift.
    #[test]
    fn each_way_the_kernel_s_table_differs_is_said() {
        let declaration = declaration();
        let both = || vec![read(set("steer")), read(set("admin"))];
        assert_eq!(
            drift(&declaration, 7, Some(&held(7)), both()),
            Vec::<Drift>::new()
        );
        assert_eq!(drift(&declaration, 7, None, both()), [Drift::NoTable]);
        let mut anonymous = both();
        anonymous.push(Read::Anonymous {
            table: "atomos".to_owned(),
            name: "__set0".to_owned(),
        });
        assert_eq!(
            drift(&declaration, 7, Some(&held(7)), anonymous),
            Vec::<Drift>::new()
        );
        for table in [
            held(8),
            Table {
                owner: None,
                owned: false,
                ..held(7)
            },
            Table {
                persist: false,
                ..held(7)
            },
        ] {
            assert_eq!(
                drift(&declaration, 7, Some(&table), both()),
                [Drift::NotOwned]
            );
        }
        let dormant = Table {
            dormant: true,
            ..held(7)
        };
        assert_eq!(
            drift(&declaration, 7, Some(&dormant), both()),
            [Drift::Dormant]
        );
        assert_eq!(
            drift(&declaration, 7, Some(&held(7)), vec![read(set("steer"))]),
            [Drift::Missing("admin".to_owned())]
        );
        let mut otherwise = set("admin");
        otherwise.size = Some(9);
        assert_eq!(
            drift(
                &declaration,
                7,
                Some(&held(7)),
                vec![read(set("steer")), read(otherwise)]
            ),
            [Drift::Otherwise("admin".to_owned())]
        );
        let foreign = Read::Foreign {
            table: "atomos".to_owned(),
            name: "admin".to_owned(),
        };
        assert_eq!(
            drift(
                &declaration,
                7,
                Some(&held(7)),
                vec![read(set("steer")), foreign]
            ),
            [Drift::Otherwise("admin".to_owned())]
        );
        let mut more = both();
        more.push(read(set("seen")));
        more.push(Read::Foreign {
            table: "atomos".to_owned(),
            name: "map".to_owned(),
        });
        assert_eq!(
            drift(&declaration, 7, Some(&held(7)), more),
            [
                Drift::Undeclared("seen".to_owned()),
                Drift::Undeclared("map".to_owned())
            ]
        );
    }

    /// Verifies: REQ-FIREWALL-156. Technique: partition, each kind of
    /// drift and a list of several. Oracle: specification, CONTRIBUTING §6
    /// (a name another wrote quoted) and docs/cli/standard.md CLI-132
    /// (parts joined by a semicolon).
    /// Each difference is said as a sentence of its own, a name the kernel
    /// holds quoted with what a terminal must not be handed escaped, a
    /// table's owner by its port where it has one; several are joined by
    /// a semicolon, and a failed take says them so.
    #[test]
    fn each_drift_is_said_as_a_sentence_and_several_joined() {
        let table = |name: &str| TableName {
            family: TableFamily::Ipv4,
            name: name.to_owned(),
        };
        for (drift, said) in [
            (Drift::NoTable, "the declared table is not there"),
            (
                Drift::NotOwned,
                "the declared table is not owned by the owner's socket and persistent",
            ),
            (
                Drift::Dormant,
                "the declared table is dormant: its chains see no packet",
            ),
            (
                Drift::Missing("steer".to_owned()),
                "the declared set \"steer\" is not there",
            ),
            (
                Drift::Otherwise("admin".to_owned()),
                "set \"admin\" is there declared otherwise than the build declares it",
            ),
            (
                Drift::Undeclared("x\u{202e}".to_owned()),
                "set \"x\\u{202e}\" is there and the build does not declare it",
            ),
            (
                Drift::Chain("input".to_owned()),
                "chain \"input\" is not there as the ruleset declares it",
            ),
            (
                Drift::Rules("input".to_owned()),
                "the rules of chain \"input\" are not the ruleset's",
            ),
            (
                Drift::Object("sshlimit".to_owned()),
                "object \"sshlimit\" is not there as the ruleset declares it",
            ),
            (
                Drift::Elements("bogons".to_owned()),
                "set \"bogons\" does not hold the elements the ruleset gives it",
            ),
            (
                Drift::Table {
                    table: table("filter"),
                    owner: None,
                },
                "table ip \"filter\" is there and the build does not declare it",
            ),
            (
                Drift::Table {
                    table: table("kube-proxy"),
                    owner: Some(4242),
                },
                "table ip \"kube-proxy\" is there and the build does not declare it, owned by \
                 the socket of port 4242",
            ),
        ] {
            assert_eq!(drift.to_string(), said);
        }
        let several = vec![
            Drift::NotOwned,
            Drift::Missing("steer".to_owned()),
            Drift::Undeclared("x".to_owned()),
        ];
        assert_eq!(
            Failed::NotHeld(several).to_string(),
            "the kernel's table is not the declaration: the declared table is not owned by the \
             owner's socket and persistent; the declared set \"steer\" is not there; set \"x\" \
             is there and the build does not declare it"
        );
        assert_eq!(super::said(&[]), "");
    }

    /// Verifies: REQ-FIREWALL-156. Technique: partition, the declared
    /// table, one of its name in another family, and others. Oracle:
    /// specification, decision 0450 (a table no one declared is drift).
    /// Every table of the namespace but the declared one is drift, with
    /// its owner's port where it has one; the declared table is none, and
    /// one of its name in another family is another table.
    #[test]
    fn every_table_but_the_declared_one_is_drift() {
        let other = |family, name: &str, owner| Table {
            family,
            name: name.to_owned(),
            owner,
            owned: owner.is_some(),
            ..held(7)
        };
        let tables = [
            held(7),
            other(TableFamily::Ipv4, "atomos", None),
            other(TableFamily::Inet, "kube-proxy", Some(9)),
        ];
        assert_eq!(
            undeclared(&declaration(), &tables),
            [
                Drift::Table {
                    table: TableName {
                        family: TableFamily::Ipv4,
                        name: "atomos".to_owned()
                    },
                    owner: None
                },
                Drift::Table {
                    table: TableName {
                        family: TableFamily::Inet,
                        name: "kube-proxy".to_owned()
                    },
                    owner: Some(9)
                },
            ]
        );
        assert_eq!(undeclared(&declaration(), &[held(7)]), []);
    }

    /// The elements of the keys `held`, each with the timeout beside it,
    /// as a set's dump says them.
    fn dumped(held: &[(u8, Option<u64>)]) -> Vec<Held> {
        held.iter()
            .map(|(last, seconds)| Held {
                element: atomos_netlink::nftables::sets::Element {
                    key: vec![192, 0, 2, *last],
                    ends: false,
                    timeout: seconds.map(Duration::from_secs),
                    data: None,
                },
                left: None,
            })
            .collect()
    }

    /// Verifies: REQ-FIREWALL-231. Technique: decision-table. Oracle:
    /// specification, the change answered held.
    /// A change is held where every key added is there and every key taken
    /// away and not added again is gone; a key added missing, or one taken
    /// away left, is not.
    #[test]
    fn a_change_is_held_only_where_the_set_holds_what_it_was_to() {
        let text = |last: u8| Element {
            values: vec![format!("192.0.2.{last}")],
            timeout: None,
        };
        let change = Change {
            set: "steer".to_owned(),
            add: vec![text(1), text(3)],
            remove: vec![text(2), text(3)],
        };
        let admitted = admitted(&change, AGENT, &declaration()).expect("admitted");
        for (held, answered) in [
            (dumped(&[(1, None), (3, None)]), true),
            (dumped(&[(1, None), (3, None), (4, None)]), true),
            (dumped(&[(3, None)]), false),
            (dumped(&[(1, None), (2, None), (3, None)]), false),
            (dumped(&[(1, None)]), false),
        ] {
            assert_eq!(applied(&admitted, None, &held), answered, "{held:?}");
        }
    }

    /// Verifies: REQ-FIREWALL-231. Technique: decision-table. Oracle:
    /// specification, the change answered held.
    /// An element added with a timeout is held only with that timeout --
    /// the last asked of a key added twice --, or unsaid where it is the
    /// set's default; one added with none is held whatever its timeout.
    #[test]
    fn an_element_s_timeout_is_held_as_it_was_asked() {
        const ASKED: u32 = 120;
        const DEFAULT: u32 = 600;
        let declaration = Declaration::new(
            TableName {
                family: TableFamily::Inet,
                name: "atomos".to_owned(),
            },
            vec![Declared {
                set: Set {
                    flags: Flags {
                        timeout: true,
                        ..Flags::default()
                    },
                    ..set("timed")
                },
                writers: BTreeSet::from([AGENT]),
            }],
        )
        .expect("a declaration");
        let default = Some(Duration::from_secs(u64::from(DEFAULT)));
        let asking = |elements: &[(u8, Option<u32>)]| {
            let change = Change {
                set: "timed".to_owned(),
                add: elements
                    .iter()
                    .map(|(last, timeout)| Element {
                        values: vec![format!("192.0.2.{last}")],
                        timeout: *timeout,
                    })
                    .collect(),
                remove: Vec::new(),
            };
            admitted(&change, AGENT, &declaration).expect("admitted")
        };
        let (asked, other, unsaid) = (u64::from(ASKED), u64::from(ASKED) / 2, None);
        for (change, held, answered) in [
            (
                asking(&[(1, Some(ASKED))]),
                dumped(&[(1, Some(asked))]),
                true,
            ),
            (
                asking(&[(1, Some(ASKED))]),
                dumped(&[(1, Some(other))]),
                false,
            ),
            (asking(&[(1, Some(ASKED))]), dumped(&[(1, unsaid)]), false),
            (asking(&[(1, Some(DEFAULT))]), dumped(&[(1, unsaid)]), true),
            (asking(&[(1, None)]), dumped(&[(1, Some(other))]), true),
            (
                asking(&[(1, Some(ASKED / 2)), (1, Some(ASKED))]),
                dumped(&[(1, Some(asked))]),
                true,
            ),
            (
                asking(&[(1, Some(ASKED)), (1, Some(ASKED / 2))]),
                dumped(&[(1, Some(asked))]),
                false,
            ),
        ] {
            assert_eq!(
                applied(&change, default, &held),
                answered,
                "{change:?} {held:?}"
            );
        }
    }

    /// Verifies: REQ-FIREWALL-231. Technique: fault-injection. Oracle:
    /// specification, socket(7).
    /// A buffer that holds what is needed is left; one that does not is
    /// asked half -- the kernel keeps twice -- and forced only where the
    /// system's ceiling kept it short; a force refused, an ask refused or
    /// a buffer that cannot be read fails the room, the kernel's errno
    /// kept.
    #[test]
    fn a_buffer_is_widened_within_the_ceiling_and_forced_beyond_it() {
        let run = |kept: [Result<usize, Errno>; 2],
                   asked: Result<(), Errno>,
                   forced: Result<(), Errno>| {
            let reads = Cell::new(0);
            let asks = Cell::new(Vec::new());
            let result = widened(
                1000,
                || {
                    let read = kept[reads.get()];
                    reads.set(1);
                    read
                },
                |size| {
                    let mut said = asks.take();
                    said.push(("asked", size));
                    asks.set(said);
                    asked
                },
                |size| {
                    let mut said = asks.take();
                    said.push(("forced", size));
                    asks.set(said);
                    forced
                },
            );
            (result, asks.take())
        };
        assert_eq!(run([Ok(1000), Ok(0)], Ok(()), Ok(())), (Ok(()), vec![]));
        assert_eq!(
            run([Ok(10), Ok(1000)], Ok(()), Ok(())),
            (Ok(()), vec![("asked", 500)])
        );
        assert_eq!(
            run([Ok(10), Ok(400)], Ok(()), Ok(())),
            (Ok(()), vec![("asked", 500), ("forced", 500)])
        );
        assert_eq!(
            run([Ok(10), Ok(400)], Ok(()), Err(Errno::PERM)),
            (Err(Errno::PERM), vec![("asked", 500), ("forced", 500)])
        );
        assert_eq!(
            run([Ok(10), Ok(400)], Err(Errno::INVAL), Ok(())),
            (Err(Errno::INVAL), vec![("asked", 500)])
        );
        assert_eq!(
            run([Err(Errno::BADF), Ok(0)], Ok(()), Ok(())),
            (Err(Errno::BADF), vec![])
        );
        // A change answered held only where its read-back held it.
        assert!(answered(true, "steer").is_ok());
        assert!(matches!(
            answered(false, "steer"),
            Err(Failed::NotApplied(set)) if set == "steer"
        ));
        // A receive's errno: an answer not yet come, else the socket's.
        assert!(matches!(unread(Errno::AGAIN), Failed::Unanswered));
        assert!(matches!(
            unread(Errno::NOBUFS),
            Failed::Socket(Errno::NOBUFS)
        ));
        for failed in [
            Failed::Room(Errno::PERM),
            Failed::Adopted { port: 7 },
            Failed::Undeclared("steer".to_owned()),
            Failed::NotApplied("steer".to_owned()),
            Failed::NotHeld(vec![Drift::NoTable]),
        ] {
            assert_ne!(failed.to_string(), "");
        }
    }
}
