// SPDX-License-Identifier: Apache-2.0

//! The firewall's tables, read over `nf_tables` netlink before the first
//! link goes up (research atomos-network-manager §4.13, O3: no link is
//! `IFF_UP` before the firewall's policy table is loaded). The reconciler
//! never writes nftables: the tables are the firewall owner's (A-9; roadmap
//! M21.19), and this is a read.

use atomos_netlink::nftables::{NfTables, Table, TableFamily, Tables};
use atomos_syscall::net::netlink::NETFILTER;

use super::{Error, Socket};

/// A table, by its family and name.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Named {
    /// Its family.
    pub family: TableFamily,
    /// Its name.
    pub name: &'static str,
}

/// The table the firewall module's ruleset declares, whose drop policies
/// stand between every network and the machine: `table inet atomos`
/// (atomos-modules' `firewall`, whose template writes the same words: no
/// test holds the two together, as neither crate reaches the other). The
/// firewall's owner (roadmap M21.19) takes the name into its own crate,
/// where the module and this check read it.
pub const POLICY: Named = Named {
    family: TableFamily::Inet,
    name: "atomos",
};

impl std::fmt::Display for Named {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(formatter, "table {} {}", self.family.word(), self.name)
    }
}

/// `nf_tables`, over a socket of the process's.
#[derive(Debug)]
pub struct Netfilter {
    socket: Socket,
}

impl Netfilter {
    /// A socket for `nf_tables` of the network namespace the process is in.
    ///
    /// # Errors
    ///
    /// [`Error::Socket`].
    pub fn new() -> Result<Self, Error> {
        Ok(Self {
            socket: Socket::of(NETFILTER)?,
        })
    }

    /// Every table the kernel holds, of every family.
    ///
    /// # Errors
    ///
    /// [`Error::Refused`] with `EPERM` for a process without
    /// `CAP_NET_ADMIN` over the network namespace, and what
    /// [`Socket::dumped`] fails with.
    pub fn tables(&mut self) -> Result<Vec<Table>, Error> {
        let tables: Vec<NfTables> = self.socket.dumped(&Tables, "the firewall's tables")?;
        Ok(tables
            .into_iter()
            .map(|NfTables::Table(table)| table)
            .collect())
    }

    /// The table `named`, where the kernel holds it.
    ///
    /// # Errors
    ///
    /// What [`Netfilter::tables`] fails with.
    pub fn table(&mut self, named: Named) -> Result<Option<Table>, Error> {
        Ok(self
            .tables()?
            .into_iter()
            .find(|table| table.family == named.family && table.name == named.name))
    }
}

atomos_error::error! {
    /// Why no link may be brought up.
    #[derive(Debug)]
    pub enum Unprotected {
        /// The policy table is not loaded.
        #[error("the firewall's {POLICY} is not loaded: no link is brought up")]
        Absent,
        /// The policy table is dormant: its chains see no packet
        /// (`NFT_TABLE_F_DORMANT`).
        #[error("the firewall's {POLICY} is dormant: no link is brought up")]
        Dormant,
        /// `nf_tables` could not be read.
        #[error("the firewall's {POLICY} cannot be read, and no link is brought up")]
        Unreadable(#[source] Error),
    }
}

/// The proof that the kernel held the firewall's policy table
/// ([`POLICY`]), and that it was not dormant, when the proof was made:
/// what [`Rtnetlink::new`](super::Rtnetlink::new), the one writer of
/// links, takes, so that no link is written without it (O3) -- by
/// construction, not by the order of a program's steps. Made by
/// [`protection`] alone: its one field is private.
///
/// ```compile_fail,E0603
/// let _ = atomos_network_manager::netlink::netfilter::Protected(());
/// ```
#[derive(Debug)]
pub struct Protected(());

/// Whether a link may be brought up: only where the kernel holds the
/// firewall's policy table ([`POLICY`]), read now, and it is not dormant,
/// [`Protected`] says so. Absent, dormant or unreadable, none may (O3),
/// and the service ends: its unit fails, and a version on trial falls
/// back (decision 0078). The table's chains and their policies are the
/// firewall's owner's to hold (M21.19), not read here.
///
/// # Errors
///
/// [`Unprotected`], with why.
pub fn protection() -> Result<Protected, Unprotected> {
    match Netfilter::new().and_then(|mut netfilter| netfilter.table(POLICY)) {
        Ok(Some(table)) if !table.dormant => Ok(Protected(())),
        Ok(Some(_)) => Err(Unprotected::Dormant),
        Ok(None) => Err(Unprotected::Absent),
        Err(error) => Err(Unprotected::Unreadable(error)),
    }
}
