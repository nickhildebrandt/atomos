// SPDX-License-Identifier: Apache-2.0

//! The kernel's side of the plugin: the set [`atomos_pod_ports_definition::SET`] of the table
//! [`atomos_pod_ports_definition::TABLE`] of the bridge's family, whose elements the plugin adds,
//! takes away and reads back, and the links that are the bridge's ports
//! now, and the bridge's learning of link-local sources, which `ADD` turns
//! off. [`Kernel`] is what the commands ask of it, so that their tests
//! hand them one of their own; [`Netlink`] asks the kernel itself, through
//! the packet filter's one sender (`atomos_firewall::socket`): each change
//! one transaction of `nf_tables`, each reading one dump.
//!
//! **What is not there is no error where nothing is to be taken away.** A
//! set or a table that is not there -- the ruleset not yet loaded -- holds
//! no element: taking one from it, or reading it, answers as for an empty
//! set (`ENOENT`), so that `DEL` and `GC` stay idempotent. Adding to it is
//! refused.

use std::collections::BTreeSet;

use atomos_firewall::socket::{self, Socket};
use atomos_netlink::nftables::batch::{Batch, Unwritable};
use atomos_netlink::nftables::sets::{Element, Elements, SetElements};
use atomos_netlink::nftables::{TableFamily, TableName};
use atomos_netlink::route::{self, KernelKind, KernelLink};
use atomos_netlink::{LinkMessage, RouteNetlinkMessage};
use atomos_syscall::net::netlink::{NETFILTER, ROUTE};
use atomos_syscall_process::Errno;

/// Why the kernel did not do what it was asked.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// The socket failed, or the kernel refused or did not answer.
    #[error(transparent)]
    Socket(#[from] socket::Error),
    /// A change could not be written: a name `nf_tables` does not hold.
    #[error("a change of the set could not be written")]
    Unwritable(#[from] Unwritable),
    /// The bridge is not there, or still learns the sources of link-local
    /// frames once told not to.
    #[error("the pods' bridge is not there, or learns the sources of link-local frames still")]
    Learning,
}

/// What the plugin asks of the kernel.
pub trait Kernel {
    /// `element` added to the set, one there already taken as added.
    ///
    /// # Errors
    ///
    /// [`Error`] where the kernel refused it -- no set, a key of another
    /// length -- or did not answer.
    fn add(&mut self, element: &Element) -> Result<(), Error>;

    /// `elements` taken from the set, those it lacks -- and all of them
    /// where it is not there -- passed over.
    ///
    /// # Errors
    ///
    /// [`Error`] where the kernel refused or did not answer.
    fn remove(&mut self, elements: &[Element]) -> Result<(), Error>;

    /// The elements the set holds; none where it is not there.
    ///
    /// # Errors
    ///
    /// [`Error`] where the kernel refused or did not answer.
    fn elements(&mut self) -> Result<Vec<Element>, Error>;

    /// Whether the set is there: the ruleset that declares it loaded.
    ///
    /// # Errors
    ///
    /// [`Error`] where the kernel refused or did not answer.
    fn declared(&mut self) -> Result<bool, Error>;

    /// The bridge `bridge` made to learn no source of a link-local frame
    /// (`BR_BOOLOPT_NO_LL_LEARN`), every other option of it left as it is,
    /// and read back so; one that learns none already left alone.
    ///
    /// # Errors
    ///
    /// [`Error::Learning`] where there is no such bridge, or it learns
    /// still; [`Error`] where the kernel refused or did not answer.
    fn unlearned(&mut self, bridge: &str) -> Result<(), Error>;

    /// The names of the links that are ports of the link `bridge` now;
    /// none where there is no such link.
    ///
    /// # Errors
    ///
    /// [`Error`] where the kernel refused or did not answer.
    fn ports(&mut self, bridge: &str) -> Result<BTreeSet<Vec<u8>>, Error>;
}

/// The table of the set, as `nf_tables` names it: [`atomos_pod_ports_definition::TABLE`] of the
/// bridge's family.
#[must_use]
pub fn table() -> TableName {
    TableName {
        family: TableFamily::Bridge,
        name: atomos_pod_ports_definition::TABLE.to_owned(),
    }
}

/// The kernel of the calling process's network namespace, asked on a
/// socket of `nf_tables` and one of the route family.
#[derive(Debug)]
pub struct Netlink {
    filter: Socket,
    route: Socket,
}

impl Netlink {
    /// The kernel, its two sockets opened.
    ///
    /// # Errors
    ///
    /// [`Error::Socket`] where a socket cannot be made.
    pub fn open() -> Result<Self, Error> {
        Ok(Self {
            filter: Socket::open(NETFILTER)?,
            route: Socket::open(ROUTE)?,
        })
    }
}

impl Netlink {
    /// Every link of the namespace, as the route family dumps them.
    fn links(&mut self) -> Result<Vec<KernelLink>, Error> {
        let messages: Vec<RouteNetlinkMessage> = self
            .route
            .dumped(&RouteNetlinkMessage::GetLink(LinkMessage::default()))?;
        Ok(messages.iter().filter_map(route::link_in).collect())
    }

    /// The bridge named `name`; none where no bridge is so named.
    fn bridge(&mut self, name: &str) -> Result<Option<KernelLink>, Error> {
        Ok(self
            .links()?
            .into_iter()
            .find(|link| link.name == name && matches!(link.kind, KernelKind::Bridge { .. })))
    }

    /// The elements the set holds; none where it is not there.
    fn dumped(&mut self) -> Result<Option<Vec<Element>>, Error> {
        let request = SetElements::of(&table(), atomos_pod_ports_definition::SET)
            .map_err(Unwritable::from)?;
        let lists = match self.filter.dumped::<_, Elements>(&request) {
            Err(socket::Error::Dump(error)) if absent(&error) => return Ok(None),
            dumped => dumped?,
        };
        Ok(Some(
            lists
                .into_iter()
                .flat_map(|list| list.elements)
                .map(|held| held.element)
                .collect(),
        ))
    }
}

impl Kernel for Netlink {
    fn add(&mut self, element: &Element) -> Result<(), Error> {
        let mut batch = Batch::new(self.filter.requests());
        batch.add(
            &table(),
            atomos_pod_ports_definition::SET,
            std::slice::from_ref(element),
        )?;
        let transaction = batch.ended();
        Ok(self.filter.commit(&transaction)?)
    }

    fn remove(&mut self, elements: &[Element]) -> Result<(), Error> {
        let mut batch = Batch::new(self.filter.requests());
        batch.remove(&table(), atomos_pod_ports_definition::SET, elements)?;
        let transaction = batch.ended();
        match self.filter.commit(&transaction) {
            Err(socket::Error::Refused(refused)) if absent(refused.error()) => Ok(()),
            committed => Ok(committed?),
        }
    }

    fn elements(&mut self) -> Result<Vec<Element>, Error> {
        Ok(self.dumped()?.unwrap_or_default())
    }

    fn declared(&mut self) -> Result<bool, Error> {
        Ok(self.dumped()?.is_some())
    }

    fn unlearned(&mut self, bridge: &str) -> Result<(), Error> {
        let found = self.bridge(bridge)?.ok_or(Error::Learning)?;
        if !unlearning(&found) {
            self.route
                .asked(route::set_link_local_learning(found.index, false))?;
        }
        self.bridge(bridge)?
            .filter(unlearning)
            .map(drop)
            .ok_or(Error::Learning)
    }

    fn ports(&mut self, bridge: &str) -> Result<BTreeSet<Vec<u8>>, Error> {
        let links = self.links()?;
        let index = links
            .iter()
            .find(|link| link.name == bridge)
            .map(|link| link.index);
        Ok(links
            .into_iter()
            .filter(|link| index.is_some() && link.master == index)
            .map(|link| link.name.into_bytes())
            .collect())
    }
}

/// Whether `bridge` learns no source of a link-local frame.
fn unlearning(bridge: &KernelLink) -> bool {
    matches!(
        bridge.kind,
        KernelKind::Bridge {
            link_local_learning: Some(false),
            ..
        }
    )
}

/// Whether the kernel's refusal says the table or the set is not there
/// (`ENOENT`).
fn absent(error: &atomos_netlink::Error) -> bool {
    error.errno() == Some(Errno::NOENT.raw_os_error())
}
