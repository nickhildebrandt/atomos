// SPDX-License-Identifier: Apache-2.0

//! The ingress program loaded, configured and attached, over aya (decision
//! 0086): the one file of atomos that asks the kernel to run a BPF program.
//!
//! Every call here acts on the kernel of the machine it runs on and needs
//! `CAP_BPF` and `CAP_NET_ADMIN`, which only the unit of `atomos-node`
//! holds; so no test outside a machine reaches it, and the file is on
//! `ci/coverage-exceptions.tsv`. It decides nothing: what to attach where
//! is `program::changes`', and what a detach takes from the VLANs judged on
//! their ports `stacking::unstacked`', each covered whole; the acceptance
//! tests hold its effect -- the tag of what the kernel runs, the frames it
//! drops, through a detach and a reattach as well -- on a booted machine.
//!
//! The program is attached natively where the driver runs XDP itself, and
//! generically, by the kernel before its packet taps, where it does not:
//! either way before Kea's socket and nftables see a frame.

use std::collections::{BTreeMap, BTreeSet};

use aya::Ebpf;
use aya::maps::{Array, HashMap, MapData};
use aya::programs::links::FdLink;
use aya::programs::{TestRun, TestRunOptions, Xdp, XdpMode};

use super::budgets::{self, Class};
use super::layout::{
    BROADCASTERS, CLIENTS, INTERFACES, LIMITS, MULTICASTERS, NEWCOMERS, PORTS, PROGRAM, VLANS,
};
use super::leases::Hardware;
use super::{Mode, links, stacking};

/// What the kernel would not do.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// The object was not loaded: unreadable, or refused by the kernel.
    #[error("the ingress program was not loaded")]
    Loaded(#[source] aya::EbpfError),
    /// The object has no program or map of the name the loader asks for.
    #[error("the object has no {0}")]
    Absent(&'static str),
    /// A program the kernel would not take or attach.
    #[error("the kernel refused the program")]
    Program(#[source] aya::programs::ProgramError),
    /// A link the kernel says nothing of.
    #[error("the kernel says nothing of the program's link")]
    Link(#[source] aya::programs::links::LinkError),
    /// A map the kernel would not write.
    #[error("the kernel refused a value of the map `{0}`")]
    Map(&'static str, #[source] aya::maps::MapError),
}

/// A link the program is attached by: the interface's index then, the
/// kernel's number of the link, and the link itself, which detaches the
/// program as it is dropped.
#[derive(Debug)]
struct Attached {
    ifindex: u32,
    id: u32,
    _link: FdLink,
}

/// The program, loaded and configured, and where it is attached.
#[derive(Debug)]
pub struct Loaded {
    ebpf: Ebpf,
    links: BTreeMap<String, Attached>,
}

/// A source as the program keys it: the port's index, the hardware
/// address, and two bytes of nought (`struct source` in `ingress.c`).
#[must_use]
pub fn source(ifindex: u32, hardware: Hardware) -> [u8; 12] {
    let mut key = [0_u8; 12];
    key[..4].copy_from_slice(&ifindex.to_ne_bytes());
    key[4..10].copy_from_slice(&hardware);
    key
}

impl Loaded {
    /// The object's program loaded -- the kernel's verifier its first
    /// judge -- and every budget written.
    ///
    /// # Errors
    ///
    /// [`Error`] where the kernel takes the object, its program or a
    /// budget not.
    pub fn new(object: &[u8]) -> Result<Self, Error> {
        let mut ebpf = Ebpf::load(object).map_err(Error::Loaded)?;
        {
            let map = ebpf
                .map_mut(LIMITS.name)
                .ok_or(Error::Absent("map `limits`"))?;
            let mut limits: Array<_, [u64; 2]> =
                Array::try_from(map).map_err(|error| Error::Map(LIMITS.name, error))?;
            for (index, limit) in (0_u32..).zip(budgets::limits()) {
                limits
                    .set(index, &limit, 0)
                    .map_err(|error| Error::Map(LIMITS.name, error))?;
            }
        }
        program(&mut ebpf)?.load().map_err(Error::Program)?;
        Ok(Self {
            ebpf,
            links: BTreeMap::new(),
        })
    }

    /// The program attached to the interface `ifindex` as `interface`,
    /// doing what `bits` says: natively where the driver can, and
    /// generically where it cannot (decision 0086).
    ///
    /// # Errors
    ///
    /// [`Error`] where the kernel attaches it neither way it was asked to.
    pub fn attach(&mut self, interface: &str, ifindex: u32, bits: u32) -> Result<Mode, Error> {
        self.protect(ifindex, bits)?;
        let xdp = program(&mut self.ebpf)?;
        let (id, mode) = match xdp.attach(ifindex, XdpMode::Driver) {
            Ok(id) => (id, Mode::Native),
            Err(_) => (
                xdp.attach(ifindex, XdpMode::Skb).map_err(Error::Program)?,
                Mode::Generic,
            ),
        };
        let taken = xdp.take_link(id).map_err(Error::Program)?;
        let link = FdLink::try_from(taken).map_err(Error::Link)?;
        let id = link.info().map_err(Error::Link)?.id();
        self.links.insert(
            interface.to_owned(),
            Attached {
                ifindex,
                id,
                _link: link,
            },
        );
        Ok(mode)
    }

    /// What the program does on the interface `ifindex`: what `bits` says.
    ///
    /// # Errors
    ///
    /// [`Error`] where the kernel does not write it.
    pub fn protect(&mut self, ifindex: u32, bits: u32) -> Result<(), Error> {
        let mut interfaces = hash::<u32, u32>(&mut self.ebpf, INTERFACES.name)?;
        interfaces
            .insert(&ifindex, &bits, 0)
            .map_err(|error| Error::Map(INTERFACES.name, error))
    }

    /// The clients that hold a lease on the interface `ifindex`: `known`,
    /// and no other. A client already known keeps its budget's state; one
    /// no longer is forgotten.
    ///
    /// # Errors
    ///
    /// [`Error`] where the kernel does not write one -- the table is full:
    /// the clients not written stay newcomers.
    pub fn know(&mut self, ifindex: u32, known: &BTreeSet<Hardware>) -> Result<(), Error> {
        let mut clients = hash::<[u8; 12], u64>(&mut self.ebpf, CLIENTS.name)?;
        let wanted: BTreeSet<[u8; 12]> = known
            .iter()
            .map(|hardware| source(ifindex, *hardware))
            .collect();
        let there: BTreeSet<[u8; 12]> = clients
            .keys()
            .filter_map(Result::ok)
            .filter(|key| key[..4] == ifindex.to_ne_bytes())
            .collect();
        for gone in there.difference(&wanted) {
            let _ = clients.remove(gone);
        }
        for new in wanted.difference(&there) {
            // BPF_NOEXIST: a client the program counts already keeps its
            // count.
            clients
                .insert(new, &0, 1)
                .map_err(|error| Error::Map(CLIENTS.name, error))?;
        }
        Ok(())
    }

    /// The machine's VLANs whose frames the program judges on their port:
    /// `stacked`, each by the port's index and the VLAN's number, to the
    /// VLAN's interface's index, and no other.
    ///
    /// # Errors
    ///
    /// [`Error`] where the kernel does not write one.
    pub fn stack(&mut self, stacked: &BTreeMap<[u32; 2], u32>) -> Result<(), Error> {
        let mut vlans = hash::<[u32; 2], u32>(&mut self.ebpf, VLANS.name)?;
        let there: Vec<[u32; 2]> = vlans.keys().filter_map(Result::ok).collect();
        for gone in there.iter().filter(|key| !stacked.contains_key(*key)) {
            let _ = vlans.remove(gone);
        }
        for (key, ifindex) in stacked {
            vlans
                .insert(key, ifindex, 0)
                .map_err(|error| Error::Map(VLANS.name, error))?;
        }
        Ok(())
    }

    /// The records the program holds of `class`'s sources, by their keys
    /// (`struct source`): the clients with a lease for DHCP, and the table
    /// of the class's own for the others.
    ///
    /// # Errors
    ///
    /// [`Error`] where the object has no such table.
    pub fn records(&mut self, class: Class) -> Result<BTreeSet<[u8; 12]>, Error> {
        let name = match class {
            Class::Dhcp => CLIENTS.name,
            Class::Newcomer => NEWCOMERS.name,
            Class::Broadcast => BROADCASTERS.name,
            Class::Multicast => MULTICASTERS.name,
        };
        let records = hash::<[u8; 12], u64>(&mut self.ebpf, name)?;
        Ok(records.keys().filter_map(Result::ok).collect())
    }

    /// The kernel's verdict on `frame`, arriving on the interface
    /// `ifindex`, and what a run cost it: the program run `repeat` times by
    /// `BPF_PROG_TEST_RUN`, on this instance's maps, and the mean of the
    /// runs' times.
    ///
    /// # Errors
    ///
    /// [`Error`] where the kernel does not run it.
    pub fn run(
        &mut self,
        frame: &[u8],
        ifindex: u32,
        repeat: u32,
    ) -> Result<(u32, std::time::Duration), Error> {
        // struct xdp_md: data, data_end, data_meta, ingress_ifindex,
        // rx_queue_index, egress_ifindex -- the frame whole, no metadata.
        let end = u32::try_from(frame.len()).unwrap_or(u32::MAX);
        let context: Vec<u8> = [0, end, 0, ifindex, 0, 0]
            .into_iter()
            .flat_map(u32::to_ne_bytes)
            .collect();
        let ran = program(&mut self.ebpf)?
            .test_run(TestRunOptions {
                data_in: Some(frame),
                ctx_in: Some(&context),
                repeat,
                ..TestRunOptions::new()
            })
            .map_err(Error::Program)?;
        Ok((ran.return_value, ran.duration))
    }

    /// The program taken off `interface`, where it is on it: first the
    /// VLANs it stood in for as their port, or as whose interface its port
    /// judged frames, told no more ([`stacking::unstacked`]); then its link
    /// closed, and what it kept of the interface forgotten -- its
    /// protections, its port's budgets and its clients.
    pub fn detach(&mut self, interface: &str) {
        let Some(attached) = self.links.remove(interface) else {
            return;
        };
        let ifindex = attached.ifindex;
        self.unstack(ifindex);
        // Dropped, the link is closed; one whose interface went is closed
        // by the kernel already, which is the same state.
        drop(attached);
        if let Ok(mut interfaces) = hash::<u32, u32>(&mut self.ebpf, INTERFACES.name) {
            let _ = interfaces.remove(&ifindex);
        }
        if let Ok(mut ports) = hash::<[u32; 2], u64>(&mut self.ebpf, PORTS.name) {
            for budget in 0..budgets::BUDGETS {
                let _ = ports.remove(&[ifindex, budget]);
            }
        }
        let _ = self.know(ifindex, &BTreeSet::new());
    }

    /// The VLANs the program judges on their ports told no more where the
    /// interface `ifindex` is their port or their interface, in the order
    /// that leaves no frame unjudged between two writes: each VLAN's
    /// interface judging for itself again before its port's entry goes.
    fn unstack(&mut self, ifindex: u32) {
        let Ok(vlans) = hash::<[u32; 2], u32>(&mut self.ebpf, VLANS.name) else {
            return;
        };
        let stacked: BTreeMap<[u32; 2], u32> = vlans.iter().filter_map(Result::ok).collect();
        let unstacked = stacking::unstacked(&stacked, ifindex);
        if let Ok(mut interfaces) = hash::<u32, u32>(&mut self.ebpf, INTERFACES.name) {
            for vlan in &unstacked.alone {
                if let Ok(bits) = interfaces.get(vlan, 0) {
                    let _ = interfaces.insert(vlan, &(bits & !stacking::BY_PARENT), 0);
                }
            }
        }
        if let Ok(mut vlans) = hash::<[u32; 2], u32>(&mut self.ebpf, VLANS.name) {
            for entry in &unstacked.entries {
                let _ = vlans.remove(entry);
            }
        }
    }

    /// Where the program is attached: each interface by name, and its
    /// index then.
    #[must_use]
    pub fn attached(&self) -> BTreeMap<String, u32> {
        self.links
            .iter()
            .map(|(name, attached)| (name.clone(), attached.ifindex))
            .collect()
    }

    /// The interfaces whose link the kernel no longer runs on the interface
    /// it was made on -- detached by another process, or gone with its
    /// interface -- each taken off the loader's books, so that the next
    /// round attaches it again.
    pub fn lost(&mut self) -> Vec<String> {
        let held = links::held(std::path::Path::new(links::DESCRIPTORS));
        let lost: Vec<String> = self
            .links
            .iter()
            .filter(|(_, attached)| held.get(&attached.id) != Some(&attached.ifindex))
            .map(|(name, _)| name.clone())
            .collect();
        for name in &lost {
            self.detach(name);
        }
        lost
    }

    /// The tag the kernel gave the program: the first eight bytes of the
    /// SHA-1 of its instructions, the maps' descriptors left out -- the
    /// kernel's own name for exactly this program.
    ///
    /// # Errors
    ///
    /// [`Error`] where the kernel does not say it.
    pub fn tag(&mut self) -> Result<u64, Error> {
        let info = program(&mut self.ebpf)?.info().map_err(Error::Program)?;
        Ok(info.tag())
    }
}

/// The object's hash map `name`, of keys `K` and values `V`.
fn hash<'a, K: aya::Pod, V: aya::Pod>(
    ebpf: &'a mut Ebpf,
    name: &'static str,
) -> Result<HashMap<&'a mut MapData, K, V>, Error> {
    let map = ebpf.map_mut(name).ok_or(Error::Absent("a map"))?;
    HashMap::try_from(map).map_err(|error| Error::Map(name, error))
}

/// The object's ingress program.
fn program(ebpf: &mut Ebpf) -> Result<&mut Xdp, Error> {
    ebpf.program_mut(PROGRAM)
        .ok_or(Error::Absent("program `atomos_ingress`"))?
        .try_into()
        .map_err(Error::Program)
}

impl crate::program::Attaching for Loaded {
    type Error = Error;

    fn attach(&mut self, interface: &str, ifindex: u32, bits: u32) -> Result<Mode, Error> {
        Self::attach(self, interface, ifindex, bits)
    }

    fn detach(&mut self, interface: &str) {
        Self::detach(self, interface);
    }

    fn attached(&self) -> BTreeMap<String, u32> {
        Self::attached(self)
    }

    fn lost(&mut self) -> Vec<String> {
        Self::lost(self)
    }

    fn know(&mut self, ifindex: u32, known: &BTreeSet<Hardware>) -> Result<(), Error> {
        Self::know(self, ifindex, known)
    }

    fn protect(&mut self, ifindex: u32, bits: u32) -> Result<(), Error> {
        Self::protect(self, ifindex, bits)
    }

    fn stack(&mut self, stacked: &BTreeMap<[u32; 2], u32>) -> Result<(), Error> {
        Self::stack(self, stacked)
    }

    fn tag(&mut self) -> Result<u64, Error> {
        Self::tag(self)
    }
}
