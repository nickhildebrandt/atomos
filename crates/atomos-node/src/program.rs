// SPDX-License-Identifier: Apache-2.0

//! One run of `atomos-node`, as its unit starts it: `atomos-node xdp
//! <attachment>...`.
//!
//! It loads the ingress program from the verified system ([`OBJECT`]),
//! then keeps it attached to each interface an attachment names, for as
//! long as it runs: an interface that is not there yet, that went and came
//! back with another index, or whose link the kernel no longer runs there
//! -- another process detached it -- is attached to within a round of
//! [`ROUND`]. A failure to load is the program's end, and the ruleset
//! still holds every rule it held (decision 0086); a failure to attach to
//! one interface is said once and tried again every round, and the others
//! stay attached.
//!
//! Each round it also tells the program which clients hold a lease on each
//! interface where DHCP is limited, as Kea's lease file says
//! ([`crate::xdp::leases`]): those, and no others, are known clients.
//!
//! When the process ends, the kernel closes its links and the program
//! leaves every interface: nothing it did outlives it.
//!
//! [`OBJECT`]: crate::xdp::layout::OBJECT

use std::collections::{BTreeMap, BTreeSet};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::Duration;

use atomos_journal::{Priority, said};

use crate::xdp::leases::{self, Hardware};
use crate::xdp::stacking;
use crate::xdp::{Attachment, Mode, layout, read};

/// The unit the program runs as: the one process that holds `CAP_BPF`.
pub const UNIT: &str = "atomos-node.service";

/// Where the program is on the machine: beside the other programs atomos
/// ships, in the verified system.
pub const PROGRAM: &str = "/usr/lib/atomos/atomos-node";

/// How often the interfaces are looked at again.
pub const ROUND: Duration = Duration::from_secs(5);

/// Where a run finds what it needs: the object, the kernel's list of
/// interfaces, Kea's lease file, how long a round is and, for a test, how
/// many it runs.
#[derive(Debug, Clone)]
pub struct Context {
    /// The ingress program's object.
    pub object: PathBuf,
    /// The kernel's interfaces, one directory each with its `ifindex`.
    pub interfaces: PathBuf,
    /// Kea's lease file, beside which its cleanup writes the others.
    pub leases: PathBuf,
    /// How long a round waits before the next.
    pub round: Duration,
    /// How many rounds it runs: none, for ever.
    pub rounds: Option<u64>,
}

impl Context {
    /// The machine's own.
    #[must_use]
    pub fn of_the_machine() -> Self {
        Self {
            object: PathBuf::from(layout::OBJECT),
            interfaces: PathBuf::from("/sys/class/net"),
            leases: PathBuf::from(leases::LEASES),
            round: ROUND,
            rounds: None,
        }
    }
}

/// What attaches the program, and takes it off again: the kernel through
/// [`Loaded`](crate::xdp::loader::Loaded), or a test's stand-in.
pub trait Attaching {
    /// What it fails with.
    type Error: std::error::Error;

    /// The program attached to `interface`, at `ifindex`, doing `bits`:
    /// natively where the driver can, generically where it cannot.
    ///
    /// # Errors
    ///
    /// Where it is not attached as it was asked to be.
    fn attach(&mut self, interface: &str, ifindex: u32, bits: u32) -> Result<Mode, Self::Error>;

    /// The program taken off `interface`.
    fn detach(&mut self, interface: &str);

    /// Where it is attached, each interface by name and its index then.
    fn attached(&self) -> BTreeMap<String, u32>;

    /// The interfaces whose link the kernel no longer runs where it was
    /// made, taken off the books.
    fn lost(&mut self) -> Vec<String>;

    /// The clients that hold a lease on the interface `ifindex`: `known`,
    /// and no other.
    ///
    /// # Errors
    ///
    /// Where the kernel does not write them all.
    fn know(&mut self, ifindex: u32, known: &BTreeSet<Hardware>) -> Result<(), Self::Error>;

    /// What the program does on the interface `ifindex`: `bits`.
    ///
    /// # Errors
    ///
    /// Where the kernel does not write it.
    fn protect(&mut self, ifindex: u32, bits: u32) -> Result<(), Self::Error>;

    /// The VLANs whose frames the program judges on their port: `stacked`,
    /// by the port's index and the VLAN's number, to the VLAN's index.
    ///
    /// # Errors
    ///
    /// Where the kernel does not write them.
    fn stack(&mut self, stacked: &BTreeMap<[u32; 2], u32>) -> Result<(), Self::Error>;

    /// The tag the kernel gave the program.
    ///
    /// # Errors
    ///
    /// Where the kernel does not say it.
    fn tag(&mut self) -> Result<u64, Self::Error>;
}

/// Run as `words` asks, the object loaded by `load` -- [`Loaded::new`] on
/// the machine -- saying what it does to `journal`: 0 where it ran its
/// rounds, 1 where the program was not loaded, 2 where it was asked
/// wrongly.
///
/// [`Loaded::new`]: crate::xdp::loader::Loaded::new
pub fn run<A: Attaching>(
    words: &[String],
    context: &Context,
    load: impl FnOnce(&[u8]) -> Result<A, A::Error>,
    journal: &mut dyn Write,
) -> u8 {
    let wanted = match asked(words) {
        Ok(wanted) => wanted,
        Err(why) => {
            say(journal, Priority::Error, said(&why));
            return 2;
        }
    };
    let object = match std::fs::read(&context.object) {
        Ok(object) => object,
        Err(error) => {
            say(
                journal,
                Priority::Error,
                format!(
                    "the ingress program at {} cannot be read, and no interface is protected \
                     by it; the firewall still holds every rule: {}",
                    context.object.display(),
                    said(&error)
                ),
            );
            return 1;
        }
    };
    let mut loaded = match load(&object) {
        Ok(loaded) => loaded,
        Err(error) => {
            say(
                journal,
                Priority::Error,
                format!(
                    "no interface is protected by the ingress program, and the firewall still \
                     holds every rule: {}",
                    said(&error)
                ),
            );
            return 1;
        }
    };
    match loaded.tag() {
        Ok(tag) => say(
            journal,
            Priority::Info,
            format!("the ingress program is loaded, tag {tag:016x}"),
        ),
        Err(error) => say(journal, Priority::Warning, said(&error)),
    }
    serve(&mut loaded, &wanted, context, journal);
    0
}

/// What is wrong with the words the program was started with.
#[derive(Debug, PartialEq, Eq, thiserror::Error)]
pub enum Asked {
    /// Not `xdp` and one attachment or more.
    #[error("atomos-node is started as `xdp <interface>=<protection>,...` by its unit")]
    Usage,
    /// An attachment that does not read.
    #[error(transparent)]
    Unread(#[from] crate::xdp::Error),
    /// One interface in two attachments.
    #[error("the interface `{0}` is given twice")]
    Twice(String),
}

/// The attachments `words` asks for: `xdp`, then one or more.
fn asked(words: &[String]) -> Result<Vec<Attachment>, Asked> {
    let Some((first, rest)) = words.split_first() else {
        return Err(Asked::Usage);
    };
    if first != "xdp" || rest.is_empty() {
        return Err(Asked::Usage);
    }
    let mut wanted: Vec<Attachment> = Vec::new();
    for word in rest {
        let attachment = read(word)?;
        if wanted
            .iter()
            .any(|each| each.interface == attachment.interface)
        {
            return Err(Asked::Twice(attachment.interface));
        }
        wanted.push(attachment);
    }
    Ok(wanted)
}

/// What a round says of `interface`, whose link the kernel no longer runs
/// there: the claim `ingress:reattached` looks for it.
#[must_use]
pub fn taken_off(interface: &str) -> String {
    format!(
        "the kernel no longer runs the ingress program on {interface}, which something else \
         took off; it is attached again"
    )
}

/// Keep `wanted` attached through `attaching`, a round at a time.
pub fn serve<A: Attaching>(
    attaching: &mut A,
    wanted: &[Attachment],
    context: &Context,
    journal: &mut dyn Write,
) {
    let mut failing: BTreeMap<String, String> = BTreeMap::new();
    let mut missing: BTreeSet<String> = BTreeSet::new();
    let mut unknown: Option<Unknown> = None;
    let mut round = 0_u64;
    loop {
        for name in attaching.lost() {
            say(journal, Priority::Warning, taken_off(&name));
        }
        let present = present(&context.interfaces, wanted);
        for name in wanted.iter().map(|each| &each.interface) {
            if present.contains_key(name) {
                missing.remove(name);
            } else if missing.insert(name.clone()) {
                say(
                    journal,
                    Priority::Warning,
                    format!(
                        "{name} is not there; the ingress program is attached to it once it is"
                    ),
                );
            }
        }
        let uppers = stacked_on(&context.interfaces, &present);
        for change in changes(wanted, &present, &attaching.attached(), &uppers) {
            match change {
                Change::Detach(name) => attaching.detach(&name),
                Change::Attach(index, ifindex) => {
                    let attachment = &wanted[index];
                    let name = &attachment.interface;
                    match attaching.attach(name, ifindex, attachment.bits()) {
                        Ok(mode) => {
                            failing.remove(name);
                            say(
                                journal,
                                Priority::Notice,
                                format!(
                                    "the ingress program is attached to {attachment} ({})",
                                    mode.word()
                                ),
                            );
                        }
                        Err(error) => {
                            let why = said(&error);
                            if failing.get(name) != Some(&why) {
                                say(
                                    journal,
                                    Priority::Error,
                                    format!(
                                        "the ingress program is not attached to {name}, and \
                                         is tried again every {} s; the firewall still holds \
                                         every rule there: {why}",
                                        context.round.as_secs()
                                    ),
                                );
                                failing.insert(name.clone(), why);
                            }
                        }
                    }
                }
            }
        }
        let why = stacked(attaching, wanted, context)
            .and_then(|()| known(attaching, wanted, &context.leases))
            .err();
        if let Some(why) = why.as_ref().filter(|why| unknown.as_ref() != Some(*why)) {
            say(
                journal,
                Priority::Error,
                format!(
                    "the ingress program is not told all it is to know -- the clients that hold \
                     a lease, and the VLANs it judges on their ports -- and judges what it is \
                     not told by what it knows: {why}"
                ),
            );
        }
        unknown = why;
        round += 1;
        if context.rounds.is_some_and(|rounds| round >= rounds) {
            return;
        }
        std::thread::sleep(context.round);
    }
}

/// The program told, for each interface it is attached to that is a VLAN
/// -- the attachment names its number, the kernel its port -- on a port it
/// is attached to as well, to judge the VLAN's frames on the port and let
/// what reaches the VLAN's interface untagged pass there -- or why not.
fn stacked<A: Attaching>(
    attaching: &mut A,
    wanted: &[Attachment],
    context: &Context,
) -> Result<(), Unknown> {
    let attached = attaching.attached();
    let ports: BTreeSet<u32> = attached.values().copied().collect();
    let mut vlans = BTreeMap::new();
    for attachment in wanted {
        let name = &attachment.interface;
        let Some(&ifindex) = attached.get(name) else {
            continue;
        };
        let on = attachment.vlan.and_then(|vid| {
            stacking::port(&context.interfaces, name)
                .filter(|parent| ports.contains(parent))
                .map(|parent| (parent, vid))
        });
        let mut bits = attachment.bits();
        if let Some((parent, vid)) = on {
            vlans.insert([parent, u32::from(vid)], ifindex);
            bits |= stacking::BY_PARENT;
        }
        attaching.protect(ifindex, bits).map_err(|error| Unknown {
            interface: name.clone(),
            why: said(&error),
        })?;
    }
    attaching.stack(&vlans).map_err(|error| Unknown {
        interface: "vlans".to_owned(),
        why: said(&error),
    })
}

/// What the program was not told: on which interface, and why the kernel
/// did not take it.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{interface}: {why}")]
pub struct Unknown {
    /// The interface.
    pub interface: String,
    /// What the kernel said.
    pub why: String,
}

/// The program told, for each interface it is attached to where DHCP is
/// limited, the clients that hold a lease in its subnet, as the lease files
/// beside `leases` say now -- or why not all of them.
fn known<A: Attaching>(
    attaching: &mut A,
    wanted: &[Attachment],
    leases: &Path,
) -> Result<(), Unknown> {
    let served: Vec<(&Attachment, u32)> = wanted
        .iter()
        .filter_map(|attachment| Some((attachment, u32::from(attachment.subnet?))))
        .collect();
    if served.is_empty() {
        return Ok(());
    }
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |since| since.as_secs());
    let held = leases::read(&leases::load(&leases::files(leases)), now);
    let attached = attaching.attached();
    let none = BTreeSet::new();
    let mut out = Ok(());
    for (attachment, subnet) in served {
        let Some(ifindex) = attached.get(&attachment.interface) else {
            continue;
        };
        if let Err(error) = attaching.know(*ifindex, held.get(&subnet).unwrap_or(&none)) {
            out = Err(Unknown {
                interface: attachment.interface.clone(),
                why: said(&error),
            });
        }
    }
    out
}

/// A change to where the program is attached.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Change {
    /// Attach the attachment at this index of what is wanted, at this
    /// interface index.
    Attach(usize, u32),
    /// Take it off this interface.
    Detach(String),
}

/// What makes `attached` what `wanted` asks of the interfaces `present`:
/// an interface there and not attached to is attached to; one attached to
/// at another index -- it went, and one of its name came -- is taken off
/// and attached to again; one gone is taken off.
///
/// The kernel attaches no program to an interface one of whose upper
/// interfaces, as `uppers` names them, runs one (`dev_xdp_attach`), so an
/// interface attached to anew has every wanted interface stacked on it that
/// is attached -- a VLAN's interface on its port -- taken off first and
/// attached again after it: otherwise a port whose link went while its
/// VLAN's stayed would be refused every round, for good. Every taking off
/// comes first, then the attaching, each interface after those it is
/// stacked on.
#[must_use]
pub fn changes(
    wanted: &[Attachment],
    present: &BTreeMap<String, u32>,
    attached: &BTreeMap<String, u32>,
    uppers: &BTreeMap<String, BTreeSet<String>>,
) -> Vec<Change> {
    let mut detached = Vec::new();
    // Each attachment to attach, by its index, to the index it is at now.
    let mut attaching = BTreeMap::new();
    for (index, attachment) in wanted.iter().enumerate() {
        let name = &attachment.interface;
        match (present.get(name), attached.get(name)) {
            (Some(now), Some(then)) if now == then => {}
            (Some(now), then) => {
                if then.is_some() {
                    detached.push(name.clone());
                }
                attaching.insert(index, *now);
            }
            (None, Some(_)) => detached.push(name.clone()),
            (None, None) => {}
        }
    }
    // Each wanted interface stacked on one attached to anew, there and
    // attached to as it is, taken off and attached to again -- and so on up.
    let mut pending: Vec<usize> = attaching.keys().copied().collect();
    while let Some(index) = pending.pop() {
        let stacked = uppers.get(&wanted[index].interface).into_iter().flatten();
        for (above, attachment) in wanted.iter().enumerate() {
            let name = &attachment.interface;
            let unchanged = present
                .get(name)
                .filter(|now| attached.get(name) == Some(*now));
            let Some(now) = unchanged.filter(|_| stacked.clone().any(|upper| upper == name)) else {
                continue;
            };
            if let std::collections::btree_map::Entry::Vacant(entry) = attaching.entry(above) {
                entry.insert(*now);
                detached.push(name.clone());
                pending.push(above);
            }
        }
    }
    let mut out: Vec<Change> = detached.into_iter().map(Change::Detach).collect();
    // Lower before upper: an interface waits while one it is stacked on is
    // still to be attached to.
    let mut waiting: Vec<(usize, u32)> = attaching.into_iter().collect();
    while !waiting.is_empty() {
        let below = |index: usize| {
            waiting.iter().any(|(other, _)| {
                uppers
                    .get(&wanted[*other].interface)
                    .is_some_and(|stacked| stacked.contains(&wanted[index].interface))
            })
        };
        let (next, later): (Vec<_>, Vec<_>) = waiting.iter().partition(|(index, _)| !below(*index));
        // The kernel stacks no loop; where one is said all the same, the
        // rest are attached in the order they are wanted.
        let (next, later) = if next.is_empty() {
            (later, Vec::new())
        } else {
            (next, later)
        };
        out.extend(
            next.into_iter()
                .map(|(index, now)| Change::Attach(index, now)),
        );
        waiting = later;
    }
    out
}

/// The interfaces the kernel stacks on each wanted interface that is
/// there, as it lists them under `interfaces` ([`stacking::uppers`]).
#[must_use]
pub fn stacked_on(
    interfaces: &Path,
    present: &BTreeMap<String, u32>,
) -> BTreeMap<String, BTreeSet<String>> {
    present
        .keys()
        .map(|name| (name.clone(), stacking::uppers(interfaces, name)))
        .collect()
}

/// The index of each wanted interface that is there, as the kernel lists
/// it under `interfaces`: `<name>/ifindex`. One whose file is not there, or
/// says no number, is not.
#[must_use]
pub fn present(interfaces: &Path, wanted: &[Attachment]) -> BTreeMap<String, u32> {
    wanted
        .iter()
        .filter_map(|attachment| {
            let name = &attachment.interface;
            let text = std::fs::read_to_string(interfaces.join(name).join("ifindex")).ok()?;
            Some((name.clone(), text.trim().parse().ok()?))
        })
        .collect()
}

/// Say `text` to the journal at `priority`.
fn say(journal: &mut dyn Write, priority: Priority, text: impl std::fmt::Display) {
    // The journal is standard error; a line it does not take is a line
    // nobody could be told of.
    let _ = writeln!(journal, "{priority}atomos-node: {text}");
}

#[cfg(test)]
mod tests {
    use std::collections::{BTreeMap, BTreeSet};
    use std::path::Path;
    use std::time::Duration;

    use super::{Attaching, Change, Context, asked, changes, present, run, serve};
    use crate::xdp::leases::Hardware;
    use crate::xdp::loader::Loaded;
    use crate::xdp::{Attachment, Mode, read};

    /// A stand-in for the kernel: what it attached, and the interfaces it
    /// refuses with a reason.
    #[derive(Debug, Default)]
    struct Kernel {
        attached: BTreeMap<String, u32>,
        refused: BTreeMap<String, String>,
        asked: Vec<String>,
        detached: Vec<String>,
        known: BTreeMap<u32, BTreeSet<Hardware>>,
        protected: BTreeMap<u32, u32>,
        stacked: BTreeMap<[u32; 2], u32>,
        /// The interfaces stacked on each: one of them attached to, the
        /// kernel refuses the interface, as Linux does.
        uppers: BTreeMap<String, Vec<String>>,
        /// What it refuses: `tag`, `know`, `stack` or `protect`.
        refusing: BTreeSet<&'static str>,
    }

    #[derive(Debug, thiserror::Error)]
    #[error("{0}")]
    struct Refused(String);

    impl Attaching for Kernel {
        type Error = Refused;

        fn attach(&mut self, interface: &str, ifindex: u32, bits: u32) -> Result<Mode, Refused> {
            self.asked
                .push(format!("attach {interface} {ifindex} {bits}"));
            if let Some(why) = self.refused.get(interface) {
                return Err(Refused(why.clone()));
            }
            let stacked = self.uppers.get(interface).into_iter().flatten();
            if stacked
                .into_iter()
                .any(|upper| self.attached.contains_key(upper))
            {
                return Err(Refused(
                    "Cannot attach when an upper device already has a program".to_owned(),
                ));
            }
            self.attached.insert(interface.to_owned(), ifindex);
            // A driver of its own for the wan alone, as a test's machine has.
            Ok(if interface == "wan" {
                Mode::Native
            } else {
                Mode::Generic
            })
        }

        fn detach(&mut self, interface: &str) {
            self.asked.push(format!("detach {interface}"));
            self.attached.remove(interface);
        }

        fn attached(&self) -> BTreeMap<String, u32> {
            self.attached.clone()
        }

        fn lost(&mut self) -> Vec<String> {
            let lost = std::mem::take(&mut self.detached);
            for name in &lost {
                self.attached.remove(name);
            }
            lost
        }

        fn know(&mut self, ifindex: u32, known: &BTreeSet<Hardware>) -> Result<(), Refused> {
            if self.refusing.contains("know") {
                return Err(Refused("the table is full".to_owned()));
            }
            self.known.insert(ifindex, known.clone());
            Ok(())
        }

        fn protect(&mut self, ifindex: u32, bits: u32) -> Result<(), Refused> {
            if self.refusing.contains("protect") {
                return Err(Refused("no protection is written".to_owned()));
            }
            self.protected.insert(ifindex, bits);
            Ok(())
        }

        fn stack(&mut self, stacked: &BTreeMap<[u32; 2], u32>) -> Result<(), Refused> {
            if self.refusing.contains("stack") {
                return Err(Refused("no VLAN is written".to_owned()));
            }
            self.stacked.clone_from(stacked);
            Ok(())
        }

        fn tag(&mut self) -> Result<u64, Refused> {
            if self.refusing.contains("tag") {
                return Err(Refused("the kernel says no tag".to_owned()));
            }
            Ok(0x3b18_5187_f185_5c4c)
        }
    }

    fn wanted(words: &[&str]) -> Vec<Attachment> {
        words
            .iter()
            .map(|word| read(word).expect("an attachment"))
            .collect()
    }

    fn indices(pairs: &[(&str, u32)]) -> BTreeMap<String, u32> {
        pairs
            .iter()
            .map(|(name, index)| ((*name).to_owned(), *index))
            .collect()
    }

    fn interface(directory: &Path, name: &str, ifindex: &str) {
        std::fs::create_dir_all(directory.join(name)).expect("the interface's directory");
        std::fs::write(directory.join(name).join("ifindex"), ifindex).expect("its index");
    }

    fn context(directory: &Path, rounds: u64) -> Context {
        Context {
            object: directory.join("ingress.o"),
            interfaces: directory.to_path_buf(),
            leases: directory.join("kea-leases4.csv"),
            round: Duration::ZERO,
            rounds: Some(rounds),
        }
    }

    #[test]
    fn what_is_wanted_and_there_is_attached_to_and_what_went_is_taken_off() {
        let wanted = wanted(&[
            "lan=dhcp@192.168.10.0",
            "wan=early",
            "guest=storm",
            "lte=early",
        ]);
        let present = indices(&[("lan", 3), ("wan", 4), ("guest", 9)]);
        let attached = indices(&[("wan", 4), ("guest", 5), ("lte", 7)]);
        let none = BTreeMap::new();
        assert_eq!(
            changes(&wanted, &present, &attached, &none),
            [
                Change::Detach("guest".to_owned()),
                Change::Detach("lte".to_owned()),
                Change::Attach(0, 3),
                Change::Attach(2, 9),
            ]
        );
        assert_eq!(changes(&wanted, &present, &present, &none), []);
        assert_eq!(
            changes(&wanted, &BTreeMap::new(), &BTreeMap::new(), &none),
            []
        );
    }

    /// The interfaces stacked on each, as the kernel says.
    fn stacked(pairs: &[(&str, &[&str])]) -> BTreeMap<String, BTreeSet<String>> {
        pairs
            .iter()
            .map(|(lower, uppers)| {
                (
                    (*lower).to_owned(),
                    uppers.iter().map(|upper| (*upper).to_owned()).collect(),
                )
            })
            .collect()
    }

    #[test]
    fn a_port_is_attached_to_before_the_interfaces_stacked_on_it() {
        // Wanted VLAN first: the port is attached to first all the same.
        let wanted = wanted(&["voice/30=early", "private=early", "inner/40=early"]);
        let uppers = stacked(&[("private", &["voice"]), ("voice", &["inner"])]);
        let present = indices(&[("private", 3), ("voice", 7), ("inner", 8)]);
        assert_eq!(
            changes(&wanted, &present, &BTreeMap::new(), &uppers),
            [
                Change::Attach(1, 3),
                Change::Attach(0, 7),
                Change::Attach(2, 8),
            ]
        );
        // The port's link gone, its VLANs' kept: the kernel would refuse the
        // port while they run the program, so they are taken off first and
        // attached to again after it, each after the one it is stacked on.
        let attached = indices(&[("voice", 7), ("inner", 8)]);
        assert_eq!(
            changes(&wanted, &present, &attached, &uppers),
            [
                Change::Detach("voice".to_owned()),
                Change::Detach("inner".to_owned()),
                Change::Attach(1, 3),
                Change::Attach(0, 7),
                Change::Attach(2, 8),
            ]
        );
        // One stacked on it that is gone, or not attached to, is not
        // touched; nor is one when the port stays.
        let present_without = indices(&[("private", 3), ("voice", 7)]);
        let attached = indices(&[("inner", 8)]);
        assert_eq!(
            changes(&wanted, &present_without, &attached, &uppers),
            [
                Change::Detach("inner".to_owned()),
                Change::Attach(1, 3),
                Change::Attach(0, 7),
            ]
        );
        assert_eq!(changes(&wanted, &present, &present, &uppers), []);
    }

    #[test]
    fn an_interface_stacked_on_two_ports_attached_anew_is_taken_off_once() {
        // A bond over two ports, both attached to anew.
        let wanted = wanted(&["bond0=early", "eth0=early", "eth1=early"]);
        let uppers = stacked(&[("eth0", &["bond0"]), ("eth1", &["bond0"])]);
        let present = indices(&[("bond0", 5), ("eth0", 3), ("eth1", 4)]);
        let attached = indices(&[("bond0", 5)]);
        assert_eq!(
            changes(&wanted, &present, &attached, &uppers),
            [
                Change::Detach("bond0".to_owned()),
                Change::Attach(1, 3),
                Change::Attach(2, 4),
                Change::Attach(0, 5),
            ]
        );
    }

    #[test]
    fn interfaces_said_to_be_stacked_on_each_other_are_attached_to_as_wanted() {
        let wanted = wanted(&["one=early", "two=early"]);
        let uppers = stacked(&[("one", &["two"]), ("two", &["one"])]);
        let present = indices(&[("one", 3), ("two", 4)]);
        assert_eq!(
            changes(&wanted, &present, &BTreeMap::new(), &uppers),
            [Change::Attach(0, 3), Change::Attach(1, 4)]
        );
    }

    #[test]
    fn an_interface_is_there_where_the_kernel_lists_its_index() {
        let directory = tempfile::tempdir().expect("a directory");
        interface(directory.path(), "lan", "3\n");
        interface(directory.path(), "wan", "four\n");
        let wanted = wanted(&["lan=dhcp@192.168.10.0", "wan=early", "lte=early"]);
        assert_eq!(present(directory.path(), &wanted), indices(&[("lan", 3)]));
    }

    #[test]
    fn the_program_is_asked_for_its_attachments_after_xdp() {
        let words =
            |each: &[&str]| -> Vec<String> { each.iter().map(|word| (*word).to_owned()).collect() };
        assert_eq!(
            asked(&words(&["xdp", "lan=dhcp,storm@192.168.10.0", "wan=early"])),
            Ok(wanted(&["lan=dhcp,storm@192.168.10.0", "wan=early"]))
        );
        let text =
            |each: &[&str]| asked(&words(each)).map_err(|error| atomos_journal::said(&error));
        let usage = "atomos-node is started as `xdp <interface>=<protection>,...` by its unit";
        assert_eq!(text(&[]), Err(usage.to_owned()));
        assert_eq!(text(&["xdp"]), Err(usage.to_owned()));
        assert_eq!(
            text(&["census", "lan=dhcp@192.168.10.0"]),
            Err(usage.to_owned())
        );
        assert_eq!(
            text(&["xdp", "lan=flood"]),
            Err("`flood` is no protection: early, dhcp or storm".to_owned())
        );
        assert_eq!(
            text(&["xdp", "lan=dhcp@192.168.10.0", "lan=early"]),
            Err("the interface `lan` is given twice".to_owned())
        );
    }

    #[test]
    fn a_run_asked_wrongly_says_how_and_does_nothing() {
        let directory = tempfile::tempdir().expect("a directory");
        let mut journal = Vec::new();
        let code = run(
            &["census".to_owned()],
            &context(directory.path(), 1),
            Loaded::new,
            &mut journal,
        );
        assert_eq!(code, 2);
        assert_eq!(
            String::from_utf8_lossy(&journal),
            "<3>atomos-node: atomos-node is started as `xdp <interface>=<protection>,...` by \
             its unit\n"
        );
    }

    #[test]
    fn a_run_without_its_object_protects_nothing_and_says_the_firewall_holds() {
        let directory = tempfile::tempdir().expect("a directory");
        let mut journal = Vec::new();
        let words = ["xdp".to_owned(), "lan=dhcp@192.168.10.0".to_owned()];
        assert_eq!(
            run(
                &words,
                &context(directory.path(), 1),
                Loaded::new,
                &mut journal
            ),
            1
        );
        let said = String::from_utf8_lossy(&journal);
        assert!(
            said.starts_with(&format!(
                "<3>atomos-node: the ingress program at {}/ingress.o cannot be read, and no \
                 interface is protected by it; the firewall still holds every rule: ",
                directory.path().display()
            )),
            "{said}"
        );
    }

    #[test]
    fn a_run_whose_object_loads_says_its_tag_and_keeps_it_attached() {
        let directory = tempfile::tempdir().expect("a directory");
        std::fs::write(directory.path().join("ingress.o"), b"\x7fELF").expect("the object");
        interface(directory.path(), "lan", "3");
        let words = ["xdp".to_owned(), "lan=storm".to_owned()];
        for (tagless, said) in [
            (
                false,
                "<6>atomos-node: the ingress program is loaded, tag 3b185187f1855c4c\n",
            ),
            (true, "<4>atomos-node: the kernel says no tag\n"),
        ] {
            let mut journal = Vec::new();
            let load = |object: &[u8]| -> Result<Kernel, Refused> {
                assert_eq!(object, b"\x7fELF");
                Ok(Kernel {
                    refusing: if tagless {
                        BTreeSet::from(["tag"])
                    } else {
                        BTreeSet::new()
                    },
                    ..Kernel::default()
                })
            };
            assert_eq!(
                run(&words, &context(directory.path(), 1), load, &mut journal),
                0
            );
            assert_eq!(
                String::from_utf8_lossy(&journal),
                format!(
                    "{said}<5>atomos-node: the ingress program is attached to lan=storm \
                     (generic)\n"
                )
            );
        }
    }

    #[test]
    fn a_run_whose_object_is_none_protects_nothing_and_says_why() {
        let directory = tempfile::tempdir().expect("a directory");
        std::fs::write(directory.path().join("ingress.o"), b"no ELF").expect("the object");
        let mut journal = Vec::new();
        let words = ["xdp".to_owned(), "lan=dhcp@192.168.10.0".to_owned()];
        assert_eq!(
            run(
                &words,
                &context(directory.path(), 1),
                Loaded::new,
                &mut journal
            ),
            1
        );
        let said = String::from_utf8_lossy(&journal);
        assert!(
            said.starts_with(
                "<3>atomos-node: no interface is protected by the ingress program, and the \
                 firewall still holds every rule: the ingress program was not loaded: "
            ),
            "{said}"
        );
    }

    #[test]
    fn serving_attaches_what_comes_and_says_a_refusal_once() {
        let directory = tempfile::tempdir().expect("a directory");
        interface(directory.path(), "lan", "3");
        interface(directory.path(), "lte", "4");
        interface(directory.path(), "guest", "5");
        let wanted = wanted(&[
            "lan=dhcp,storm@192.168.10.0",
            "lte=early",
            "guest=storm",
            "iot=early",
        ]);
        let mut kernel = Kernel::default();
        kernel.refused.insert("lte".to_owned(), "busy".to_owned());
        let mut journal = Vec::new();
        serve(
            &mut kernel,
            &wanted,
            &context(directory.path(), 2),
            &mut journal,
        );
        assert_eq!(
            kernel.asked,
            [
                "attach lan 3 6",
                "attach lte 4 1",
                "attach guest 5 4",
                "attach lte 4 1"
            ]
        );
        assert_eq!(
            String::from_utf8_lossy(&journal),
            "<4>atomos-node: iot is not there; the ingress program is attached to it once it \
             is\n\
             <5>atomos-node: the ingress program is attached to lan=dhcp,storm@192.168.10.0 \
             (generic)\n\
             <3>atomos-node: the ingress program is not attached to lte, and is tried again \
             every 0 s; the firewall still holds every rule there: busy\n\
             <5>atomos-node: the ingress program is attached to guest=storm (generic)\n"
        );
    }

    #[test]
    fn serving_attaches_again_to_an_interface_that_came_back() {
        let directory = tempfile::tempdir().expect("a directory");
        interface(directory.path(), "wan", "3");
        let wanted = wanted(&["wan=early"]);
        let mut kernel = Kernel::default();
        kernel.attached.insert("wan".to_owned(), 2);
        kernel.refused.insert("wan".to_owned(), "busy".to_owned());
        let mut journal = Vec::new();
        serve(
            &mut kernel,
            &wanted,
            &context(directory.path(), 1),
            &mut journal,
        );
        kernel.refused.clear();
        serve(
            &mut kernel,
            &wanted,
            &context(directory.path(), 1),
            &mut journal,
        );
        assert_eq!(
            kernel.asked,
            ["detach wan", "attach wan 3 1", "attach wan 3 1"]
        );
        let said = String::from_utf8_lossy(&journal);
        assert!(
            said.ends_with(
                "<5>atomos-node: the ingress program is attached to wan=early (native)\n"
            ),
            "{said}"
        );
        assert_eq!(
            Context::of_the_machine().object,
            Path::new("/usr/lib/atomos/xdp/ingress.o")
        );
        assert_eq!(
            Context::of_the_machine().leases,
            Path::new("/var/lib/kea/kea-leases4.csv")
        );
    }

    #[test]
    fn serving_attaches_again_where_the_kernel_no_longer_runs_the_program() {
        let directory = tempfile::tempdir().expect("a directory");
        interface(directory.path(), "wan", "3");
        let wanted = wanted(&["wan=early"]);
        let mut kernel = Kernel::default();
        kernel.attached.insert("wan".to_owned(), 3);
        kernel.detached.push("wan".to_owned());
        let mut journal = Vec::new();
        serve(
            &mut kernel,
            &wanted,
            &context(directory.path(), 1),
            &mut journal,
        );
        assert_eq!(kernel.asked, ["attach wan 3 1"]);
        assert_eq!(
            String::from_utf8_lossy(&journal),
            "<4>atomos-node: the kernel no longer runs the ingress program on wan, which \
             something else took off; it is attached again\n\
             <5>atomos-node: the ingress program is attached to wan=early (native)\n"
        );
    }

    #[test]
    fn serving_attaches_a_port_again_whose_vlan_kept_its_link() {
        let directory = tempfile::tempdir().expect("a directory");
        interface(directory.path(), "private", "3");
        interface(directory.path(), "voice", "7");
        std::os::unix::fs::symlink("../voice", directory.path().join("private/upper_voice"))
            .expect("the upper link");
        let wanted = wanted(&["private=early", "voice/30=early"]);
        let mut kernel = Kernel {
            uppers: BTreeMap::from([("private".to_owned(), vec!["voice".to_owned()])]),
            ..Kernel::default()
        };
        kernel.attached.insert("private".to_owned(), 3);
        kernel.attached.insert("voice".to_owned(), 7);
        kernel.detached.push("private".to_owned());
        let mut journal = Vec::new();
        serve(
            &mut kernel,
            &wanted,
            &context(directory.path(), 1),
            &mut journal,
        );
        assert_eq!(
            kernel.asked,
            ["detach voice", "attach private 3 1", "attach voice 7 1"]
        );
        assert_eq!(kernel.attached, indices(&[("private", 3), ("voice", 7)]));
        let said = String::from_utf8_lossy(&journal);
        assert!(!said.contains("not attached"), "{said}");
        // Without the taking off, the kernel refuses the port.
        let mut kernel = Kernel {
            uppers: BTreeMap::from([("private".to_owned(), vec!["voice".to_owned()])]),
            ..Kernel::default()
        };
        kernel.attached.insert("voice".to_owned(), 7);
        assert_eq!(
            kernel.attach("private", 3, 1).map_err(|error| error.0),
            Err("Cannot attach when an upper device already has a program".to_owned())
        );
    }

    /// Kea's lease file, with a lease on 192.168.10.0/24 and one on
    /// 10.30.0.0/24, lasting until 2100.
    const LEASES: &str = "address,hwaddr,client_id,valid_lifetime,expire,subnet_id,fqdn_fwd,\
                          fqdn_rev,hostname,state,user_context,pool_id\n\
                          192.168.10.100,02:00:00:00:00:01,,43200,4102444800,3232238080,0,0,,0,,0\n\
                          10.30.0.100,02:00:00:00:00:02,,43200,4102444800,169738240,0,0,,0,,0\n";

    #[test]
    fn serving_tells_the_program_who_holds_a_lease_where_dhcp_is_limited() {
        let directory = tempfile::tempdir().expect("a directory");
        interface(directory.path(), "lan", "3");
        interface(directory.path(), "voice", "4");
        interface(directory.path(), "wan", "5");
        std::fs::write(directory.path().join("kea-leases4.csv"), LEASES).expect("the leases");
        let wanted = wanted(&[
            "lan=dhcp@192.168.10.0",
            "voice=dhcp@10.30.0.0",
            "wan=early",
            "iot=dhcp@172.16.0.0",
        ]);
        let mut kernel = Kernel::default();
        let mut journal = Vec::new();
        serve(
            &mut kernel,
            &wanted,
            &context(directory.path(), 1),
            &mut journal,
        );
        assert_eq!(
            kernel.known,
            BTreeMap::from([
                (3, BTreeSet::from([[2, 0, 0, 0, 0, 1]])),
                (4, BTreeSet::from([[2, 0, 0, 0, 0, 2]])),
            ])
        );
        // Where none is served, nothing is read and nobody is told.
        let mut kernel = Kernel::default();
        serve(
            &mut kernel,
            &wanted[2..3],
            &context(directory.path(), 1),
            &mut journal,
        );
        assert!(kernel.known.is_empty());
    }

    #[test]
    fn a_vlan_on_a_port_the_program_is_attached_to_is_judged_there() {
        let directory = tempfile::tempdir().expect("a directory");
        interface(directory.path(), "private", "3");
        interface(directory.path(), "voice", "7");
        interface(directory.path(), "guest", "8");
        interface(directory.path(), "lab", "10");
        std::fs::write(directory.path().join("voice").join("iflink"), "3").expect("its link");
        std::fs::write(directory.path().join("guest").join("iflink"), "9").expect("its link");
        std::fs::write(directory.path().join("lab").join("iflink"), "3").expect("its link");
        // The VLANs' numbers are the attachments'; the kernel says the port.
        // A VLAN on a port the program is not attached to is judged on its
        // own interface, and so is an interface whose attachment names no
        // VLAN, whatever it is linked to.
        let wanted = wanted(&[
            "private=early,storm",
            "voice/30=early,storm",
            "guest/40=early",
            "lab=early",
        ]);
        let mut kernel = Kernel::default();
        let mut journal = Vec::new();
        serve(
            &mut kernel,
            &wanted,
            &context(directory.path(), 1),
            &mut journal,
        );
        // The voice VLAN is on private, which the program is attached to;
        // the guest VLAN's port is not.
        assert_eq!(kernel.stacked, BTreeMap::from([([3, 30], 7)]));
        assert_eq!(
            kernel.protected,
            BTreeMap::from([(3, 5), (7, 13), (8, 1), (10, 1)])
        );
        let mut refusing = Kernel {
            refusing: BTreeSet::from(["stack"]),
            ..Kernel::default()
        };
        let mut journal = Vec::new();
        serve(
            &mut refusing,
            &wanted,
            &context(directory.path(), 1),
            &mut journal,
        );
        assert!(
            String::from_utf8_lossy(&journal).ends_with(": vlans: no VLAN is written\n"),
            "{}",
            String::from_utf8_lossy(&journal)
        );
        let mut refusing = Kernel {
            refusing: BTreeSet::from(["protect"]),
            ..Kernel::default()
        };
        let mut journal = Vec::new();
        serve(
            &mut refusing,
            &wanted,
            &context(directory.path(), 1),
            &mut journal,
        );
        assert!(
            String::from_utf8_lossy(&journal).ends_with(": private: no protection is written\n"),
            "{}",
            String::from_utf8_lossy(&journal)
        );
        assert!(
            refusing.stacked.is_empty(),
            "nothing stacked past a refusal"
        );
    }

    #[test]
    fn clients_the_program_is_not_told_of_are_said_once() {
        let directory = tempfile::tempdir().expect("a directory");
        interface(directory.path(), "lan", "3");
        let wanted = wanted(&["lan=dhcp@192.168.10.0"]);
        let mut kernel = Kernel {
            refusing: BTreeSet::from(["know"]),
            ..Kernel::default()
        };
        let mut journal = Vec::new();
        serve(
            &mut kernel,
            &wanted,
            &context(directory.path(), 3),
            &mut journal,
        );
        assert_eq!(
            String::from_utf8_lossy(&journal),
            "<5>atomos-node: the ingress program is attached to lan=dhcp@192.168.10.0 \
             (generic)\n\
             <3>atomos-node: the ingress program is not told all it is to know -- the clients \
             that hold a lease, and the VLANs it judges on their ports -- and judges what it is \
             not told by what it knows: lan: the table is full\n"
        );
    }
}
