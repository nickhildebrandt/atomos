// SPDX-License-Identifier: Apache-2.0

//! The observer of overlaps against the kernel's own addresses
//! (attack-r7-1, the routeleak review's finding 7): in a user and a network
//! namespace of the test's own, a dummy card stands for a way out, and the
//! test writes on it the addresses a lease would -- into a prefix a tunnel
//! carries, the same one again as a renewal writes it, another, none.
//! What the observer reads is the kernel's own dump and its own
//! announcements, through the reader the program uses, without privilege;
//! the test alone writes the addresses, as NetworkManager would.
//!
//! **What the kernel requires.** As `tests/isolation.rs`: a process with
//! more than one thread is refused a user namespace, so the target is
//! `harness = false`, and its `main` enters the namespace on the one thread
//! there is, then hands the tests to the harness of decision 0104.

mod common;

use atomos_interface_name::InterfaceName;
use atomos_ip_address::Prefix;
use atomos_netlink::attributes::Writer;
use atomos_netlink::route::{
    AddressMessage, LinkMessage, RouteNetlinkMessage, address_attribute, link_attribute,
    link_flags, link_information,
};
use atomos_netlink::{family, flags};
use atomos_node::isolation::kernel;
use atomos_node::overlap::kernel::ADDRESS_CHANGES;
use atomos_node::overlap::program::{Kernel as _, Machine, Observer};
use atomos_node::overlap::settings::Settings;
use atomos_test_harness::{Failed, Threads, Trial};
use atomos_testkit::timeout::Timeout;

use common::{Rtnetlink, entered};

/// A dummy card of the test's own, `name`, up; its index.
fn card(name: &str) -> Result<u32, String> {
    let mut kernel = Rtnetlink::new()?;
    let mut writer = Writer::new();
    writer.string(link_attribute::NAME, name);
    writer.nest(link_attribute::INFORMATION, |information| {
        information.string(link_information::KIND, "dummy");
    });
    let made = LinkMessage {
        attributes: writer
            .bytes()
            .map_err(|error| atomos_error::said(&error))?
            .into_vec(),
        ..LinkMessage::default()
    };
    kernel.requested(
        &RouteNetlinkMessage::NewLink(made),
        flags::CREATE | flags::EXCLUSIVE,
        &format!("the card {name}"),
    )?;
    let named =
        InterfaceName::read(name.as_bytes()).map_err(|refused| atomos_error::said(&refused))?;
    let index = kernel::link(&named)
        .map_err(|error| atomos_error::said(&error))?
        .ok_or_else(|| format!("{name} is not there"))?;
    let up = LinkMessage {
        index,
        flags: link_flags::UP,
        change: link_flags::UP,
        ..LinkMessage::default()
    };
    kernel.requested(&RouteNetlinkMessage::SetLink(up), 0, &format!("{name} up"))?;
    Ok(index)
}

/// What is done to an address on a card.
#[derive(Debug, Clone, Copy)]
enum Written {
    /// Added, or written again as a lease's renewal writes it.
    Leased,
    /// Taken off.
    Removed,
}

/// `local` added to the card `link`, written again, or taken off it, as
/// `written` says.
fn address(link: u32, local: &str, written: Written) -> Result<(), String> {
    let prefix: Prefix = local.parse().map_err(|_| format!("{local} is no prefix"))?;
    let mut writer = Writer::new();
    writer
        .address(address_attribute::LOCAL, prefix.address())
        .address(address_attribute::ADDRESS, prefix.address());
    let message = AddressMessage {
        family: family::INET,
        index: link,
        prefix_length: prefix.length(),
        attributes: writer
            .bytes()
            .map_err(|error| atomos_error::said(&error))?
            .into_vec(),
        ..AddressMessage::default()
    };
    let (asked, written_with) = match written {
        Written::Leased => (
            RouteNetlinkMessage::NewAddress(message),
            flags::CREATE | flags::REPLACE,
        ),
        Written::Removed => (RouteNetlinkMessage::DeleteAddress(message), 0),
    };
    Rtnetlink::new()?.requested(&asked, written_with, &format!("{local} {written:?}"))
}

/// Verifies: a change of the addresses is announced to a process without
/// privilege, and wakes its wait. Technique: state transition (nothing,
/// then an address written). Oracle: rtnetlink(7), `RTNLGRP_IPV4_IFADDR`.
fn an_address_written_is_announced_to_the_observer() -> Result<(), Failed> {
    let link = card("heard")?;
    let announcements =
        kernel::Announcements::of(ADDRESS_CHANGES).map_err(|error| atomos_error::said(&error))?;
    address(link, "198.18.0.10/24", Written::Leased)?;
    let bound = Timeout::Answer.duration();
    let woken = announcements
        .waited(Some(bound))
        .map_err(|error| atomos_error::said(&error))?;
    if !woken {
        return Err(format!(
            "no announcement of the address written within {} seconds",
            bound.as_secs()
        )
        .into());
    }
    Ok(())
}

/// Verifies: REQ-NET-848 -- the observer over the kernel says nothing of an address
/// apart from every carried prefix, raises the overlap once an address
/// into the prefix is written -- once, the same address written again as a
/// renewal writes it saying nothing more --, and clears it once the address
/// is taken off; each round after the kernel announced the change.
/// Technique: state transition over five rounds. Oracle: the coordinator's
/// ruling of finding 7 (a warning once per change, naming both networks and
/// what to change) and decision 0256's catalogue.
fn the_observer_raises_once_and_clears_once_over_the_kernel_s_addresses() -> Result<(), Failed> {
    let link = card("uplink")?;
    let settings = Settings::read("way uplink\ncarried ber-ham 192.168.39.0/24\n")
        .map_err(|error| atomos_error::said(&error))?;
    let mut machine = Machine::joined().map_err(|error| atomos_error::said(&error))?;
    let mut observer = Observer::new(settings, "gw-berlin".to_owned());
    let mut out: Vec<u8> = Vec::new();
    let bound = Timeout::Answer.duration();
    let mut round = |machine: &mut Machine, out: &mut Vec<u8>, after: Option<&str>| {
        if let Some(after) = after {
            let woken = machine
                .waited(Some(bound))
                .map_err(|error| atomos_error::said(&error))?;
            if !woken {
                return Err(format!("no announcement after {after}"));
            }
        }
        observer
            .round(machine, out)
            .map_err(|error| atomos_error::said(&error))
    };
    round(&mut machine, &mut out, None)?;
    address(link, "198.18.0.10/24", Written::Leased)?;
    round(&mut machine, &mut out, Some("an address apart"))?;
    if !out.is_empty() {
        return Err(format!(
            "said of an address apart: {}",
            String::from_utf8_lossy(&out)
        )
        .into());
    }
    address(link, "198.18.0.10/24", Written::Removed)?;
    address(link, "192.168.39.10/24", Written::Leased)?;
    round(&mut machine, &mut out, Some("an address into the prefix"))?;
    address(link, "192.168.39.10/24", Written::Leased)?;
    round(
        &mut machine,
        &mut out,
        Some("the same address written again"),
    )?;
    address(link, "192.168.39.10/24", Written::Removed)?;
    round(&mut machine, &mut out, Some("the address taken off"))?;
    let said = String::from_utf8_lossy(&out).into_owned();
    let expected = "<4>[tunnel-overlap] atomos-node: tunnel-overlap/uplink/ber-ham: gw-berlin's \
                    way out uplink is numbered 192.168.39.0/24, which overlaps 192.168.39.0/24 \
                    that the tunnel ber-ham carries: that part of uplink's network is reached \
                    through ber-ham, or not at all while it is down; number the project's \
                    network 192.168.39.0/24 apart from what the provider hands out on uplink\n\
                    <5>[tunnel-overlap-cleared] atomos-node: tunnel-overlap/uplink/ber-ham \
                    cleared: gw-berlin's way out uplink is no longer numbered 192.168.39.0/24, \
                    which overlapped 192.168.39.0/24 that the tunnel ber-ham carries\n";
    if said != expected {
        return Err(format!("said:\n{said}\nexpected:\n{expected}").into());
    }
    Ok(())
}

/// A test's body.
type Body = fn() -> Result<(), Failed>;

fn main() -> std::process::ExitCode {
    // The tests run on this thread: the namespaces are the process's.
    atomos_test_harness::main(Threads::Main, |arguments| {
        let entered = if arguments.lists() { Ok(()) } else { entered() };
        let tests: [(&str, Body); 2] = [
            (
                "an_address_written_is_announced_to_the_observer",
                an_address_written_is_announced_to_the_observer,
            ),
            (
                "the_observer_raises_once_and_clears_once_over_the_kernel_s_addresses",
                the_observer_raises_once_and_clears_once_over_the_kernel_s_addresses,
            ),
        ];
        tests
            .into_iter()
            .map(|(name, body)| {
                let entered = entered.clone();
                Trial::test(name, move || {
                    entered.map_err(|why| Failed::from(format!("the test's network: {why}")))?;
                    body()
                })
            })
            .collect()
    })
}
