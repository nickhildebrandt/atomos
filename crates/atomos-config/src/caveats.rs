// SPDX-License-Identifier: Apache-2.0

//! What a configuration may say and should not, said every time it is built.
//!
//! Not a refusal: the owner of the machine may decide it, for a reason this
//! project cannot see. But not silence either (§6a): each is a held finding
//! (decision 0154), and `validate` and `build` stop until the configuration
//! acknowledges it with that reason -- said at every build after, and kept
//! in its record. A written weakening is raised wherever it is written; a
//! finding about a circumstance -- redundancy, a backup, one administrator,
//! a place's single power feed or switch -- where the risk analysis
//! requires what it misses ([`crate::risk`], [`crate::single_points`]).

use atomos_catalogue::Severity;

use crate::project::administration;
use crate::schema::Config;
use crate::warnings::{self, Warning};

/// Each network this machine provides whose clients reach each other
/// unfiltered, `isolation: none` (Q-492): a weakening written, raised at the
/// line that writes it -- one finding for the network, worded by what it
/// carries, as the risk analysis words a finding (Q-338).
fn clients_not_isolated(config: &Config) -> Vec<Warning> {
    config
        .networks
        .iter()
        .filter(|network| network.role.value == crate::schema::networks::Role::Provider)
        .filter_map(|network| {
            let isolation = network
                .isolation
                .as_ref()
                .filter(|isolation| isolation.value == crate::schema::networks::Isolation::None)?;
            let name = &network.name.value;
            Some(
                Warning::held(
                    &warnings::CLIENTS_NOT_ISOLATED,
                    "networks.isolation: none",
                    format!(
                        "the clients of {name:?} reach each other unfiltered (networks.isolation, \
                         line {}): {}, and a device taken over among them reaches every other one \
                         past this machine's firewall, where atomos keeps them apart and lets one \
                         reach another only on what a machine of the project opens there{}",
                        isolation.defined.line(),
                        carried(config, network),
                        opens(config, &warnings::CLIENTS_NOT_ISOLATED, Some(name)),
                    ),
                )
                .at("networks.isolation", crate::schema::at(isolation))
                .of(name.clone()),
            )
        })
        .collect()
}

/// Each network this machine dials whose session admits PAP beside CHAP,
/// `authentication: pap` (A-7, Q-547's answer): a weakening written, raised
/// at the line that writes it -- one finding for the network. The session
/// then sends its password in the clear wherever the concentrator insists
/// on PAP, and whoever answers the line's discovery first is the
/// concentrator, which nothing on the line authenticates.
fn pppoe_password_in_the_clear(config: &Config) -> Vec<Warning> {
    config
        .networks
        .iter()
        .filter_map(|network| {
            let written = network
                .pppoe
                .as_ref()?
                .authentication
                .as_ref()
                .filter(|written| written.value.admits_pap())?;
            let name = &network.name.value;
            Some(
                Warning::held(
                    &warnings::PPPOE_PASSWORD_IN_THE_CLEAR,
                    "networks.pppoe.authentication: pap",
                    format!(
                        "the session of {name:?} admits PAP beside CHAP \
                         (networks.pppoe.authentication, line {}): where the concentrator \
                         insists on PAP, the password goes over the provider's line in the \
                         clear to whoever answered the line's discovery first, which nothing on \
                         the line authenticates, and whoever reads it logs in as this machine",
                        written.defined.line(),
                    ),
                )
                .at("networks.pppoe.authentication", crate::schema::at(written))
                .of(name.clone()),
            )
        })
        .collect()
}

/// The wired networks this machine keeps the clients of apart (Q-492), said
/// once for the machine (Q-338): their clients are apart only where what one
/// sends another passes it, and on a wire that is where the switch keeps its
/// ports apart -- which an observer at run time can disprove, never prove:
/// an administrator's signed statement that it does, watched by the
/// isolation-leak finding and revoked by a leak it finds, is what lets this
/// machine answer for its clients there (M5.74, built with the
/// acknowledgement of findings at run time). Until then it answers there
/// for no address but its own, as a switch that does not keep its ports apart would turn such
/// answers into connections that hang (the coordinator's decision of
/// 2026-12-22): an operational finding, about the wiring the configuration
/// cannot describe, never acknowledged.
fn clients_isolated_on_a_wire(config: &Config) -> Option<Warning> {
    let wires: Vec<String> = config
        .wires_kept_apart()
        .map(|network| format!("{:?}", network.name.value))
        .collect();
    if wires.is_empty() {
        return None;
    }
    Some(Warning::new(
        &warnings::CLIENTS_ISOLATED_ON_A_WIRE,
        format!(
            "the clients of {} are kept apart where what one sends another passes this \
             machine, and on a wire it passes only where the switch keeps its ports apart -- \
             protected ports, an isolated private VLAN: on any other switch they reach each \
             other directly. Isolation there depends on the switch, and atomos enforces it \
             once an administrator states, signed, that the switch keeps its ports apart, a \
             statement a leak found at run time revokes (M5.74)",
            wires.join(", ")
        ),
    ))
}

/// The networks this machine serves on a wire (Q-446, D-20261229-2137-4),
/// said once for the machine (Q-338, Q-617): each is served through one
/// socket -- a card, a bond, a VLAN on one -- beyond which a switch or an
/// access point atomos does not run carries the link, so that only that
/// switch's ports can drop a rogue DHCP server's answer, a router
/// advertisement or a forged ARP reply. atomos serves IPv4 alone (Q-570),
/// so the IPv6 router and the `DHCPv6` server of every such network are
/// vacant roles a device takes by announcing itself; what the router's
/// intrusion detection sees of it is said at run time once the engine runs
/// on the image (`rogue-ipv6-router`, `rogue-dhcp-server`, roadmap M5.285
/// and M5.269), what never reaches its port -- a unicast advertisement, a
/// `DHCPv6` answer -- only the switch's guards stop. An operational
/// finding, about the wiring the configuration cannot describe, never
/// acknowledged.
fn control_plane_at_the_switch(config: &Config) -> Option<Warning> {
    let wires: Vec<String> = config
        .networks
        .iter()
        .filter(|network| {
            network.role.value == crate::schema::networks::Role::Provider
                && !config.is_tunnel(network)
        })
        .map(|network| format!("{:?}", network.name.value))
        .collect();
    if wires.is_empty() {
        return None;
    }
    let (are, each, it) = if wires.len() == 1 {
        ("is", "", "it")
    } else {
        ("are", " each", "each")
    };
    Some(Warning::new(
        &warnings::CONTROL_PLANE_AT_THE_SWITCH,
        format!(
            "{} {are} served through one socket{each}, and the switch or access point beyond {it} holds \
             the link's control plane: enable DHCP snooping with dynamic ARP inspection, \
             RA guard (RFC 6105) and DHCPv6-Shield (RFC 7610) on its ports, this machine's \
             port the one trusted. atomos serves IPv4 alone, so the IPv6 router and the DHCPv6 \
             server of {it} are vacant, and a device that advertises itself as either becomes \
             the router and resolver of every client keeping IPv6 on -- which DHCP snooping \
             alone does not stop. Once its intrusion detection runs (M5.269), this machine \
             says a rogue router advertisement or DHCPv4 server its port hears; a unicast \
             advertisement and a DHCPv6 answer never reach it, and an advertisement whose every \
             lifetime is nought it does not say, though a host still takes its hop limit, link \
             MTU and the flags that send it to a DHCPv6 server{}",
            wires.join(", "),
            opens(config, &warnings::CONTROL_PLANE_AT_THE_SWITCH, None),
        ),
    ))
}

/// The cells of the machine's protection matrix a weakening opens, as its
/// finding says them -- one finding for the weakening, naming every cell
/// (Q-338) -- or nothing where it opens none.
fn opens(config: &Config, entry: &atomos_catalogue::Entry, subject: Option<&str>) -> String {
    let cells = crate::protection::matrix::opened_by(config, entry, subject);
    if cells.is_empty() {
        String::new()
    } else {
        format!(
            "; it opens the protection matrix's cells {} (`atomos protection show`)",
            cells.join(", ")
        )
    }
}

/// What a network carries, as a finding about it says it: the devices it
/// hands addresses to, its `WireGuard` peers, the machines of the project
/// on it.
fn carried(config: &Config, network: &crate::schema::networks::Network) -> String {
    let mut parts = Vec::new();
    if network.dhcp.is_some() {
        parts.push("every device it hands an address to, foreign ones among them".to_owned());
    }
    if config.is_tunnel(network) || config.beside(network).is_some() {
        parts.push("its WireGuard peers, wherever they are".to_owned());
    }
    if !network.neighbours.is_empty() {
        let names: Vec<&str> = network
            .neighbours
            .iter()
            .map(|neighbour| neighbour.name.as_str())
            .collect();
        parts.push(format!("the project's {}", names.join(", ")));
    }
    if parts.is_empty() {
        return "it carries whatever device is plugged into it".to_owned();
    }
    format!("it carries {}", parts.join("; "))
}

/// Every caveat this configuration carries, in a settled order.
#[must_use]
pub fn derive(config: &Config) -> Vec<Warning> {
    let mut out = Vec::new();
    out.extend(clients_not_isolated(config));
    out.extend(clients_isolated_on_a_wire(config));
    out.extend(control_plane_at_the_switch(config));
    out.extend(pppoe_password_in_the_clear(config));
    out.extend(boot_without_redundancy(config));
    out.extend(pools_without_integrity(config));
    out.extend(pools_with_lowered_redundancy(config));
    out.extend(pools_with_lowered_headroom(config));
    out.extend(weakened_datasets(config));
    out.extend(without_backup(config));
    out.extend(unlock_key_without_escrow(config));
    out.extend(
        config
            .single_points
            .iter()
            .map(crate::single_points::SinglePoint::warning),
    );
    out.extend(pools_on_external_disks(config));
    out.extend(root_over_ssh(config));
    out.extend(updates_by_stick_alone(config));
    out.extend(brake_evidence_without_end(config));
    out.extend(security_evidence_kept_short(config));
    out.extend(location_on_google_maps_only(config));
    out.extend(session_opens_unasked(config));
    out.extend(dns_server_answered_here(config));
    out.extend(reached_from_the_internet(config));
    out.extend(unproved(config));
    out.extend(external_administrators(config));
    out.extend(
        config
            .brake
            .as_ref()
            .map_or_default(crate::schema::brake::raised),
    );
    out.extend(
        config
            .passwords
            .as_ref()
            .and_then(crate::schema::passwords::below_standard),
    );
    out.extend(crate::project::contacts_named_like_people(
        &config.emergency_contacts,
    ));
    out.extend(sole_owner(config));
    out.extend(too_many_owners(config));
    out.extend(every_administrator_an_owner(config));
    out.extend(not_admitted(config));
    out.extend(plane_on_the_perimeter(config));
    out.extend(crate::schema::cryptography::raised(config));
    out.extend(
        config
            .services
            .iter()
            .flat_map(services_beyond_the_baseline),
    );
    // The project's machines trust its own root, and it is not made: an
    // operational finding, which the build of a machine of it ends.
    if let Some(trust) = config.trust.as_ref().filter(|trust| trust.root.is_none()) {
        out.push(Warning::new(
            &warnings::INSTANCE_ROOT_NOT_MADE,
            format!(
                "every machine of the project is to trust the project's CA root, as {} -- and \
                 the root is not made: this image trusts it not, until a build of a machine of \
                 the project makes it in the project's vault and the image is built again",
                trust.because(),
            ),
        ));
    }
    // An organisation's authority near its end: named on the build host,
    // where the project names the one that follows it.
    out.extend(crate::risk::ending_authorities(
        &config.authorities,
        crate::project::authorities::now(),
    ));
    out.extend(state_in_memory(config));
    out.extend(zfs_device_open(config));
    out.extend(receiver_outside_retention(config));
    // Raised at a line of the project's file: of that project alone.
    out.into_iter()
        .map(|warning| warnings::of_its_project(config, warning))
        .collect()
}

/// ZFS's device open to every account (attack-r35-1, roadmap M19.76), on
/// a machine whose backup's accounts act on its pools as themselves,
/// through the delegations the backup grants them, which they can use
/// through the device alone ([`ZfsDevice::OpenForTheBackup`]): an
/// operational finding about what atomos builds, which nothing in the
/// configuration can change but the backup itself, never acknowledged --
/// said until those accounts act through a service of root's
/// (00-backupzfsright), which takes the case away. Every other machine
/// with a pool has the device root's alone.
///
/// [`ZfsDevice::OpenForTheBackup`]: crate::schema::storage::ZfsDevice::OpenForTheBackup
fn zfs_device_open(config: &Config) -> Option<Warning> {
    (config.zfs_device() == Some(crate::schema::storage::ZfsDevice::OpenForTheBackup)).then(|| {
        Warning::new(
            &warnings::ZFS_DEVICE_OPEN,
            "/dev/zfs stays open to every account on this machine, as OpenZFS's own rule leaves \
             it (0666): its backup's accounts act on its pools as themselves, through the \
             delegations the backup grants them, which they use through that device alone. Any \
             account may use a delegation stored on a dataset -- one planted there by whoever \
             held the disk, who needs no key to set it -- and, granted `send`, read a dataset \
             whose key is loaded, past every file's permissions. Every other machine with a pool has it \
             root's alone, and this one will once the backup's accounts act through a service \
             of root's that grants each act by a declared right (00-backupzfsright, roadmap \
             M19.76)",
        )
    })
}

/// The project's security receiver, where the machine sends it its security
/// events (decision 0356): a system of its own, a SIEM,
/// which keeps what it is sent by its own rules, where the project's
/// `retention` does not reach -- of the class security evidence, its
/// period the project's (decision 0160). The journal's own receiver is the
/// project's stores, which keep by `retention` (decision 0122, roadmap
/// M7.6). Raised for the receiver and the period: either changed, an
/// acknowledgement of it lapses.
fn receiver_outside_retention(config: &Config) -> Option<Warning> {
    let security = config
        .telemetry
        .as_ref()
        .filter(|_| config.ships_its_journal())?
        .value
        .security()?;
    let class = crate::schema::retention::Class::SecurityEvidence;
    let days = config.journal_keeps();
    Some(
        Warning::held(
            &warnings::RECEIVER_OUTSIDE_RETENTION,
            format!(
                "telemetry.security.to: {}; retention.{}: {days}d",
                security.to.value,
                class.key()
            ),
            format!(
                "the security receiver {} (line {}) keeps the machine's security events -- {}, \
                 which the project keeps for {days} days (retention.{}) -- by its own rules, \
                 which the project's retention does not reach: it may keep them longer",
                security.to.value,
                security.to.defined.line(),
                class.word(),
                class.key()
            ),
        )
        .at("telemetry.security.to", crate::schema::at(security.to)),
    )
}

/// What the machine keeps, on a machine with no pool to keep it on
/// (decision 0094): in memory, by design, and lost at every start -- a
/// lease another client is handed, a threat feed's zone no longer refused,
/// a person's saved work. Warned of where a place a pool is declared for
/// ([`Config::keeps_holding_state`]), or a desktop's home, is among it,
/// naming every place the machine requires lost -- the timers' records
/// too, whose loss alone costs upkeep and is said as a decision. The
/// clock's saved time, which no start requires, it does not name
/// (`state::Reach::Optional`). Its people's homes ([`Config::homes`]) are
/// what a pool is declared for as well (D-20261229-1348): each named by
/// its account, with what its person loses and the share of the memory it
/// is held to meanwhile; and with them the person records, which lie in
/// memory beside the homes, so that every sign-in after a start is a
/// person's first on the machine (D-20261231-0841-3).
fn state_in_memory(config: &Config) -> Option<Warning> {
    if !config.pools.is_empty() {
        return None;
    }
    in_memory(
        &config.required_places(),
        &config.homes(),
        config.keeps_holding_state(),
    )
}

/// [`state_in_memory`]'s finding on a machine without a pool, of the
/// places it requires, its people's homes, and whether it keeps a place a
/// pool is declared for (`holding`). The person records are said after the
/// homes only while the persons' place is none of `places`: once a machine
/// requires it (roadmap M22.16), its own `lost` text says the same loss
/// among the places, and is not said twice.
fn in_memory(
    places: &[&crate::state::Place],
    homes: &[crate::state::Home<'_>],
    holding: bool,
) -> Option<Warning> {
    let lost: Vec<String> = places
        .iter()
        .map(|place| format!("{} ({})", place.holds, place.lost))
        .chain(
            homes
                .iter()
                .map(|home| format!("{} ({})", home.holds(), home.lost())),
        )
        .collect();
    // What an acknowledgement answers: the places and homes that hold the
    // build, so that a place of upkeep added to the model asks no
    // acknowledgement again.
    let mut held: Vec<String> = places
        .iter()
        .filter(|place| place.loss == crate::state::Loss::Holding)
        .map(|place| place.holds.to_owned())
        .chain(homes.iter().map(crate::state::Home::holds))
        .collect();
    held.sort_unstable();
    let (records, kept) = if homes.is_empty() {
        (String::new(), "a pool keeps them")
    } else {
        (
            if places.contains(&&crate::state::PERSONS) {
                String::new()
            } else {
                format!(
                    "; and with the homes every person's record ({}), so that every sign-in \
                     after a start is a person's first on the machine: a person of Identity signs \
                     in only while Identity is in reach, and a local person's record is made anew \
                     at their next sign-in",
                    crate::state::PERSONS.path
                )
            },
            "a pool keeps them, a person's home in a dataset of it at the home or above it",
        )
    };
    (holding || !homes.is_empty()).then(|| {
        Warning::held(
            &warnings::STATE_IN_MEMORY,
            format!("in memory: {}", held.join(", ")),
            format!(
                "this machine has no pool, so it keeps in memory and loses at every reboot: \
                 {}{records} -- {kept}",
                lost.join("; ")
            ),
        )
    })
}

/// Names and time taken without proof of who gave them, which the
/// configuration has to say in so many words (Q-150, Q-151, Q-220).
fn unproved(config: &Config) -> Vec<Warning> {
    let mut out = Vec::new();
    // Answers passed on unchecked, which the configuration has to say in
    // so many words too (Q-151, Q-220).
    if let Some(dnssec) = config
        .dns
        .as_ref()
        .and_then(|dns| dns.value.dnssec.as_ref())
        .filter(|dnssec| !dnssec.value)
    {
        out.push(
            Warning::held(
                &warnings::DNS_WITHOUT_DNSSEC,
                "dns.dnssec: false",
                format!(
                    "this machine passes every answer on without checking its signatures \
                 (dns.dnssec, line {}): a forged address reaches it and every client it \
                 serves as the true one would",
                    dnssec.defined.line()
                ),
            )
            .at("dns.dnssec", crate::schema::at(dnssec)),
        );
    }
    // Asked in the clear: every question and answer read and changed on
    // the way, which the configuration says in so many words (M3.55).
    if let Some(clear) = config.dns.as_ref().and_then(|dns| dns.value.in_the_clear()) {
        out.push(
            Warning::held(
                &warnings::DNS_IN_THE_CLEAR,
                "dns.tls_name: none",
                format!(
                    "this machine asks its resolvers upstream in the clear (dns.tls_name: none, \
                     line {}): whoever is on the way reads every name it and its clients ask, \
                     and may answer in the resolvers' place -- DNSSEC holds the signed answers \
                     alone",
                    clear.defined.line()
                ),
            )
            .at("dns.tls_name", crate::schema::at(clear)),
        );
    }
    // A free feed the project leaves out: a risk accepted, never weighed
    // away (decision 0089, MAB's form in 0085), said at the project's list.
    let left_out = crate::threats::left_out(config);
    if let (Some(threats), false) = (&config.threats, left_out.is_empty()) {
        let feeds: Vec<String> = left_out
            .iter()
            .map(|feed| format!("{} ({})", feed.provider(), feed.lists()))
            .collect();
        out.push(
            Warning::held(
                &warnings::THREAT_FEED_LEFT_OUT,
                // The project's list, which its one acknowledgement answers
                // for every machine: what each takes of it is the machine's.
                format!(
                    "threats: {}",
                    threats
                        .value
                        .iter()
                        // A feed by its word, the organisation's own
                        // collection by its URL as a line shows one: each
                        // item one of the two.
                        .filter_map(|threat| {
                            threat
                                .feed
                                .as_ref()
                                .map(|word| word.value.clone())
                                .or_else(|| {
                                    threat.collection.as_ref().map(|url| url.value.to_string())
                                })
                        })
                        .collect::<Vec<_>>()
                        .join(", ")
                ),
                format!(
                    "the project's threats leave out {} (line {} of its file), free feeds this \
                     machine would take: it lets through what they list, to every client it \
                     serves or forwards for{}",
                    feeds.join(" and "),
                    threats.defined.line(),
                    opens(config, &warnings::THREAT_FEED_LEFT_OUT, None),
                ),
            )
            .at("threats", crate::schema::at(threats)),
        );
    }
    out
}

/// The pool of a machine `config` describes that may be one disk: a
/// single boot disk written, and pools that fit on it -- none, or one of
/// one disk (the storage design's §3.1). Its boot set's weakening and its
/// pool's are then one fact, [`warnings::SINGLE_DISK_MACHINE`]. Nothing
/// where the machine is more than one disk. A virtual machine's one disk is
/// no boot set it writes, and its pool's finding stays its own.
fn single_disk(config: &Config) -> Option<OneDisk<'_>> {
    if config.boot.is_none() || config.boot_level() != atomos_hardware::roles::Level::Single {
        return None;
    }
    match config.pools.as_slice() {
        [] => Some(OneDisk::Alone),
        [pool] if pool.disks.value == 1 => Some(OneDisk::With(pool)),
        _ => None,
    }
}

/// A machine that may be one disk ([`single_disk`]): with no pool, or with
/// its one pool of one disk on it.
#[derive(Clone, Copy)]
enum OneDisk<'a> {
    /// No pool: the disk carries the boot region alone.
    Alone,
    /// The one pool, of one disk, after the boot region.
    With(&'a crate::schema::storage::Pool),
}

/// A boot set of one disk, `boot.disks: 1` (Q-508): the machine does not
/// start once that disk is lost, whatever its pools survive. Held on every
/// machine that writes it -- a weakening of the standard is always said
/// (Q-479, the storage design's §3.1) -- and weighed by why the risk
/// analysis would require the machine redundant, where it would. On a
/// machine that may be one disk the finding is
/// [`warnings::SINGLE_DISK_MACHINE`], which answers its pool's too: its
/// facts name the pool, so that an acknowledgement of a machine of no pool
/// answers nothing once one is added, and its reasons are the pool's
/// ([`crate::risk::pool_redundancy`]), a database on it among them.
fn boot_without_redundancy(config: &Config) -> Option<Warning> {
    let boot = config.boot.as_ref()?;
    let disks = &boot.value.disks;
    if config.boot_level() != atomos_hardware::roles::Level::Single {
        return None;
    }
    let one_disk = single_disk(config);
    let why = match one_disk {
        Some(OneDisk::With(pool)) => crate::risk::pool_redundancy(config, pool),
        _ => crate::risk::redundancy(config),
    };
    let weighed = if why.is_empty() {
        String::new()
    } else {
        format!(
            " -- and the risk analysis requires the machine to be redundant: {}",
            why.join("; ")
        )
    };
    // Low where nothing requires the machine redundant -- a machine that
    // provides nothing (the storage design's §3.1) -- and raised where the
    // analysis gives its reasons: a machine others depend on that does not
    // start, medium; one whose pool goes with its one disk too, high, as a
    // pool without integrity is.
    let impact = match (why.is_empty(), one_disk) {
        (true, _) => None,
        (false, Some(_)) => Some(Severity::High),
        (false, None) => Some(Severity::Medium),
    };
    let warning = match one_disk {
        Some(pool) => {
            let (facts, kept) = match pool {
                OneDisk::With(pool) => (
                    format!("boot.disks: 1, the pool {} of one disk", pool.name.value),
                    format!("its boot region and its pool {:?} on it", pool.name.value),
                ),
                OneDisk::Alone => (
                    "boot.disks: 1, no pool".to_owned(),
                    "its boot region on it, and no pool".to_owned(),
                ),
            };
            Warning::held(
                &warnings::SINGLE_DISK_MACHINE,
                facts,
                format!(
                    "the machine may be one disk (boot.disks, line {}): {kept}, the disk \
                     failing takes the machine down and what it keeps with it, which only a \
                     backup has then; a block that rots on it is read as an error and not \
                     repaired{weighed}",
                    disks.defined.line()
                ),
            )
        }
        None => Warning::held(
            &warnings::BOOT_WITHOUT_REDUNDANCY,
            "boot.disks: 1",
            format!(
                "one disk carries the boot region (boot.disks, line {}): the machine does not \
                 start once it is lost, whatever its pools survive, until a boot disk is put \
                 back with atomos Setup{weighed}",
                disks.defined.line()
            ),
        ),
    };
    let warning = warning.at(crate::schema::boot::DISKS, crate::schema::at(disks));
    Some(match impact {
        Some(impact) => warning.weighed(crate::risk::severity(
            crate::risk::exposed(impact, crate::risk::assess(config).level),
            config.scale.tier(),
        )),
        None => warning,
    })
}

/// A pool of one disk that finds its checksum errors and does not repair
/// them (§12): what a second good copy would have mended is lost, and the
/// failed disk takes the machine down. Raised where the risk analysis
/// requires the pool to be redundant (Q-337, decision 0154) -- a machine
/// others depend on, a database on it (zfs-tuning §10.4) -- and nowhere
/// else: a machine nobody depends on needs no mirror, and a pool of one disk
/// could not have one. One disk survives nothing by the table itself
/// (Q-509): a pool of more written to survive nothing is
/// [`pools_with_lowered_redundancy`]'s, one finding for its one cause.
fn pools_without_integrity(config: &Config) -> Vec<Warning> {
    config
        .pools
        .iter()
        .filter(|pool| pool.survives.is_none() && pool.layout().survives() == 0)
        // A machine that may be one disk says it once, for boot and pool
        // together ([`boot_without_redundancy`]).
        .filter(|_| single_disk(config).is_none())
        .filter_map(|pool| {
            let why = crate::risk::pool_redundancy(config, pool);
            (!why.is_empty()).then(|| {
                Warning::held(
                    &warnings::POOL_WITHOUT_INTEGRITY,
                    "pools.disks: 1, redundancy required",
                    format!(
                        "the pool {:?} is one disk (pools.disks, line {}), which finds its \
                         checksum errors and does not repair them: a block that rots on it is \
                         read as an error, and what it held is gone unless a backup has it; the \
                         disk failing takes the machine down -- and the risk analysis requires \
                         it to be redundant: {}",
                        pool.name.value,
                        pool.disks.defined.line(),
                        why.join("; ")
                    ),
                )
                .at("pools.disks", crate::schema::at(&pool.disks))
                .of(pool.name.value.clone())
            })
        })
        .collect()
}

/// A pool written to survive fewer of its disks than the table says
/// (Q-509, the storage design's C4): every such `survives` held until
/// acknowledged, whatever the machine does, and weighed by why the risk
/// analysis would require it redundant, where it would. The table's
/// number is the most over every medium its disks may be, as `validate`
/// knows their count alone.
fn pools_with_lowered_redundancy(config: &Config) -> Vec<Warning> {
    config
        .pools
        .iter()
        .filter_map(|pool| {
            let written = pool.survives.as_ref()?;
            let disks = pool.disks.value;
            let (_, standard) = atomos_hardware::redundancy::bounds(disks);
            (written.value < standard).then(|| {
                let why = crate::risk::pool_redundancy(config, pool);
                let weighed = if why.is_empty() {
                    String::new()
                } else {
                    format!(
                        " -- and the risk analysis requires it to be redundant: {}",
                        why.join("; ")
                    )
                };
                Warning::held(
                    &warnings::POOL_REDUNDANCY_LOWERED,
                    format!("pools.disks: {disks}, pools.survives: {}", written.value),
                    format!(
                        "the pool {:?} survives {} of its {disks} disks (pools.survives, line \
                         {}), as {}, where the table says {}: one failure more than it survives \
                         loses every dataset on it{weighed}",
                        pool.name.value,
                        written.value,
                        written.defined.line(),
                        pool.layout().said(),
                        crate::schema::storage::the_table_says(disks),
                    ),
                )
                .at("pools.survives", crate::schema::at(written))
                .of(pool.name.value.clone())
            })
        })
        .collect()
}

/// Each pool that writes its `headroom` (Q-509): a share of it kept free
/// below the standard's, which `validate` turns away at or above it --
/// held until acknowledged, whatever the machine does.
fn pools_with_lowered_headroom(config: &Config) -> Vec<Warning> {
    config
        .pools
        .iter()
        .filter_map(|pool| {
            let written = pool.headroom.as_ref()?;
            let percent = written.value.percent();
            Some(
                Warning::held(
                    &warnings::POOL_HEADROOM_LOWERED,
                    format!("pools.headroom: {percent}%"),
                    format!(
                        "the pool {:?} keeps {percent}% of itself free (pools.headroom, line {}), \
                         a share written in place of its medium's standard -- {}% on rotational \
                         disks, {}% on flash, read of its disks where the headroom is made --: \
                         below the standard a pool fills to where OpenZFS's allocator writes \
                         slower and leaves less to delete in, above it it keeps room from its \
                         datasets, and either way it no longer follows the medium it is on",
                        pool.name.value,
                        written.defined.line(),
                        atomos_hardware::headroom::ROTATIONAL,
                        atomos_hardware::headroom::SOLID_STATE,
                    ),
                )
                .at("pools.headroom", crate::schema::at(written))
                .of(pool.name.value.clone()),
            )
        })
        .collect()
}

/// Each weakening a dataset's `zfs` block writes (zfs-tuning §10.3).
fn weakened_datasets(config: &Config) -> Vec<Warning> {
    config
        .pools
        .iter()
        .flat_map(|pool| {
            pool.datasets.iter().filter_map(move |dataset| {
                let block = dataset.zfs.as_ref()?;
                Some(crate::schema::storage::zfs::weakenings(
                    &crate::schema::storage::dataset(&pool.name.value, &dataset.name.value),
                    block,
                ))
            })
        })
        .flatten()
        .collect()
}

/// A machine that keeps data and nothing backs it up, or a hub that holds
/// its site's backups in their one copy (Q-454): each where the risk
/// analysis requires a copy elsewhere ([`crate::risk::backup`]).
fn without_backup(config: &Config) -> Option<Warning> {
    let first = config.pools.first()?;
    if let Some(why) = crate::risk::backup(config) {
        // A hub pulls each single machine of its site at its static address;
        // a class's machines have none, and no hub pulls them (Q-454): what
        // holds of a device's data is said, and no act, as none copies it.
        let what = if config.device_of().is_some() {
            let homes: Vec<String> = config
                .held_homes()
                .into_iter()
                .filter_map(crate::schema::User::home)
                .collect();
            let among = match homes.as_slice() {
                [] => String::new(),
                [home] => format!(", the home {home} too"),
                several => format!(", the homes {} too", several.join(", ")),
            };
            let unpulled = crate::risk::CLASS_UNPULLED;
            format!(
                "this is a class, {unpulled}: nothing holds a copy of a device's pools, and a \
                 device lost takes what they hold{among}"
            )
        } else {
            "a pool of another machine of its site that `holds: [backups]` makes that machine the \
             site's hub, which pulls this one"
                .to_owned()
        };
        let said = format!(
            "{why}, and nothing backs it up: a disk lost, a theft, a mistake or ransomware takes \
             what is on it for good -- {what}"
        );
        let mut pools: Vec<&str> = config
            .pools
            .iter()
            .map(|pool| pool.name.value.as_str())
            .collect();
        pools.sort_unstable();
        return Some(
            Warning::held(
                &warnings::DATA_WITHOUT_BACKUP,
                format!("pools: {}; backed up: no", pools.join(", ")),
                said,
            )
            .at("pools", crate::schema::at(&first.name)),
        );
    }
    let holding = config
        .pools
        .iter()
        .find_map(|pool| pool.holding(crate::schema::storage::Holds::Backups))?;
    crate::risk::holds_backups(config).then(|| {
        Warning::held(
            &warnings::BACKUPS_HELD_ONCE,
            "pools.holds: backups; copies: 1",
            format!(
                "this machine holds its site's backups (pools.holds, line {}), and they are \
                 their one copy: a fire, a theft or a flood here takes them with what they back \
                 up -- a second copy at another site (3-2-1) is not built yet",
                holding.defined.line()
            ),
        )
        .at("pools.holds", crate::schema::at(holding))
    })
}

/// A machine whose TPM opens its vault, in a project with no recovery key
/// (decision 0258 as amended 2026-12-24, the coordinator's ruling Q3;
/// roadmap M8.48): the unlock key atomos Setup makes for it as it installs
/// it -- which its device vault's key and each of its encrypted pools'
/// are derived from -- is escrowed to nobody, and its TPM alone holds it.
/// A protection given up, which the project's file acknowledges once for
/// every such machine of it: raised at the machine's entry there, for the
/// project's facts alone, so that one digest answers them all -- and a
/// machine's own file may acknowledge it for itself. Worded by what the
/// machine loses with its TPM: what its encrypted pools hold, or, with
/// none, its vault until it is installed anew.
fn unlock_key_without_escrow(config: &Config) -> Option<Warning> {
    if config.recovery.is_some() {
        return None;
    }
    let unlock = config
        .vault
        .as_ref()
        .map(|vault| &vault.value.unlock)
        .filter(|unlock| unlock.value == crate::schema::vault::Unlock::Tpm)?;
    let encrypted: Vec<String> = config
        .pools
        .iter()
        .filter(|pool| pool.is_encrypted())
        .map(|pool| format!("{:?}", pool.name.value))
        .collect();
    let lost = if encrypted.is_empty() {
        "leaves its vault shut until the machine is installed anew, and takes with it every \
         pool it is later given encrypted"
            .to_owned()
    } else {
        format!(
            "takes what its encrypted pools {} hold for good, as each one's key is derived \
             from the unlock key",
            encrypted.join(", ")
        )
    };
    Some(
        Warning::held(
            &warnings::UNLOCK_KEY_WITHOUT_ESCROW,
            // The project's facts, which every such machine of it shares:
            // its one acknowledgement answers them all.
            "vault.unlock: tpm; recovery: none",
            format!(
                "this machine's TPM opens its vault (vault.unlock, line {} of this machine's \
                 file), and its project has no recovery key: the unlock key atomos Setup makes \
                 for the machine as it installs it is escrowed to nobody and held by its TPM \
                 alone, so a new mainboard or a cleared TPM {lost} -- in the project's \
                 directory, where the project has no administrator yet, `atomos admin init \
                 <your name> --mail <address>` admits the first; then `atomos key create \
                 recovery`, run by an administrator who holds `full`, makes the project's \
                 recovery key; every image of the project then carries the key, and Setup \
                 escrows the unlock key to it",
                unlock.defined.line()
            ),
        )
        .at("name", crate::schema::at(&config.name)),
    )
}

/// A pool whose members may be on disks anybody can take out (Q-370): the
/// machine takes them, and whoever reaches its ports can carry one away, or
/// put a copy in its place.
fn pools_on_external_disks(config: &Config) -> Vec<Warning> {
    config
        .pools
        .iter()
        .filter_map(|pool| {
            Some((
                pool,
                pool.external.as_ref().filter(|external| external.value)?,
            ))
        })
        .map(|(pool, external)| {
            Warning::held(
                &warnings::POOL_ON_EXTERNAL_DISKS,
                "pools.external: true",
                format!(
                    "the pool {:?} may be on disks anybody can take out (pools.external, \
                     line {}): whoever reaches the machine's ports can carry a member away, and \
                     whoever can write its ESP as well can put a copy in its place",
                    pool.name.value,
                    external.defined.line()
                ),
            )
            .at("pools.external", crate::schema::at(external))
            .of(pool.name.value.clone())
        })
        .collect()
}

/// Versions by an installation medium alone (decision 0098): the machine is
/// reached by nobody for its updates, so each, a fix of a flaw among them,
/// waits for somebody at the machine -- a weakening the configuration
/// acknowledges with why. Raised where the project admits an administrator,
/// who could push one, and the single machine's file says no network
/// reaches its receiver (`updates.reachable_from: []`), a choice written
/// wherever it applies ([`crate::choices`]). A machine on no network is
/// reached by nothing anyway and is asked nothing, and a class runs no
/// receiver whatever it writes ([`crate::unbuilt`]).
fn updates_by_stick_alone(config: &Config) -> Option<Warning> {
    if !config.by_stick_alone() {
        return None;
    }
    let written = config.reachable_from()?;
    Some(
        Warning::held(
            &warnings::UPDATES_BY_STICK_ALONE,
            "updates.reachable_from: []",
            format!(
                "versions reach this machine by an installation medium alone \
                 (updates.reachable_from: [], line {}): no administrator pushes one to it, so \
                 every version -- a fix of a flaw among them -- waits until somebody is at the \
                 machine",
                written.defined.line()
            ),
        )
        .at("updates.reachable_from", crate::schema::at(written)),
    )
}

/// A machine versions are pushed to whose clock nothing it reaches can set
/// (decision 0207): its brake's keeper takes away no entry of the ledger,
/// as only authenticated time says one is past the security evidence's
/// period (decisions 0097 and 0160), and the ESP keeps the brake's evidence
/// without end -- said once here, acknowledged with why, and by the keeper
/// at each round without failing.
fn brake_evidence_without_end(config: &Config) -> Option<Warning> {
    (config.receives_pushes() && !crate::schema::time::settable(config)).then(|| {
        Warning::held(
            &warnings::BRAKE_EVIDENCE_WITHOUT_END,
            "time: unsettable; updates: pushed",
            "nothing this machine reaches can set its clock, so no authenticated time ever says \
             an entry of the velocity brake's ledger is past the security evidence's period: \
             the ESP keeps every one of them without end -- a time server it reaches, or the \
             hypervisor's clock, sets it",
        )
    })
}

/// The project's security evidence kept fewer days than atomos recommends
/// (decision 0160): the period is the project's choice (Q-518), and one
/// below the recommendation a weakening -- an attack is commonly found
/// weeks after it began, and the journal that would show how it began is
/// gone by then. Said at the project's `retention.security_evidence`, on
/// every machine of it, which keeps its journal for that period; at the
/// recommendation and above, nothing.
fn security_evidence_kept_short(config: &Config) -> Option<Warning> {
    use crate::schema::retention::Class;
    let period = config.retention.security_evidence;
    let recommended = Class::SecurityEvidence.recommended();
    (period.days < recommended).then(|| {
        Warning::held(
            &warnings::SECURITY_EVIDENCE_KEPT_SHORT,
            // The project's periods, which its one acknowledgement answers
            // for every machine: a period written anew is asked anew -- the
            // backups' too where the hub keeps a journal's copy longer, so
            // that an acknowledgement given for a month never covers a year.
            kept_short_facts(&config.retention),
            format!(
                "the project keeps its security evidence -- this machine's journal among it -- \
                 for {}d (retention.security_evidence, line {} of its file), fewer than the {} \
                 days atomos recommends: {}{}",
                period.days,
                period.at.line,
                recommended,
                Class::SecurityEvidence.source(),
                journal_copies_kept_longer(config, period.days)
            ),
        )
        .at("retention.security_evidence", period.at)
    })
}

/// The facts a short security evidence is acknowledged by: its days, and
/// the backups' where they are the longer -- the project's both, alike on
/// every machine of it, so that one acknowledgement answers them all.
fn kept_short_facts(periods: &crate::schema::retention::Periods) -> String {
    let days = periods.security_evidence.days;
    match periods.backups.filter(|backups| backups.days > days) {
        Some(backups) => format!(
            "retention.security_evidence: {days}d; retention.backups: {}d",
            backups.days
        ),
        None => format!("retention.security_evidence: {days}d"),
    }
}

/// What the warning of a short security evidence adds where this
/// machine's journal outlives the period on its hub: a machine pulled by a
/// hub that keeps its backups longer has its journal's copies there for
/// that long, until the hub ages each dataset by its class (roadmap
/// M10.12; the coordinator's ruling of 2026-12-31 on decision 0160), so
/// that a works agreement is never believed kept where it is not. Nothing
/// for a hub, whose own data never goes to itself, nor where the hub keeps
/// no longer.
fn journal_copies_kept_longer(config: &Config, days: u64) -> String {
    config
        .backup
        .as_ref()
        .filter(|backup| backup.to.is_some() && backup.keep > days)
        .map_or_default(|backup| {
            format!(
                "; and the backup server keeps its copies of this machine's journal for {}d \
                 (retention.backups, line {} of its file), {} days longer, until it ages each \
                 dataset by its class (roadmap M10.12)",
                backup.keep,
                backup.keep_at.line,
                backup.keep - days
            )
        })
}

/// A desktop that looks its position up with Google (decision 0201): the
/// Geolocation API's terms allow what it finds on Google's maps alone, and
/// the applications a person allows show it on any -- said at the project's
/// `location.lookup`, on every machine of it with a desktop session.
fn location_on_google_maps_only(config: &Config) -> Option<Warning> {
    if !config.has_a_desktop() {
        return None;
    }
    let lookup = config.location.as_ref()?.value.lookup.as_ref()?;
    (lookup.value == crate::schema::location::Lookup::Google).then(|| {
        Warning::held(
            &warnings::LOCATION_ON_GOOGLE_MAPS_ONLY,
            "location.lookup: google; a desktop session",
            format!(
                "this desktop looks its position up with Google (location.lookup: google, line \
                 {} of the project's file), whose Geolocation API terms allow the positions it \
                 finds to be shown on Google's maps alone -- and a map application or web page \
                 a person allows may show them on any",
                lookup.defined.line()
            ),
        )
        .at("location.lookup", crate::schema::at(lookup))
    })
}

/// The desktop session that opens at boot with nothing asked
/// ([`crate::schema::desktop::Desktop::opened_at_boot`]): whoever holds the
/// machine is its person, and that person's data -- files, browser
/// sessions, saved passwords -- is open to anyone who starts it. Weaker
/// than the standard, which asks who sits at the machine before it opens
/// anyone's session, and so held on every machine where one opens so,
/// whatever else its configuration says (Q-338 as confirmed by Q-479): no
/// other field decides it. Raised at the line that names the
/// person, its facts naming them, so that an acknowledgement given for one
/// person's session answers no other's.
fn session_opens_unasked(config: &Config) -> Option<Warning> {
    let person = config.desktop.as_ref()?.value.opened_at_boot()?;
    let name = &person.value;
    Some(
        Warning::held(
            &warnings::SESSION_OPENS_UNASKED,
            format!("desktop.users: {name}; opened at boot unasked"),
            format!(
                "the desktop session of {name:?} opens at boot with nothing asked (desktop.users, \
                 line {}): whoever holds the machine is its person, and {name}'s data -- files, \
                 browser sessions, saved passwords -- is open to anyone who starts it",
                person.defined.line()
            ),
        )
        .at("desktop.users", crate::schema::at(person)),
    )
}

/// Each route of every port from a network whose names this machine
/// serves to one where a machine of the project speaks DNS (roadmap M5.61,
/// the coordinator's ruling of 2027-01-01): kept, and said -- its clients'
/// questions to that server on port 53 are answered by this machine's
/// resolver in its place, as every question they send to port 53 is. A
/// route that names port 53 or 853 says so itself, and is refused
/// ([`crate::coherence`]); one of every port says it by no word of its own.
fn dns_server_answered_here(config: &Config) -> Vec<Warning> {
    let closed = crate::egress::closed_dns(config);
    config
        .firewall
        .routes
        .iter()
        .filter(|route| crate::openings::carried(route).is_none())
        .filter(|route| {
            closed
                .iter()
                .any(|network| network.name.value == route.from.value)
        })
        .filter_map(|route| {
            let to = config
                .networks
                .iter()
                .find(|network| network.name.value == route.to.value)?;
            let servers: Vec<&str> = to
                .neighbours
                .iter()
                .filter(|neighbour| neighbour.resolves)
                .map(|neighbour| neighbour.name.as_str())
                .collect();
            (!servers.is_empty()).then_some((route, servers))
        })
        .map(|(route, servers)| {
            let (from, to) = (&route.from.value, &route.to.value);
            Warning::held(
                &warnings::DNS_SERVER_ANSWERED_HERE,
                format!(
                    "firewall.routes: {from} to {to}, every port; {}",
                    servers.join(", ")
                ),
                format!(
                    "the route from {from} to {to} carries every port (firewall.routes, line {}), \
                     and DNS is spoken on {to} by {} -- yet what {from}'s clients ask of any \
                     resolver on port 53 this machine's own answers, in {from}'s view, and {} is \
                     never asked from {from} (roadmap M5.61). For {from}'s clients to ask a DNS \
                     server of their own, leave {from}'s names out of this machine's: \
                     `without: [dns, ntp]` on the project's network {from}",
                    route.from.defined.line(),
                    servers.join(", "),
                    servers.join(" or "),
                ),
            )
            .at("firewall.routes", crate::schema::at(&route.from))
            .of(format!("{from}->{to}"))
        })
        .collect()
}

/// Root logging in over SSH (Q-178): allowed, by key alone, and said, as
/// CIS 5.1.20 has it off -- whoever holds the key holds the whole machine,
/// and the journal names no account of a person's for what was done.
fn root_over_ssh(config: &Config) -> Option<Warning> {
    let ssh = config.ssh.as_ref()?;
    let root = ssh
        .users
        .value
        .iter()
        .find(|granted| granted.user.value == "root")?;
    // By the key the build made it, by the operator's own, or by both (Q-250).
    let by = match (root.generates(), root.declared().count()) {
        (true, 0) => "the key the build made for it".to_owned(),
        (false, 1) => "the key written for it".to_owned(),
        (false, keys) => format!("the {keys} keys written for it"),
        (true, 1) => "the key the build made for it and the one written for it".to_owned(),
        (true, keys) => format!("the key the build made for it and the {keys} written for it"),
    };
    Some(
        Warning::held(
            &warnings::ROOT_OVER_SSH,
            format!(
                "ssh.users: root; generated key: {}; written keys: {}",
                if root.generates() { "yes" } else { "no" },
                root.declared().count()
            ),
            format!(
                "root may log in over SSH (ssh.users, line {}), by {by}: whoever holds such a \
                 key holds the whole machine, with no account of a person's in the journal for \
                 what was done -- an account of one's own says who it was, and run0 lets a \
                 project administrator who holds `full` on the machine act as root under \
                 their own name once atomos's authority behind it is built (roadmap M4.125)",
                root.user.defined.line()
            ),
        )
        .at("ssh.users.user", crate::schema::at(&root.user)),
    )
}

/// What the internet reaches that has no business there (Q-336): SSH, the
/// receiver of pushed versions, and a service that speaks a protocol the
/// catalogue judges so -- DHCP, DNS, NTP, a database, an administration
/// interface -- or one nobody has judged ([`crate::protocols`]). The
/// judgement is the protocol's, wherever it listens, never a port number's.
/// A public service that belongs there -- HTTPS, mail -- is said nowhere.
/// Each with the reason, and acknowledged with one's own, by what it
/// reaches as its subject: one finding for a service, its root cause,
/// whatever number of such protocols it speaks (Q-617), each said in it --
/// its subject the service and those protocols, so that an
/// acknowledgement answers what it was given for, and a protocol added
/// that has no business there holds the build again (Q-479).
fn reached_from_the_internet(config: &Config) -> Vec<Warning> {
    if config.exposed_network().is_none() {
        return Vec::new();
    }
    // Each network the internet reaches into: one, or each of several
    // ways out (Q-272).
    let reached = |named: &atomos_yaml::Spanned<String>| config.is_exposed(&named.value);
    let mut out = Vec::new();
    if let Some(ssh) = &config.ssh
        && let Some(named) = ssh.reachable_from.value.iter().find(|n| reached(n))
    {
        out.push(
            Warning::held(
                &warnings::REACHED_FROM_THE_INTERNET,
                format!("ssh.reachable_from: {}", named.value),
                format!(
                    "SSH is reached from the internet (ssh.reachable_from, line {}): an \
                     administration port is the first every scanner tries, and no threat \
                     feed screens it there -- the administrators' way in is exempt from every \
                     list the machine fills itself (decision 0309), so an address on a drop \
                     list reaches sshd, held by keys alone and the per-client limit; a \
                     WireGuard access keeps it off the internet altogether",
                    named.defined.line()
                ),
            )
            .at("ssh.reachable_from", crate::schema::at(named))
            .of("ssh"),
        );
    }
    // The receiver of pushed versions, where the file names the network
    // the internet reaches into for it (decision 0098): never derived there.
    if config.pushed().is_some()
        && let Some(named) = config
            .reachable_from()
            .and_then(|written| written.value.iter().find(|n| reached(n)))
    {
        out.push(
            Warning::held(
                &warnings::REACHED_FROM_THE_INTERNET,
                format!("updates.reachable_from: {}", named.value),
                format!(
                    "the receiver of pushed versions is reached from the internet \
                     (updates.reachable_from, line {}): an administration port, whose TLS \
                     handshake every scanner may begin -- a WireGuard access keeps it off the \
                     internet altogether",
                    named.defined.line()
                ),
            )
            .at("updates.reachable_from", crate::schema::at(named))
            .of("updates"),
        );
    }
    // One finding per service, its root cause, whatever number of its
    // ports have no business on the internet (Q-617): each port is said in
    // it, and a port added to it adds no finding of its own.
    for service in &config.services {
        if !service.reachable_from.iter().any(reached) {
            continue;
        }
        let misplaced: Vec<_> = service
            .speaks
            .iter()
            .filter_map(|spoken| Some((spoken, spoken.value.no_business_on_the_internet()?)))
            .collect();
        let Some((first, _)) = misplaced.first() else {
            continue;
        };
        let said: Vec<String> = misplaced
            .iter()
            .map(|(spoken, why)| misplaced_entry(spoken, why))
            .collect();
        // Its facts: what each such entry is judged as, once each and in one
        // order -- wherever it listens, never its line (Q-479).
        let mut judged: Vec<String> = misplaced
            .iter()
            .map(|(spoken, _)| spoken.value.judged_as())
            .collect();
        judged.sort_unstable();
        judged.dedup();
        out.push(
            Warning::held(
                &warnings::REACHED_FROM_THE_INTERNET,
                format!("speaks: {}", judged.join(", ")),
                format!(
                    "the service {:?} speaks to the internet what has no business there \
                     (services.speaks) -- {}",
                    service.name.value,
                    said.join("; ")
                ),
            )
            .at("services.speaks", crate::schema::at(*first))
            .of(format!("service {}", service.name.value)),
        );
    }
    out
}

/// An entry of a service's that has no business on the internet, as its
/// finding says it: the entry, the ports it opens -- software the catalogue
/// does not describe is its port already -- its line, and `why`.
fn misplaced_entry(spoken: &atomos_yaml::Spanned<crate::protocols::Spoken>, why: &str) -> String {
    let on = if spoken.value.protocol().is_some() {
        let ports: Vec<String> = spoken
            .value
            .ports()
            .into_iter()
            .map(crate::schema::firewall::Port::written)
            .collect();
        format!(" on {}", ports.join(" and "))
    } else {
        String::new()
    };
    format!(
        "{}{on} (line {}): {why}",
        spoken.value,
        spoken.defined.line()
    )
}

/// Each administrator the project's file says is external (decision 0096):
/// a contractor or a service provider, whose leaving nothing of the
/// organisation's own records -- no contract ends in its directory, no
/// account is disabled -- so that their key stays an administrator's until
/// somebody remembers to remove it. Allowed, as an acknowledged deviation.
fn external_administrators(config: &Config) -> Vec<Warning> {
    config
        .administrators
        .iter()
        .filter_map(|appointed| {
            let location = appointed.external?;
            Some(
                Warning::held(
                    &warnings::EXTERNAL_ADMINISTRATOR,
                    "administrators.external: true",
                    format!(
                        "{} is an administrator and none of the organisation's staff \
                         (administrators.external, line {}): their leaving ends no contract \
                         and disables no account atomos sees, so their key administers until \
                         `atomos admin remove {}` -- grant them the narrowest rights the work \
                         needs, and a key that expires with the engagement",
                        appointed.name, location.line, appointed.name
                    ),
                )
                .at("administrators.external", location)
                .of(appointed.name.clone()),
            )
        })
        .collect()
}

/// The tier from which too few owners are a finding (the owner, 2026-12-23
/// 02:48, amending decision 0097: "only where the infrastructure is large";
/// the coordinator's ruling of 2026-12-23 on the review's finding 5;
/// D-20261227-1912: "only warn when somebody has too few administrators, or
/// has only one, and really should have several because the infrastructure
/// is large"): large, as the European Commission's Recommendation
/// 2003/361/EC (Annex, Article 2) draws its line -- 250 people or machines
/// and more.
const SOLE_OWNER_FROM: crate::risk::Tier = crate::risk::Tier::Large;

/// Too few owners -- fewer persons who hold `full` than
/// [`administration::FEWEST_OWNERS`], by the one count
/// ([`administration::owners`]) -- in a project of [`SOLE_OWNER_FROM`]
/// (D-20261227-1912, its record drafted): appropriate for one person, a
/// household, a handful of people or machines or an enterprise short of
/// large, and a finding from there. Its reason is continuity and notice,
/// never a second signature (D-20261227-1912: no act asks one): nobody else
/// notices what the one owner does, and nobody else can act when that owner
/// is away or their key is lost. Its own impact is its entry's against the
/// project's tier ([`crate::risk::severity`]), and no machine's exposure
/// raises it: it is the project's, said at its line with one severity and
/// one digest on every machine, and acknowledged once in its file.
fn sole_owner(config: &Config) -> Option<Warning> {
    let administration = config.administration.as_ref()?;
    let persons = administration.persons();
    let tier = config.scale.tier();
    if persons >= administration::FEWEST_OWNERS || tier < SOLE_OWNER_FROM {
        return None;
    }
    let impact = warnings::SOLE_OWNER_AT_ORGANISATION_SCALE.impact?;
    let scale = format!(
        "a project of {} -- {} by the European Commission's measure",
        config.scale.said(),
        tier.word()
    );
    let text = match administration.owners.as_slice() {
        [only] => {
            let only = &only.name;
            format!(
                "{only} is the one administrator who holds `full` of {scale}: nobody else \
                 notices what {only} does, and nobody else can act when {only} is away or \
                 {only}'s key is lost -- a second person who holds `full`, `atomos admin init` \
                 by them and `atomos admin add --right full` by {only} with the recovery key's \
                 signature, is somebody who sees and can act (D-20261227-1912; CIS Microsoft \
                 365 Foundations 1.1.3: two at the least)"
            )
        }
        _ => format!(
            "no administrator the project admits holds `full` of {scale}: nobody but the \
             recovery key can admit, publish or act for the whole of it -- two persons who \
             hold `full`, `atomos admin init` by each and `atomos admin add --recovery --right \
             full` for the first, are somebody who acts and somebody who sees \
             (D-20261227-1912; CIS Microsoft 365 Foundations 1.1.3: two at the least)"
        ),
    };
    Some(
        Warning::held(
            &warnings::SOLE_OWNER_AT_ORGANISATION_SCALE,
            // The project's facts: its owners, of a project of its tier --
            // never its counts, which a machine added changes.
            format!(
                "owners: {persons} ({}); tier: {}",
                named(administration),
                tier.word()
            ),
            text,
        )
        .at("administrators", administration.at)
        .weighed(crate::risk::severity(impact, tier)),
    )
}

/// The owners of `administration` by name, in the order of their names: the
/// facts a finding on them binds, which the list's order does not change.
fn named(administration: &administration::Administration) -> String {
    let mut names: Vec<&str> = administration
        .owners
        .iter()
        .map(|owner| owner.name.as_str())
        .collect();
    names.sort_unstable();
    names.join(", ")
}

/// Too many owners -- more persons who hold `full` than
/// [`administration::MOST_OWNERS`], by the one count
/// ([`administration::owners`]), at any scale (D-20261225-0852: "a few hold
/// all rights, and atomos warns when that group grows large"): each owner's
/// key reads every secret of the project alone (D-20261225-0846) -- and,
/// once D-20261227-1912 is carried, does alone whatever atomos does -- so
/// every owner beyond what continuity needs is one more key whose theft is
/// the whole administration, where a narrower right would do their work. Weighed
/// against the project's tier, said at its list's line, acknowledged once.
fn too_many_owners(config: &Config) -> Option<Warning> {
    let administration = config.administration.as_ref()?;
    let persons = administration.persons();
    if persons <= administration::MOST_OWNERS {
        return None;
    }
    let impact = warnings::TOO_MANY_OWNERS.impact?;
    let names: Vec<&str> = administration
        .owners
        .iter()
        .map(|owner| owner.name.as_str())
        .collect();
    let tier = config.scale.tier();
    Some(
        Warning::held(
            &warnings::TOO_MANY_OWNERS,
            // The owners themselves: another one, or one fewer, is
            // another finding; the list's order is none.
            format!("owners: {persons} ({})", named(administration)),
            format!(
                "{persons} administrators hold `full` -- {} -- where at most {} are asked (CIS \
                 Microsoft 365 Foundations 1.1.3; Microsoft, fewer than five): each of their \
                 keys reads every secret of the project alone, so each lost or stolen is the \
                 whole administration -- give those whose work is narrower the rights it \
                 needs, `atomos admin set <name> --right <right>`",
                names.join(", "),
                administration::MOST_OWNERS
            ),
        )
        .at("administrators", administration.at)
        .weighed(crate::risk::severity(impact, tier)),
    )
}

/// Every administrator in force of a team of
/// [`administration::SINGLE_RIGHTS_FROM`] or more holding `full`
/// (D-20261225-0852: "single rights are recommended; a small group holds
/// all"): a hint, said as a note and never held -- a project may choose it,
/// and nothing is wrong with it today -- that a single right does narrower
/// work and is less to lose. Not said where `too-many-owners` is, which
/// already asks for narrower rights.
fn every_administrator_an_owner(config: &Config) -> Option<Warning> {
    let administration = config.administration.as_ref()?;
    if !administration.all_owners() || administration.persons() > administration::MOST_OWNERS {
        return None;
    }
    Some(
        Warning::new(
            &warnings::EVERY_ADMINISTRATOR_AN_OWNER,
            format!(
                "all {} administrators of the project hold `full` -- {}: a single right is the \
                 better choice for each whose work is narrower -- `rollout`, `enrol`, \
                 `diagnostics`, `lock`, held where that work is done -- since a key that holds \
                 one right does only that when it is lost or misused, where one that holds \
                 `full` reads every secret of the project (least privilege, NIST SP 800-53 \
                 AC-6; the owner, 2026-12-25: single rights are recommended, a small group \
                 holds all) -- `atomos admin set <name> --right <right>`",
                administration.administrators,
                named(administration)
            ),
        )
        .at("administrators", administration.at),
    )
}

/// Each entry of the project's administrator list that no administrator
/// admitted: not in force (D-20261228-0305-4, "a new administrator is valid
/// only once an existing one has signed") -- said at its name, so that a
/// person who asked to be one and waits is seen, and so that an entry
/// written by hand is not taken for an administrator.
fn not_admitted(config: &Config) -> Vec<Warning> {
    let Some(administration) = config.administration.as_ref() else {
        return Vec::new();
    };
    administration
        .waiting
        .iter()
        .map(|waiting| {
            Warning::new(
                &warnings::ADMINISTRATOR_NOT_ADMITTED,
                format!(
                    "{} is in the administrator list (administrators.name, line {}) and no \
                     administrator has signed their entry: it is not in force -- their key \
                     signs nothing, opens no vault and holds no right -- until an \
                     administrator who holds `full` admits them, `atomos admin add {} --right \
                     <right>` (D-20261228-0305-4)",
                    waiting.name, waiting.at.line, waiting.name
                ),
            )
            .at("administrators.name", waiting.at)
        })
        .collect()
}

/// The project's Management Plane on this machine, which stands on the
/// perimeter -- the internet reaches it, or it serves networks to others --
/// while the placement model finds another single machine of the project,
/// with no desktop session, that does not (the perimeter known by facts,
/// never by kinds of machine: D-20261223-0828; Q-622 first: a desktop
/// should not carry it): an attack on the perimeter reaches the project's
/// keys, its directory and its CA at once. Q-622 lets a machine there carry
/// it, the home router of 16 GB among them: acknowledged, then, with why.
/// Where the machines off the perimeter all have a desktop session -- a
/// router, or a pair's member, and the laptops it serves -- nothing is said:
/// the plane is where the model puts it.
fn plane_on_the_perimeter(config: &Config) -> Option<Warning> {
    let crate::project::plane::Management::Plane {
        perimeter: Some(perimeter),
        ..
    } = &config.management
    else {
        return None;
    };
    Some(
        Warning::held(
            &warnings::PLANE_ON_THE_PERIMETER,
            format!(
                "plane: {}; perimeter: {}",
                config.name.value,
                perimeter.why.join(", ")
            ),
            format!(
                "the project's Management Plane runs on {} (plane, line {}), and {}: \
                 what attacks the perimeter reaches the project's signing key, its directory and \
                 its CA with it -- {} stands off the perimeter with no desktop session, and is \
                 where the placement model puts the plane",
                config.name.value,
                perimeter.at.line,
                perimeter.why.join(", "),
                perimeter.instead
            ),
        )
        .at("plane", perimeter.at),
    )
}

/// What a service of the project's is granted beyond the baseline (the
/// owner's F2, 2026-12-22 22:23: exactly the rights it needs, atomos points
/// out every one): a held finding for each capability, address family and
/// device, and the critical one for root. Each is acknowledged with its
/// reason as every finding of the configuration is, and binds the grant and
/// the program it is for by its facts, so that a grant changed, or the same
/// grant to another program, is acknowledged anew. A capability that comes
/// close to root's power -- the one that administers the kernel, raw I/O,
/// reading or owning every file, loading programs into the kernel -- weighs
/// high; a device low, but `kvm` and `tun`, which open the kernel's own
/// hypervisor and network stack, high (the coordinator's ruling of
/// 2026-12-29 11:15).
fn services_beyond_the_baseline(service: &crate::schema::services::Service) -> Vec<Warning> {
    use crate::schema::devices::Device;
    use crate::schema::services::{Grant, GrantedCapability};
    let name = &service.name.value;
    let program = service
        .command
        .value
        .words()
        .first()
        .map_or("", String::as_str);
    let mut out: Vec<Warning> = service
        .granted()
        .into_iter()
        .map(|(grant, at, field)| {
            // A device opens hardware behind its driver, low; but the two
            // words that open a subsystem of the kernel itself -- its
            // hypervisor, its network stack -- high, as the capabilities
            // close to root's power are.
            let weight = match grant {
                Grant::Capability(
                    GrantedCapability::SysAdmin
                    | GrantedCapability::SysRawio
                    | GrantedCapability::DacOverride
                    | GrantedCapability::DacReadSearch
                    | GrantedCapability::Chown
                    | GrantedCapability::Bpf,
                )
                | Grant::Device(Device::Kvm | Device::Tun) => {
                    Some(atomos_catalogue::Severity::High)
                }
                Grant::Device(_) => Some(atomos_catalogue::Severity::Low),
                Grant::Capability(_) | Grant::Family(_) => None,
            };
            let warning = Warning::held(
                &warnings::SERVICE_GRANTED,
                format!("services {name}: {grant} to {program}"),
                format!(
                    "the service {name} is granted {grant} ({field}, line {}), beyond the \
                     baseline every service runs under: what its program does with it, by \
                     mistake or by another's hand, it does with the machine's power -- \
                     acknowledge it with why the service needs it, and nothing narrower does",
                    at.line
                ),
            )
            .at(field, at)
            .of(format!("{name} {grant}"));
            match weight {
                Some(severity) => warning.weighed(severity),
                None => warning,
            }
        })
        .collect();
    if let Some(root) = service.root.as_ref().filter(|root| root.value) {
        out.push(
            Warning::held(
                &warnings::SERVICE_AS_ROOT,
                format!("services {name}: root to {program}"),
                format!(
                    "the service {name} runs as root (services.root, line {}): a process of \
                     root's that reaches systemd's socket administers the machine, whatever its \
                     capabilities, so it is full root -- the capabilities it is granted and the \
                     rest of the baseline narrow only what it does by mistake. Acknowledge it \
                     only where no narrower grant does",
                    root.defined.line()
                ),
            )
            .at("services.root", crate::schema::at(root))
            .of(name.clone()),
        );
    }
    out
}

#[cfg(test)]
mod tests {
    /// The project's blocks of a gateway: a network it provides, and the
    /// way out the internet reaches into.
    const GATEWAY_BLOCKS: &str = "domain: home.arpa\nnetworks:\n  - name: lan\n    range: \
                                  192.168.10.0/24\n    vlan: 10\n  - name: wan\n    internet: \
                                  exposed\n";
    /// The gateway's own file, on [`GATEWAY_BLOCKS`].
    const GATEWAY: &str = "vault:\n  unlock: passphrase\nnetworks:\n  - network: lan\n    role: \
                           provider\n  - network: wan\ndns:\n  upstream: [9.9.9.9, \
                           149.112.112.112]\n";

    /// What a machine that provides a network is warned of, beside the two
    /// warnings each such machine has here: it serves its networks' clock
    /// with a certificate of the project's CA, whose root a build makes and
    /// a test does not; and it keeps its threat feeds' zones in memory, with
    /// no pool (decision 0094) -- and beside what is said of the wires whose
    /// clients it keeps apart, which a test of its own asks.
    fn derived(config: &crate::schema::Config) -> Vec<crate::warnings::Warning> {
        let (each, said): (Vec<_>, Vec<_>) = super::derive(config)
            .into_iter()
            .filter(|warning| {
                !["clients-isolated-on-a-wire", "control-plane-at-the-switch"]
                    .contains(&warning.id())
            })
            .partition(|warning| {
                ["instance-root-not-made", "state-in-memory"].contains(&warning.id())
            });
        assert_eq!(each.len(), 2, "{each:?}");
        said
    }

    #[test]
    fn what_the_services_keep_is_said_to_be_lost_where_no_pool_keeps_it() {
        // Decision 0094: in memory by design, said at every build -- each
        // place with what its loss leaves unprotected -- and not where the
        // state pool keeps it, nor where the machine keeps nothing.
        let leased = GATEWAY_BLOCKS.replace(
            "192.168.10.0/24\n",
            "192.168.10.0/24\n    dhcp: 192.168.10.100-192.168.10.200\n",
        );
        let said = |source: &str| {
            super::derive(&crate::recommended::on(&leased, source).expect("parses"))
                .into_iter()
                .filter(|warning| warning.id() == "state-in-memory")
                .map(|warning| warning.text)
                .collect::<Vec<_>>()
        };
        let lost = said(GATEWAY);
        // Each place as the model says it, once: what it holds, and what is
        // lost with it -- the one text the warning page explains.
        let place = |place: &crate::state::Place| format!("{} ({})", place.holds, place.lost);
        assert_eq!(
            lost,
            [format!(
                "this machine has no pool, so it keeps in memory and loses at every reboot: {}; \
                 {}; {} -- a pool keeps them",
                place(&crate::state::LEASES),
                place(&crate::state::FEEDS),
                place(&crate::state::TIMERS)
            )]
        );
        let pooled = format!(
            "{GATEWAY}pools:\n  - name: data\n    disks: 2\n    datasets:\n      - name: srv\n        \
             path: /srv\n"
        );
        assert_eq!(said(&pooled), Vec::<String>::new());
        // A machine whose only place is the timers' records: its upkeep
        // behind, said as a decision, and no build held for it.
        let alone = crate::recommended::on("domain: home.arpa\n", "target: vm\n").expect("parses");
        // Its clock's saved time and its timers' records, which leave
        // nobody unprotected.
        assert_eq!(
            alone.state_places(),
            [&crate::state::CLOCK, &crate::state::TIMERS]
        );
        assert!(!alone.keeps_holding_state());
        assert_eq!(super::state_in_memory(&alone), None);
        assert!(
            super::derive(&alone)
                .iter()
                .all(|warning| warning.id() != "state-in-memory")
        );
    }

    /// A desktop for one person, `ada`, beside a service's account.
    const ADA_AT_A_DESK: &str = "users:\n  - name: ada\n    service: false\n    \
                                 shell: /bin/bash\n  - name: metrics\n    service: true\n\
                                 desktop:\n  users: [ada]\n";

    /// The virtual machine `source` writes, of a project on `home.arpa`:
    /// on [`GATEWAY_BLOCKS`] where it provides a network.
    fn a_vm(source: &str) -> crate::schema::Config {
        let blocks = if source.contains("role: provider") {
            GATEWAY_BLOCKS
        } else {
            "domain: home.arpa\n"
        };
        crate::recommended::on(blocks, &format!("target: vm\n{source}")).expect("the case reads")
    }

    /// The `acknowledge:` list that answers `warning` as its refusal says
    /// to copy it, for a lending laptop's reason.
    fn acknowledging(warning: &crate::warnings::Warning) -> String {
        let mut list = "acknowledge:\n".to_owned();
        for line in warning
            .acknowledgement_item(
                "a lending laptop, which starts clean for its next person",
                None,
            )
            .lines()
        {
            list.push_str("  ");
            list.push_str(line);
            list.push('\n');
        }
        list
    }

    /// Verifies: REQ-CONFIG-730. Technique: decision-table. Oracle: specification.
    /// What a machine without a pool keeps in memory holds its build until the machine has a pool
    /// or the configuration acknowledges it, a desktop's people's homes among it: (a desktop or
    /// none) x (a pool or none) x (a place a pool is declared for -- a provider's threat feeds -- or
    /// none) x (acknowledged or not), every rule of it judged whole, held to D-20261229-1348 ("a
    /// person's home therefore lies on a pool"), Q-114 (a configuration without a pool is
    /// stateless, "which says so") and decision 0094 ("In memory, by design": `state-in-memory`
    /// holds the build until the machine has a pool or it is acknowledged; an acknowledgement
    /// nothing answers is refused, decision 0154).
    #[test]
    fn a_desktop_s_homes_in_memory_hold_the_build_until_a_pool_keeps_them_or_it_is_acknowledged() {
        use atomos_catalogue::Known;
        use atomos_testkit::decision_table::{Condition, judge};

        use crate::warnings;
        // A pool with a dataset at the homes, as a person's home lies on one.
        let pool = "pools:\n  - name: data\n    disks: 1\n    capacity: 8GiB\n    datasets:\n      \
                    - name: home\n        path: /home\n";
        // A place a pool is declared for: a provider's threat feeds.
        let paired = GATEWAY;
        // The machine of a rule, its acknowledgement left out: a desktop, a
        // pool, a place a pool is declared for.
        let written = |rule: &[usize]| {
            format!(
                "{}{}{}",
                if rule[0] == 1 { ADA_AT_A_DESK } else { "" },
                if rule[1] == 1 { pool } else { "" },
                if rule[2] == 1 { paired } else { "" },
            )
        };
        // What a desktop without a pool raises: what an acknowledgement
        // answers where its machine raises nothing, and so answers nothing.
        let fallback = super::state_in_memory(&a_vm(ADA_AT_A_DESK)).expect("raised");
        let conditions = [
            Condition {
                name: "desktop",
                levels: &["none", "a person's"],
            },
            Condition {
                name: "pool",
                levels: &["none", "with the homes"],
            },
            Condition {
                name: "place a pool is declared for",
                levels: &["none", "a provider's threat feeds"],
            },
            Condition {
                name: "acknowledged",
                levels: &["no", "yes"],
            },
        ];
        let judged = judge(
            &conditions,
            |rule| {
                let source = written(rule);
                let source = if rule[3] == 1 {
                    // As its refusal says to copy it.
                    let raised =
                        super::state_in_memory(&a_vm(&source)).unwrap_or_else(|| fallback.clone());
                    format!("{source}{}", acknowledging(&raised))
                } else {
                    source
                };
                let machine = a_vm(&source);
                let warning = super::state_in_memory(&machine);
                let raised = warning.is_some();
                let said = warnings::said(
                    &machine,
                    warning.into_iter().collect(),
                    Some(Known::Configuration),
                );
                (
                    raised,
                    warnings::held("gw.atomos.yaml", &machine, &said).is_ok(),
                )
            },
            |rule| {
                // Raised where no pool is and a home or a place a pool is
                // declared for is in memory; built where what is raised is
                // answered, or nothing is raised and nothing acknowledged.
                let raised = rule[1] == 0 && (rule[0] == 1 || rule[2] == 1);
                (raised, raised == (rule[3] == 1))
            },
        )
        .unwrap_or_else(|disagreement| panic!("{}", atomos_error::said(&disagreement)));
        assert_eq!(judged.rules(), 16);
        for condition in conditions {
            assert!(
                judged.pair(condition.name).is_ok_and(|pair| pair.is_some()),
                "{} turns no rule",
                condition.name
            );
        }
    }

    /// Verifies: REQ-CONFIG-730. Technique: partition. Oracle: specification. A desktop's home
    /// in memory is said by its account: its facts name it, and its text says what its person
    /// loses at every start, the writable layer's share of the memory it shares meanwhile, that
    /// the person records lie in memory with the homes -- every sign-in after a start a first
    /// one, a person of Identity's only while Identity is in reach -- and the remedy, held to
    /// D-20261229-1348, decision 0094, D-20261231-0841-2 and D-20261231-0841-3.
    #[test]
    fn a_desktop_s_home_is_said_by_its_account_with_what_its_person_loses() {
        let raised = super::state_in_memory(&a_vm(ADA_AT_A_DESK)).expect("raised");
        assert_eq!(raised.facts.as_deref(), Some("in memory: the home of ada"));
        assert_eq!(
            raised.text,
            format!(
                "this machine has no pool, so it keeps in memory and loses at every reboot: \
                 the timers' records ({}); the home of ada (everything ada saves in /home/ada, \
                 from files to settings and the browser's profile, lost at every start and \
                 meanwhile sharing the writable layer's 50% of the memory (`atomos.upper_size`) \
                 with everything else the machine writes); and with the homes every person's \
                 record (/var/lib/atomos-persons), so that every sign-in after a start is a \
                 person's first on the machine: a person of Identity signs in only while \
                 Identity is in reach, and a local person's record is made anew at their next \
                 sign-in -- a pool keeps them, a person's home in a dataset of it at the home or \
                 above it",
                crate::state::TIMERS.lost
            )
        );
    }

    /// Verifies: REQ-CONFIG-730. Technique: partition. Oracle: specification. A home is said beside
    /// the places a pool is declared for, once, and the finding's facts change with it: a machine
    /// that provides a network and keeps its threat feeds, given a desktop, held to decision 0094 (the facts are what
    /// holds the build, sorted; the text names every place lost, in the model's order, the homes
    /// after them and the person records after the homes, never without them) and
    /// D-20261229-1348.
    #[test]
    fn a_home_is_named_beside_the_places_a_pool_is_declared_for() {
        let paired = GATEWAY;
        let at_a_desk = format!(
            "{paired}users:\n  - name: ada\n    service: false\n    shell: /bin/bash\n\
             desktop:\n  users: [ada]\n"
        );
        let config = |source: &str| a_vm(source);
        let facts = |config: &crate::schema::Config| {
            super::state_in_memory(config)
                .and_then(|warning| warning.facts.map(String::from))
                .expect("raised")
        };
        assert_eq!(
            facts(&config(paired)),
            format!("in memory: {}", crate::state::FEEDS.holds)
        );
        // The person records are said with the homes, and only with them.
        let unpeopled = super::state_in_memory(&config(paired))
            .expect("raised")
            .text;
        assert!(!unpeopled.contains("person's record"), "{unpeopled}");
        let desk = config(&at_a_desk);
        assert_eq!(
            facts(&desk),
            format!("in memory: the home of ada, {}", crate::state::FEEDS.holds)
        );
        let text = super::state_in_memory(&desk).expect("raised").text;
        assert_eq!(text.matches("the home of ada (").count(), 1, "{text}");
        let at = |what: &str| {
            text.find(what)
                .unwrap_or_else(|| panic!("{what} in {text}"))
        };
        assert!(
            at(&format!("{} (", crate::state::FEEDS.holds)) < at("the timers' records (")
                && at("the timers' records (") < at("the home of ada (")
                && at("the home of ada (") < at("every person's record ("),
            "{text}"
        );
    }

    /// Verifies: REQ-CONFIG-730. Technique: partition (the persons' place
    /// among the required places, beside the homes). Oracle: specification.
    /// Once a machine requires the persons' place (roadmap M22.16), the
    /// person records are said once, by the place's own `lost` text, not
    /// again after the homes -- held to D-20261231-0841-3 and decision 0094.
    #[test]
    fn the_person_records_are_said_once_where_the_persons_place_is_required() {
        use crate::state::{PERSONS, TIMERS};
        let desk = a_vm(ADA_AT_A_DESK);
        let raised = super::in_memory(&[&TIMERS, &PERSONS], &desk.homes(), true).expect("raised");
        let text = raised.text;
        assert_eq!(text.matches(PERSONS.lost).count(), 1, "{text}");
        assert_eq!(
            text.matches("a person of Identity signs in only while Identity is in reach")
                .count(),
            1,
            "{text}"
        );
        assert!(!text.contains("every person's record ("), "{text}");
        assert_eq!(
            raised.facts.as_deref(),
            Some(&*format!("in memory: {}, the home of ada", PERSONS.holds))
        );
    }

    #[test]
    fn a_weakening_names_the_matrix_cells_it_opens_and_none_where_it_opens_none() {
        // Q-338, Q-494 -- equivalence partitions of the cells a weakening
        // opens: on the network it is written for, its cells, named; on a
        // network where nothing weakens them, none, and nothing is said.
        // Oracle: research network-isolation §7.4, one finding per
        // weakening naming every cell it opens.
        let together = crate::recommended::on(
            &GATEWAY_BLOCKS.replace("vlan: 10\n", "vlan: 10\n    isolation: none\n"),
            GATEWAY,
        )
        .expect("parses");
        let entry = &crate::warnings::CLIENTS_NOT_ISOLATED;
        let opened = super::opens(&together, entry, Some("lan"));
        assert!(
            opened.starts_with("; it opens the protection matrix's cells ")
                && opened.contains("C1 lan / ISO"),
            "{opened}"
        );
        assert_eq!(super::opens(&together, entry, Some("wan")), "");
    }

    #[test]
    fn clients_reaching_each_other_are_a_weakening_said_once_for_their_network() {
        // Q-492, Q-518 -- equivalence partitions of `isolation` on a network
        // the machine provides: the standard (absent) raises nothing, as a
        // recommended value never warns (decision 0100, D6); `none` raises
        // one finding for the network, at its line, worded by what the
        // network carries (Q-338).
        let together = crate::recommended::on(
            &GATEWAY_BLOCKS.replace("vlan: 10\n", "vlan: 10\n    isolation: none\n"),
            GATEWAY,
        )
        .expect("parses");
        let said = derived(&together);
        assert_eq!(said.len(), 1, "{said:?}");
        assert_eq!(said[0].id(), "clients-not-isolated");
        assert_eq!(said[0].subject.as_deref(), Some("lan"));
        assert_eq!(
            said[0].at.as_ref().map(|(field, _)| field.as_str()),
            Some("networks.isolation")
        );
        assert!(
            said[0].text.contains("reach each other unfiltered"),
            "{}",
            said[0].text
        );
        // A wire that hands nothing out and carries no machine of the
        // project: what it carries is whatever is plugged into it.
        assert!(
            said[0]
                .text
                .contains("it carries whatever device is plugged into it"),
            "{}",
            said[0].text
        );
        let apart = crate::recommended::on(GATEWAY_BLOCKS, GATEWAY).expect("parses");
        assert_eq!(derived(&apart), Vec::new());
        // A WireGuard network of its own carries its peers, wherever they
        // are.
        let tunnel = crate::recommended::on(
            &format!(
                "{GATEWAY_BLOCKS}  - name: vpn\n    range: 10.99.0.0/24\n    isolation: none\n    \
                 vpn:\n      peers:\n        - name: phone\n          address: \
                 10.99.0.2\n          key: AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=\n"
            ),
            &GATEWAY.replace(
                "  - network: wan\n",
                "  - network: wan\n  - network: vpn\n    role: provider\n",
            ),
        )
        .expect("parses");
        let peers: Vec<String> = super::derive(&tunnel)
            .into_iter()
            .filter(|warning| warning.id() == "clients-not-isolated")
            .map(|warning| warning.text)
            .collect();
        assert_eq!(peers.len(), 1, "{peers:?}");
        assert!(
            peers[0].contains("it carries its WireGuard peers, wherever they are"),
            "{}",
            peers[0]
        );
    }

    #[test]
    fn clients_kept_apart_on_wires_are_said_once_for_the_machine_naming_every_wire() {
        // The coordinator's decision of 2026-12-22 and Q-338: one finding for
        // the machine, one root cause -- a switch that may not keep its ports
        // apart -- naming each wired network kept apart, and not a WireGuard
        // network of its own, whose every packet passes the machine; an
        // operational finding, of no line and no subject. Partitions: two
        // wires and a tunnel kept apart (said once, the two named); a wire
        // whose clients reach each other (not named).
        let blocks = format!(
            "{GATEWAY_BLOCKS}  - name: guests\n    range: 192.168.20.0/24\n    vlan: 20\n  - \
             name: vpn\n    range: 10.99.0.0/24\n    vpn:\n      peers:\n        - name: \
             phone\n          address: 10.99.0.2\n          key: \
             AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=\n"
        );
        let source = GATEWAY.replace(
            "  - network: wan\n",
            "  - network: wan\n  - network: guests\n    role: provider\n  - network: vpn\n    \
             role: provider\n",
        );
        let said = |blocks: &str| -> Vec<crate::warnings::Warning> {
            super::derive(&crate::recommended::on(blocks, &source).expect("parses"))
                .into_iter()
                .filter(|warning| warning.id() == "clients-isolated-on-a-wire")
                .collect()
        };
        let apart = said(&blocks);
        assert_eq!(apart.len(), 1, "{apart:?}");
        assert_eq!(apart[0].subject, None);
        assert_eq!(apart[0].at, None);
        assert!(
            apart[0]
                .text
                .starts_with("the clients of \"lan\", \"guests\" are kept apart where"),
            "{}",
            apart[0].text
        );
        assert!(!apart[0].text.contains("vpn"), "{}", apart[0].text);
        assert!(apart[0].text.contains("(M5.74)"), "{}", apart[0].text);
        let lan_together = said(&blocks.replace("vlan: 10\n", "vlan: 10\n    isolation: none\n"));
        assert_eq!(lan_together.len(), 1, "{lan_together:?}");
        assert!(
            lan_together[0]
                .text
                .starts_with("the clients of \"guests\" are kept apart"),
            "{}",
            lan_together[0].text
        );
        // No wire kept apart: nothing said.
        let none_apart = said(
            &blocks
                .replace("vlan: 10\n", "vlan: 10\n    isolation: none\n")
                .replace("vlan: 20\n", "vlan: 20\n    isolation: none\n"),
        );
        assert_eq!(none_apart, Vec::new());
    }

    /// Verifies: REQ-NET-56. Technique: equivalence partitioning over a
    /// machine's wiring: wires served, kept apart or not, beside a
    /// WireGuard network of its own (said once, each wire named, the
    /// tunnel not); one wire served (said of it alone); only a WireGuard
    /// network served (not said); nothing served (not said). Oracle:
    /// D-20261229-2137-4 (the coordinator's ruling, rulings-1229-2145.md
    /// item 6) -- snooping with ARP inspection, RA guard and DHCPv6-Shield
    /// recommended at the switch, an operational finding of no line and
    /// no subject -- and decision 0154's gap traced to its finding: the
    /// cells it names are the matrix's C11 admission and firewall of each
    /// wire.
    #[test]
    fn the_link_s_control_plane_is_said_at_the_switch_once_for_every_network_served_on_a_wire() {
        let blocks = format!(
            "{GATEWAY_BLOCKS}  - name: guests\n    range: 192.168.20.0/24\n    vlan: 20\n    \
             isolation: none\n  - name: vpn\n    range: 10.99.0.0/24\n    vpn:\n      \
             peers:\n        - name: phone\n          address: 10.99.0.2\n          key: \
             AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=\n"
        );
        let said_on = |blocks: &str, source: &str| -> Vec<crate::warnings::Warning> {
            super::derive(&crate::recommended::on(blocks, source).expect("parses"))
                .into_iter()
                .filter(|warning| warning.id() == "control-plane-at-the-switch")
                .collect()
        };
        let said = |source: &str| said_on(&blocks, source);
        // Where this machine does not provide `lan`, the project says what
        // the internet is to it: none, its provider somebody else's.
        let elsewhere = blocks
            .replace("vlan: 10\n", "vlan: 10\n    internet: none\n")
            .replace(
                "vlan: 20\n    isolation: none\n",
                "vlan: 20\n    internet: none\n",
            );
        let served = GATEWAY.replace(
            "  - network: wan\n",
            "  - network: wan\n  - network: guests\n    role: provider\n  - network: vpn\n    \
             role: provider\n",
        );
        let wires = said(&served);
        assert_eq!(wires.len(), 1, "{wires:?}");
        assert_eq!(wires[0].subject, None);
        assert_eq!(wires[0].at, None);
        assert_eq!(
            wires[0].entry.kind,
            atomos_catalogue::Kind::Operational,
            "never held, never acknowledged"
        );
        let text = &wires[0].text;
        assert!(
            text.starts_with(
                "\"lan\", \"guests\" are served through one socket each, and the switch"
            ),
            "{text}"
        );
        for named in [
            "DHCP snooping with dynamic ARP inspection",
            "RA guard (RFC 6105)",
            "DHCPv6-Shield (RFC 7610)",
            "a unicast advertisement and a DHCPv6 answer never reach it",
            "an advertisement whose every lifetime is nought it does not say",
            "it opens the protection matrix's cells C11 guests / ADM, C11 guests / NFT, C11 lan \
             / ADM, C11 lan / NFT",
        ] {
            assert!(text.contains(named), "{named}: {text}");
        }
        assert!(!text.contains("vpn"), "{text}");
        // One wire served: said of it alone.
        let one = said_on(GATEWAY_BLOCKS, GATEWAY);
        assert_eq!(one.len(), 1, "{one:?}");
        assert!(
            one[0].text.starts_with(
                "\"lan\" is served through one socket, and the switch or access point beyond \
                 it holds"
            ),
            "{}",
            one[0].text
        );
        // A WireGuard network alone served: every packet passes the machine.
        let tunnel_alone = GATEWAY.replace(
            "  - network: lan\n    role: provider\n",
            "  - network: lan\n  - network: vpn\n    role: provider\n",
        );
        assert_eq!(said_on(&elsewhere, &tunnel_alone), Vec::new());
        // Nothing served: the provider's link is its provider's.
        let joined = GATEWAY
            .replace(
                "  - network: lan\n    role: provider\n",
                "  - network: lan\n",
            )
            .replace("vault:\n  unlock: passphrase\n", "");
        let nothing_served = GATEWAY_BLOCKS.replace("vlan: 10\n", "vlan: 10\n    internet: none\n");
        assert_eq!(said_on(&nothing_served, &joined), Vec::new());
    }

    /// Verifies: REQ-FIREWALL-5 (what the exemption from the feeds costs,
    /// said in the one finding of SSH reached from the internet), beside the
    /// warning's own cases. Technique: equivalence partitioning, what the
    /// internet reaches and from which network. Oracle: specification
    /// (Q-336, Q-338, decision 0309).
    #[test]
    fn what_the_internet_reaches_is_said_where_it_has_no_business_there() {
        let blocks = "domain: example.org\nnetworks:\n  - name: uplink\n    internet: exposed\n  \
                      - name: home\n    range: 192.168.1.0/24\n    vlan: 10\n";
        let uplink = "vault:\n  unlock: passphrase\nnetworks:\n  - network: uplink\n  - network: \
                      home\n    role: provider\ndns:\n  upstream: [9.9.9.9, 149.112.112.112]\n";
        let no_business =
            |name: &str| match crate::protocols::named(name).map(|protocol| protocol.internet) {
                Some(crate::protocols::Judgement::NoBusiness(why)) => why,
                other => panic!("{name}: {other:?}"),
            };
        let said = |more: &str| -> Vec<String> {
            let config = crate::recommended::on(blocks, &format!("{uplink}{more}"))
                .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
            super::derive(&config)
                .into_iter()
                .filter(|warning| warning.entry.id == "reached-from-the-internet")
                .map(|warning| warning.text)
                .collect()
        };
        // HTTPS is an ordinary public service, and said nowhere.
        let service = |speaks: &str| {
            format!(
                "services:\n  - name: web\n    command: [/usr/sbin/nginx]\n    speaks: \
                 [{speaks}]\n    reachable_from: [uplink]\n"
            )
        };
        assert_eq!(said(&service("https")), Vec::<String>::new());
        // One finding for the service, each protocol that has no business
        // there said in it with its ports.
        let resolver = said(&service("https, dns/5353, redis"));
        assert_eq!(resolver.len(), 1, "{resolver:?}");
        assert!(
            resolver[0].starts_with(
                "the service \"web\" speaks to the internet what has no business there \
                 (services.speaks) -- dns/5353 on udp/5353 and tcp/5353 (line "
            ),
            "{}",
            resolver[0]
        );
        for why in [no_business("dns"), no_business("redis")] {
            assert!(resolver[0].contains(why), "{why}: {}", resolver[0]);
        }
        assert!(!resolver[0].contains("https"), "{}", resolver[0]);
        // Not from a network of one's own.
        assert_eq!(
            said(&service("redis").replace("[uplink]", "[home]")),
            Vec::<String>::new()
        );
        let ssh = said(
            "users:\n  - name: nick\n    service: false\nssh:\n  reachable_from: [home, uplink]\n  users:\n    - \
             user: nick\n      keys:\n        - ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIEx nick@x\n",
        );
        assert_eq!(ssh.len(), 1, "{ssh:?}");
        assert!(ssh[0].starts_with("SSH is reached from the internet"));
        // And what it costs that no feed may close the administrators' way
        // in (decision 0309): said in the one finding.
        assert!(
            ssh[0].contains("an address on a drop list reaches sshd"),
            "{ssh:?}"
        );
        // By the next of several ways out the internet reaches into (Q-272)
        // as by the first.
        let ordered = uplink
            .replace(
                "  - network: uplink\n",
                "  - network: uplink\n    priority: 1\n  - network: dsl\n    priority: 2\n",
            )
            .replace("dns:", "users:\n  - name: nick\n    service: false\ndns:");
        let config = crate::recommended::on(
            &format!("{blocks}  - name: dsl\n    internet: exposed\n"),
            &format!(
                "{ordered}ssh:\n  reachable_from: [dsl]\n  users:\n    - user: nick\n      \
                 keys:\n        - ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIEx nick@x\n"
            ),
        )
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        assert!(
            super::derive(&config)
                .iter()
                .any(|warning| warning.text.starts_with("SSH is reached from the internet")),
            "by dsl"
        );
    }

    /// Metamorphic (Q-617, one finding per root cause): adding a port that
    /// has no business on the internet to a public service that has one
    /// already adds no finding -- the one finding of the service lists it,
    /// under the service's name as its subject -- and a second such service
    /// is a finding of its own.
    #[test]
    fn a_protocol_added_to_a_public_service_adds_no_finding_and_is_listed_in_its_one() {
        let blocks = "domain: example.org\nnetworks:\n  - name: uplink\n    internet: exposed\n";
        let derived = |services: &str| -> Vec<crate::warnings::Warning> {
            let config = crate::recommended::on(
                blocks,
                &format!("networks:\n  - network: uplink\nservices:\n{services}"),
            )
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
            super::derive(&config)
                .into_iter()
                .filter(|warning| warning.id() == "reached-from-the-internet")
                .collect()
        };
        let service = |name: &str, speaks: &str| {
            format!(
                "  - name: {name}\n    command: [/usr/sbin/{name}]\n    speaks: [{speaks}]\n    \
                 reachable_from: [uplink]\n"
            )
        };
        let one = derived(&service("db", "postgresql"));
        let more = derived(&service("db", "postgresql, redis, mysql"));
        assert_eq!((one.len(), more.len()), (1, 1), "{more:?}");
        assert_eq!(more[0].subject.as_deref(), Some("service db"));
        assert_eq!(one[0].subject, more[0].subject);
        for protocol in [
            "postgresql on tcp/5432",
            "redis on tcp/6379",
            "mysql on tcp/3306",
        ] {
            assert!(
                more[0].text.contains(protocol),
                "{protocol}: {}",
                more[0].text
            );
        }
        // Its facts changed, so an acknowledgement given for one protocol
        // lapses; the same protocols, on another port, are the same facts.
        assert_ne!(one[0].digest(), more[0].digest());
        assert_eq!(
            derived(&service("db", "postgresql/15432"))[0].digest(),
            one[0].digest()
        );
        let two = derived(&format!(
            "{}{}",
            service("db", "postgresql, redis"),
            service("sessions", "memcache")
        ));
        let subjects: Vec<_> = two
            .iter()
            .map(|warning| warning.subject.as_deref())
            .collect();
        assert_eq!(subjects, [Some("service db"), Some("service sessions")]);
    }

    #[test]
    fn a_kiosk_as_its_account_is_nothing_to_say() {
        let account = crate::recommended::alone(
            "gw.atomos.yaml",
            "gw",
            "users:\n  - name: kiosk\n    service: true\nkiosk:\n  user: kiosk\n  command: \
             [/usr/bin/app]\n  display: graphical\n",
        )
        .expect("parses");
        assert_eq!(super::derive(&account), Vec::new());
    }

    /// A machine of its own whose file declares `person` and a desktop
    /// session for them, its `desktop.users` on line 6.
    fn a_desktop_for(person: &str) -> crate::schema::Config {
        crate::recommended::alone(
            "gw.atomos.yaml",
            "gw",
            &format!(
                "users:\n  - name: {person}\n    service: false\n    shell: /bin/bash\ndesktop:\n  \
                 users: [{person}]\n"
            ),
        )
        .expect("a desktop's configuration")
    }

    /// The findings `session-opens-unasked` of `config`.
    fn unasked(config: &crate::schema::Config) -> Vec<super::Warning> {
        super::derive(config)
            .into_iter()
            .filter(|warning| warning.id() == "session-opens-unasked")
            .collect()
    }

    /// Verifies: REQ-LOGIN-187. Technique: equivalence partitioning, a
    /// machine whose desktop opens its person's session at boot. Oracle:
    /// specification (Q-338 as confirmed by Q-479; the catalogue's entry):
    /// one held finding for the machine, of no subject, at the line that
    /// names the person, its facts naming them.
    ///
    /// Breaker: `derive` without `session_opens_unasked`, or the finding
    /// raised at another line or with facts that leave the person out.
    #[test]
    fn a_session_that_opens_at_boot_unasked_is_held_at_the_line_that_names_its_person() {
        let [raised] =
            <[super::Warning; 1]>::try_from(unasked(&a_desktop_for("ada"))).expect("one finding");
        assert_eq!(raised.entry.kind, atomos_catalogue::Kind::Held);
        assert!(raised.holds(), "{raised:?}");
        assert_eq!(raised.subject, None);
        assert_eq!(
            raised
                .at
                .as_ref()
                .map(|(field, location)| (field.as_str(), location.line)),
            Some(("desktop.users", 6))
        );
        // Another person's session is other facts: an acknowledgement
        // given for ada's answers no other's.
        let [other] =
            <[super::Warning; 1]>::try_from(unasked(&a_desktop_for("ben"))).expect("one finding");
        assert_ne!(raised.digest(), other.digest());
        assert!(raised.digest().is_some());
    }

    /// Verifies: REQ-LOGIN-187. Technique: equivalence partitioning, a
    /// desktop's session and none: a machine without a desktop, and a
    /// kiosk, whose screen is an account's and no person's. Oracle:
    /// specification (the finding is of a person's desktop session).
    ///
    /// Breaker: `session_opens_unasked` raising on every machine, or on a
    /// kiosk's session.
    #[test]
    fn a_machine_whose_screen_opens_no_person_s_session_raises_nothing_of_it() {
        let bare = crate::recommended::alone("gw.atomos.yaml", "gw", "").expect("parses");
        assert_eq!(unasked(&bare), Vec::new());
        let kiosk = crate::recommended::alone(
            "gw.atomos.yaml",
            "gw",
            "users:\n  - name: kiosk\n    service: true\nkiosk:\n  user: kiosk\n  command: \
             [/usr/bin/app]\n  display: graphical\n",
        )
        .expect("parses");
        assert_eq!(unasked(&kiosk), Vec::new());
    }

    /// Verifies: REQ-LOGIN-187. Technique: equivalence partitioning, two
    /// persons. Oracle: specification (the coordinator's D-20261230-0028-4:
    /// the finding names the session that opens unasked and says why --
    /// whoever holds the machine is its person, whose data is open to
    /// anyone who starts it -- and names no part not built yet,
    /// D-20261229-1348-3).
    ///
    /// Breaker: the finding's text without the person's name, without its
    /// reason, or naming the login screen that is not built.
    #[test]
    fn the_finding_says_whose_session_opens_unasked_and_why_it_matters() {
        for person in ["ada", "ben"] {
            let [raised] = <[super::Warning; 1]>::try_from(unasked(&a_desktop_for(person)))
                .expect("one finding");
            assert_eq!(
                raised.text,
                format!(
                    "the desktop session of {person:?} opens at boot with nothing asked \
                     (desktop.users, line 6): whoever holds the machine is its person, and \
                     {person}'s data -- files, browser sessions, saved passwords -- is open to \
                     anyone who starts it"
                )
            );
            assert!(
                !raised.text.contains("login screen") && !raised.text.contains("M22"),
                "{}",
                raised.text
            );
        }
    }

    #[test]
    fn answers_passed_on_unchecked_are_said_at_every_build() {
        let said = |source: &str| {
            derived(&crate::recommended::on(GATEWAY_BLOCKS, source).expect("parses"))
        };
        let unchecked = said(&format!("{GATEWAY}  dnssec: false\n"));
        assert_eq!(unchecked.len(), 1, "{unchecked:?}");
        assert_eq!(unchecked[0].id(), "dns-without-dnssec");
        assert!(
            unchecked[0].text.contains("(dns.dnssec, line 9)"),
            "{}",
            unchecked[0].text
        );
        assert_eq!(said(GATEWAY), Vec::new());
    }

    #[test]
    fn root_let_in_over_ssh_is_said_and_nobody_else_is() {
        // Q-178: allowed, by key alone, and said with the line that lets it.
        let rooted = |also: &str| {
            crate::recommended::on(
                GATEWAY_BLOCKS,
                &format!(
                    "{}ssh:\n  reachable_from: [lan]\n  users:\n    - user: nick\n      keys: \
                     [generate]\n{also}",
                    GATEWAY.replace(
                        "networks:",
                        "users:\n  - name: nick\n    service: false\nnetworks:"
                    )
                ),
            )
            .expect("parses")
        };
        let said = derived(&rooted("    - user: root\n      keys: [generate]\n"));
        assert_eq!(said.len(), 1, "{said:?}");
        assert_eq!(said[0].id(), "root-over-ssh");
        assert!(
            said[0]
                .text
                .starts_with("root may log in over SSH (ssh.users, line 17)"),
            "{}",
            said[0].text
        );
        // The remedy is the way to root atomos has (Q-364 as changed on
        // 2026-12-23, decision 0270): run0, for the administrators holding
        // `full`, through the authority of roadmap M4.125.
        assert!(
            said[0].text.ends_with(
                "an account of one's own says who it was, and run0 lets a project \
                 administrator who holds `full` on the machine act as root under their own \
                 name once atomos's authority behind it is built (roadmap M4.125)"
            ),
            "{}",
            said[0].text
        );
        let none = derived(&rooted(""));
        assert!(none.is_empty(), "{none:?}");
        // Q-250: by the key the build made it, by the operator's own, or by
        // both -- each said as it is.
        let own = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIExampleKeyDoNotUse root@desk";
        let other = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAnotherKeyDoNotUse root@laptop";
        for (keys, by) in [
            ("[generate]", "by the key the build made for it:"),
            (
                &format!("[\"{own}\"]") as &str,
                "by the key written for it:",
            ),
            (
                &format!("[\"{own}\", \"{other}\"]"),
                "by the 2 keys written for it:",
            ),
            (
                &format!("[generate, \"{own}\"]"),
                "by the key the build made for it and the one written for it:",
            ),
            (
                &format!("[generate, \"{own}\", \"{other}\"]"),
                "by the key the build made for it and the 2 written for it:",
            ),
        ] {
            let said = derived(&rooted(&format!("    - user: root\n      keys: {keys}\n")));
            assert!(said[0].text.contains(by), "{keys}: {}", said[0].text);
        }
    }

    /// Verifies: REQ-PLANE-13. Technique: partition. Oracle: specification.
    #[test]
    fn a_plane_on_the_perimeter_is_held_at_its_line_on_its_machine_alone() {
        // The plane written on the machine the internet reaches and that
        // serves `hall`, while `desk` stands off the perimeter: held at the
        // project's `plane`, on the plane's machine and on no other,
        // naming why and where the model would put it.
        let project = "name: office\ndomain: home.arpa\nnetworks:\n  - name: hall\n    range: \
                       192.168.40.0/24\n    vlan: 40\n  - name: wan\n    internet: \
                       exposed\nmachines:\n  - name: gw\n    instances: one\n  - name: desk\n    \
                       instances: one\nplane: gw\n";
        let gw = "vault:\n  unlock: passphrase\nnetworks:\n  - network: hall\n    role: \
                  provider\n  - network: wan\ndns:\n  upstream: [9.9.9.9, 149.112.112.112]\n";
        let assembled = crate::recommended::by_name(
            project,
            &[("gw", gw), ("desk", "networks:\n  - network: hall\n")],
        )
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        let held = |name: &str| -> Vec<super::Warning> {
            let config = assembled
                .iter()
                .find(|config| config.name.value == name)
                .expect("assembled");
            super::derive(config)
                .into_iter()
                .filter(|warning| warning.entry.id == "plane-on-the-perimeter")
                .collect()
        };
        let [on_gw] = <[super::Warning; 1]>::try_from(held("gw")).expect("one on gw");
        assert_eq!(
            on_gw.entry.kind,
            atomos_catalogue::Kind::Held,
            "{:?}",
            on_gw.entry
        );
        let (field, location) = on_gw.at.as_ref().expect("at its line");
        assert_eq!((field.as_str(), location.line), ("plane", 14));
        assert!(
            on_gw.text.contains("runs on gw (plane, line 14)")
                && on_gw.text.contains("it serves hall")
                && on_gw.text.contains("the internet reaches it on wan")
                && on_gw.text.contains("desk stands off the perimeter"),
            "{}",
            on_gw.text
        );
        assert_eq!(held("desk"), Vec::new());
    }
}
