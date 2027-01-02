// SPDX-License-Identifier: Apache-2.0

//! The requirements' own tests: what each part of a machine needs, derived
//! from a configuration, held to the machine that is measured, and the
//! table the documentation is generated from.

use atomos_hardware::asked::{BOOT_COPIES, MEMORY_STEP};
use atomos_hardware::capability::Capability;
use atomos_hardware::fact::Reading;
use atomos_hardware::fitness::{self, Running, Uses};
use atomos_hardware::level::BASELINE;
use atomos_layer_memory::Own;

use super::{
    BOOT_DISK, CONTRIBUTORS, Configuration, DATABASE_POD_TASKS, GENERATED, Image, K3S, RULES,
    SIZES, Standing, derived, documented, member_holding, memory,
};
use crate::schema::Config;

const MIB: u64 = 1 << 20;
const GIB: u64 = 1 << 30;

/// A machine whose own hold nothing beyond the base's floor and the
/// room: the rule before its amendment of 2026-12-27.
const NOTHING: Own = Own {
    held: 0,
    kept: Vec::new(),
    above: (u64::MAX, 0),
    before: (0, 0, 0),
};

/// The workload's bound on a machine of `total` bytes of `MemTotal`, as
/// `atomos-init` lays it ([`atomos_layer_memory::of`]).
fn workload_most(total: u64, kept: u8, own: &Own) -> u64 {
    atomos_layer_memory::of(total, kept, own.within(total)).most
}

/// The workload's bound of tasks on a machine of `total` bytes of
/// `MemTotal`, as `atomos-init` lays it ([`atomos_layer_memory::of`]).
fn workload_tasks(total: u64, kept: u8, own: &Own) -> u64 {
    atomos_layer_memory::of(total, kept, own.within(total)).tasks
}

/// The fixed share of every boot disk, as atomos-image lays one out.
const FIXED: u64 = 18_794_676_224;

/// The roadmap's directory: a page each milestone, `M<n>.md`, its table
/// of what was dropped or changed and its ledger of the shares done.
const ROADMAP: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../../docs/planning/roadmap");

fn config(text: &str) -> Config {
    crate::recommended::alone("gw.atomos.yaml", "gw", text)
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
}

fn image() -> Image {
    Image {
        uki: 100 * MIB,
        fixed: FIXED,
    }
}

/// The memory the minimum of `config` needs before it is asked for in
/// quarters of a gibibyte: every contributor's, as [`derived`] joins
/// them.
fn needs(config: &Config) -> u64 {
    super::asked(config, FIXED).memory(image().uki)
}

/// What every machine needs of memory, of an image of [`image`]: 300
/// MiB of boot image and the rest of the machine, and the journal and
/// nftables, which every machine runs.
fn every_machine() -> u64 {
    300 * MIB + super::THE_REST.share(1) + super::JOURNAL.share(1) + super::NFTABLES.share(1)
}

/// The whole memory a machine needs whose parts but those that keep a
/// share of the whole add up to `rest`: what the rest of the machine
/// holds of the memory among it ([`super::held_whole`]).
fn grown(rest: u64) -> u64 {
    super::held_whole(&[super::THE_REST_GROWS], rest)
}

#[test]
fn a_bare_machine_needs_what_every_image_needs() {
    let bare = derived(&config(""), &image());
    // Technique: oracle -- the boot image three times, the rest of the
    // machine and the two parts every machine runs, in quarters of a
    // gibibyte; nothing counted twice.
    assert_eq!(bare.minimum.boot, 300 * MIB);
    assert_eq!(needs(&config("")), grown(every_machine()));
    assert_eq!(
        bare.minimum.memory,
        grown(every_machine()).div_ceil(256 * MIB) * (256 * MIB)
    );
    assert_eq!(bare.minimum.cores, 1);
    assert_eq!(
        bare.minimum.capabilities,
        [
            Capability::MicroarchitectureLevel,
            Capability::Aes,
            Capability::Tpm2,
            Capability::Uefi,
            Capability::SecureBoot
        ]
        .into()
    );
    // Nothing recommended beyond it, nothing being measured to cost.
    assert_eq!(bare.recommended, bare.minimum);
    // The boot set's two disks, the standard's mirrored boot (Q-508),
    // each a boot disk's least.
    assert_eq!(bare.minimum.disks, [BOOT_DISK, BOOT_DISK]);
    assert_eq!(bare.minimum.ports, 0);
}
/// Verifies: REQ-PLANE-30. Technique: partition. Oracle: specification.
/// A machine with a session on its own screen, a desktop or a kiosk on
/// a graphical display, needs a graphics card atomos 1.0 draws on
/// (decision 0407); a kiosk on the console and a machine with no screen
/// of its own do not: the three ways a screen is carried and none.
#[test]
fn a_session_on_the_screen_needs_a_graphics_card_drawn_on_at_the_minimum() {
    let kiosk = |display: &str| {
        config(&format!(
            "users:\n  - name: kiosk\n    service: true\nkiosk:\n  user: kiosk\n  command: \
             [/usr/bin/app]\n  display: {display}\n"
        ))
    };
    let desktop = config(
        "users:\n  - name: ada\n    service: false\n    shell: /bin/bash\n\
         desktop:\n  users: [ada]\n",
    );
    let graphical = kiosk("graphical");
    let text = kiosk("text");
    let none = config("");
    for (drawn, needs) in [
        (&desktop, true),
        (&graphical, true),
        (&text, false),
        (&none, false),
    ] {
        let required = derived(drawn, &image());
        assert_eq!(
            required
                .minimum
                .capabilities
                .contains(&Capability::Graphics),
            needs
        );
        assert_eq!(
            required
                .recommended
                .capabilities
                .contains(&Capability::Graphics),
            needs
        );
        // The hardware's rules of a card's driver apply by the same
        // (the ruling on memoryencryption's review 2, decision 2 (a)).
        assert_eq!(super::configuration(drawn).desktop, needs);
    }
}

/// A gateway's project of two networks it hands addresses out on and
/// one it serves without, behind a way out, with a resolver: its
/// machine's file's `more` after its networks.
fn gateway(more: &str) -> Config {
    crate::recommended::on(
        "domain: office.example.com\nnetworks:\n  - name: uplink\n    internet: exposed\n  \
         - name: private\n    range: 192.168.10.0/24\n    vlan: 10\n    dhcp: \
         192.168.10.100-192.168.10.200\n  - name: dmz\n    range: 172.16.20.0/24\n    vlan: \
         20\n  - name: voice\n    range: 10.30.0.0/24\n    vlan: 30\n    dhcp: \
         10.30.0.100-10.30.0.150\n",
        &format!(
            "networks:\n  - network: uplink\n    socket: pci-0000:00:10.0\n    tagged: \
             false\n  - network: private\n    role: provider\n    socket: \
             pci-0000:00:11.0\n    tagged: false\n  - network: dmz\n    role: provider\n    \
             socket: pci-0000:00:12.0\n    tagged: false\n  - network: voice\n    role: \
             provider\n    socket: pci-0000:00:11.0\n    tagged: true\ndns:\n  upstream: \
             [9.9.9.9, 149.112.112.112]\nvault:\n  unlock: passphrase\n{more}"
        ),
    )
    .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
}

#[test]
fn a_gateway_needs_the_services_of_its_networks_and_its_packet_filter_beside_every_part() {
    // Requirement: makeshift C1-08 -- every built part counts by its
    // measured memory, in the minimum derived, once. Technique:
    // partition over machines that serve networks, hand addresses out
    // and fetch feeds and that do not; oracle: measurement 0240's
    // numbers, summed by hand.
    let gateway = gateway("");
    assert_eq!(crate::ingress::attachments(&gateway).len(), 4);
    assert!(crate::threats::fetched(&gateway).is_some());
    assert!(gateway.published.is_none());
    assert_eq!(
        needs(&gateway),
        grown(
            every_machine()
                + super::UNBOUND.share(1)
                + super::KEA.share(2)
                + super::LEASE_NAMES.share(1)
                + super::INGRESS.share(1)
                + super::INGRESS_ATTACHED.share(4)
                + super::INGRESS_CLIENTS.share(1)
                + super::FEEDS.share(1)
                + super::KEYRING.share(1)
        )
    );
    // Networks it hands no address out on, nor serves: attached to
    // each, no DHCP limited, no feed fetched, no resolver of its own.
    let quiet = crate::recommended::on(
        "networks:\n  - name: wan\n    internet: outbound\n  - name: lan\n    internet: \
         none\n",
        "networks:\n  - network: wan\n    address: dhcp\n    socket: pci-0000:01:00.0\n    \
         tagged: false\n  - network: lan\n    socket: pci-0000:02:00.0\n    tagged: false\n",
    )
    .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert!(crate::threats::fetched(&quiet).is_none());
    assert_eq!(
        needs(&quiet),
        grown(every_machine() + super::INGRESS.share(1) + super::INGRESS_ATTACHED.share(2))
    );
}

/// Verifies: REQ-FIREWALL-125. Technique: partition. Oracle: specification.
#[test]
fn the_ingress_program_is_counted_only_where_its_rule_attaches_it() {
    // D-20261230-2010-6: the program, and its share, only where it guards
    // what the ruleset cannot. The partition: a server at a written address,
    // the same machine a DHCP client, and that client with a VLAN at a
    // written address beside it on its card -- one share of the program's
    // for the machine, one of its attachment's for each network entered.
    let on = |address: &str, vlan: &str| {
        crate::recommended::on(
            "networks:\n  - name: lab\n    range: 10.9.0.0/24\n    internet: none\n  - name: \
             voice\n    vlan: 40\n    range: 10.40.0.0/24\n    internet: none\n",
            &format!(
                "networks:\n  - network: lab\n    address: {address}\n    socket: \
                 pci-0000:00:10.0\n    tagged: false\n{vlan}"
            ),
        )
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
    };
    let server = on("10.9.0.20", "");
    assert_eq!(crate::ingress::attachments(&server), []);
    assert_eq!(needs(&server), grown(every_machine()));
    let client = on("dhcp", "");
    assert_eq!(crate::ingress::attachments(&client).len(), 1);
    assert_eq!(
        needs(&client),
        grown(every_machine() + super::INGRESS.share(1) + super::INGRESS_ATTACHED.share(1))
    );
    let beside = on(
        "dhcp",
        "  - network: voice\n    address: 10.40.0.5\n    socket: pci-0000:00:10.0\n    tagged: \
         true\n",
    );
    assert_eq!(crate::ingress::attachments(&beside).len(), 2);
    assert_eq!(
        needs(&beside),
        grown(every_machine() + super::INGRESS.share(1) + super::INGRESS_ATTACHED.share(2))
    );
}

/// Verifies: REQ-FIREWALL-125. Technique: partition. Oracle: specification.
#[test]
fn a_laptop_on_wi_fi_and_a_cluster_member_are_charged_the_program_by_its_rule() {
    // The classes the partition above leaves out: a laptop on Wi-Fi by
    // DHCP -- the program and one attachment -- against the same laptop at
    // a written address on the same Wi-Fi, charged none; and a cluster
    // member at a written address, charged none. The packet filter's own
    // contribution, and the minimum every part's joins into, say it.
    let filter_of = |config: &Config| super::filtered(config, FIXED).minimum.memory;
    let feeds =
        |config: &Config| super::FEEDS.share(u32::from(crate::threats::fetched(config).is_some()));
    let laptop = |address: &str| {
        crate::recommended::on(
            "networks:\n  - name: office\n    range: 10.7.0.0/24\n    internet: none\n    \
             wifi:\n      ssid: office\n      passphrase: vault:office-wifi\nsites:\n  - name: \
             here\n    timezone: Europe/Vienna\n",
            &format!(
                "hardware: [wifi]\nnetworks:\n  - network: office\n{address}vault:\n  unlock: \
                 passphrase\n"
            ),
        )
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
    };
    let by_dhcp = laptop("");
    let written = laptop("    address: 10.7.0.20\n");
    assert_eq!(crate::ingress::attachments(&by_dhcp).len(), 1);
    assert_eq!(crate::ingress::attachments(&written), []);
    assert_eq!(
        filter_of(&by_dhcp),
        super::NFTABLES.share(1)
            + feeds(&by_dhcp)
            + super::INGRESS.share(1)
            + super::INGRESS_ATTACHED.share(1)
    );
    assert_eq!(
        filter_of(&written),
        super::NFTABLES.share(1) + feeds(&written)
    );
    assert_eq!(
        super::asked(&by_dhcp, FIXED).minimum.memory,
        super::asked(&written, FIXED).minimum.memory
            + super::INGRESS.share(1)
            + super::INGRESS_ATTACHED.share(1)
    );
    let mut members = crate::recommended::every(
        "name: lab\nsites:\n  - name: lab\n    timezone: UTC\n    cluster:\n      machines: \
         [node1]\nnetworks:\n  - name: lab\n    range: 10.9.1.0/24\n    internet: none\nmachines:\n  \
         - name: node1\n    instances: one\n",
        &["target: vm\nnetworks:\n  - network: lab\n    address: 10.9.1.11\npools:\n  - name: \
           data\n    capacity: 8GiB\n    disks: 1\n    encrypted: true\nvault:\n  unlock: \
           hypervisor\nacknowledge:\n  - warning: pool-without-integrity\n    subject: data\n    \
           because: the hypervisor keeps the disk\n"],
    )
    .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let member = members.remove(0);
    assert_eq!(crate::ingress::attachments(&member), []);
    assert_eq!(
        filter_of(&member),
        super::NFTABLES.share(1) + feeds(&member)
    );
}

/// A machine of two pools, one of them encrypted, and the vault that
/// keeps its key.
fn pooled() -> Config {
    config(
        "pools:\n  - name: tank\n    disks: 3\n    encrypted: true\n    datasets:\n      - \
         name: srv\n        path: /srv\n  - name: data\n    disks: 1\n    \
         datasets:\n      - name: more\n        path: /more\nvault:\n  unlock: passphrase\n",
    )
}

/// What a machine of [`pooled`] needs but its pools: every machine's,
/// and the keyring's.
fn vaulted() -> u64 {
    every_machine() + super::KEYRING.share(1)
}

#[test]
fn zfs_counts_on_a_machine_with_a_pool_its_daemon_each_pool_and_the_arc_s_floor() {
    // Technique: partition over machines with pools and without;
    // oracle: measurement 0240's numbers and OpenZFS's `arc_c_min`.
    let pooled = pooled();
    let zfs = super::zfs(&pooled, FIXED);
    assert_eq!(zfs.kept, Some(super::ARC_FLOOR));
    assert_eq!(
        super::zfs(&config(""), FIXED),
        super::Contribution::default()
    );
    // The floor of the whole: what leaves the rest once a 32nd of it,
    // and 32 MiB at the least, is kept.
    let arc = [super::ARC_FLOOR];
    assert_eq!(atomos_hardware::asked::whole(&arc, 992 * MIB), GIB);
    assert_eq!(atomos_hardware::asked::whole(&arc, 31 * MIB), 63 * MIB);
    assert_eq!(atomos_hardware::asked::whole(&arc, 0), 32 * MIB);
    assert_eq!(atomos_hardware::asked::whole(&[], 5 * MIB), 5 * MIB);
    // A share that keeps the whole, or shares that keep more than it,
    // leave nothing: no whole is enough, and the most there is says so.
    let all = atomos_hardware::asked::Kept {
        parts: std::num::NonZeroU64::MIN,
        least: 0,
    };
    assert_eq!(atomos_hardware::asked::whole(&[all], 1), u64::MAX);
    assert_eq!(atomos_hardware::asked::whole(&[all, all], 1), u64::MAX);
    // The whole the machine needs: what everything else adds, its event
    // daemon and each pool's among it, and the ARC's floor of it.
    assert_eq!(
        needs(&pooled),
        super::held_whole(
            &[super::THE_REST_GROWS, super::ARC_FLOOR],
            vaulted() + super::ZED.share(1) + super::POOL.share(2)
        )
    );
}

/// A machine with a vault, of a project that publishes versions for it.
fn vaulted_and_published() -> Config {
    let mut published = pooled();
    published.published = Some(crate::schema::update::Published {
        project: "office".to_owned(),
        at: crate::error::Location { line: 1, column: 1 },
        administrators: Vec::new(),
        brake: atomos_brake::limits::Limits::default(),
        entries: atomos_brake::kept::Kept::default(),
    });
    published
}

#[test]
fn the_keyring_counts_where_a_vault_opens_the_updater_where_published_a_push_where_pushed() {
    // Technique: partition over the vault, a project publishing and
    // administrators pushing; oracle: measurement 0240's numbers, the
    // key derivation's cost, and the phases a part peaks in alone.
    let pools = super::ZED.share(1) + super::POOL.share(2);
    let mut unvaulted = pooled();
    unvaulted.vault = None;
    unvaulted.pools.clear();
    assert_eq!(needs(&unvaulted), grown(every_machine()));
    let published = vaulted_and_published();
    assert!(!published.receives_pushes());
    assert_eq!(
        needs(&published),
        super::held_whole(
            &[super::THE_REST_GROWS, super::ARC_FLOOR],
            vaulted() + pools + super::UPDATER.share(1)
        )
    );
    // Pushed to: a push and the writer of a slot, which peak after the
    // start, never while the keyring derives its key -- the more of the
    // two phases is needed, not both; the writer with the UKI it holds
    // whole.
    let mut pushed = vaulted_and_published();
    pushed.updates =
        crate::project::image("gw.atomos.yaml", "updates: { reachable_from: [lan] }\n")
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
            .updates;
    assert!(pushed.receives_pushes());
    let push = super::PUSHES.share(1) + super::SLOT_WRITTEN.share(1) + image().uki;
    assert_eq!(
        needs(&pushed),
        super::held_whole(
            &[super::THE_REST_GROWS, super::ARC_FLOOR],
            every_machine() + pools + super::UPDATER.share(1) + super::KEYRING.share(1).max(push)
        )
    );
}

#[test]
fn the_keyring_is_counted_by_the_sum_of_its_parts_each_as_it_is() {
    // Technique: the share against the parts summed by hand; oracle:
    // measurement 0240, amended 2027-01-01 -- the key derivation's
    // 128 MiB, its page tables and its four lanes' kernel stacks by their
    // formulas, the pages it maps and the kernel's beside as measured.
    let parts: std::collections::BTreeMap<&str, u64> = super::KEYRING_PARTS.into_iter().collect();
    assert_eq!(
        parts.len(),
        super::KEYRING_PARTS.len(),
        "a part named twice"
    );
    assert_eq!(parts["the key derivation's memory"], 128 * MIB);
    assert_eq!(parts["the key derivation's page tables"], 256 << 10);
    assert_eq!(
        parts["the kernel stacks of its lanes' threads"],
        4 * (16 << 10)
    );
    let sum: u64 = parts.values().sum();
    assert_eq!(sum, 144_150_528);
    // Counted as it is: no quarter on top, no mebibyte rounded up.
    assert_eq!(super::KEYRING.held, sum);
    assert_eq!(super::KEYRING.exact, sum);
    assert_eq!(super::KEYRING.share(1), sum);
    assert_eq!(super::KEYRING.held_by(1), sum);
}

#[test]
fn a_part_of_a_phase_of_its_own_adds_to_that_phase_alone() {
    // Technique: equivalence classes of `Peaks`; oracle: the shares,
    // placed by hand.
    let contribution = super::measured([
        (&super::JOURNAL, 1),
        (&super::KEYRING, 1),
        (&super::PUSHES, 1),
        (&super::SLOT_WRITTEN, 1),
    ]);
    assert_eq!(contribution.minimum.memory, super::JOURNAL.share(1));
    assert_eq!(contribution.copies, 0);
    assert_eq!(
        contribution.phases,
        std::collections::BTreeMap::from([
            (
                super::Phase::Start,
                super::InPhase {
                    memory: super::KEYRING.share(1),
                    copies: 0,
                }
            ),
            (
                super::Phase::Push,
                // The writer holds the UKI whole beside its share.
                super::InPhase {
                    memory: super::PUSHES.share(1) + super::SLOT_WRITTEN.share(1),
                    copies: 1,
                }
            ),
        ])
    );
    // A part a machine does not run adds nothing, to no phase.
    assert_eq!(
        super::measured([(&super::KEYRING, 0)]).phases,
        std::collections::BTreeMap::from([(super::Phase::Start, super::InPhase::default())])
    );
}

#[test]
fn every_measured_part_holds_what_its_measurement_records() {
    // The number and its record are one: each part's peak is the one
    // measurement 0240's table gives it, in bytes.
    let record = std::fs::read_to_string(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../docs/measurements/0240-the-memory-each-built-part-holds.md"),
    )
    .expect("measurement 0240");
    for part in super::MEASURED {
        let row = record
            .lines()
            .find(|line| line.starts_with(&format!("| {} |", part.name)))
            .unwrap_or_else(|| panic!("measurement 0240 has no row of {}", part.name));
        let held: String = row
            .split('|')
            .nth(3)
            .unwrap_or_default()
            .chars()
            .filter(char::is_ascii_digit)
            .collect();
        assert_eq!(held, part.held.to_string(), "{}: {row}", part.name);
    }
}

#[test]
fn a_share_is_what_was_held_with_a_quarter_to_spare_in_mebibytes_for_each_counted() {
    // Technique: boundary values around a quarter crossing a whole
    // mebibyte; oracle: measurement 0193's margin, computed by hand.
    let part = super::Measured {
        name: "a part",
        units: &["a.service"],
        held: 2 * 4 * MIB,
        counted: super::Counted::Each {
            unit: "a@",
            measured: std::num::NonZeroU32::MIN.saturating_add(1),
        },
        exact: 0,
        uki: false,
        peaks: super::Peaks::Running,
    };
    // 4 MiB each, 5 with a quarter.
    assert_eq!(part.share(1), 5 * MIB);
    assert_eq!(part.share(3), 15 * MIB);
    assert_eq!(part.share(0), 0);
    // Counted once, or its units in turn: 8 MiB, 10 with a quarter.
    for counted in [super::Counted::Once, super::Counted::InTurn] {
        assert_eq!(super::Measured { counted, ..part }.share(1), 10 * MIB);
    }
    let once = super::Measured {
        counted: super::Counted::Once,
        ..part
    };
    // 0.8 MiB is a mebibyte with a quarter; a byte more is two.
    let fifths = 4 * MIB / 5;
    assert_eq!(
        super::Measured {
            held: fifths,
            ..once
        }
        .share(1),
        MIB
    );
    assert_eq!(
        super::Measured {
            held: fifths + 1,
            ..once
        }
        .share(1),
        2 * MIB
    );
    // What is exact is counted as it is.
    let exact = super::Measured {
        held: 100 * MIB + 4 * MIB,
        exact: 100 * MIB,
        ..once
    };
    assert_eq!(exact.share(1), 105 * MIB);
    // The UKI a part holds whole is the image's own, a copy for each it
    // is counted for; no other part counts it.
    let holding = super::Measured { uki: true, ..exact };
    let counted = super::measured([(&holding, 2)]);
    assert_eq!((counted.minimum.memory, counted.copies), (2 * 105 * MIB, 2));
    let counted = super::measured([(&exact, 2)]);
    assert_eq!((counted.minimum.memory, counted.copies), (2 * 105 * MIB, 0));
    assert_eq!(
        holding.share_with(2, 40 * MIB),
        2 * 105 * MIB + 2 * 40 * MIB
    );
    assert_eq!(exact.share_with(2, 40 * MIB), 2 * 105 * MIB);
    // Nothing held at all is nothing.
    assert_eq!(super::Measured { held: 0, ..once }.share(1), 0);
}

#[test]
fn each_disk_is_needed_by_its_role_and_only_the_boot_set_s_carry_the_region() {
    // Requirement: decision 0099 as amended 2026-12-20 and roadmap
    // M19.31 -- the boot region on the boot set's disks alone, a member
    // beside it on as many of them as the pools give, every other
    // member a disk of its own with its tables, each member's room the
    // member rule's (a gibibyte above its least, rounded up to one).
    // Technique: example of two pools on four disks under the standard
    // boot set. Oracle: the rule by hand.
    let pooled = config(
        "pools:\n  - name: tank\n    disks: 3\n    encrypted: true\n    datasets:\n      - \
         name: srv\n        path: /srv\n  - name: data\n    disks: 1\n    \
         datasets:\n      - name: more\n        path: /more\nvault:\n  unlock: passphrase\n",
    );
    let needs = derived(&pooled, &image());
    let (tank, data) = (pooled.least_member("tank"), pooled.least_member("data"));
    let room = |least: u64| (least.div_ceil(GIB) + 1) * GIB;
    // The two largest members take the boot set's region.
    let mut members = [tank, tank, tank, data];
    members.sort_unstable_by(|one, other| other.cmp(one));
    let mut expected = vec![
        super::disk(FIXED, room(members[0])),
        super::disk(FIXED, room(members[1])),
        atomos_hardware::roles::TABLES + room(members[2]),
        atomos_hardware::roles::TABLES + room(members[3]),
    ];
    expected.sort_unstable_by(|one, other| other.cmp(one));
    assert_eq!(needs.minimum.disks, expected);
}

#[test]
fn a_virtual_machine_needs_the_one_disk_its_build_makes() {
    let vm = config(
        "target: vm\npools:\n  - name: data\n    disks: 1\n    \
         capacity: 8GiB\n    datasets:\n      - name: srv\n        path: /srv\n  - name: \
         logs\n    disks: 1\n    capacity: 1GiB\n    datasets:\n      - name: more\n        \
         path: /more\n",
    );
    let needs = derived(&vm, &image());
    assert_eq!(needs.minimum.disks, [FIXED + (9 << 30)]);
    // One with a small pool is held to 20 GB like every disk, which its
    // build lays it out at.
    let small = config(
        "target: vm\npools:\n  - name: data\n    disks: 1\n    \
         capacity: 1GiB\n    datasets:\n      - name: srv\n        path: /srv\n",
    );
    assert_eq!(derived(&small, &image()).minimum.disks, [BOOT_DISK]);
    assert_eq!(
        derived(&config("target: vm\n"), &image()).minimum.disks,
        [BOOT_DISK]
    );
}

#[test]
fn each_socket_named_is_a_port_and_a_bond_its_sockets() {
    let lans = "networks:\n  - name: wan\n    internet: outbound\n  - name: lan\n    \
                internet: none\n  - name: guests\n    internet: none\n    vlan: 10\n";
    let wired = crate::recommended::on(
        lans,
        "bonds:\n  - name: uplink\n    mode: lacp\n    sockets: [pci-0000:01:00.0, pci-0000:01:00.1]\n\
         networks:\n  - network: wan\n    address: dhcp\n    socket: uplink\n    tagged: \
         false\n  - network: lan\n    socket: pci-0000:02:00.0\n    tagged: false\n  - \
         network: guests\n    socket: pci-0000:02:00.0\n    tagged: true\n",
    )
    .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert_eq!(derived(&wired, &image()).minimum.ports, 3);
    // The build's record carries them, a bond's each, the shared one
    // once: what `atomos doctor` holds the machine's drivers to.
    assert_eq!(
        super::configuration(&wired).sockets,
        ["pci-0000:01:00.0", "pci-0000:01:00.1", "pci-0000:02:00.0"]
    );
    // A wired network whose socket the settings name: one port at least.
    let unnamed = crate::recommended::on(lans, "networks:\n  - network: lan\n")
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert_eq!(derived(&unnamed, &image()).minimum.ports, 1);
    assert_eq!(super::configuration(&unnamed).sockets, Vec::<String>::new());
}

/// A machine as its hardware's record says it, read as the writer reads
/// one ([`atomos_hardware::inventory::read`]): `memory`, `cores`, every
/// capability every image needs at its minimum, Secure Boot on, two
/// disks of 64 GB each -- the boot set the standard has (Q-508) -- the
/// processor's flaws as `flaws` writes them and the
/// capabilities not known as `not_known` does.
fn recorded(
    memory: u64,
    cores: u32,
    (not_known, flaws): (&str, &str),
) -> atomos_hardware::inventory::Inventory {
    let unknown: Vec<&str> = not_known
        .split(',')
        .filter_map(|said| said.split(':').next())
        .collect();
    let had: Vec<&str> = ["x86-64-v3", "aes", "tpm-2.0", "uefi", "secure-boot"]
        .into_iter()
        .filter(|word| !unknown.contains(word))
        .collect();
    atomos_hardware::inventory::read(&format!(
        "memory {memory}\ncores {cores}\ncapabilities {}\ncapabilities-not-known \
         {not_known}\nsecure-boot on\nflaws {flaws}\nmemory-encryption known none\n\
         kernel-sme known not-offered\ndisk sda 64000000000 [sda] hdd 512/512 \
         write-back not-reported:none not-reported:none no-raid\ndisk sdb 64000000000 [sdb] \
         hdd 512/512 write-back not-reported:none not-reported:none no-raid\n",
        had.join(",")
    ))
    .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
}

/// An image that takes the processors' microcode.
const TAKEN: Option<&fitness::Image> = Some(&fitness::Image {
    configuration: &Configuration {
        microcode: true,
        desktop: false,
        uses: Uses::NONE,
        sockets: Vec::new(),
    },
    running: Running::Another,
    drivers: &Reading::Host,
});

#[test]
fn a_machine_is_refused_below_the_minimum_and_warned_below_the_recommended() {
    use atomos_hardware::judged::{held, judged};

    let mut needs = derived(&config(""), &image());
    needs.recommended.cores = 8;
    let machine = |memory: u64| recorded(memory, 4, ("none", "known"));
    // Short of memory: refused, whatever is acknowledged.
    let short = judged(&needs, TAKEN, &machine(256 * MIB));
    let refused = held(
        &short,
        &machine(256 * MIB),
        &super::acknowledged_findings(&config("")),
    )
    .expect_err("refused");
    let refused = refused.to_string();
    assert!(
        refused.starts_with(
            "the machine falls short of what the image needs at the minimum -- memory: "
        ) && refused.ends_with(
            " at the minimum, and the machine has 256\u{a0}MiB -- and it would not run there"
        ),
        "{refused}"
    );
    // Fewer processors than recommended: held, on any machine, until
    // acknowledged -- the risk analysis never makes it a warning that
    // lets the install go on (decision 0154).
    let modest = judged(&needs, TAKEN, &machine(4 * GIB));
    let unacknowledged = held(
        &modest,
        &machine(4 * GIB),
        &super::acknowledged_findings(&config("")),
    )
    .expect_err("unacknowledged");
    let said = unacknowledged.to_string();
    assert!(
        said.contains("processors: 8 processors at the recommended"),
        "{said}"
    );
    // What to acknowledge is named by identifier, as data beside the
    // text, never as YAML inside it: the command lays the lines to copy
    // out as a block of their own. Written as the machine's file takes
    // them, they acknowledge what was held.
    let ids = unacknowledged.unacknowledged();
    assert_eq!(ids, ["below-recommended-processors"]);
    assert!(
        said.ends_with("right anyway: below-recommended-processors") && !said.contains('\n'),
        "{said}"
    );
    let block = format!(
        "acknowledge:\n  - warning: {}\n    because: measured fast enough here",
        ids[0]
    );
    assert!(
        super::acknowledged(&config(&format!("{block}\n")))
            .reasons
            .contains_key("below-recommended-processors"),
        "{block}"
    );
    let acknowledging = config(
        "acknowledge:\n  - warning: below-recommended-processors\n    because: a router of \
         four cores, measured fast enough\n",
    );
    assert_eq!(
        super::acknowledged(&acknowledging)
            .reasons
            .get("below-recommended-processors")
            .map(String::as_str),
        Some("a router of four cores, measured fast enough")
    );
    let acknowledged = super::acknowledged_findings(&acknowledging);
    assert_eq!(
        acknowledged.dimensions,
        [atomos_hardware::judged::Dimension::Processors].into()
    );
    let said = held(&modest, &machine(4 * GIB), &acknowledged).expect("acknowledged");
    assert_eq!(said.shortfalls.len(), 1);
    assert_eq!(
        said.shortfalls[0].dimension,
        atomos_hardware::judged::Dimension::Processors
    );
    // A machine that meets every level: nothing said.
    let fine = recorded(4 * GIB, 8, ("none", "known"));
    assert_eq!(
        held(
            &judged(&needs, TAKEN, &fine),
            &fine,
            &super::acknowledged_findings(&config(""))
        ),
        Ok(atomos_hardware::judged::Held::default())
    );
    // A build, which knows no machine's hardware, never says such an
    // acknowledgement answers nothing.
    assert!(
        crate::warnings::said(
            &acknowledging,
            Vec::new(),
            Some(atomos_catalogue::Known::Tree)
        )
        .iter()
        .all(|said| !said.warning.text.contains("below-recommended")),
        "acknowledged, not raised"
    );
}

/// Requirement: D-20261224-0220 item 4 -- a processor's flaw is held as
/// `processor-vulnerable` until acknowledged; a flaw lacking microcode
/// lacks the one running now, which is the host's where the image
/// carries none -- a virtual machine's -- and not judged where it
/// carries it. Technique: decision table over the image carrying
/// microcode and the
/// acknowledgement; golden file of the refusal as the installer says it
/// (`tests/golden/processor-vulnerable/held.txt`, `ATOMOS_BLESS=1`
/// writes it again). Oracle: the catalogue's entry and decision 0154.
#[test]
fn a_processor_s_flaw_is_held_until_acknowledged_and_its_microcode_is_the_image_s() {
    use atomos_hardware::judged::{held, judged};

    let needs = derived(&config(""), &image());
    let vulnerable = recorded(
        4 * GIB,
        4,
        (
            "none",
            "known spec_store_bypass:Vulnerable,tsa:Vulnerable\\x3a\\x20no\\x20microcode",
        ),
    );
    let refused = held(
        &judged(&needs, TAKEN, &vulnerable),
        &vulnerable,
        &super::acknowledged_findings(&config("")),
    )
    .expect_err("held");
    let said = refused.to_string();
    assert!(
        said.contains(
            "the machine's hardware raises what the configuration does not \
                       acknowledge -- the kernel says the processor is affected, and no \
                       mitigation in effect, by spec_store_bypass (Vulnerable) --"
        ) && said.ends_with("right anyway: processor-vulnerable"),
        "{said}"
    );
    assert_eq!(refused.unacknowledged(), ["processor-vulnerable"]);
    atomos_testkit::golden::held(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests/golden/processor-vulnerable/held.txt"),
        format!("{said}\n"),
    );
    let acknowledging = config(
        "acknowledge:\n  - warning: processor-vulnerable\n    because: the maker's newest \
         firmware brings no fix\n",
    );
    let answered = held(
        &judged(&needs, TAKEN, &vulnerable),
        &vulnerable,
        &super::acknowledged_findings(&acknowledging),
    )
    .expect("acknowledged");
    assert_eq!(answered.findings[0].rule().id(), "processor-vulnerable");
    // Said with its reason, as the catalogue's held entry.
    let said = super::said(
        &super::acknowledged(&acknowledging),
        &judged(&needs, TAKEN, &vulnerable),
    );
    let flaw = said
        .iter()
        .find(|said| said.warning.id() == "processor-vulnerable")
        .expect("said");
    assert_eq!(flaw.warning.entry.kind, atomos_catalogue::Kind::Held);
    assert!(flaw.because.is_some());
    // Without microcode in the image, its own flaw is no finding of the
    // hardware's: only the other is said.
    let mut virtual_machine = config("");
    virtual_machine.target.value = crate::schema::Target::Vm;
    let without = super::configuration(&virtual_machine);
    assert_eq!(
        (without.microcode, without.desktop, without.uses),
        (false, false, Uses::NONE)
    );
    let judgement = judged(
        &needs,
        Some(&fitness::Image {
            configuration: &without,
            running: Running::Another,
            drivers: &Reading::Host,
        }),
        &vulnerable,
    );
    let said = super::said(&super::acknowledged(&acknowledging), &judgement);
    assert_eq!(said.len(), 1);
    assert!(
        !said[0].warning.text.contains("tsa"),
        "{}",
        said[0].warning.text
    );
    let with = super::configuration(&config(""));
    assert_eq!(
        (with.microcode, with.desktop, with.uses),
        (true, false, Uses::NONE)
    );
}

/// The record of a machine of 64 GiB, sixteen processors and a disk of a
/// terabyte that has every capability an image asks for -- above what a
/// desktop's image recommends -- whose memory encryption reads
/// `memory_encryption` and the kernel's use of SME `kernel_sme`, as the
/// record writes them, with its graphics card `graphics`, none where it is
/// empty.
fn encrypting(
    memory_encryption: &str,
    kernel_sme: &str,
    graphics: &str,
) -> atomos_hardware::inventory::Inventory {
    let card = if graphics.is_empty() {
        String::new()
    } else {
        format!("graphics {graphics}\n")
    };
    atomos_hardware::inventory::read(&format!(
        "memory {}\ncores 16\ncapabilities \
         x86-64-v3,aes,virtualisation,iommu,tpm-2.0,uefi,secure-boot,graphics\n\
         capabilities-not-known none\nsecure-boot on\nflaws known\n\
         memory-encryption {memory_encryption}\nkernel-sme {kernel_sme}\n\
         disk sda 1000000000000 [sda] ssd 512/512 write-back not-reported:none \
         not-reported:none no-raid\ndisk sdb 1000000000000 [sdb] ssd 512/512 write-back \
         not-reported:none not-reported:none no-raid\nport enp1s0\nport enp2s0\n{card}",
        64 * GIB
    ))
    .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
}

/// Verifies: M4.202. Technique: decision-table. Oracle: specification.
///
/// The installer's judgement lists `memory-readable-after-reset` as held
/// until the configuration acknowledges it, and the acknowledgement
/// releases it; memory encrypted, or a processor that cannot encrypt it,
/// raises nothing. Inputs: Intel's TME off, on, and none offered; the
/// configuration acknowledging it or not. Decided by: the rule's table
/// (`atomos_hardware::fitness`) and the catalogue's held entry; golden
/// file of the refusal as the installer says it
/// (`tests/golden/memory-readable-after-reset/held.txt`, `ATOMOS_BLESS=1`
/// writes it again).
#[test]
fn memory_readable_after_reset_is_held_until_acknowledged() {
    use atomos_hardware::judged::{held, judged};

    let needs = derived(&config(""), &image());
    let off = encrypting("known tme-off", "known not-offered", "");
    let refused = held(
        &judged(&needs, TAKEN, &off),
        &off,
        &super::acknowledged_findings(&config("")),
    )
    .expect_err("held");
    let said = refused.to_string();
    assert!(
        said.contains(
            "the machine's hardware raises what the configuration does not acknowledge -- the \
             memory is not encrypted"
        ) && said.contains("switch Total Memory Encryption on in the firmware's settings")
            && said.ends_with("right anyway: memory-readable-after-reset"),
        "{said}"
    );
    assert_eq!(refused.unacknowledged(), ["memory-readable-after-reset"]);
    atomos_testkit::golden::held(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests/golden/memory-readable-after-reset/held.txt"),
        format!("{said}\n"),
    );
    let acknowledging = config(
        "acknowledge:\n  - warning: memory-readable-after-reset\n    because: the firmware \
         of this machine offers no setting for it\n",
    );
    let answered = held(
        &judged(&needs, TAKEN, &off),
        &off,
        &super::acknowledged_findings(&acknowledging),
    )
    .expect("acknowledged");
    assert_eq!(
        answered.findings[0].rule().id(),
        "memory-readable-after-reset"
    );
    let said = super::said(
        &super::acknowledged(&acknowledging),
        &judged(&needs, TAKEN, &off),
    );
    let finding = said
        .iter()
        .find(|said| said.warning.id() == "memory-readable-after-reset")
        .expect("said");
    assert_eq!(finding.warning.entry.kind, atomos_catalogue::Kind::Held);
    assert!(finding.because.is_some());
    // Memory encrypted, or no way to encrypt it: nothing held.
    for quiet in ["known tme-on", "known none"] {
        let machine = encrypting(quiet, "known not-offered", "");
        let judgement = judged(&needs, TAKEN, &machine);
        assert!(judgement.findings.is_empty(), "{quiet}: {judgement:?}");
        assert!(
            held(
                &judgement,
                &machine,
                &super::acknowledged_findings(&config(""))
            )
            .is_ok(),
            "{quiet}"
        );
    }
}

/// Verifies: M4.202. Technique: decision-table. Oracle: specification.
///
/// The installer's judgement holds `graphics-refused-by-memory-encryption`
/// for an image that draws on the machine's screen where the kernel
/// encrypts memory with SME beside AMD's Raven graphics, until
/// acknowledged, and says nothing of it for an image that draws on no
/// card. Inputs: a desktop's configuration and a headless one; the
/// acknowledgement. Decided by: the rule's table and the ruling on
/// review 2's decision 2, (a).
#[test]
fn graphics_refused_by_memory_encryption_is_held_where_a_desktop_draws() {
    use atomos_hardware::judged::{held, judged};

    let desktop = "users:\n  - name: ada\n    service: false\n    shell: /bin/bash\n\
                   desktop:\n  users: [ada]\n";
    let drawn = config(desktop);
    let needs = derived(&drawn, &image());
    let raven = encrypting("known sme-on", "known used", "0000:05:00.0 1002:15dd");
    let drawing = fitness::Image {
        configuration: &super::configuration(&drawn),
        running: Running::TheImage,
        drivers: &Reading::Host,
    };
    let refused = held(
        &judged(&needs, Some(&drawing), &raven),
        &raven,
        &super::acknowledged_findings(&drawn),
    )
    .expect_err("held");
    assert_eq!(
        refused.unacknowledged(),
        ["graphics-refused-by-memory-encryption"]
    );
    let said = refused.to_string();
    assert!(
        said.contains("amdgpu refuses AMD's card 1002:15dd at 0000:05:00.0"),
        "{said}"
    );
    let acknowledging = config(&format!(
        "{desktop}acknowledge:\n  - warning: graphics-refused-by-memory-encryption\n    \
         because: the screen of this machine stays on the firmware's picture\n"
    ));
    assert!(
        held(
            &judged(&needs, Some(&drawing), &raven),
            &raven,
            &super::acknowledged_findings(&acknowledging),
        )
        .is_ok()
    );
    // A headless image draws on no card: nothing, the same machine.
    let headless = config("");
    let bare = fitness::Image {
        configuration: &super::configuration(&headless),
        running: Running::TheImage,
        drivers: &Reading::Host,
    };
    let judgement = judged(&derived(&headless, &image()), Some(&bare), &raven);
    assert!(judgement.findings.is_empty(), "{judgement:?}");
}

/// Requirement: D-20261224-0220 item 4 and decision 0308 (detect and
/// warn) -- a list of the processor's flaws that could not be read is
/// warned of as operational, and never held. Technique: one case, the
/// list unread. Oracle: the catalogue's `hardware-unread` entry.
#[test]
fn a_processor_s_flaws_unread_are_warned_of_and_never_held() {
    use atomos_hardware::judged::{held, judged};

    let needs = derived(&config(""), &image());
    let unread = recorded(
        4 * GIB,
        8,
        ("none", "error:sys/x\\x20cannot\\x20be\\x20read"),
    );
    assert_eq!(
        held(
            &judged(&needs, TAKEN, &unread),
            &unread,
            &super::acknowledged_findings(&config("")),
        ),
        Ok(atomos_hardware::judged::Held::default()),
        "nothing held"
    );
    let said = super::said(
        &super::acknowledged(&config("")),
        &judged(&needs, TAKEN, &unread),
    );
    assert_eq!(said.len(), 1);
    assert_eq!(said[0].warning.id(), "hardware-unread");
    assert_eq!(
        said[0].warning.entry.kind,
        atomos_catalogue::Kind::Operational
    );
    assert_eq!(
        said[0].warning.text,
        "the processor's flaws, for processor-vulnerable: could not be read: sys/x cannot be \
         read"
    );
}

/// Requirement: M8.46 (Q-466; the study hardwarefitness §4.2) -- the
/// functions a configuration uses are derived from what it contains: a
/// person's session uses a screen, sound and a camera, a kiosk a screen,
/// each hardware category its own; Bluetooth never (decision 0406);
/// nothing else. Technique: equivalence partitioning
/// over what a configuration contains. Oracle: §4.2's "Used where"
/// column.
#[test]
fn what_a_configuration_uses_is_derived_from_what_it_contains() {
    assert_eq!(super::uses(&config("")), Uses::NONE);
    let session = config(
        "users:\n  - name: ada\n    service: false\n    shell: /bin/bash\ndesktop:\n  users: \
         [ada]\n",
    );
    assert_eq!(
        super::uses(&session),
        Uses {
            display: true,
            sound: true,
            camera: true,
            ..Uses::NONE
        }
    );
    let kiosk = config(
        "users:\n  - name: kiosk\n    service: true\nkiosk:\n  user: kiosk\n  url: \
         https://example.com/\n",
    );
    assert_eq!(
        super::uses(&kiosk),
        Uses {
            display: true,
            ..Uses::NONE
        }
    );
    // Wi-Fi's category needs a site whose country is known: the
    // machine's integration test
    // (`a_machine_that_joins_a_wireless_network_uses_wi_fi`).
    for (category, used) in [
        (
            "audio",
            Uses {
                sound: true,
                ..Uses::NONE
            },
        ),
        (
            "amd_graphics",
            Uses {
                display: true,
                ..Uses::NONE
            },
        ),
    ] {
        assert_eq!(
            super::uses(&config(&format!("hardware: [{category}]\n"))),
            used,
            "{category}"
        );
    }
    assert_eq!(super::configuration(&session).uses, super::uses(&session));
}

/// The devices of a machine whose one card, a Wi-Fi controller at PCI
/// 0000:03:00.0, no module of the running kernel's matches, as the
/// sysfs-bus-pci ABI's files and the kernel's `modules.alias` say them.
fn a_wi_fi_card_without_a_driver()
-> atomos_hardware::fact::Reading<atomos_hardware::devices::Devices> {
    let root = tempfile::tempdir().expect("a directory");
    let put = |path: &str, said: &str| {
        let at = root.path().join(path);
        std::fs::create_dir_all(at.parent().expect("a parent")).expect("made");
        std::fs::write(at, said).expect("written");
    };
    put("proc/sys/kernel/osrelease", "6.12.63+deb13-amd64\n");
    put("usr/lib/modules/6.12.63+deb13-amd64/modules.alias", "");
    for (file, said) in [
        ("class", "0x028000\n"),
        ("vendor", "0x14c3\n"),
        ("device", "0x0616\n"),
        ("revision", "0x00\n"),
        (
            "modalias",
            "pci:v000014C3d00000616sv000014C3sd0000E0CCbc02sc80i00\n",
        ),
    ] {
        put(&format!("sys/bus/pci/devices/0000:03:00.0/{file}"), said);
    }
    atomos_hardware::devices::read(root.path())
}

/// Requirement: M8.46 and decision 0154 (one acknowledgement a subject)
/// -- a device without a driver is held until the machine's file
/// acknowledges that device, by where it sits; an acknowledgement of
/// another device answers nothing of it. Technique: decision table over
/// the acknowledgement's subject; golden file of the refusal as the
/// installer says it (`tests/golden/device-without-driver/held.txt`,
/// `ATOMOS_BLESS=1` writes it again). Oracle: the catalogue's entry and
/// decision 0154.
#[test]
fn a_device_without_a_driver_is_held_until_that_device_is_acknowledged() {
    use atomos_hardware::judged::{held, judged};

    let drivers = a_wi_fi_card_without_a_driver();
    let judged_for = fitness::Image {
        configuration: &Configuration {
            microcode: true,
            desktop: false,
            uses: Uses {
                wireless: true,
                ..Uses::NONE
            },
            sockets: Vec::new(),
        },
        running: Running::TheImage,
        drivers: &drivers,
    };
    let needs = derived(&config(""), &image());
    let machine = recorded(4 * GIB, 4, ("none", "known"));
    let judgement = judged(&needs, Some(&judged_for), &machine);
    let unmet = held(
        &judgement,
        &machine,
        &super::acknowledged_findings(&config("")),
    )
    .expect_err("held");
    let refused = unmet.to_string();
    assert!(
        refused.ends_with("right anyway: device-without-driver of \"0000:03:00.0\""),
        "{refused}"
    );
    // The acknowledgement names the device it answers for, as data.
    assert_eq!(
        unmet.acknowledgements(),
        [(
            "device-without-driver".to_owned(),
            Some("0000:03:00.0".to_owned())
        )]
    );
    atomos_testkit::golden::held(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests/golden/device-without-driver/held.txt"),
        format!("{refused}\n"),
    );
    // Another device acknowledged: still held.
    let another = config(
        "acknowledge:\n  - warning: device-without-driver\n    subject: 0000:04:00.0\n    \
         because: its card is taken out\n",
    );
    assert!(
        held(
            &judgement,
            &machine,
            &super::acknowledged_findings(&another)
        )
        .is_err()
    );
    // That device acknowledged: answered, and said with its reason.
    let acknowledging = config(
        "acknowledge:\n  - warning: device-without-driver\n    subject: 0000:03:00.0\n    \
         because: the machine is on a wire\n",
    );
    let acknowledged = super::acknowledged(&acknowledging);
    assert_eq!(
        acknowledged
            .reasons
            .get("device-without-driver of 0000:03:00.0")
            .map(String::as_str),
        Some("the machine is on a wire")
    );
    let answered = held(
        &judgement,
        &machine,
        &super::acknowledged_findings(&acknowledging),
    )
    .expect("acknowledged");
    assert_eq!(answered.findings.len(), 1);
    assert_eq!(answered.findings[0].subject(), Some("0000:03:00.0"));
    let said = super::said(&acknowledged, &judgement);
    let device = said
        .iter()
        .find(|said| said.warning.id() == "device-without-driver")
        .expect("said");
    assert_eq!(device.warning.subject.as_deref(), Some("0000:03:00.0"));
    assert_eq!(device.because.as_deref(), Some("the machine is on a wire"));
    assert_eq!(
        device.warning.text,
        "the image has no driver for the Wi-Fi controller 14c3:0616 at PCI 0000:03:00.0: no \
         module of its kernel matches it, so Wi-Fi does not work on this machine -- a limit \
         of the kernel's support for the hardware, not of this machine"
    );
    // Never stale: a driver a later image brings mends it.
    assert_eq!(
        held(
            &judged(&needs, TAKEN, &machine),
            &machine,
            &super::acknowledged_findings(&acknowledging),
        ),
        Ok(atomos_hardware::judged::Held::default())
    );
}

/// Requirement: every rule of the hardware's raises its entry of the
/// configuration's one catalogue by reference -- the entry the catalogue
/// lists, found by its identifier, its page and its acknowledgement with
/// it -- and no rule ties itself to an entry by a string (brief
/// onecatalogue item 4, decision 0154). Technique: exhaustive over the
/// rule table. Oracle: the catalogue.
#[test]
fn every_rule_of_the_hardware_s_raises_its_entry_of_the_catalogue() {
    for rule in RULES {
        let entry = rule.entry().expect("a rule of the table raises an entry");
        let listed = crate::warnings::entry(rule.id()).expect("in the catalogue");
        assert!(std::ptr::eq(entry, listed), "{}", rule.id());
        assert!(
            crate::warnings::catalogue().any(|catalogued| std::ptr::eq(catalogued, entry)),
            "{}",
            rule.id()
        );
        assert_eq!(entry.category, atomos_catalogue::Category::Hardware);
    }
}

/// Requirement: decision 0099 as amended 2026-12-24 (an acknowledgement
/// in advance) -- refused as answering nothing only where the fact is
/// known and contradicts it. Technique: partition -- known and
/// contradicting, not reported, the host's, mended. Oracle: the brief
/// fitnessengine item 5.
#[test]
fn an_acknowledgement_in_advance_is_stale_only_where_a_known_fact_contradicts_it() {
    use atomos_hardware::judged::{Unmet, judged, stale};

    let needs = derived(&config(""), &image());
    let advance = super::acknowledged_findings(&config(
        "acknowledge:\n  - warning: below-recommended-capabilities\n    because: advised at \
         the build\n  - warning: below-recommended-memory\n    because: advised at the \
         build\n  - warning: processor-vulnerable\n    because: advised at the build\n",
    ));
    // Known and contradicting: every capability and the memory known,
    // nothing short.
    let known = recorded(4 * GIB, 4, ("none", "known"));
    let answered = stale(&advance, &judged(&needs, TAKEN, &known), &known);
    assert_eq!(
        answered,
        ["below-recommended-memory", "below-recommended-capabilities"]
    );
    assert_eq!(
        Unmet::Stale(answered).to_string(),
        "the configuration acknowledges what this machine is known not to raise: \
         \"below-recommended-memory\" is acknowledged, and nothing raises it: take the \
         acknowledgement out; \"below-recommended-capabilities\" is acknowledged, and \
         nothing raises it: take the acknowledgement out"
    );
    // A capability the image needs that is not known: the capabilities
    // are no contradiction; neither, never, is a flaw since mended, nor
    // the host's.
    let guest = recorded(4 * GIB, 4, ("tpm-2.0:host", "host"));
    assert_eq!(
        stale(&advance, &judged(&needs, TAKEN, &guest), &guest),
        ["below-recommended-memory"]
    );
    let unlisted = recorded(4 * GIB, 4, ("uefi:not-reported:none", "not-reported:none"));
    assert_eq!(
        stale(&advance, &judged(&needs, TAKEN, &unlisted), &unlisted),
        ["below-recommended-memory"]
    );
    // Raised: no acknowledgement of it is stale.
    let short = recorded(4 * GIB, 4, ("none", "known mds:Vulnerable"));
    let mut more = needs.clone();
    more.recommended.memory = 8 * GIB;
    assert_eq!(
        stale(&advance, &judged(&more, TAKEN, &short), &short),
        ["below-recommended-capabilities"]
    );
}

#[test]
fn every_dimension_below_its_recommended_level_is_a_warning_of_its_own() {
    use atomos_hardware::judged::{Dimension, Shortfall};
    for dimension in Dimension::ALL {
        let warning = super::below_recommended(&Shortfall {
            dimension,
            bound: atomos_hardware::requirements::Bound::Recommended,
            needed: "more".to_owned(),
            found: "less".to_owned(),
            told: None,
        });
        // One identifier, which the installer's hold names too.
        assert_eq!(warning.id(), dimension.finding());
        assert_eq!(warning.entry.category, atomos_catalogue::Category::Hardware);
        assert_eq!(warning.entry.kind, atomos_catalogue::Kind::Held);
        assert_eq!(warning.entry.known, atomos_catalogue::Known::Hardware);
    }
}

#[test]
fn a_part_not_built_yet_names_an_open_row_of_the_roadmap_and_contributes_nothing() {
    // Requirement: makeshift C1-08 -- every part atomos builds counts by
    // its need, and what waits waits for a part on a live row.
    // Technique: oracle; the roadmap as it is written: the row's
    // milestone's page, the table of what was dropped or changed and the
    // ledger of the shares done.
    let read = |name: &str| {
        std::fs::read_to_string(format!("{ROADMAP}/{name}"))
            .unwrap_or_else(|error| panic!("the roadmap's {name}: {}", atomos_error::said(&error)))
    };
    let table = read("dropped-or-changed.md");
    let ledger = read("done.tsv");
    let bare = config("");
    for contributor in CONTRIBUTORS {
        assert!(!contributor.basis.is_empty(), "{}", contributor.name);
        if let super::Waits::Building(row) = contributor.waits {
            let page = read(&format!("{}.md", row.split('.').next().unwrap_or(row)));
            assert_eq!(
                live(&page, &table, &ledger, row),
                Ok(()),
                "{}",
                contributor.name
            );
            assert_eq!(
                (contributor.contributes)(&bare, FIXED),
                super::Contribution::default(),
                "{}",
                contributor.name
            );
        }
    }
}

/// A project whose one router serves `lan`, the plane written on it --
/// serving a network is no reason for one (D-20261229-2348-3): the
/// router's configuration, assembled as `atomos validate` does.
fn plane_machine() -> Config {
    crate::recommended::on(
        "domain: home.arpa\nnetworks:\n  - name: lan\n    range: 192.168.10.0/24\n    vlan: \
         10\nplane: gw\n",
        "vault:\n  unlock: passphrase\nnetworks:\n  - network: lan\n    role: provider\n",
    )
    .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
}

/// The plane's floor, [`super::FLOORS`]'s.
fn plane_floor() -> &'static super::Floor {
    super::FLOORS
        .iter()
        .find(|floor| floor.name == "the Management Plane")
        .expect("the plane's floor")
}

/// Verifies: REQ-PLANE-14. Technique: partition. Oracle: specification.
#[test]
fn the_plane_s_floor_is_its_machine_s_alone_and_raises_what_its_image_needs() {
    // Q-513 as Q-622 amended it, through decision 0099: on the plane's
    // machine 16 GiB and an NVMe disk of 256 GB -- raised to, the
    // system's own memory within it, never added to it -- and nothing on
    // any other machine, held from the day it is written.
    let plane = plane_machine();
    assert!(matches!(
        plane.management,
        crate::project::plane::Management::Plane { .. }
    ));
    let level = (plane_floor().holds)(&plane);
    assert_eq!(
        level,
        atomos_hardware::requirements::Level {
            memory: 16 << 30,
            nvme: 256_000_000_000,
            ..atomos_hardware::requirements::Level::default()
        }
    );
    assert_eq!(super::floor(&plane), level);
    let bare = config("");
    assert_eq!(
        (plane_floor().holds)(&bare),
        atomos_hardware::requirements::Level::default()
    );
    assert_eq!(
        super::floor(&bare),
        atomos_hardware::requirements::Level::default()
    );
    // What the build derives and signs: the system's own need is within
    // the 16 GiB, not on top of them.
    let own = derived(&bare, &image());
    assert!(own.minimum.memory > 0 && own.minimum.memory < 16 << 30);
    let held = derived(&plane, &image());
    assert_eq!(held.minimum.memory, 16 << 30, "raised to, not added to");
    assert_eq!(held.minimum.nvme, 256_000_000_000);
    assert_eq!(held.recommended.nvme, 256_000_000_000);
    assert_eq!(own.minimum.nvme, 0);
}

/// Requirement: decision 0152 as amended 2026-12-26 (measurement 0412)
/// -- a workload that declares what it needs holds the machine to the
/// least memory whose workload's bound holds it, the image's other
/// slices keeping what its shares keep (here with nothing of the
/// machine's own above them, the rule as it was then); a workload that
/// declares nothing raises nothing where its parts need more than the
/// least memory its own leave a bound beside (as amended 2026-12-27).
/// Technique: boundary value, a
/// quarter of a gibibyte below the least, each at its `MemTotal`, as
/// atomos-init reads it. Oracle: the rule worked out apart for k3s,
/// 836 MiB with its quarter, at 1.75 GiB, a `MemTotal` of 1,763,049,472
/// bytes: a floor of 220,381,184, a room of 440,762,368, as much swap
/// as the floor, 881,524,736 left; with a seat session from 5.25 GiB;
/// a bound at all, of nothing, from 768 MiB -- 39,158,416 bytes, whose
/// throttle of 3,775,530 starts no unit -- and one whose throttle does
/// from 1 GiB, 55,225,877 bytes.
#[test]
fn the_workload_s_declared_need_is_held_beside_what_the_slices_keep() {
    use super::mem_total;
    use crate::memory::Shares;
    const MIB: u64 = 1 << 20;
    let k3s = super::K3S.share(1);
    assert_eq!(k3s, 836 * MIB);
    assert_eq!(
        super::least_memory_holding(0, Shares::WITH_SEAT_SESSION.kept(), &NOTHING),
        1024 * MIB
    );
    assert_eq!(
        workload_most(mem_total(1792 * MIB), 0, &NOTHING),
        881_524_736
    );
    for (kept, least) in [
        (0, 1792 * MIB),
        (Shares::WITH_SEAT_SESSION.kept(), 5376 * MIB),
    ] {
        let least_held = super::least_memory_holding(k3s, kept, &NOTHING);
        assert_eq!(least_held, least, "{kept}%");
        assert!(workload_most(mem_total(least_held), kept, &NOTHING) >= k3s);
        assert!(workload_most(mem_total(least_held - 256 * MIB), kept, &NOTHING) < k3s);
    }
    assert_eq!(
        super::least_memory_holding(u64::MAX, 100, &NOTHING),
        u64::MAX
    );
    // A workload that declares nothing raises no floor; every image of
    // it is held to the least memory its own leave a bound beside, and
    // to what its parts need.
    let bare = config("");
    let own = super::own(&bare);
    let least = super::least_memory_holding(0, 0, &own);
    assert!(crate::layers::workload_room(mem_total(least), 0, &own).is_some());
    assert!(crate::layers::workload_room(mem_total(least - 256 * MIB), 0, &own).is_none());
    assert_eq!(
        super::own_beside_the_workload(&bare),
        atomos_hardware::requirements::Level::default()
    );
    let unbooted = super::Image { uki: 0, fixed: 0 };
    let held = super::derived(&bare, &unbooted).minimum.memory;
    assert!(held >= least, "{held} against {least}");
    assert!(
        held >= super::asked(&bare, 0)
            .needs(&super::floor(&bare), 0)
            .minimum
            .memory
    );
}

/// Verifies: REQ-BOOT-220. Requirement: decision 0152 §5 as amended
/// 2026-12-27 -- the workload's bound leaves the machine what its own
/// services, system and kernel
/// hold within its `MemTotal`, its workload's swap whole and what its
/// other slices keep. Technique: boundary value, at the flagship's
/// `MemTotal` and past 2 GiB, and a sweep of installed sizes. Oracle:
/// the rule worked out apart, by hand in Python, for 700 MB held and a
/// 39th: at the flagship's 1,235,243,008 bytes, 1,342,064,763 installed,
/// 627,590,162 its own within it, 453,247,470 the bound and 682 tasks.
#[test]
fn the_workload_s_bound_leaves_what_the_machine_holds_of_its_own() {
    use crate::layers::workload_room;
    let own = Own {
        held: 700_000_000,
        kept: vec![(39, 0)],
        above: (super::BELOW_FOUR_GIB, 148_897_792),
        before: (
            super::BEFORE_MEM_TOTAL,
            super::BEFORE_MEM_TOTAL_PARTS,
            super::BOUNCE_BUFFERS,
        ),
    };
    let flagship = 1_235_243_008;
    assert_eq!(own.installed(flagship), 1_342_064_763);
    assert_eq!(own.within(flagship), 627_590_162);
    assert_eq!(workload_most(flagship, 0, &own), 453_247_470);
    assert_eq!(workload_tasks(flagship, 0, &own), 682);
    // A `MemTotal` both a size below 2 GiB and one above it give is
    // read as the one above, whose own hold more within it.
    let two = super::mem_total(2 * GIB);
    assert_eq!(own.installed(two), 2_215_759_307);
    assert_eq!(own.within(two), 716_850_235);
    assert_eq!(own.within(4_125_569_024), 735_108_392);
    // Where its own are less than the floor and the room, the bound is
    // the rule's before the amendment.
    assert_eq!(
        workload_most(16 * GIB, 0, &own),
        workload_most(16 * GIB, 0, &NOTHING)
    );
    // Where its own, the swap and the slices' share are more than the
    // memory, no bound is there, and the build reckons none.
    assert_eq!(workload_room(flagship, 100, &own), None);
    assert_eq!(workload_most(flagship, 100, &own), 0);
    // Every installed size with a `MemTotal` at all, read back from it,
    // is one that gives it, and its own reckoned within it are never
    // less than what they hold of it less what the kernel keeps before
    // it.
    for installed in (2..=256)
        .map(|steps| steps * 64 * MIB + 4096 * (steps % 5))
        .chain([2 * GIB, 2 * GIB + 4096, u64::MAX >> 12])
    {
        let total = super::mem_total(installed);
        assert_eq!(super::mem_total(own.installed(total)), total, "{installed}");
        assert!(
            own.within(total)
                >= own
                    .of_installed(installed)
                    .saturating_sub(installed - total),
            "{installed}"
        );
    }
    // What the machine holds of its own is counted as measured, without
    // the quarter the hardware minimum spares: the rest as the gateway
    // held it, Kea for each of the two networks the run measured it on
    // as its half.
    assert_eq!(super::THE_REST.held_by(1), 595_343_892);
    assert_eq!(super::THE_REST.share(1), 744_488_960);
    assert_eq!(super::KEA.held_by(2), 17_543_168);
    assert_eq!(super::KEA.share(2), 23_068_672);
    let gateway = config("");
    let spared = CONTRIBUTORS
        .iter()
        .map(|contributor| (contributor.contributes)(&gateway, 0).minimum.memory)
        .fold(0, u64::saturating_add);
    let measured = super::own(&gateway).held;
    assert!(
        measured >= 595_343_892 && measured < spared,
        "{measured} of {spared}"
    );
    // And the image carries it as atomos-init reads it, word for word.
    assert_eq!(
        own.text(),
        "held 700000000\nkept 39 0\nabove 2147483648 148897792\nbefore 83886080 35 67108864\n"
    );
}

/// Verifies: REQ-BOOT-220. Requirement: decision 0152 §5 as amended
/// 2026-12-27 -- a machine's least memory is one whose own, its
/// workload's swap and its other
/// slices' share leave its workload a bound, at it and at every size
/// above it, the step past 2 GiB too. Technique: boundary value, a page
/// past 2 GiB. Oracle: the rule worked out apart in Python for 1,700
/// MiB held: a bound of 30,920,139 bytes at 2 GiB, none a page past it,
/// 206,487,517 at 2.25 GiB.
#[test]
fn the_least_memory_leaves_a_bound_at_every_size_above_it() {
    use crate::layers::workload_room;
    // What the rest holds past 2 GiB comes at once: a machine whose
    // bound is there at 2 GiB and not a page past it is held above it.
    let own = Own {
        held: 1_700 * MIB,
        kept: Vec::new(),
        above: (super::BELOW_FOUR_GIB, super::ABOVE_FOUR_GIB),
        before: (
            super::BEFORE_MEM_TOTAL,
            super::BEFORE_MEM_TOTAL_PARTS,
            super::BOUNCE_BUFFERS,
        ),
    };
    let at = |memory: u64| workload_room(super::mem_total(memory), 0, &own);
    assert_eq!(at(2 * GIB), Some(30_920_139));
    assert_eq!(at(2 * GIB + 4096), None);
    assert_eq!(at(2 * GIB + 256 * MIB), Some(206_487_517));
    let least = super::least_memory_holding(0, 0, &own);
    assert_eq!(least, 2 * GIB + 256 * MIB);
    for memory in (least / (4 * MIB)..=(16 * GIB) / (4 * MIB)).map(|steps| steps * 4 * MIB) {
        assert!(at(memory).is_some(), "{memory}");
    }
}

/// The own of a gateway's measured kind -- nothing kept, what the rest
/// holds past 2 GiB and before `MemTotal` as measured -- holding
/// `held` bytes.
fn gateway_holding(held: u64) -> Own {
    Own {
        held,
        kept: Vec::new(),
        above: (super::BELOW_FOUR_GIB, super::ABOVE_FOUR_GIB),
        before: (
            super::BEFORE_MEM_TOTAL,
            super::BEFORE_MEM_TOTAL_PARTS,
            super::BOUNCE_BUFFERS,
        ),
    }
}

/// Verifies: REQ-BOOT-220. Requirement: an image's least memory leaves
/// its workload a throttle that holds a process, not a bound alone
/// (the review of 2026-12-27: a bound of 31 MB under a twentieth of
/// 101 MB booted with `MemoryHigh=0`), and one a unit starts under, not
/// one process's cost (the self-review of 2026-12-27: a throttle of
/// 1 MiB started none). Technique: boundary value, the size where the
/// bound is there and its throttle is not, and the one where the
/// throttle holds a process's cost and not a unit's start. Oracle: the
/// rule worked out apart by hand for 1,373,212,800 bytes held: a bound
/// of about 50 MB at 1.5 GiB, under its twentieth of 75 MB; 285 MB at
/// 1.75 GiB, its throttle 197 MB; and for 1,568,417,348 bytes held, a
/// throttle of 2,097,152 bytes at 1.75 GiB -- more than the 573,440 of
/// two processes, less than the 4 MiB a unit starts under -- and of
/// 143,737,121 at 2 GiB.
#[test]
fn the_least_memory_leaves_the_workload_s_throttle_a_process() {
    use crate::layers::{throttle_holds_a_process, workload_room};
    let own = gateway_holding(1_373_212_800);
    let total = |memory: u64| super::mem_total(memory);
    let at = |memory: u64| workload_room(total(memory), 0, &own);
    let bound = at(3 * GIB / 2).expect("a bound at 1.5 GiB");
    assert!(
        bound < total(3 * GIB / 2) / atomos_layer_memory::THROTTLE_PARTS,
        "{bound}"
    );
    assert!(!throttle_holds_a_process(total(3 * GIB / 2), 0, &own));
    assert!(throttle_holds_a_process(total(7 * GIB / 4), 0, &own));
    assert_eq!(super::least_memory_holding(0, 0, &own), 7 * GIB / 4);
    // No bound, no throttle.
    assert!(at(5 * GIB / 4).is_none());
    assert!(!throttle_holds_a_process(total(5 * GIB / 4), 0, &own));
    // A throttle that holds two processes' cost and starts no unit.
    let own = gateway_holding(1_568_417_348);
    let throttle = |memory: u64| {
        workload_room(total(memory), 0, &own).expect("a bound")
            - total(memory) / atomos_layer_memory::THROTTLE_PARTS
    };
    assert_eq!(throttle(7 * GIB / 4), 2 * MIB);
    assert!(!throttle_holds_a_process(total(7 * GIB / 4), 0, &own));
    assert_eq!(throttle(2 * GIB), 143_737_121);
    assert!(throttle_holds_a_process(total(2 * GIB), 0, &own));
    assert_eq!(super::least_memory_holding(0, 0, &own), 2 * GIB);
}

/// Verifies: REQ-BOOT-212. Requirement: as the least memory, the least
/// memory whose bound of tasks holds the workload's ceilings holds them
/// at every size above it, the step past 2 GiB too (the review of
/// 2026-12-27). Technique: boundary value, a page past 2 GiB. Oracle:
/// the rule worked out apart by hand for 1,644,121,472 bytes held: 259
/// tasks at 2 GiB, 20 a page past it, 407 at 2.25 GiB.
#[test]
fn the_least_memory_for_the_workload_s_tasks_holds_them_past_the_step() {
    let own = gateway_holding(1_644_121_472);
    let tasks = |memory: u64| workload_tasks(super::mem_total(memory), 0, &own);
    assert!(tasks(2 * GIB) >= 100, "{}", tasks(2 * GIB));
    assert!(tasks(2 * GIB + 4096) < 100, "{}", tasks(2 * GIB + 4096));
    let least = super::least_memory_tasking(100, 0, &own);
    assert_eq!(least, 2 * GIB + 256 * MIB);
    for memory in (least / (4 * MIB)..=(16 * GIB) / (4 * MIB)).map(|steps| steps * 4 * MIB) {
        assert!(tasks(memory) >= 100, "{memory}");
    }
}

/// Verifies: REQ-BOOT-212. Technique: boundary. Oracle: specification.
#[test]
fn the_workload_s_task_ceilings_are_refused_where_their_sum_is_beyond_its_bound() {
    // The seated desktop's own units, 264 tasks: within the 988 its
    // bound holds at a shipped desktop's 5 GiB, beyond the 247 at
    // 2 GiB, and fitting from 2,304 MiB on -- the rule worked out apart
    // at each machine's `MemTotal`, as `atomos-init` works it out
    // (measurement 0432's table, measurement 0240's `MemTotal`). A unit
    // that declares no ceiling is named as sharing what is left, never
    // counted; a sum no machine holds is said so.
    use super::{Tasking, tasks_beyond_the_bound};
    use crate::memory::Shares;
    let seat = Shares::WITH_SEAT_SESSION.kept();
    let unit = |unit: &str, most: Option<u64>| Tasking {
        unit: unit.to_owned(),
        most,
    };
    let desktop = [
        unit("atomos-search-feed@.service", Some(64)),
        unit("atomos-scand.service", Some(194)),
        unit("atomos-realtime.service", Some(4)),
        unit("atomos-wake.service", Some(2)),
        unit("web.service", None),
    ];
    assert_eq!(
        tasks_beyond_the_bound(&desktop, 5 << 30, seat, &NOTHING),
        None
    );
    assert_eq!(workload_tasks(3 << 30, seat, &NOTHING), 393);
    assert_eq!(
        workload_tasks(super::mem_total(5 << 30), seat, &NOTHING),
        988
    );
    let refused = tasks_beyond_the_bound(&desktop, 2 << 30, seat, &NOTHING).expect("refused");
    assert_eq!(refused.id(), "workload-tasks-beyond-its-bound");
    assert_eq!(
        refused.text,
        "the workload's units declare 264 tasks at most -- atomos-search-feed@.service 64, \
         atomos-scand.service 194, atomos-realtime.service 4, atomos-wake.service 2 -- and \
         its bound holds 247 at the image's least memory, 2\u{a0}GiB: the sum fits from \
         2.3\u{a0}GiB on; web.service declares no ceiling and shares what the others leave"
    );
    assert!(workload_tasks(super::mem_total(2304 << 20), seat, &NOTHING) >= 264);
    assert!(workload_tasks(super::mem_total(2048 << 20), seat, &NOTHING) < 264);
    // Exactly the bound the machine gets fits; one task more, still
    // within the bound of the installed memory -- 262 --, is refused.
    let at_the_bound = [unit("a.service", Some(247))];
    assert_eq!(
        tasks_beyond_the_bound(&at_the_bound, 2 << 30, seat, &NOTHING),
        None
    );
    assert_eq!(workload_tasks(2 << 30, seat, &NOTHING), 262);
    let past_it = [unit("a.service", Some(248))];
    assert!(tasks_beyond_the_bound(&past_it, 2 << 30, seat, &NOTHING).is_some());
    // Two units that declare no ceiling are named together.
    let two_sharing = [
        unit("a.service", Some(248)),
        unit("k3s.service", None),
        unit("web.service", None),
    ];
    let refused = tasks_beyond_the_bound(&two_sharing, 2 << 30, seat, &NOTHING).expect("refused");
    assert!(
        refused.text.ends_with(
            "; k3s.service, web.service declare no ceiling and share what the others leave"
        ),
        "{}",
        refused.text
    );
    let nowhere = tasks_beyond_the_bound(&[unit("a.service", Some(2))], 1 << 30, 100, &NOTHING)
        .expect("refused");
    assert!(
        nowhere.text.ends_with("the sum fits on no machine"),
        "{}",
        nowhere.text
    );
}

/// Verifies: REQ-BOOT-212. Technique: boundary. Oracle: the `MemTotal` measurement 0240 read.
#[test]
fn a_machine_s_mem_total_is_never_above_what_the_kernel_counted() {
    // The `MemTotal` measurement 0240 read on 2, 4 and 16 GiB, the
    // first of its three runs and the least: the model never above
    // it, and within 1.1 MiB of it.
    for (installed, counted) in [
        (2_u64 << 30, 2_027_958_272_u64),
        (4 << 30, 4_070_838_272),
        (16 << 30, 16_735_531_008),
    ] {
        let modelled = super::mem_total(installed);
        assert!(modelled <= counted, "{installed}: {modelled} > {counted}");
        assert!(
            counted - modelled < 1_100 << 10,
            "{installed}: {modelled} of {counted}"
        );
    }
    assert_eq!(super::mem_total(0), 0);
}

/// Verifies: REQ-BOOT-215. Technique: partition. Oracle: specification.
#[test]
fn a_unit_whose_ceiling_is_below_its_start_is_refused_by_name() {
    // None where every start fits; each unit below its start named,
    // with its ceiling and what its start holds.
    use super::{Starting, ceilings_below_their_starts};
    assert_eq!(ceilings_below_their_starts(&[]), None);
    let refused = ceilings_below_their_starts(&[
        Starting {
            unit: "atomos-scand.service".to_owned(),
            most: 1,
            start: 2,
        },
        Starting {
            unit: "a.service".to_owned(),
            most: 2,
            start: 3,
        },
    ])
    .expect("refused");
    assert_eq!(refused.id(), "unit-tasks-below-its-start");
    assert_eq!(
        refused.text,
        "atomos-scand.service holds 1 at most and its start 2; a.service holds 2 at most and \
         its start 3: systemd's executor and the helpers it forks beside itself while it sets \
         a unit up are refused a task, and the unit fails at every start before its program \
         runs"
    );
}

/// Verifies: REQ-PLANE-14, REQ-PLANE-15. Technique: boundary-value. Oracle: specification.
#[test]
fn a_plane_machine_is_refused_below_its_floor_by_a_mebibyte_or_a_gigabyte() {
    // The floor (Q-513), held by the one comparison the installer,
    // doctor and the machine's reader share (decision 0099): 16 GiB less
    // a MiB refused, 16 GiB accepted; an NVMe disk of 255 GB refused,
    // 256 GB accepted; a larger disk not on NVMe beside a small NVMe one
    // refused.
    use atomos_hardware::inventory::Inventory;
    use atomos_hardware::judged::{held, judged};
    let needs = derived(&plane_machine(), &image());
    let had: Vec<&str> = needs
        .minimum
        .capabilities
        .iter()
        .map(|capability| capability.word())
        .collect();
    // As the hardware unit records it, read as the installer's reader
    // reads it: every capability and the flaws known.
    let machine = |memory: u64, disks: Vec<String>| {
        atomos_hardware::inventory::read(&format!(
            "memory {memory}\ncores 4\ncapabilities {}\ncapabilities-not-known none\n\
             secure-boot on\nflaws known\nmemory-encryption known none\n\
             kernel-sme known not-offered\n{}port enp1s0\n",
            had.join(","),
            disks.concat()
        ))
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
    };
    let nvme = |bytes: u64| {
        format!(
            "disk nvme0n1 {bytes} [nvme0n1] nvme 512/512 write-back not-reported:none \
             not-reported:none no-raid\n"
        )
    };
    let sata = |bytes: u64| {
        format!(
            "disk sda {bytes} [sda] hdd 512/512 write-back not-reported:none \
             not-reported:none no-raid\n"
        )
    };
    let acknowledged = super::acknowledged_findings(&plane_machine());
    let held =
        |inventory: &Inventory| held(&judged(&needs, TAKEN, inventory), inventory, &acknowledged);
    // The second disk of the boot set the standard has (Q-508).
    let second = || {
        "disk sdb 32000000000 [sdb] ssd 512/512 write-back not-reported:none \
         not-reported:none no-raid\n"
            .to_owned()
    };
    assert_eq!(
        held(&machine(16 * GIB, vec![nvme(256_000_000_000), second()])),
        Ok(atomos_hardware::judged::Held::default())
    );
    let short = held(&machine(
        16 * GIB - MIB,
        vec![nvme(256_000_000_000), second()],
    ))
    .expect_err("a mebibyte short");
    let short = atomos_error::said(&short);
    assert!(
        short.contains("memory: 16\u{a0}GiB at the minimum, and the machine has 15.9\u{a0}GiB"),
        "{short}"
    );
    let small =
        held(&machine(16 * GIB, vec![nvme(255_000_000_000), second()])).expect_err("255 GB");
    let small = atomos_error::said(&small);
    assert!(small.contains("an NVMe disk of"), "{small}");
    let beside = held(&machine(
        16 * GIB,
        vec![sata(1_000_000_000_000), nvme(128_000_000_000)],
    ))
    .expect_err("the large disk is not on NVMe");
    let beside = atomos_error::said(&beside);
    assert!(beside.contains("NVMe"), "{beside}");
}

/// Whether `row` is open in the roadmap: a row of its milestone's page
/// `page` not done -- its part built, as the ledger of the shares done
/// `ledger` says -- not marked dropped, superseded or replaced in its
/// text, of a milestone not dropped as a whole, and not named gone in the
/// table of what was dropped or changed `table` -- or why not.
fn live(page: &str, table: &str, ledger: &str, row: &str) -> Result<(), String> {
    for line in table.lines() {
        let cells: Vec<&str> = line.split('|').map(str::trim).collect();
        let named = cells.get(1).is_some_and(|what| {
            what.split(|c: char| !(c.is_ascii_alphanumeric() || c == '.'))
                .any(|word| word == row)
        });
        let status = cells.get(2).copied().unwrap_or_default();
        if named
            && [
                "dropped",
                "never",
                "not taken",
                "not built",
                "withdrawn",
                "superseded",
                "replaced",
                "merged into",
            ]
            .iter()
            .any(|word| status.starts_with(word))
        {
            return Err(format!(
                "{row} is {status}, in the table of what was dropped"
            ));
        }
    }
    let milestone = page
        .lines()
        .find_map(|line| line.strip_prefix("# "))
        .unwrap_or_default();
    let line = page
        .lines()
        .find(|line| line.split('|').map(str::trim).nth(1) == Some(row))
        .ok_or_else(|| format!("{row} is no row of the roadmap"))?;
    if milestone.contains("(dropped") {
        return Err(format!(
            "{row} is of a milestone dropped as a whole: {milestone}"
        ));
    }
    if let Some(marked) = ["**Dropped", "**Superseded", "**Replaced"]
        .iter()
        .find(|marked| line.contains(*marked))
    {
        return Err(format!(
            "{row} is {} in its own text",
            marked.trim_start_matches('*').to_lowercase()
        ));
    }
    // The ledger's share of the row, a line `<row>\t<share>`; none where
    // it has no line for it.
    let done: u32 = ledger
        .lines()
        .filter_map(|line| line.split_once('\t'))
        .find(|(id, _)| *id == row)
        .and_then(|(_, share)| share.trim().parse().ok())
        .unwrap_or(0);
    if done >= 100 {
        return Err(format!("{row} is done: its part is built"));
    }
    Ok(())
}

#[test]
fn a_row_is_open_only_where_the_roadmap_keeps_it() {
    // The breakers of the test above: each way a roadmap drops a row.
    let services = "# M5 -- Services\n\n| ID | Item | Days | Source |\n\
                    | --- | --- | --- | --- |\n| M5.1 | k3s, `a \\| b` | 4 | 0047 |\n\
                    | M5.10 | Rook/Ceph **Dropped 2026-12-20** (owner) | 3 | x |\n\
                    | M5.11 | NFS **Superseded 2026-12-20** (M5.12) | 1 | x |\n\
                    | M5.12 | NFS **Replaced 2026-12-21** (M5.13) | 1 | x |\n\
                    | M5.13 | NFS | 1 | x |\n\
                    | M5.40 | rbd-mirror | 2 | x |\n| M5.41 | etcd | 2 | x |\n\
                    | M5.42 | etcd | 2 | x |\n";
    let modules = "# M13 -- Modules as WebAssembly components (dropped 2026-12-23)\n\
                   | M13.1 | A host | 1 | x |\n";
    let table = "# Dropped or changed\n\n| What | Status | Why |\n| --- | --- | --- |\n\
                 | rbd-mirror (M5.40, M10.20) | dropped | gone |\n\
                 | an etcd (M5.41) | superseded (M5.42) | one |\n\
                 | k3s's datastore (M5.1) | changed (M5.2) | etcd |\n";
    let ledger = "# The shares done.\nM5.1\t40\nM5.13\t100\n";
    assert_eq!(live(services, table, ledger, "M5.1"), Ok(()));
    assert_eq!(live(services, table, ledger, "M5.42"), Ok(()));
    for (row, said) in [
        ("M5.10", "M5.10 is dropped in its own text"),
        ("M5.11", "M5.11 is superseded in its own text"),
        ("M5.12", "M5.12 is replaced in its own text"),
        ("M5.13", "M5.13 is done: its part is built"),
        (
            "M5.41",
            "M5.41 is superseded (M5.42), in the table of what was dropped",
        ),
    ] {
        assert_eq!(live(services, table, ledger, row), Err(said.to_owned()));
    }
    assert_eq!(
        live(services, table, ledger, "M5.40"),
        Err("M5.40 is dropped, in the table of what was dropped".to_owned())
    );
    assert_eq!(
        live(modules, table, ledger, "M13.1"),
        Err(
            "M13.1 is of a milestone dropped as a whole: M13 -- Modules as WebAssembly \
             components (dropped 2026-12-23)"
                .to_owned()
        )
    );
    assert_eq!(
        live("# M7 -- Observability\n", table, ledger, "M7.6"),
        Err("M7.6 is no row of the roadmap".to_owned())
    );
}

/// A page with its mark is written again from it on, what is before it
/// kept; a page without one is none (partition), and every
/// contributor's basis is in what is written (STD-UNI-05: the page and
/// the code from one place).
#[test]
fn a_page_is_written_again_from_its_mark_and_says_every_contributor_s_basis() {
    let written =
        super::page(&format!("# Requirements\n\nprose\n\n{GENERATED}\n\nold\n")).expect("marked");
    assert_eq!(
        written,
        format!(
            "# Requirements\n\nprose\n\n{GENERATED}\n\n{}\n{}",
            documented(),
            super::judged_beyond()
        )
    );
    assert_eq!(super::page("# Requirements\n"), None);
    for contributor in CONTRIBUTORS {
        assert!(
            documented().contains(contributor.basis),
            "{}",
            contributor.name
        );
    }
}

#[test]
fn the_system_s_basis_names_the_baseline_s_level() {
    // The level the capability is written as is the one the reason
    // gives: the basis says the baseline everything atomos compiles
    // assumes.
    let system = CONTRIBUTORS
        .iter()
        .find(|contributor| contributor.name == "the system")
        .expect("the system contributes");
    assert!(
        system.basis.contains(&format!(
            "{}, which everything atomos compiles assumes",
            BASELINE.word()
        )),
        "{}",
        system.basis
    );
    assert!(
        system.basis.contains(&format!(
            "every {} processor known has both",
            BASELINE.word()
        )),
        "{}",
        system.basis
    );
}

#[test]
fn the_rest_of_a_machine_grows_with_its_memory_as_the_kernel_keeps_it() {
    // Requirement: measurement 0240, amended 2026-12-25 -- the rest of
    // a machine is counted by its memory. Technique: boundary values at
    // 2 GiB, the most a machine has all below 4 GiB, and a byte above;
    // oracle: the rest the vaulted machine held on 2, 4 and 16 GiB, the
    // most of three runs each, within what is counted for it.
    assert_eq!(
        super::the_rest(2 * GIB),
        super::THE_REST.share(1) + (2 * GIB).div_ceil(39)
    );
    assert_eq!(
        super::the_rest(2 * GIB + 1) - super::the_rest(2 * GIB),
        super::ABOVE_FOUR_GIB
    );
    assert_eq!(super::the_rest(0), super::THE_REST.share(1));
    for (given, held) in [
        (2 * GIB, 606_798_272),
        (4 * GIB, 813_170_120),
        (16 * GIB, 1_138_967_080),
    ] {
        assert!(held <= super::the_rest(given), "{held} of {given}");
    }
    // Its fixed part is the gateway's rest on 2 GiB, less what grows
    // with those 2 GiB.
    assert_eq!(
        super::THE_REST.held + super::THE_REST_GROWS.of(2 * GIB),
        650_407_576
    );
}

proptest::proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]

    #[test]
    fn the_memory_required_holds_its_own_rest(
        rest in 0..=64 * GIB,
        pooled in proptest::bool::ANY,
    ) {
        // Requirement: what the rest holds of the memory grows with the
        // memory required; the whole counted holds it, at every size to
        // 64 GiB, four times the most a floor states. Technique:
        // property; oracle: the definitions of the shares, summed.
        let kept: &[super::Kept] = if pooled {
            &[super::THE_REST_GROWS, super::ARC_FLOOR]
        } else {
            &[super::THE_REST_GROWS]
        };
        let whole = super::held_whole(kept, rest);
        let above = if whole > super::BELOW_FOUR_GIB {
            super::ABOVE_FOUR_GIB
        } else {
            0
        };
        let needed = kept
            .iter()
            .map(|share| share.of(whole))
            .fold(rest + above, |sum, share| sum + share);
        proptest::prop_assert!(needed <= whole, "{needed} > {whole}");
        // Below 4 GiB it is the least such whole.
        if whole <= super::BELOW_FOUR_GIB && whole > rest {
            let less = kept
                .iter()
                .map(|share| share.of(whole - 1))
                .fold(rest, |sum, share| sum + share);
            proptest::prop_assert!(less > whole - 1);
        }
    }
}

#[test]
fn the_system_s_basis_says_the_rule_its_memory_is_derived_by() {
    // Requirement: Q-289 -- the requirements page, which each
    // contributor's basis is written into, says how the system's memory
    // is derived, and `atomos test --memory` boots in that memory: the
    // basis says the constants `memory` computes with. Technique:
    // example-based, one assertion per constant. Oracle: the constants,
    // said in the basis's words.
    let basis = CONTRIBUTORS
        .iter()
        .find(|contributor| contributor.name == "the system")
        .expect("the system's row")
        .basis;
    let copies = match BOOT_COPIES {
        1 => "once",
        2 => "twice",
        3 => "three times",
        other => panic!("{other} copies: say them in the basis's words"),
    };
    for (said, holds) in [
        (format!("the boot image {copies} at the boot's peak"), true),
        (
            "in quarters of a gibibyte".to_owned(),
            MEMORY_STEP == GIB / 4,
        ),
    ] {
        assert!(holds, "the constant behind {said:?} changed");
        assert!(basis.contains(&said), "{said:?} in: {basis}");
    }
    assert_eq!(memory(0) % MEMORY_STEP, 0, "a whole number of steps");
    assert!(
        memory(0) >= super::THE_REST.share(1),
        "the rest of the machine within it"
    );
}

/// The machine `text` describes as a member of a site's cluster, told of
/// it as the project assembles it.
fn member_of_a_cluster(text: &str) -> Config {
    let mut member = config(text);
    member.cluster = Some(crate::project::Cluster {
        name: "berlin".to_owned(),
        network: "lan".to_owned(),
        network_at: None,
        members: Vec::new(),
        founded: false,
        founded_at: None,
        address: String::new(),
        entered: crate::error::Location { line: 1, column: 1 },
        members_at: None,
        objects: String::new(),
        secrets: Vec::new(),
        generations: crate::workload::projection::Generations::new(),
    });
    member
}

/// What the kubelet gives the pods of `member` on a machine of `installed`
/// bytes, as `atomos-node` lays it: their memory, and one pod's bound.
fn pods_given(member: &Config, installed: u64) -> (u64, u64) {
    use crate::project::{K3S_PARTS, POD_PARTS};
    let kept = crate::memory::Shares::of(member).kept();
    let total = super::mem_total(installed);
    let within = super::own(member).within(total);
    let laid = atomos_layer_memory::of(total, kept, within);
    let pods = atomos_layer_memory::pods(total, kept, within, K3S.share(1));
    let tasks = laid
        .tasks
        .saturating_sub((laid.tasks / K3S_PARTS).max(1))
        .min(pods.tasks);
    (pods.memory, (tasks / POD_PARTS).max(1))
}

/// Technique: boundary. Oracle: the kubelet's rule as `atomos-node` lays
/// it.
#[test]
fn a_member_holds_what_stands_on_it_from_the_least_size_sold_that_gives_its_pods_it() {
    let member = member_of_a_cluster("");
    // A database cluster at its recommended memory, its pod at its
    // estimated tasks: the smallest member holds neither.
    let database = Standing {
        memory: 1 << 30,
        tasks: DATABASE_POD_TASKS,
    };
    let from = member_holding(&member, database, 1).expect("a size");
    let comfortable = member_holding(&member, database, 2).expect("a size");
    assert!(from >= 4 << 30, "{from}");
    assert!(comfortable > from, "{comfortable}");
    for (holding, times) in [(from, 1), (comfortable, 2)] {
        assert!(SIZES.iter().any(|gibibytes| gibibytes << 30 == holding));
        let (memory, pod) = pods_given(&member, holding);
        assert!(memory >= database.memory * times && pod >= database.tasks * times);
        // The size sold below it does not.
        let below = SIZES
            .iter()
            .map(|gibibytes| gibibytes << 30)
            .take_while(|size| *size < holding)
            .last()
            .expect("a size below");
        let (memory, pod) = pods_given(&member, below);
        assert!(memory < database.memory * times || pod < database.tasks * times);
    }
    // Nothing standing is held by the least size; what no size holds is
    // said as none.
    assert_eq!(
        member_holding(&member, Standing::default(), 1),
        Some(1 << 30)
    );
    let everything = Standing {
        memory: 2 << 40,
        tasks: 0,
    };
    assert_eq!(member_holding(&member, everything, 1), None);
}

proptest::proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]
    /// Technique: property. Oracle: invariant -- more standing, or the
    /// same twice, is never held by a smaller member.
    #[test]
    fn more_standing_on_a_member_never_asks_a_smaller_one(
        memory in 0_u64..(64 << 30),
        more in 0_u64..(8 << 30),
        tasks in 0_u64..2_000,
    ) {
        let member = member_of_a_cluster("");
        let standing = Standing { memory, tasks };
        let larger = Standing { memory: memory + more, tasks };
        let at = |standing, times| member_holding(&member, standing, times).unwrap_or(u64::MAX);
        proptest::prop_assert!(at(standing, 1) <= at(larger, 1));
        proptest::prop_assert!(at(standing, 1) <= at(standing, 2));
    }
}
