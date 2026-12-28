// SPDX-License-Identifier: Apache-2.0

//! Expectations derived from `domain` and `networks`.
//!
//! The role is the interesting part. A provider claims it serves the network;
//! a consumer claims it does **not** — and that negative is the one worth
//! having, because a DHCP server answering on somebody else's uplink is a
//! fault that affects their network and is invisible from ours.
//!
//! The WLAN passphrase gets a negative of its own: that the plaintext is
//! nowhere in the image. The configuration cannot hold a secret, and this is
//! the check that the vault reference stayed a reference all the way through.
//!
//! And a client of a network this machine hands addresses out on is never
//! given a name nobody may take (decision 0076): one never given, a project
//! machine's but by its card, or one another lease holds.

use atomos_hardware_address::HardwareAddress;
use atomos_journal::message::keyring::{dial_let_line, network_secret_given_line};
use atomos_network_plan::{pppoe_port, pppoe_vlan};

use super::{
    Argv, Breaker, Check, Expectation, Level, Origin, Outcome, Scripted, Why, answers,
    as_nmcli_prints, quoted, taking_the_voter, unreachable,
};
use crate::machine::{NETWORK_MANAGER_UNIT, Subsystem};
use crate::schema::Config;
use crate::schema::networks::{Addressing, BACKEND_UNIT, Fixed, Network, Role, Served};
use crate::schema::secret_floor::SecretField;
use crate::schema::vault::KEYRING_UNIT;

/// Everything the network block claims: of what NetworkManager holds, or,
/// on an image the atomos Network Manager owns -- the test world's preview
/// (decision 0338) --, of what the kernel holds.
pub(super) fn derive(config: &Config) -> Vec<Expectation> {
    match Subsystem::of(config) {
        Subsystem::NetworkManager => held_by_networkmanager(config),
        Subsystem::AtomosNetworkManager => held_by_the_kernel(config),
    }
}

/// What a machine whose links the atomos Network Manager owns claims
/// (decision 0338): the service ready, the kernel holding the network plan
/// as it says, its model's socket its group's, NetworkManager no unit of
/// the machine's; each network's link up with its address, what the
/// machine serves on it, and its way out -- each read from the kernel over
/// netlink by `ip`, never of a profile.
fn held_by_the_kernel(config: &Config) -> Vec<Expectation> {
    let mut out = Vec::new();
    if let Some(first) = config.networks.first() {
        let origin = Origin::placed("networks.name", &first.name);
        let stopped = Breaker::Commands {
            breaks: format!("systemctl stop {NETWORK_MANAGER_UNIT}"),
            mends: format!("systemctl start {NETWORK_MANAGER_UNIT}"),
            outcome: Outcome::Otherwise,
        };
        let shown = |property: &str| {
            Argv::new(vec![
                "systemctl".to_owned(),
                "show".to_owned(),
                format!("--property={property}"),
                NETWORK_MANAGER_UNIT.to_owned(),
            ])
        };
        out.extend([
            // Active only once it said `READY=1` (`Type=notify`): every link
            // whose hardware is present made as the plan says (O2).
            Expectation {
                breaker: stopped.clone(),
                id: "networks:backend".to_owned(),
                level: Level::Three,
                origin: origin.clone(),
                check: Check::CommandOutputContains {
                    argv: shown("ActiveState"),
                    needle: "ActiveState=active".to_owned(),
                },
            },
            // And holding the plan whole: its status, as it tells systemd,
            // to the end of the line -- not "but for 1 things not there",
            // which a card let go of has it say. (A unit stopped keeps the
            // status it last told: no breaker of this claim.)
            Expectation {
                breaker: config
                    .networks
                    .iter()
                    .find(|network| on_a_card(config, network))
                    .map_or(
                        Breaker::Unbreakable(
                            Why::Elsewhere,
                            "a machine with no network on a card of its own has no card to let \
                             go of: the status for a card not there is the service's own tests'",
                        ),
                        |network| let_go(&network.name.value),
                    ),
                id: "networks:plan_held".to_owned(),
                level: Level::Three,
                origin: origin.clone(),
                check: Check::CommandOutputContains {
                    argv: shown("StatusText"),
                    needle: "StatusText=the kernel holds the network plan\n".to_owned(),
                },
            },
            model_socket(origin.clone()),
            // Never two subsystems in one image (decision 0338, M21.27).
            Expectation {
                breaker: Breaker::Unbreakable(
                    Why::TurnedRound,
                    "NetworkManager is no program of the image: breaking it would take its \
                     package installed, which only a build does",
                ),
                id: "networks:one_subsystem".to_owned(),
                level: Level::Three,
                origin,
                check: Check::CommandOutputContains {
                    argv: Argv::new(vec![
                        "systemctl".to_owned(),
                        "show".to_owned(),
                        "--property=LoadState".to_owned(),
                        BACKEND_UNIT.to_owned(),
                    ]),
                    needle: "LoadState=not-found".to_owned(),
                },
            },
        ]);
    }
    for network in &config.networks {
        let first = out.len();
        out.extend(up(config, network, Subsystem::AtomosNetworkManager));
        out.extend(role_claims(config, network));
        out.extend(way_out(config, network, Subsystem::AtomosNetworkManager));
        if speaks_the_cluster(config, network) {
            for claim in &mut out[first..] {
                claim.breaker = taking_the_voter(claim.breaker.clone());
            }
        }
    }
    out.extend(lease_names(config));
    out.extend(paired(config));
    out.extend(pods_explained(config));
    out
}

/// A packet a pod sends from an address outside the member's own pods' --
/// a documentation address, no pod's (RFC 5737) -- on a pod's interface,
/// as `ExplainPacket` takes it: UDP, so that no test of TCP's flags splits
/// it.
const FROM_NO_POD: &str = "{\"packet\": {\"input\": \"veth0\", \"protocol\": 17, \"source\": \
                           \"192.0.2.1\", \"destination\": \"9.9.9.9\", \"sourcePort\": \
                           40000, \"destinationPort\": 53}}";

/// On a member of a site's cluster, the atomos Network Manager explaining
/// a pod's packet by the member's own pods' addresses (roadmap M21.23):
/// the set k3s's unit fills through the file the ruleset includes, read
/// as it stands, so that a packet from no pod of the member's has one fate
/// -- dropped where a pod is held to its own -- and it assumes nothing of
/// the set: the answer `varlinkctl` says begins with a fate that assumes
/// nothing and a rule that decides it, the keys in their order as the
/// service writes them, sorted. Without the file read, the set is run
/// time's and every fate assumes the packet's source in it or not. Broken by the file's directory closed to the service, which
/// then says it cannot read it; mended by opening it again. None for
/// another machine.
fn pods_explained(config: &Config) -> Option<Expectation> {
    let cluster = config.cluster.as_ref()?;
    let (directory, _) = crate::project::PODS_FILE.rsplit_once('/')?;
    let directory = quoted(directory);
    Some(Expectation {
        breaker: Breaker::Commands {
            breaks: format!("chmod 0700 {directory}"),
            mends: format!("chmod 0755 {directory}"),
            outcome: Outcome::Otherwise,
        },
        id: "networks:pods_explained".to_owned(),
        level: Level::Three,
        origin: Origin::in_the_project("cluster", Some(cluster.entered)),
        check: Check::CommandOutputContains {
            argv: Argv::new(vec![
                "varlinkctl".to_owned(),
                "--json=short".to_owned(),
                "call".to_owned(),
                MODEL_SOCKET.to_owned(),
                "de.ts13.atomos.NetworkManager.ExplainPacket".to_owned(),
                FROM_NO_POD.to_owned(),
            ]),
            needle: "{\"fates\":[{\"acceptedBy\":[],\"assuming\":[],\"decidedBy\":{\"chain\":"
                .to_owned(),
        },
    })
}

/// Where a breaker keeps the card whose driver it let go of, and the driver.
const LET_GO: &str = "/run/atomos-broken-card";

/// Its model's socket its account's group's alone, which a client is
/// given (decision 0136).
fn model_socket(origin: Origin) -> Expectation {
    Expectation {
        breaker: Breaker::Commands {
            breaks: format!("chmod 0666 {MODEL_SOCKET}"),
            mends: format!("chmod 0660 {MODEL_SOCKET}"),
            outcome: Outcome::Otherwise,
        },
        id: "networks:model_socket".to_owned(),
        level: Level::Three,
        origin,
        check: Check::CommandOutputContains {
            argv: Argv::new(vec![
                "stat".to_owned(),
                "--format=%a %G".to_owned(),
                MODEL_SOCKET.to_owned(),
            ]),
            needle: "660 atomos-network\n".to_owned(),
        },
    }
}

/// The card of the network `name` let go of by its driver while the atomos
/// Network Manager is stopped, and the service started without it -- the
/// card judged by the hardware's enumeration, coming, since its bus still
/// has it (decision 0338) --; given back, the kernel makes its link under
/// the kernel's own name, udev names it as the plan does, and the service
/// makes it on the kernel's announcement: a card whose driver comes late,
/// renamed. The
/// mend gives the card back only once the service's journal of this boot
/// says it was judged coming since the break, at `notice` -- `the card
/// <name> is not there yet` --, so that a card judged absent, which it says
/// at `crit` in other words, fails the breaking (netcardevents' decision 1,
/// the coordinator 2026-12-24).
fn let_go(name: &str) -> Breaker {
    Breaker::Commands {
        breaks: format!(
            "systemctl stop {NETWORK_MANAGER_UNIT} && device=$(readlink -f \
             /sys/class/net/{}/device) && driver=$(readlink -f \"$device/driver\") && echo \
             \"$device $driver $(date +%s)\" > {LET_GO} && basename \"$device\" > \
             \"$driver/unbind\" && systemctl start {NETWORK_MANAGER_UNIT}",
            quoted(name)
        ),
        mends: format!(
            "read -r device driver since < {LET_GO} && journalctl --sync && journalctl -b -q -o \
             cat -p notice -u {NETWORK_MANAGER_UNIT} --since @\"$since\" | grep -qF {} && rm \
             {LET_GO} && basename \"$device\" > \"$driver/bind\"",
            quoted(&format!("the card {name} is not there yet: "))
        ),
        outcome: Outcome::Otherwise,
    }
}

/// Whether `network` is on a card of its own on the machine its
/// configuration is bound to: no tunnel, untagged, and not on a bond.
fn on_a_card(config: &Config, network: &Network) -> bool {
    let name = &network.name.value;
    !config.is_tunnel(network)
        && config.machine.as_ref().is_some_and(|machine| {
            !machine.tagged.iter().any(|tagged| tagged == name)
                && !machine.bonds.iter().any(|bond| bond.network == *name)
        })
}

/// The atomos Network Manager's model's socket
/// (`atomos_network_manager::program::SOCKET`), in its runtime directory.
const MODEL_SOCKET: &str =
    atomos_namespace::varlink_socket!("atomos-network-manager", "NetworkManager");

/// What a machine whose links NetworkManager owns claims: of its profiles,
/// and of the kernel.
fn held_by_networkmanager(config: &Config) -> Vec<Expectation> {
    let mut out = Vec::new();

    // One claim for the machine: the thing that owns the interfaces is
    // running. Without it every claim below is about a profile nobody read.
    if let Some(first) = config.networks.first() {
        out.push(Expectation {
            breaker: super::stopped(BACKEND_UNIT, Outcome::Otherwise),
            id: "networks:backend".to_owned(),
            level: Level::Three,
            origin: Origin::placed("networks.name", &first.name),
            check: Check::unit_active(BACKEND_UNIT),
        });
        // And only root drives it (the networkmanager module's page): asked
        // as `nobody`, it grants nothing -- every permission a plain `no`,
        // not the `auth` a polkit rule could turn into a yes.
        let (id, argv) = Scripted::NetworksRootOnly.claim(
            "",
            vec![
                "sh".to_owned(),
                "-c".to_owned(),
                "said=$(setpriv --reuid=65534 --regid=65534 --clear-groups \
                 nmcli -t general permissions) && test -n \"$said\" && \
                 ! printf '%s\\n' \"$said\" | grep -qv ':no$'"
                    .to_owned(),
            ],
        );
        out.push(Expectation {
            // Everyone let in: polkit not asked, read after what atomos wrote.
            breaker: Breaker::Commands {
                breaks: format!(
                    "printf '[main]\\nauth-polkit=false\\n' > \
                     /etc/NetworkManager/conf.d/zz-atomos-broken.conf && systemctl restart \
                     {BACKEND_UNIT}"
                ),
                mends: format!(
                    "rm /etc/NetworkManager/conf.d/zz-atomos-broken.conf && systemctl restart \
                     {BACKEND_UNIT}"
                ),
                outcome: Outcome::Otherwise,
            },
            id,
            level: Level::Three,
            origin: Origin::placed("networks.name", &first.name),
            check: Check::CommandSucceeds { argv },
        });
        // NetworkManager's script runner is not in the image (the owner,
        // 2026-12-26 17:07): systemd knows no unit of it, and the bus
        // answers NetworkManager's call at once.
        let origin = Origin::placed("networks.name", &first.name);
        out.push(super::not_shipped(
            "networks",
            origin.clone(),
            DISPATCHER,
            super::Section::Service,
            "ExecStart=/usr/bin/true",
        ));
        out.push(dispatcher_unknown(origin));
    }

    for network in &config.networks {
        let first = out.len();
        out.extend(connection(network));
        out.extend(up(config, network, Subsystem::NetworkManager));
        out.extend(on_its_port(config, network));
        out.extend(role_claims(config, network));
        out.extend(vlan(config, network));
        out.extend(bonded(config, network));
        out.extend(way_out(config, network, Subsystem::NetworkManager));
        out.extend(no_way_out(config, network));
        out.extend(wifi(network));
        out.extend(pppoe(config, network));
        out.extend(secret_from_vault(config, network));
        out.extend(dials_with_its_password(config, network));
        // A claim about the network a member's cluster speaks on: what a
        // module's commands break there -- the link taken down, its profile
        // taken away or changed, its address or its way out -- can cut this
        // server's voter off from the others as surely as k3s stopped. The
        // daemon's own breakers change a file and keep the link.
        if speaks_the_cluster(config, network) {
            for claim in &mut out[first..] {
                claim.breaker = taking_the_voter(claim.breaker.clone());
            }
        }
    }
    out.extend(lease_names(config));
    out.extend(paired(config));
    out.extend(observed(config));
    out
}

/// Whether `network` is the one this machine's cluster speaks on: its members'
/// etcd voters reach each other over it (decision 0148).
fn speaks_the_cluster(config: &Config, network: &Network) -> bool {
    config
        .cluster
        .as_ref()
        .is_some_and(|cluster| cluster.network == network.name.value)
}

/// What a client of a network its provider keeps apart claims of it
/// (research network-isolation §6.5, roadmap M5.74): a device that reaches
/// this machine directly there is said as an isolation leak, the journal
/// catalogue's `isolation-leak`, by the observer's present run. Broken by
/// the observer stopped and held stopped, which then says nothing: its
/// claim meets a stopped unit.
fn observed(config: &Config) -> Vec<Expectation> {
    use crate::schema::networks::OBSERVER_UNIT;
    config
        .observed_apart()
        .into_iter()
        .map(|(network, provider)| Expectation {
            breaker: Breaker::Commands {
                breaks: format!(
                    "systemctl stop {OBSERVER_UNIT} && systemctl mask --runtime {OBSERVER_UNIT}"
                ),
                mends: format!(
                    "systemctl unmask --runtime {OBSERVER_UNIT} && systemctl start {OBSERVER_UNIT}"
                ),
                outcome: Outcome::Stopped,
            },
            id: format!("isolation:leak/{}", network.name.value),
            level: Level::Three,
            origin: Origin::placed("networks.network", &network.name),
            check: Check::IsolationLeakSaid {
                network: network.name.value.clone(),
                provider: provider.to_owned(),
            },
        })
        .collect()
}

/// What a member of a router pair claims of the pair (decision 0128): that
/// each network's DHCP server is in hot standby with its partner's now,
/// over TLS with the pair's certificates, and refused no handshake on the
/// failover's port this boot. Which member holds the pair's virtual
/// addresses is the VRRP engine's to claim (roadmap M21.11).
fn paired(config: &Config) -> Vec<Expectation> {
    let Some(pair) = &config.pair else {
        return Vec::new();
    };
    let origin = Origin::in_the_project("machines.instances", Some(pair.entered));
    let breaker = Breaker::Unbreakable(
        Why::Said,
        "Kea says each state of its failover, and each handshake it refused, in this boot's \
         journal as it reaches it; the oracles of two Kea servers in namespaces break the \
         channel, the partner and the certificate",
    );
    let journal = |unit: String, grep: &str| {
        vec![
            "journalctl".to_owned(),
            "--boot".to_owned(),
            "--output=cat".to_owned(),
            format!("--unit={unit}"),
            format!("--grep={grep}"),
        ]
    };
    config
        .failovers()
        .map(|shared| &shared.network)
        .flat_map(|network| {
            let mut last = journal(kea_unit(network), "HA_STATE_TRANSITION");
            last.push("--lines=1".to_owned());
            [
                // In hot standby now -- the last state Kea reached, not the
                // first: both have each other's lease database, the partner
                // answers and takes this member's certificate. Any other is
                // the pair's alarm (the coordinator's Q2, 2026-12-20): a
                // partner down, a channel lost, a member serving alone.
                Expectation {
                    breaker: breaker.clone(),
                    id: format!("dhcp:failover/{network}"),
                    level: Level::Three,
                    origin: origin.clone(),
                    check: Check::CommandOutputContains {
                        argv: Argv::new(last),
                        needle: "to HOT-STANDBY state".to_owned(),
                    },
                },
                // And no handshake refused on the failover's port this boot:
                // a certificate not of the pair's authority, or none, from
                // an address the firewall let through -- the partner's.
                Expectation {
                    breaker: breaker.clone(),
                    id: format!("dhcp:failover/{network}/handshakes"),
                    level: Level::Three,
                    origin: origin.clone(),
                    check: Check::CommandOutputExcludes {
                        argv: Argv::new(journal(kea_unit(network), REFUSED_HANDSHAKE)),
                        needle: REFUSED_HANDSHAKE.to_owned(),
                    },
                },
            ]
        })
        .collect()
}

/// What Kea says of a TLS handshake it refused on its failover's listener.
const REFUSED_HANDSHAKE: &str = "HTTP_CONNECTION_HANDSHAKE_FAILED";

/// That NetworkManager was given the network's secret by the keyring
/// (decision 0032), as the keyring says each time it gives one -- by network
/// and setting, never with the secret. Only where the vault opens at boot.
fn secret_from_vault(config: &Config, network: &Network) -> Option<Expectation> {
    config.vault_opened_at_boot()?;
    let (field, reference, setting) = match (&network.pppoe, &network.wifi) {
        (Some(pppoe), _) => (
            SecretField::PppoePassword,
            &pppoe.password,
            "pppoe.password",
        ),
        (_, Some(wifi)) => (
            SecretField::WifiPassphrase,
            &wifi.passphrase,
            "802-11-wireless-security.psk",
        ),
        _ => return None,
    };
    let name = &network.name.value;
    Some(Expectation {
        breaker: Breaker::Unbreakable(
            Why::Said,
            "what the keyring said in this boot's journal when it handed the secret over, which \
             the journal keeps until the machine starts again",
        ),
        id: format!("networks:secret_from_vault/{name}"),
        level: Level::Three,
        origin: Origin::placed(field.path(), reference),
        check: Check::CommandOutputContains {
            argv: Argv::new([
                "journalctl",
                &format!("--unit={KEYRING_UNIT}"),
                "--output=cat",
                "--no-pager",
            ]),
            // The keyring's stream names the message, then the network and
            // the setting (decision 0256): `external` is not `external2`,
            // which the comma after the name says, and the colon after the
            // setting ends it.
            needle: network_secret_given_line(name, setting),
        },
    })
}

/// How the claim that a `PPPoE` session dials with its password begins
/// (`networks::dials_with_its_password`), the network's name after it: what a test
/// image reads to hold its keyring back, so that the vault opens late.
pub const DIALS_WITH_ITS_PASSWORD: &str = "networks:pppoe_dials_with_its_password/";

/// How the keyring's entry that it let a `PPPoE` session dial, its password
/// there, begins: the message's name and the network's, as `atomos-keyring`'s
/// `networkmanager` module says it on its stream (decision 0256).
fn let_dial(name: &str) -> String {
    dial_let_line(name)
}

/// NetworkManager's own record of the keyring letting the session `name`
/// dial: its audit of the profile's update that turned
/// `connection.autoconnect` on, which it writes when it took the update and
/// before it answers it. The parts its line holds, the name quoted as
/// NetworkManager quotes it, so that `external` is not `external2`.
fn let_dial_by_networkmanager(name: &str) -> [String; 4] {
    [
        "audit: op=\"connection-update\"".to_owned(),
        format!("name=\"{name}\""),
        "args=\"connection.autoconnect\"".to_owned(),
        "result=\"success\"".to_owned(),
    ]
}

/// That a `PPPoE` session is not dialled before its password is there, and
/// comes up once it is: in this boot no session was refused its
/// authentication and NetworkManager asked no agent in vain -- what a
/// provider that locks an account after refusals would have locked it
/// for -- the keyring said it let the session dial, and NetworkManager's
/// own record says, in the order it wrote it, that it began no activation
/// of the session before it took the keyring's update, then auto-activated
/// the session, and then brought it up. A test image opens its vault late
/// for it ([`DIALS_WITH_ITS_PASSWORD`]): a session dialled at boot, before
/// the vault, is refused then.
///
/// The order is one writer's, never two clocks compared: the keyring says
/// its line once NetworkManager answered its update, which NetworkManager
/// may answer after the session is already up, and the journal's times of
/// two programs' lines are the times each line reached journald, or was
/// sent, on the wall clock, which the time service may step between them
/// (the QEMU run of the vault's passphrase test of 2026-12-25 on
/// a60c5cd08c: NetworkManager audited the update at 1798221642.4505, its
/// own clock, and had the session up at .6875, while the keyring's line
/// came later). NetworkManager writes all three lines of the session from
/// one process to one socket, which journald keeps in the order sent. No
/// time is bound: a QEMU machine judges order and liveness, never speed
/// (CONTRIBUTING's QEMU rule), and the auto-activation NetworkManager
/// records after the update is the cause the session came up by, which a
/// time bound only stood for.
///
/// Read from the machine's journal: pppd says each refusal of its
/// provider's (`CHAP authentication failed`, or PAP's), NetworkManager's
/// PPP manager a question no agent was there to answer -- a WLAN's is
/// NetworkManager's to wait out, and not counted. Only where there is a
/// vault, which a session's password always is.
fn dials_with_its_password(config: &Config, network: &Network) -> Option<Expectation> {
    config.vault.as_ref()?;
    let pppoe = network.pppoe.as_ref()?;
    let name = &network.name.value;
    let read = super::reading::read("--boot --output=cat --unit=NetworkManager.service");
    let keyring_said = super::reading::says(
        "--boot --output=cat --unit=atomos-keyring.service",
        &[&super::quoted(&let_dial(name))],
        super::reading::LATE,
    );
    let [update, named, autoconnect, succeeded] =
        let_dial_by_networkmanager(name).map(|part| super::quoted(&part));
    let (id, argv) = Scripted::NetworksPppoeDialsWithItsPassword.claim(
        name,
        vec![
            "sh".to_owned(),
            "-c".to_owned(),
            format!(
                "{keyring_said} && said=$({read}) && printf '%s\\n' \"$said\" | awk \
                 -v update={update} -v named={named} -v autoconnect={autoconnect} \
                 -v succeeded={succeeded} -v starting={starting} -v auto={auto} -v up={up} '\
                 index($0, \"CHAP authentication failed\") || \
                 index($0, \"PAP authentication failed\") || \
                 index($0, \"ppp-manager: No agents were available\") \
                 {{ if (!refused++) first = $0 }} \
                 !let && index($0, starting) {{ if (!early) early = $0 }} \
                 !let && index($0, update) && index($0, named) && index($0, autoconnect) && \
                 index($0, succeeded) {{ let = 1; next }} \
                 let && !activated && index($0, auto) {{ activated = 1; next }} \
                 activated && !came && index($0, up) {{ came = 1 }} \
                 END {{ \
                 if (refused) {{ print refused \" refusals in this boot, the first: \" first; \
                 exit 1 }} \
                 if (early) {{ print \"{name} was dialled before NetworkManager was let \
                 dial it: \" early; exit 1 }} \
                 if (!let) {{ print \"NetworkManager never took the keyring'\\''s update \
                 that lets {name} dial\"; exit 1 }} \
                 if (!activated) {{ print \"NetworkManager did not dial {name} once it was \
                 let\"; exit 1 }} \
                 if (!came) {{ print \"{name} never came up once it was dialled\"; \
                 exit 1 }} }}'",
                starting = super::quoted(&format!("device ({name}): Activation: starting")),
                auto = super::quoted(&format!("policy: auto-activating connection '{name}'")),
                up = super::quoted(&format!("device ({name}): Activation: successful")),
            ),
        ],
    );
    Some(Expectation {
        breaker: Breaker::Unbreakable(
            Why::Elsewhere,
            "what this boot dialled before its session first came up, which only another boot \
             changes: a profile that dials by itself, before the vault is open -- as it was \
             written before 2026-12-25 -- is refused by the provider and turns it red, as the \
             QEMU run of the pairwise variant v5 showed",
        ),
        id,
        level: Level::Three,
        origin: Origin::placed("networks.pppoe.password", &pppoe.password),
        check: Check::CommandSucceeds { argv },
    })
}

fn connection(network: &Network) -> Vec<Expectation> {
    let name = &network.name.value;
    let origin = Origin::placed("networks.name", &network.name);

    let mut claims = vec![
        Expectation {
            breaker: taken_away(name, network.dials()),
            id: format!("networks:configured/{name}"),
            level: Level::Two,
            origin,
            // Asked for by name, so that the answer is that name alone and
            // `private` cannot pass on a profile called `private2`.
            check: Check::CommandOutputContains {
                argv: nmcli(&["-g", "connection.id", "connection", "show", name]),
                needle: format!("{name}\n"),
            },
        },
        Expectation {
            // Another address, or none asked for; a session's type, which
            // nothing changes, by the profile gone.
            breaker: match network.address.value {
                Addressing::Pppoe => taken_away(name, true),
                Addressing::Dhcp => modified(name, "ipv4.method disabled"),
                Addressing::Fixed(address) => modified(
                    name,
                    &format!("ipv4.addresses {}", another_address(address)),
                ),
            },
            id: format!("networks:address/{name}"),
            // What NetworkManager holds for the profile: adopted, and not yet
            // the address the interface answers on.
            level: Level::Two,
            origin: Origin::placed("networks.address", &network.address),
            // A PPPoE profile is a connection of its own type, whose address
            // method is `auto` like a DHCP one's: what tells it apart is the
            // type, so that is what is asked.
            check: match network.address.value {
                Addressing::Pppoe => Check::CommandOutputContains {
                    argv: nmcli(&["-g", "connection.type", "connection", "show", name]),
                    needle: "pppoe".to_owned(),
                },
                address @ (Addressing::Dhcp | Addressing::Fixed(_)) => {
                    Check::CommandOutputContains {
                        argv: nmcli(&[
                            "-g",
                            "ipv4.method,ipv4.addresses",
                            "connection",
                            "show",
                            name,
                        ]),
                        // Each value on a line of its own, the method first:
                        // the whole of both, so that 10.0.0.1/2 cannot pass
                        // on 10.0.0.1/24.
                        needle: match address.fixed() {
                            None => "auto\n".to_owned(),
                            Some(fixed) => format!("manual\n{fixed}\n"),
                        },
                    }
                }
            },
        },
    ];
    // A wired network's address asked for again however long its server is
    // gone, as the profile writer writes it: given up after four tries
    // otherwise, and five minutes of nothing (measurement 0059). That the
    // machine then takes one again is the disturbed world's to show.
    if network.address.value == Addressing::Dhcp && network.wifi.is_none() {
        let (id, check) = answers(
            Scripted::NetworksAsksAgain,
            name,
            &format!(
                "nmcli -g connection.autoconnect-retries connection show {}",
                quoted(name)
            ),
            "0",
        );
        claims.push(Expectation {
            breaker: modified(name, "connection.autoconnect-retries 4"),
            id,
            level: Level::Two,
            origin: Origin::placed("networks.address", &network.address),
            check,
        });
    }
    claims
}

/// The network is up on the running machine: the device of its name has a
/// carrier and carries its address -- the declared one, or for DHCP one of
/// global scope, which only a server's answer gives it: link-local addresses
/// are no lease, and the kernel's `dynamic` flag is missing from an infinite
/// one. What the profile says is the claim above; this is whether anything
/// came of it.
fn up(config: &Config, network: &Network, subsystem: Subsystem) -> Vec<Expectation> {
    let name = &network.name.value;
    let address = match network.address.value {
        // The session's device and its address are the PPPoE claims'.
        Addressing::Pppoe => return Vec::new(),
        Addressing::Dhcp => {
            format!("ip -4 -o address show dev '{name}' scope global | grep -q ' inet '")
        }
        // As the kernel writes it, which is the one way the schema takes it,
        // with the space after it, so that 10.0.0.1/2 cannot pass on
        // 10.0.0.1/24.
        Addressing::Fixed(address) => {
            format!("ip -4 -o address show dev '{name}' | grep -qF ' inet {address} '")
        }
    };
    let breaker = match subsystem {
        Subsystem::NetworkManager => Breaker::Commands {
            breaks: format!("nmcli device disconnect {}", quoted(name)),
            mends: format!("nmcli connection up {}", quoted(name)),
            outcome: Outcome::Otherwise,
        },
        // A card: let go of and given back ([`let_go`]).
        Subsystem::AtomosNetworkManager if on_a_card(config, network) => let_go(name),
        // A link of the plan's own making: taken down while the service is
        // stopped, as one taken down by hand stays so only while nothing
        // makes the plan again; started, it makes it whole.
        Subsystem::AtomosNetworkManager => Breaker::Commands {
            breaks: format!(
                "systemctl stop {NETWORK_MANAGER_UNIT} && ip link set dev {} down",
                quoted(name)
            ),
            mends: format!("systemctl start {NETWORK_MANAGER_UNIT}"),
            outcome: Outcome::Otherwise,
        },
    };
    let (id, argv) = Scripted::NetworksUp.claim(
        name,
        vec![
            "sh".to_owned(),
            "-c".to_owned(),
            format!("ip -o link show dev '{name}' | grep -q LOWER_UP && {address}"),
        ],
    );
    vec![Expectation {
        breaker,
        id,
        level: Level::Three,
        origin: Origin::placed("networks.address", &network.address),
        check: Check::CommandSucceeds { argv },
    }]
}

/// A network the configuration names the socket of (Q-119) is on that
/// socket: untagged, the device of its name is the socket -- the one with that
/// hardware address, or in that PCI slot -- and tagged, it is a VLAN device of
/// the kernel's with the network's id. A bond's claims are the bond's.
///
/// A PPPoE session's claims are about what it runs over, which is the socket
/// or the VLAN device: the device of its name is the session's (Q-112). So
/// are the claims of a network untagged on a socket that carries a tagged
/// one as well: the device of its name is a link of its own above the
/// socket, which is named as its port ([`above_its_port`]).
fn on_its_port(config: &Config, network: &Network) -> Vec<Expectation> {
    let Some(port) = &network.socket else {
        return Vec::new();
    };
    // Untagged unless it says so: a WLAN's radio carries its one network and
    // says nothing of tags, which every other port says.
    let tagged = network.tagged.as_ref().filter(|tagged| tagged.value);
    let own = &network.name.value;
    let name = &match (network.dials(), tagged.is_some()) {
        (false, false) if above_its_port(config, network, &port.value) => pppoe_port(own),
        (false, _) => own.clone(),
        (true, false) => pppoe_port(own),
        (true, true) => pppoe_vlan(own),
    };
    if let Some(tagged) = tagged {
        // With its id, which the schema requires of a tagged network.
        return network
            .vlan
            .iter()
            .map(|vlan| Expectation {
                // Its profile down, which takes the VLAN device of the
                // kernel's away.
                breaker: Breaker::Commands {
                    breaks: format!("nmcli connection down {}", quoted(name)),
                    mends: format!("nmcli connection up {}", quoted(name)),
                    outcome: Outcome::Otherwise,
                },
                id: format!("networks:tagged/{own}"),
                level: Level::Three,
                origin: Origin::placed("networks.tagged", tagged),
                // The kernel's own table of VLAN devices, a line each: the
                // name padded to fifteen, then the id -- so that 2 cannot pass
                // on 20.
                check: Check::FileContains {
                    path: "/proc/net/vlan/config".to_owned(),
                    needle: format!("{name:<15}| {}  | ", vlan.value),
                },
            })
            .collect();
    }
    let origin = Origin::placed("networks.socket", port);
    // The settings hold a card's address in the lower case sysfs writes it.
    let card = HardwareAddress::read_lower_case(&port.value).ok();
    let check = if let Some(card) = card {
        Check::FileContains {
            path: format!("/sys/class/net/{name}/address"),
            needle: format!("{card}\n"),
        }
    } else if port.value.starts_with("pci-") {
        // The slot as udev names it, which is how the configuration names it
        // (Q-119). Not sysfs's link to the device: a virtio card's device is
        // the virtio bus under the slot, and udev walks up to the slot.
        Check::CommandOutputContains {
            argv: Argv::new(vec![
                "udevadm".to_owned(),
                "info".to_owned(),
                "--query=property".to_owned(),
                "--property=ID_PATH".to_owned(),
                format!("/sys/class/net/{name}"),
            ]),
            needle: format!("ID_PATH={}\n", port.value),
        }
    } else {
        return Vec::new();
    };
    vec![Expectation {
        // A card answers to another address for a moment; the slot it sits
        // in is the machine's, and nothing that runs moves it.
        breaker: if network.wifi.is_some() {
            // A radio takes another address only while it is down, and
            // joins its network again once it is up.
            Breaker::Commands {
                breaks: format!(
                    "ip link set dev {name} down && ip link set dev {name} address {ANOTHER_CARD}",
                    name = quoted(name)
                ),
                mends: format!(
                    "ip link set dev {name} address {} && ip link set dev {name} up && nmcli \
                     connection up {name}",
                    port.value,
                    name = quoted(name)
                ),
                outcome: Outcome::Otherwise,
            }
        } else if let Some(card) = card {
            Breaker::Commands {
                breaks: format!("ip link set dev {} address {ANOTHER_CARD}", quoted(name)),
                mends: format!("ip link set dev {} address {card}", quoted(name)),
                outcome: Outcome::Otherwise,
            }
        } else {
            Breaker::Unbreakable(
                Why::Hardware,
                "the slot the card sits in, which nothing on a running machine moves",
            )
        },
        id: format!("networks:on_port/{own}"),
        level: Level::Three,
        origin,
        check,
    }]
}

/// Whether `network`, untagged on `socket`, the one the configuration
/// names, is on a link of its own above it: a `passthru` macvlan link of its
/// name, the socket named as its port, since another network arrives tagged
/// on the same socket. On the socket itself every packet tap -- a DHCP server's
/// among them -- sees each VLAN's frames as untagged ones before the VLAN's
/// device does (measurement 0487). A session runs over the socket itself.
pub(crate) fn above_its_port(config: &Config, network: &Network, socket: &str) -> bool {
    let tagged = |network: &Network| network.tagged.as_ref().is_some_and(|tagged| tagged.value);
    !tagged(network)
        && !network.dials()
        && config.networks.iter().any(|other| {
            tagged(other) && other.socket.as_ref().is_some_and(|on| on.value == socket)
        })
}

/// What the role promises, from the side it promises it.
fn role_claims(config: &Config, network: &Network) -> Vec<Expectation> {
    let name = &network.name.value;
    let origin = Origin::placed("networks.role", &network.role);
    // The files the resolver and the DHCP server read for this network.
    // Reading them back is level one; whether anything answers there is the
    // services: claims' to ask.
    let served = format!("/etc/unbound/atomos.d/10-{name}.conf");
    let pooled = format!("/etc/kea/subnets/{name}.json");
    let own = network.own_address().unwrap_or_default();

    // The first network this machine hands addresses out on, whose Kea the
    // breaker of a joined network's claim makes serve that one too.
    let first_served = config
        .networks
        .iter()
        .find(|network| network.serves(Served::Dhcp))
        .map(|network| network.name.value.as_str());

    let mut out = match (network.role.value, first_served) {
        // Served: names, the clock, and addresses where there is a pool --
        // the resolver's file binds it where atomos serves its DNS (roadmap
        // M3.172).
        (Role::Provider, _) if network.serves(Served::Dns) => vec![Expectation {
            breaker: Breaker::OfItsKind,
            id: format!("networks:served/{name}"),
            level: Level::One,
            origin,
            check: Check::FileContains {
                path: served.clone(),
                needle: format!("interface: {own}\n"),
            },
        }],
        // Serving DHCP on a network we only joined breaks somebody else's
        // network, and nothing on ours would notice. Asked of the server
        // itself, where this machine runs one: no packet socket of Kea's on
        // the network's interface -- whatever its configuration says, and
        // however it says it. Only where the interface is there and Kea
        // serves on some other: with neither, no socket of Kea's is no
        // evidence, and the breaker could not make one (stage 3 at
        // 0ee0371e, where it held while broken on a machine booted with no
        // network device, Kea skipped by its conditions). Not on a network
        // joined over PPPoE, and nothing need claim it there: its link is a
        // point-to-point one, its far end the provider's, where no DHCP is
        // served or asked for -- Kea finds no address of its own to serve
        // from there, so no server can, and the breaker could not make it,
        // and the claim held while broken (the flagship's effect run of
        // 2026-12-25).
        (Role::Consumer, Some(served)) if network.pppoe.is_none() => {
            // A yes or no, which a pipeline that ends in a failing grep
            // cannot give as an output: awk's exit says whether Kea serves
            // at all, and on the network's interface not.
            let (id, argv) = Scripted::NetworksServesNothing.claim(
                name,
                vec![
                    "sh".to_owned(),
                    "-c".to_owned(),
                    format!(
                        "ip -o link show dev '{name}' > /dev/null && ss -H -0 -p | awk \
                         '/\"kea-dhcp4\"/ {{ serving = 1; for (i = 1; i <= NF; i++) if ($i == \
                         \"*:{name}\") found = 1 }} END {{ if (!serving) print \"Kea serves on \
                         no interface\"; exit !serving || found }}'"
                    ),
                ],
            );
            vec![Expectation {
                // The network among the interfaces the first served network's
                // Kea serves after all -- the edit held to the line it makes
                // -- and that Kea started again on it; its configuration
                // kept, and put back.
                breaker: serving_also(served, name),
                id,
                level: Level::Three,
                origin,
                check: Check::CommandSucceeds { argv },
            }]
        }
        (Role::Provider | Role::Consumer, _) => Vec::new(),
    };

    if let Some((dhcp, (first, last))) = network.dhcp.as_ref().and_then(|dhcp| {
        let (first, last) = dhcp.range.value.split_once('-')?;
        Some((dhcp, (first, last)))
    }) {
        out.push(Expectation {
            breaker: Breaker::OfItsKind,
            id: format!("networks:dhcp_range/{name}"),
            level: Level::One,
            origin: Origin::placed("networks.dhcp.range", &dhcp.range),
            check: Check::FileContains {
                path: pooled,
                needle: format!("\"pool\": \"{first} - {last}\""),
            },
        });
    }

    // A subdomain without a domain to sit under is rejected by the coherence
    // check, so pairing them here rather than inventing a fallback keeps the
    // claim honest: there is no name to claim without both halves. A network
    // that hands addresses out has one whether it declares it or not: its
    // name (decision 0076).
    if let (Some(subdomain), Some(domain)) = (network.own_subdomain(), &config.domain) {
        let fqdn = format!("{}.{}", subdomain.value, domain.value);
        out.push(Expectation {
            breaker: Breaker::OfItsKind,
            id: format!("networks:subdomain/{name}"),
            level: Level::One,
            origin: Origin::placed(
                if network.subdomain.is_some() {
                    "networks.subdomain"
                } else {
                    "networks.name"
                },
                subdomain,
            ),
            check: Check::FileContains {
                path: served,
                // A zone of its own, answered here and never asked of the
                // internet.
                needle: format!("local-zone: \"{fqdn}.\" static\n"),
            },
        });
    }

    out
}

/// What a `PPPoE` session logs in with, and what the machine must not be
/// holding while it does.
fn pppoe(config: &Config, network: &Network) -> Vec<Expectation> {
    let Some(pppoe) = &network.pppoe else {
        return Vec::new();
    };
    let name = &network.name.value;
    let mut out = session(config, network);
    // Whole, and as `nmcli -g` prints it: `user:1@isp` passes on itself, and
    // `ISP-user` not on `ISP-user-12345`.
    let (user, user_named) = answers(
        Scripted::NetworksPppoeUser,
        name,
        &format!("nmcli -g pppoe.username connection show {}", quoted(name)),
        &as_nmcli_prints(&pppoe.username.value),
    );
    let (keepalive, kept_alive) = answers(
        Scripted::NetworksPppoeKeepalive,
        name,
        &format!(
            "nmcli -g ppp.lcp-echo-interval,ppp.lcp-echo-failure,connection.\
             autoconnect-retries connection show {}",
            quoted(name)
        ),
        "10\n3\n0",
    );
    let pap_refused = if pppoe.methods().admits_pap() {
        "no"
    } else {
        "yes"
    };
    let (authentication, authenticated) = answers(
        Scripted::NetworksPppoeAuthentication,
        name,
        &format!(
            "nmcli -g connection.id,ppp.refuse-pap,ppp.refuse-chap connection show {}",
            quoted(name)
        ),
        &format!("{}\n{pap_refused}\nno", as_nmcli_prints(name)),
    );
    let (weak, weak_refused) = answers(
        Scripted::NetworksPppoeWeakMethodsRefused,
        name,
        &format!(
            "nmcli -g connection.id,ppp.refuse-eap,ppp.refuse-mschap,ppp.refuse-mschapv2 \
             connection show {}",
            quoted(name)
        ),
        &format!("{}\nyes\nyes\nyes", as_nmcli_prints(name)),
    );

    out.extend([
        Expectation {
            breaker: modified_session(name, "pppoe.username atomos-broken"),
            id: user,
            level: Level::Two,
            origin: Origin::placed("networks.pppoe.username", &pppoe.username),
            check: user_named,
        },
        // The negative that matters, and the one the vault exists for: the
        // password is asked for when it is needed rather than kept in the
        // profile. `1` is NetworkManager's flag for a secret an agent owns --
        // anything else means the image is carrying it.
        Expectation {
            // The secret the profile's own to keep.
            breaker: modified_session(name, "pppoe.password-flags 0"),
            id: format!("networks:pppoe_secret_not_in_image/{name}"),
            level: Level::Two,
            origin: Origin::placed("networks.pppoe.password", &pppoe.password),
            check: Check::CommandOutputContains {
                argv: nmcli(&["-g", "pppoe.password-flags", "connection", "show", name]),
                needle: "1".to_owned(),
            },
        },
        // A line that answers nothing is a line gone, and dialled again
        // however long it is gone: asked every ten seconds, given up after
        // three unanswered, retried for ever -- as the profile writer writes
        // it. That the machine then does is the provider's ugly cases'.
        Expectation {
            breaker: modified_session(name, "ppp.lcp-echo-failure 0"),
            id: keepalive,
            level: Level::Two,
            origin: Origin::placed("networks.address", &network.address),
            check: kept_alive,
        },
        // The methods the session admits (A-7, Q-547's answer): CHAP
        // always, and PAP beside it only where `pap` is written -- which
        // `validate` holds until the project acknowledges
        // `pppoe-password-in-the-clear` for the network. The profile's name
        // comes first, so that a profile that is not there does not pass
        // for one that refuses nothing.
        Expectation {
            // PAP let in where it was refused, and refused where it was let
            // in.
            breaker: modified_session(
                name,
                if pppoe.methods().admits_pap() {
                    "ppp.refuse-pap yes"
                } else {
                    "ppp.refuse-pap no"
                },
            ),
            id: authentication,
            level: Level::Two,
            origin: match &pppoe.authentication {
                Some(method) => Origin::placed("networks.pppoe.authentication", method),
                None => Origin::defaulted("networks.pppoe.authentication"),
            },
            check: authenticated,
        },
        // The methods no session admits, refused whatever is written: EAP,
        // whose method a provider asks for is EAP-MD5, and MS-CHAPv1 (the
        // cryptography standard of 2026-12-13, M4.29), and MS-CHAPv2 (Q-547's
        // answer). That the running pppd declines them is the acceptance
        // test's, whose provider asks for each first.
        Expectation {
            // EAP let in again.
            breaker: modified_session(name, "ppp.refuse-eap no"),
            id: weak,
            level: Level::Two,
            origin: Origin::placed("networks.address", &network.address),
            check: weak_refused,
        },
    ]);
    out
}

/// The device the `PPPoE` session of `network` runs over: its VLAN where it
/// is tagged, else its port -- tagged or not as the binding says, in the
/// configuration or in the settings it was built with. None while it is
/// unbound, when nothing runs the session yet.
fn runs_over(config: &Config, network: &Network) -> Option<String> {
    let name = &network.name.value;
    let tagged = network
        .tagged
        .as_ref()
        .map(|tagged| tagged.value)
        .or_else(|| {
            let machine = config.machine.as_ref()?;
            machine
                .bound
                .contains(name)
                .then(|| machine.tagged.contains(name))
        })?;
    Some(if tagged {
        pppoe_vlan(name)
    } else {
        pppoe_port(name)
    })
}

/// The link a datagram is sent by, by force, to ask what the firewall lets
/// leave by the machine's first way out (`wireguard:sealed`,
/// `links:sealed`, `k3s:sealed`): the way out itself, or, for one that dials (`PPPoE`),
/// the device the dial runs over ([`runs_over`]) -- there whether the dial
/// is up or not, and held down while the vault that keeps its password is
/// shut --, which the firewall's one rule for every way out but the
/// tunnel, `oifname != <tunnel>`, answers as it answers the dial; the
/// dial's own name while what it runs over is unbound. None for a machine
/// with no way out.
pub(super) fn sent_by(config: &Config) -> Option<String> {
    let way_out = *config.ways_out().first()?;
    let name = way_out.name.value.clone();
    if way_out.dials() {
        return Some(runs_over(config, way_out).unwrap_or(name));
    }
    Some(name)
}

/// The session up, with the public address on the device of the network's
/// name -- and, where it is known what the session runs over, that device up
/// with no address of either family: the provider's line carries the session
/// and nothing anybody could speak to (Q-112, Q-121).
fn session(config: &Config, network: &Network) -> Vec<Expectation> {
    let name = &network.name.value;
    let origin = Origin::placed("networks.address", &network.address);
    let (id, argv) = Scripted::NetworksPppoeSession.claim(
        name,
        vec![
            "sh".to_owned(),
            "-c".to_owned(),
            format!(
                "ip -o link show dev '{name}' | grep -q 'link/ppp' && \
                 ip -4 -o address show dev '{name}' scope global | grep -q ' inet '"
            ),
        ],
    );
    let mut out = vec![Expectation {
        breaker: Breaker::Commands {
            breaks: format!("nmcli connection down {}", quoted(name)),
            mends: format!("nmcli connection up {}", quoted(name)),
            outcome: Outcome::Otherwise,
        },
        id,
        level: Level::Three,
        origin: origin.clone(),
        check: Check::CommandSucceeds { argv },
    }];
    if let Some(over) = runs_over(config, network) {
        let (id, argv) = Scripted::NetworksPppoeRunsOver.claim(
            name,
            vec![
                "sh".to_owned(),
                "-c".to_owned(),
                format!(
                    "ip -o link show dev '{over}' | grep -q LOWER_UP && \
                     ! ip -o address show dev '{over}' | grep -q inet"
                ),
            ],
        );
        out.push(Expectation {
            // An address on the line, which is nobody's to have.
            breaker: Breaker::Commands {
                breaks: format!("ip address add {ANOTHER}/32 dev {}", quoted(&over)),
                mends: format!("ip address del {ANOTHER}/32 dev {}", quoted(&over)),
                outcome: Outcome::Otherwise,
            },
            id,
            level: Level::Three,
            origin,
            check: Check::CommandSucceeds { argv },
        });
    }
    out
}

fn vlan(config: &Config, network: &Network) -> Vec<Expectation> {
    // A network that arrives untagged carries no tag here
    // ([`Config::tagged_vlan`]).
    let (Some(vlan), Some(_)) = (&network.vlan, config.tagged_vlan(network)) else {
        return Vec::new();
    };
    // A PPPoE session's VLAN is its VLAN device's, a profile of its own
    // (Q-121).
    let profile = if network.dials() {
        pppoe_vlan(&network.name.value)
    } else {
        network.name.value.clone()
    };
    vec![Expectation {
        breaker: modified(
            &profile,
            &format!("vlan.id {}", if vlan.value == 4094 { 4093 } else { 4094 }),
        ),
        id: format!("networks:vlan/{}", network.name.value),
        level: Level::Two,
        origin: Origin::placed("networks.vlan", vlan),
        // With the field's name in front, so that 10 cannot pass on 110.
        check: Check::CommandOutputContains {
            argv: nmcli(&["-t", "-f", "vlan.id", "connection", "show", &profile]),
            needle: format!("vlan.id:{}\n", vlan.value),
        },
    }]
}

/// A network whose socket is a bond (Q-116): the bond's device, of the
/// network's name or its port's, is in its mode with every socket's link up -- and in LACP,
/// a claim about the other side as well: every socket is in the one aggregator
/// the switch agreed to, which a bond whose partner never answered does not
/// have, each socket then being an aggregator of its own.
fn bonded(config: &Config, network: &Network) -> Vec<Expectation> {
    let name = &network.name.value;
    let Some(bond) = config
        .machine
        .as_ref()
        .and_then(|machine| machine.bonds.iter().find(|bond| &bond.network == name))
    else {
        return Vec::new();
    };
    // The bond's device: the network's own name, or its port's where the
    // network is a link above the bond (measurement 0487) or a session
    // dialled over it ([`Config::socket_device`]).
    let device = config.socket_device(name);
    // What the bonding driver says of each mode in /proc/net/bonding.
    let says = match bond.mode.as_str() {
        "802.3ad" => "IEEE 802.3ad Dynamic link aggregation",
        "active-backup" => "fault-tolerance (active-backup)",
        "balance-rr" => "load balancing (round-robin)",
        "balance-xor" => "load balancing (xor)",
        "balance-tlb" => "transmit load balancing",
        _ => "adaptive load balancing",
    };
    let sockets = bond.sockets.len();
    // A bond the configuration declares is where its claims point: its mode
    // for what the driver says, its sockets for what the switch agreed to.
    let declared = network.socket.as_ref().and_then(|port| {
        config
            .bonds
            .iter()
            .find(|declared| declared.name.value == port.value)
    });
    let named = Origin::placed("networks.name", &network.name);
    let origin = declared.map_or_else(
        || named.clone(),
        |declared| Origin::placed("bonds.mode", &declared.mode),
    );
    let aggregated = declared
        .and_then(|declared| declared.sockets.first())
        .map_or(named, |port| Origin::placed("bonds.sockets", port));
    // The claim of `family` on the network, its id and its check: `body`
    // run with the bond's file in `f`.
    let script = |family: Scripted, body: String| {
        let (id, argv) = family.claim(
            name,
            vec![
                "sh".to_owned(),
                "-c".to_owned(),
                format!("f=/proc/net/bonding/{device}; {body}"),
            ],
        );
        (id, Check::CommandSucceeds { argv })
    };
    let (id, check) = script(
        Scripted::NetworksBonded,
        format!(
            "grep -qx 'Bonding Mode: {says}' \"$f\" && \
             [ \"$(grep -c '^Slave Interface:' \"$f\")\" -eq {sockets} ] && \
             [ \"$(grep -A1 '^Slave Interface:' \"$f\" | grep -c '^MII Status: up$')\" -eq {sockets} ]"
        ),
    );
    let mut claims = vec![Expectation {
        breaker: Breaker::OfItsKind,
        id,
        level: Level::Three,
        origin,
        check,
    }];
    if bond.mode == "802.3ad" {
        let (id, check) = script(
            Scripted::NetworksAggregated,
            format!(
                "a=$(sed -n '/^Active Aggregator Info:/,/^$/p' \"$f\") && \
                 printf '%s\\n' \"$a\" | grep -qx \"$(printf '\\t')Number of ports: {sockets}\" && \
                 ! printf '%s\\n' \"$a\" | grep -q 'Partner Mac Address: 00:00:00:00:00:00'"
            ),
        );
        claims.push(Expectation {
            breaker: Breaker::OfItsKind,
            id,
            // The switch's answer as much as this machine's.
            level: Level::Four,
            origin: aggregated,
            check,
        });
    }
    claims
}

/// A network the internet is behind, reaching in or not, is the machine's
/// way out (Q-330), and the claim is that the default route leaves through
/// it.
fn way_out(config: &Config, network: &Network, subsystem: Subsystem) -> Vec<Expectation> {
    let Some(internet) = network.reaches_internet() else {
        return Vec::new();
    };
    // Several ways out in their order are NetworkManager's to claim until
    // the atomos Network Manager's ways out are (roadmap M21.10); its
    // default routes' congestion control is the atomos Network Manager's
    // alone, as NetworkManager's profiles name none.
    let mut out = match subsystem {
        Subsystem::NetworkManager => ordered(config, network),
        Subsystem::AtomosNetworkManager => congestion(network).into_iter().collect(),
    };
    // Of several, the route the kernel takes is the first's (Q-272): each
    // other is there, at its metric, to take over.
    let first = config
        .ways_out()
        .first()
        .is_some_and(|first| first.name.value == network.name.value);
    if !first {
        return out;
    }
    let away = nobodys(config);
    out.push(Expectation {
        // The one address asked about sent nowhere.
        breaker: unreachable(&away.to_string()),
        id: format!("networks:way_out/{}", network.name.value),
        level: Level::Three,
        // Of the router's line, where a static address names it (Q-275); of
        // the machine's `way_out`, where a machine of a project says which of
        // its networks it is (Q-272).
        // Of its `priority`, where it is the first of several (Q-272).
        origin: match (&network.gateway, &network.priority, network.way_out) {
            (Some(gateway), ..) => Origin::placed("networks.gateway", gateway),
            (None, Some(priority), _) => Origin::placed("networks.priority", priority),
            (None, None, Some(said)) => Origin::at("networks.way_out", said),
            (None, None, None) => Origin::placed("networks.internet", internet),
        },
        // The route the kernel takes, not the routes it has: a second default
        // of a worse metric is not the way out. To an address that is nobody's,
        // so that asking sends nothing -- and the device whole, so that `wan`
        // cannot pass on `wan_lte`.
        // Through the provider's router, where a static address names it
        // (Q-275).
        // Asked of the kernel's rules and tables, as a packet would be.
        check: Check::Routed {
            asked: vec![super::RouteAsked {
                destination: away,
                arriving: None,
                mark: None,
                leaves: network.name.value.clone(),
                via: network
                    .gateway
                    .as_ref()
                    .and_then(|gateway| gateway.value.parse().ok()),
                found: None,
            }],
        },
    });
    out
}

/// A way out's default route, as the kernel holds it, naming the TCP
/// congestion control the network plan names for it
/// ([`atomos_network_plan::WAY_OUT_CONGESTION`], REQ-NET-811): read back by
/// `ip` over netlink in whichever table holds it, the kernel having loaded
/// the control's module as the atomos Network Manager wrote the route. None
/// for a way out the machine dials, whose default route its session makes
/// (roadmap M21.9). Broken by the route changed by hand to name none, which
/// the service says and never writes back once it held the route; mended by
/// naming it again.
fn congestion(network: &Network) -> Option<Expectation> {
    let origin = match (&network.gateway, network.address.value) {
        (Some(gateway), Addressing::Fixed(_)) => Origin::placed("networks.gateway", gateway),
        (_, Addressing::Dhcp) => Origin::placed("networks.address", &network.address),
        _ => return None,
    };
    let name = quoted(&network.name.value);
    let control = atomos_network_plan::WAY_OUT_CONGESTION.word();
    // IPv4's alone: `table all` asks every family, and a way out holds an
    // IPv6 default too where a router advertises one -- two routes, which
    // one `ip route change` cannot take.
    let shown = format!("ip -4 route show table all default dev {name}");
    Some(Expectation {
        breaker: Breaker::Commands {
            breaks: format!("ip route change $({shown} | sed 's/ congctl [^ ]*//')"),
            mends: format!("ip route change $({shown}) congctl {control}"),
            outcome: Outcome::Otherwise,
        },
        id: format!("networks:congestion/{}", network.name.value),
        level: Level::Three,
        origin,
        check: Check::CommandOutputContains {
            argv: Argv::new(vec![
                "ip".to_owned(),
                "-4".to_owned(),
                "route".to_owned(),
                "show".to_owned(),
                "table".to_owned(),
                "all".to_owned(),
                "default".to_owned(),
                "dev".to_owned(),
                network.name.value.clone(),
            ]),
            needle: format!(" congctl {control}"),
        },
    })
}

/// A network learnt by DHCP that is no way out (Q-330; finding acts-r5-1,
/// the study leasewayout): its lease answers for the private ranges and its
/// written range alone, by routes wholly inside one, after the machine's
/// own routes -- so that neither an address only a default route leads to
/// nor the way out's own router is answered by it, however wide or narrow
/// the routes its server sends -- and the address it gave the machine lies
/// where it may answer for it. Of every such network, the way out's own
/// network and router are asked through the first way out.
///
/// Broken by develop's form laid on the running machine, under a route a
/// hostile server of the network would send: the network's
/// profile, its routing table and rules kept in [`UNRULED`]'s file first,
/// changed in memory alone to have neither, and [`PLANTED`] beside, and
/// brought up again -- `nmcli`
/// returns once its lease is taken, so that the lease's routes stand in
/// `main` beside the way out's when the claim is asked (a live reapply of
/// the device moves them there only later: three runs, 2026-12-31); the
/// profile itself, never a copy, whose secrets an agent hands by its
/// identity (a copy of a WLAN's was refused its passphrase, 2026-12-31) --;
/// under a lease that routes `0.0.0.0/1` and a piece of the way out's
/// network, as the test world's server on such a network sends, the claim
/// fails, naming what answered instead: the lease's route, before the
/// planted one. Most servers send no route but a default, which
/// `never-default` keeps off whatever the table and rules, and there the
/// planted one answers: the table and rules taken away alone broke nothing
/// (five QEMU tests, 2027-01-01). Mended by the table and rules kept
/// set again and the planted route taken away, in memory, and the profile
/// brought up again.
/// Where the breaker of a network that is no way out keeps its profile's
/// routing table and rules while it is broken, the network's name after it.
const UNRULED: &str = "/run/atomos-unruled-";

/// The route the breaker of a network that is no way out adds to its
/// profile, as `nmcli` takes it: the half of all addresses that holds each
/// of RFC 5737's ([`nobodys`]), onto the network's own link, at a metric
/// after every lease's route of its length: one that long or longer answers
/// before it, and it answers before none but a default. The disturbance of
/// a lease's routes takes it away again (`unroute`), to ask what those alone
/// answer.
const PLANTED: &str = "128.0.0.0/1 65535";

fn no_way_out(config: &Config, network: &Network) -> Option<Expectation> {
    if network.is_way_out() || network.address.value != Addressing::Dhcp {
        return None;
    }
    let name = &network.name.value;
    let profile = quoted(name);
    let kept = quoted(&format!("{UNRULED}{name}"));
    Some(Expectation {
        breaker: Breaker::Commands {
            breaks: format!(
                "{{ nmcli -g ipv4.route-table connection show {profile} && nmcli -g \
                 ipv4.routing-rules connection show {profile}; }} > {kept} && nmcli connection \
                 modify --temporary {profile} ipv4.route-table 0 ipv4.routing-rules '' \
                 +ipv4.routes '{PLANTED}' && nmcli connection up {profile}"
            ),
            mends: format!(
                "{{ read -r table && read -r rules; }} < {kept} && nmcli connection modify \
                 --temporary {profile} ipv4.route-table \"$table\" ipv4.routing-rules \"$rules\" \
                 -ipv4.routes '{PLANTED}' && nmcli connection up {profile} && rm {kept}"
            ),
            // Develop's form laid and a route to answer by, the claim
            // answers otherwise: what answered in place of the way out, or
            // of the refusal where there is none, named.
            outcome: Outcome::Otherwise,
        },
        id: format!("networks:no_way_out/{name}"),
        level: Level::Three,
        // Of its range, where it says one; else of the line that has it
        // learn its address.
        origin: network.range.as_ref().map_or_else(
            || Origin::placed("networks.address", &network.address),
            |range| Origin::placed("networks.range", range),
        ),
        check: Check::LeaseAside(LeaseAside {
            network: name.clone(),
            way_out: config
                .ways_out()
                .first()
                .map(|way_out| way_out.name.value.clone()),
            away: nobodys(config),
            range: network
                .range
                .as_ref()
                .and_then(|range| range.value.parse::<atomos_ip_address::Prefix>().ok()),
            beside: config
                .networks
                .iter()
                .filter(|other| {
                    other.name.value != *name
                        && !other.is_way_out()
                        && other.address.value == Addressing::Dhcp
                })
                .map(|other| other.name.value.clone())
                .collect(),
            served: config
                .networks
                .iter()
                .filter(|served| served.role.value == Role::Provider)
                .map(|served| served.name.value.clone())
                .collect(),
        }),
    })
}

/// Each of several ways out in its place (Q-272): its default route in its
/// own table at the metric its `priority` derives, the table asked in the
/// order the priorities say, so that the kernel takes the first while it is
/// up and the next when it is not -- and a way out whose cable is out left
/// aside at once, though it keeps its address, which a fixed one does
/// (`ignore-carrier`).
fn ordered(config: &Config, network: &Network) -> Vec<Expectation> {
    let (Some(priority), Some(metric), Some(table)) = (
        &network.priority,
        network.route_metric(),
        network.route_table(),
    ) else {
        return Vec::new();
    };
    let name = &network.name.value;
    let origin = Origin::placed("networks.priority", priority);
    let away = nobodys(config);
    vec![
        Expectation {
            // Its default route taken away by NetworkManager itself, told
            // for the while that the way out leads nowhere by default: a
            // route deleted under it is put back at the next renewal of its
            // lease, a minute's on the prober's, and the claim would hold
            // while broken as often as the renewal came first. Mended by the
            // profile brought up again, which sets it as before.
            breaker: Breaker::Commands {
                breaks: format!("nmcli device modify {name} ipv4.never-default yes"),
                mends: format!("nmcli connection up {name}"),
                outcome: Outcome::Otherwise,
            },
            id: format!("networks:priority/{name}"),
            level: Level::Three,
            origin: origin.clone(),
            // The path and the route at once: what is marked for its table
            // -- the answers its address sends -- leaves by it, to an
            // address only a default route leads to, answered by the
            // default of its table at its metric, asked of the kernel's
            // rules and tables as the packet would be.
            check: Check::Routed {
                asked: vec![super::RouteAsked {
                    destination: away,
                    arriving: None,
                    mark: Some(table),
                    leaves: name.clone(),
                    via: None,
                    found: Some((table, Some(metric))),
                }],
            },
        },
        Expectation {
            breaker: Breaker::OfItsKind,
            id: format!("networks:linkdown_ignored/{name}"),
            level: Level::Two,
            origin,
            // By its path: a network's interface may hold a dot.
            check: super::kernel_setting(
                &format!("net/ipv4/conf/{name}/ignore_routes_with_linkdown"),
                "1",
            ),
        },
    ]
}

/// An address only the default route leads to: the first of the three the
/// documentation ranges keep for nobody (RFC 5737) that no declared network
/// holds -- by its static address or its written range -- as one that does
/// is answered on that network, or by the machine itself.
fn nobodys(config: &Config) -> std::net::IpAddr {
    const NOBODYS: [[u8; 4]; 3] = [[192, 0, 2, 1], [198, 51, 100, 1], [203, 0, 113, 1]];
    let held = |address: [u8; 4]| {
        config.networks.iter().any(|network| {
            network
                .address
                .value
                .fixed()
                .into_iter()
                .chain(
                    network
                        .range
                        .as_ref()
                        .and_then(|range| crate::schema::networks::parse_cidr(&range.value)),
                )
                .any(|fixed| fixed.holds(address.into()))
        })
    };
    NOBODYS
        .into_iter()
        .find(|address| !held(*address))
        .unwrap_or(NOBODYS[0])
        .into()
}

/// What `networks:wifi_sae_agreed/` runs, the interface its first argument:
/// `wpa_supplicant`'s object for it, by `GetInterface`, and that object's
/// `CurrentAuthMode` -- `SAE` or `FT-SAE` once associated, and `SAE-EXT-KEY`
/// or `FT-SAE-EXT-KEY` where both ends agreed SAE's group-dependent hash
/// (IEEE 802.11-2024, AKM suites 24 and 25: SAE still, and stronger);
/// `INACTIVE` before -- as `wpa_supplicant` names the key management it
/// agreed. Asked
/// over the bus because the supplicant's control socket answers a client in
/// the client's `/tmp`, which its unit's own does not share.
const SAE_AGREED: &str = "path=$(busctl call fi.w1.wpa_supplicant1 /fi/w1/wpa_supplicant1 \
     fi.w1.wpa_supplicant1 GetInterface s \"$1\" | cut -d'\"' -f2) && [ -n \"$path\" ] && \
     mode=$(busctl get-property fi.w1.wpa_supplicant1 \"$path\" \
     fi.w1.wpa_supplicant1.Interface CurrentAuthMode) && \
     case \"$mode\" in 's \"SAE\"'|'s \"FT-SAE\"'|'s \"SAE-EXT-KEY\"'|'s \"FT-SAE-EXT-KEY\"') ;; \
     *) echo \"$1 agreed $mode\"; exit 1 ;; esac";

fn wifi(network: &Network) -> Vec<Expectation> {
    let Some(wifi) = &network.wifi else {
        return Vec::new();
    };
    // Another name in the profile, for a moment: what is asked is the
    // profile's, whatever the radio is joined to.
    let another = if wifi.ssid.value == BROKEN_SSID {
        "atomos-broken-2"
    } else {
        BROKEN_SSID
    };
    let (agreed, agreed_argv) = Scripted::NetworksWifiSaeAgreed.claim(
        &network.name.value,
        vec![
            "sh".to_owned(),
            "-c".to_owned(),
            SAE_AGREED.to_owned(),
            "sh".to_owned(),
            network.name.value.clone(),
        ],
    );
    let (secret, secret_argv) = Scripted::NetworksWifiSecretNotInImage.claim(
        &network.name.value,
        vec![
            "sh".to_owned(),
            "-c".to_owned(),
            "! grep -rqs '^psk=' /etc/NetworkManager/system-connections".to_owned(),
        ],
    );
    // The whole answer, as `nmcli` prints a value: with `:` and `\` escaped
    // -- so that `home` cannot pass on `home-guest`, and `Cafe:Guest` passes
    // on itself.
    let (ssid, ssid_named) = answers(
        Scripted::NetworksWifi,
        &network.name.value,
        &format!(
            "nmcli -g 802-11-wireless.ssid connection show {}",
            quoted(&network.name.value)
        ),
        &as_nmcli_prints(&wifi.ssid.value),
    );
    let (sae, sae_alone) = answers(
        Scripted::NetworksWifiSae,
        &network.name.value,
        &format!(
            "nmcli -g connection.id,802-11-wireless-security.key-mgmt,\
             802-11-wireless-security.pmf connection show {}",
            quoted(&network.name.value)
        ),
        &format!("{}\nsae\n3", as_nmcli_prints(&network.name.value)),
    );
    vec![
        Expectation {
            breaker: modified(
                &network.name.value,
                &format!("802-11-wireless.ssid {}", quoted(another)),
            ),
            id: ssid,
            level: Level::Two,
            origin: Origin::placed("networks.wifi.ssid", &wifi.ssid),
            check: ssid_named,
        },
        // WPA3-Personal alone (the cryptography standard of 2026-12-13):
        // SAE and protected management frames, required -- as `nmcli -g`
        // prints the two, the name first so that a profile that is not there
        // does not pass. The keyfile's key management is the setting a
        // weakened profile changes.
        Expectation {
            // WPA2 written in its place.
            breaker: modified(
                &network.name.value,
                "802-11-wireless-security.key-mgmt wpa-psk",
            ),
            id: sae,
            level: Level::Two,
            origin: Origin::placed("networks.wifi.ssid", &wifi.ssid),
            check: sae_alone,
        },
        // And what the radio agreed: wpa_supplicant, asked over the bus for
        // the network's interface, authenticated by SAE (its fast
        // transition, FT-SAE, and either over the group-dependent hash,
        // SAE-EXT-KEY) -- never WPA2. Whether hash-to-element was used is
        // not something the supplicant says: the access point the test
        // stands for is configured for it alone, and stage 3 holds it to
        // that on a booted machine. Broken by the radio leaving the network,
        // which agrees nothing; joined again by the mend.
        Expectation {
            breaker: Breaker::Commands {
                breaks: format!("nmcli device disconnect {}", quoted(&network.name.value)),
                mends: format!("nmcli connection up {}", quoted(&network.name.value)),
                outcome: Outcome::Otherwise,
            },
            id: agreed,
            level: Level::Three,
            origin: Origin::placed("networks.wifi.ssid", &wifi.ssid),
            check: Check::CommandSucceeds { argv: agreed_argv },
        },
        // The negative that matters: the passphrase is a reference in the
        // configuration, and the plaintext must not have become a literal
        // anywhere on the way into the image.
        Expectation {
            // A file with a passphrase in it where the profiles are, which
            // NetworkManager does not read until it is told to, and gone
            // again.
            breaker: Breaker::Commands {
                breaks: format!("printf 'psk=broken\\n' > {LEAKED}"),
                mends: format!("rm {LEAKED}"),
                outcome: Outcome::Otherwise,
            },
            id: secret,
            level: Level::One,
            origin: Origin::placed("networks.wifi.passphrase", &wifi.passphrase),
            // The keyfiles themselves, which is where a secret would be written
            // down -- every one of them, not one by a name somebody may write
            // differently: `nmcli` never prints a secret without
            // `--show-secrets`, so asking it for the field could not have
            // failed, whatever the profile held.
            check: Check::CommandSucceeds { argv: secret_argv },
        },
    ]
}

/// Where NetworkManager keeps a profile: a keyfile of its name.
pub(super) fn keyfile(profile: &str) -> String {
    format!("/etc/NetworkManager/system-connections/{profile}.nmconnection")
}

/// A profile changed as `nmcli connection modify` takes `changes`, which
/// NetworkManager writes to its keyfile -- and mended byte for byte: the
/// keyfile as it was, read again. Its claim, asked of NetworkManager or the
/// kernel, meets another answer: what the change made.
fn modified(profile: &str, changes: &str) -> Breaker {
    let file = quoted(&keyfile(profile));
    Breaker::Commands {
        breaks: format!(
            "cp -p {file} {SAVED_PROFILE} && nmcli connection modify {} {changes}",
            quoted(profile)
        ),
        mends: format!(
            "cp -p {SAVED_PROFILE} {file} && rm {SAVED_PROFILE} && nmcli connection load {file}"
        ),
        outcome: Outcome::Otherwise,
    }
}

/// [`modified`], of a `PPPoE` session's profile: mended as the machine had
/// it -- its keyfile, which does not dial by itself, and the keyring's
/// letting it dial, in NetworkManager's memory (`--temporary`), as the
/// keyring does once the password is there. The keyfile read again alone
/// would leave a session that is not dialled again once its line is gone.
/// Its claim meets another answer, as [`modified`]'s does.
fn modified_session(profile: &str, changes: &str) -> Breaker {
    let file = quoted(&keyfile(profile));
    let profile = quoted(profile);
    Breaker::Commands {
        breaks: format!(
            "cp -p {file} {SAVED_PROFILE} && nmcli connection modify {profile} {changes}"
        ),
        mends: format!(
            "cp -p {SAVED_PROFILE} {file} && rm {SAVED_PROFILE} && nmcli connection load {file} && \
             nmcli connection modify --temporary {profile} connection.autoconnect yes"
        ),
        outcome: Outcome::Otherwise,
    }
}

/// A device off `network`, its lease given back -- which takes its name from
/// the router's answers -- and on again. NetworkManager gives a lease back
/// only where the settings the device runs on say so, which `device modify`
/// changes and its profile does not: changed in the profile, the device
/// left on what it had, and kept the lease. Its claim, the router asked for
/// the device's name, meets another answer: no name.
pub(super) fn released(network: &str) -> Breaker {
    let name = quoted(network);
    Breaker::Commands {
        breaks: format!(
            "nmcli device modify {name} ipv4.dhcp-send-release yes && nmcli device disconnect \
             {name}"
        ),
        mends: format!("nmcli connection up {name}"),
        outcome: Outcome::Otherwise,
    }
}

/// A profile gone from NetworkManager, and its network down with it -- and
/// back, and up again: as NetworkManager brings up a profile it is handed
/// that connects by itself, which it begins as the profile is loaded. Asked
/// for only where it has not come up in twenty seconds: asked for at once, it
/// raced the activation NetworkManager had begun -- two activations of one
/// PPPoE session, the first torn down for the second, and both lost.
///
/// Taken down first, then deleted, and broken only once NetworkManager holds
/// no profile of that name: deleted while its session was up, on a loaded
/// machine one stayed -- the session's interface, given a profile of its
/// name by NetworkManager -- so the claim held while broken, and the mend
/// loaded a second of the same name, which every claim asking for it by name
/// then read twice. All of it inside the half minute the daemon gives a
/// breaker, which a minute's wait outlasted and left the profile gone; what
/// is left after ten seconds is said (measurement 0073). And mended once
/// NetworkManager answers, which it once did not, with any profile of that
/// name that is not this one taken away first.
///
/// A `PPPoE` session's profile, a `session`, does not connect by itself
/// until the keyring lets it, once its password is there: loaded, it is let
/// connect as the keyring does, in NetworkManager's memory (`--temporary`).
///
/// Its claim, asked of NetworkManager or the kernel, meets another answer:
/// no such profile, or a network down.
fn taken_away(profile: &str, session: bool) -> Breaker {
    let file = quoted(&keyfile(profile));
    let name = quoted(profile);
    let let_dial = if session {
        format!(" && nmcli connection modify --temporary {name} connection.autoconnect yes")
    } else {
        String::new()
    };
    Breaker::Commands {
        breaks: format!(
            "cp -p {file} {SAVED_PROFILE} && {{ nmcli --wait 15 connection down {name} \
             >/dev/null 2>&1 || true; }} && nmcli connection delete {name} && n=0 && while nmcli \
             -g connection.id connection show {name} >/dev/null 2>&1; do n=$((n + 1)); if [ $n \
             -ge 10 ]; then nmcli -f NAME,UUID,TYPE,DEVICE connection show; exit 1; fi; sleep 1; \
             done"
        ),
        mends: format!(
            "n=0 && until nmcli general status >/dev/null 2>&1; do n=$((n + 1)); test $n -lt 60 \
             || exit 1; sleep 1; done && {{ nmcli connection delete {name} >/dev/null 2>&1 || \
             true; }} && mv {SAVED_PROFILE} {file} && nmcli connection load {file}{let_dial} && n=0 && \
             until nmcli -g GENERAL.STATE connection show {name} 2>/dev/null | grep -qx \
             activated; do n=$((n + 1)); test $n -lt 90 || exit 1; if [ $n -eq 20 ]; then nmcli \
             connection up {name} >/dev/null 2>&1 || true; fi; sleep 1; done"
        ),
        outcome: Outcome::Otherwise,
    }
}

/// Where a breaker keeps the keyfile it changed or took away.
const SAVED_PROFILE: &str = "/run/atomos-broken.nmconnection";

/// The name a WLAN's profile is given for a moment, to break the claim that
/// it is the declared one.
const BROKEN_SSID: &str = "atomos-broken";

/// Where a breaker leaves a passphrase written down, among the profiles.
const LEAKED: &str = "/etc/NetworkManager/system-connections/zz-atomos-broken";

/// An address that is nobody's (RFC 5737), for a moment where another was.
const ANOTHER: std::net::Ipv4Addr = std::net::Ipv4Addr::new(198, 51, 100, 254);

/// A card's address that is nobody's: unicast and locally administered, its
/// first octet's X bit set (RFC 9542 section 2.1.1), so no maker's -- the
/// documentation address `00-00-5E-00-53-01` (section 2.1.4) with that bit
/// set, which puts it outside IANA's block.
const ANOTHER_CARD: HardwareAddress = HardwareAddress([0x02, 0x00, 0x5E, 0x00, 0x53, 0x01]);

/// An address and prefix other than `address`.
fn another_address(address: Fixed) -> String {
    if address.host() == ANOTHER && address.prefix() == 32 {
        "198.51.100.253/32".to_owned()
    } else {
        format!("{ANOTHER}/32")
    }
}

/// NetworkManager's script runner's unit, `nm-dispatcher`'s: it runs, as
/// root, the scripts packages put in NetworkManager's `dispatcher.d`, and
/// no package the modules install puts one there -- the last were chrony's,
/// and atomos keeps the time itself (roadmap M5.155). Not in the image
/// ([`DISPATCHER_NOT_UNPACKED`]).
pub const DISPATCHER: &str = "NetworkManager-dispatcher.service";

/// The name NetworkManager 1.52 calls its script runner by on the system
/// bus, at every change of a network, scripts or none (`_dispatcher_call`
/// in its `src/core/nm-dispatcher.c`), letting the bus start it.
pub const DISPATCHER_BUS_NAME: &str = "org.freedesktop.nm_dispatcher";

/// What of `network-manager`'s package an image does not carry, as dpkg is
/// told to leave it out (`path-exclude`): the script runner's program, its
/// unit -- and with it the name its `Alias=` gives it, which only enabling
/// the unit makes, and what NetworkManager's unit names in `Also=`, which
/// enables nothing that has no file --, the system bus's file that starts
/// it for [`DISPATCHER_BUS_NAME`], its bus policy and its manual page. The
/// owner, 2026-12-26 17:07: what atomos does itself may leave the image.
/// The directories scripts are put in stay, as the package ships them:
/// they are NetworkManager's, and no program reads them.
pub const DISPATCHER_NOT_UNPACKED: [&str; 5] = [
    "/usr/libexec/nm-dispatcher",
    "/usr/lib/systemd/system/NetworkManager-dispatcher.service",
    "/usr/share/dbus-1/system-services/org.freedesktop.nm_dispatcher.service",
    "/usr/share/dbus-1/system.d/nm-dispatcher.conf",
    "/usr/share/man/*/NetworkManager-dispatcher.8.gz",
];

/// Where the breaker of [`dispatcher_unknown`] lays a file of the bus's
/// for [`DISPATCHER_BUS_NAME`].
const BROKEN_SERVICES: &str = "/run/atomos-broken-services";

/// The policy file that adds [`BROKEN_SERVICES`] to the bus's services'
/// directories and lets root call [`DISPATCHER_BUS_NAME`], as the package's
/// policy did: read beside every other, as the bus reads that directory.
const BROKEN_SERVICES_POLICY: &str = "/etc/dbus-1/system.d/zz-atomos-broken-services.conf";

/// That NetworkManager's call to its script runner ends at once: a message
/// to [`DISPATCHER_BUS_NAME`] that lets the bus start its owner, as
/// NetworkManager's `Action2` does -- here `org.freedesktop.DBus.Peer.Ping`,
/// which every connection answers -- is answered by the bus itself that no
/// file of its provides the name (`org.freedesktop.DBus.Error.ServiceUnknown`,
/// dbus 1.16's `bus/activation.c`), within five seconds, on the caller's
/// standard error, where `busctl` says a refusal ([`Check::CommandRefused`]).
///
/// On that way the bus asks systemd nothing and writes no line to the
/// journal, and NetworkManager 1.52 says the answer at debug level -- seen
/// once on a booted machine (2026-12-26), through its boot and a stop and
/// start of NetworkManager, which said nothing of the dispatcher at warning
/// level or above. By its sources (`src/core/nm-dispatcher.c`) it says a
/// warning only for a call it waits for while it stops and takes a device
/// or a VPN down, which a stop that leaves the devices up does not make,
/// and which the claim does not ask. Where the bus had a
/// file for the name, it would ask systemd to start a unit no file gives,
/// and both would say the failure at every change of a network.
///
/// Broken by a file for the name in a directory a policy beside atomos's
/// adds, with root let call the name, which the bus reads once reloaded: it
/// then asks systemd, and the answer is systemd's that no unit of the name
/// is there, no longer the bus's own. Mended by taking both away.
fn dispatcher_unknown(origin: Origin) -> Expectation {
    let reloaded = "systemctl reload dbus.service";
    let file = format!("{BROKEN_SERVICES}/{DISPATCHER_BUS_NAME}.service");
    Expectation {
        breaker: Breaker::Commands {
            breaks: format!(
                "mkdir -p {BROKEN_SERVICES} && printf '%s\\n' '[D-BUS Service]' \
                 'Name={DISPATCHER_BUS_NAME}' 'Exec=/usr/bin/false' 'User=root' \
                 'SystemdService=dbus-org.freedesktop.nm-dispatcher.service' > {file} && \
                 printf '%s\\n' '<busconfig><servicedir>{BROKEN_SERVICES}</servicedir><policy \
                 user=\"root\"><allow send_destination=\"{DISPATCHER_BUS_NAME}\"/></policy>\
                 </busconfig>' > {BROKEN_SERVICES_POLICY} && {reloaded}"
            ),
            mends: format!(
                "rm {BROKEN_SERVICES_POLICY} {file} && rmdir {BROKEN_SERVICES} && {reloaded}"
            ),
            outcome: Outcome::Otherwise,
        },
        id: format!("networks:unknown_to_the_bus/{DISPATCHER_BUS_NAME}"),
        level: Level::Three,
        origin,
        check: Check::CommandRefused {
            argv: Argv::new([
                "busctl",
                "--system",
                "--timeout=5",
                "call",
                DISPATCHER_BUS_NAME,
                "/",
                "org.freedesktop.DBus.Peer",
                "Ping",
            ]),
            needle: format!(
                "Call failed: The name {DISPATCHER_BUS_NAME} was not provided by any .service \
                 files"
            ),
        },
    }
}

fn nmcli(args: &[&str]) -> Argv {
    let mut command = vec!["nmcli".to_owned()];
    command.extend(args.iter().map(|a| (*a).to_owned()));
    Argv::new(command)
}

/// Where what a network's leases may be named is kept, a file per network,
/// which the service that names the leases reads.
pub const LEASE_NAMES: &str = atomos_lease_names_definition::DIRECTORY;

/// Where a served network's part of Kea's configuration is kept, a file per
/// network, which Kea's configuration includes by name: the domain a
/// lease's name is qualified with among it.
pub const KEA_SUBNETS: &str = "/etc/kea/subnets";

/// The labels no lease is named by, on any network: the names a client
/// looks a proxy's configuration up by unasked -- WPAD, and ISATAP's router,
/// which Microsoft's own DNS server blocks for the same reason -- and the
/// loopback's, which every name under `localhost` is (RFC 6761).
pub const NEVER_GIVEN: &[&str] = &["wpad", "isatap", "localhost"];

/// A lease on `network`, a network that is no way out, answers for no
/// more than it may (Q-330; finding acts-r5-1): the address it gave the
/// machine lies in the private ranges or in `range`, the subnet the
/// configuration says the network is numbered from, and that range is
/// no wider than the lease's own subnet; `away`, an address only a
/// default route leads to, and the router it leads to are answered by
/// the machine's first way out, `way_out` -- each asked of the kernel's
/// rules and tables as a packet would be -- or, on a machine with no
/// way out, `away` by no route at all.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LeaseAside {
    /// The network the lease is on, by its link's name.
    pub network: String,
    /// The machine's first way out, by its link's name; none where it
    /// has none.
    pub way_out: Option<String>,
    /// An address only a default route leads to.
    pub away: std::net::IpAddr,
    /// The network's written range, where it says one.
    pub range: Option<atomos_ip_address::Prefix>,
    /// The machine's other networks learnt by DHCP that are no way out,
    /// by their links' names: the only links but its own that may
    /// answer its own subnet -- by a wider private route of theirs,
    /// asked first on today's NetworkManager path (decision 0137's note
    /// of 2026-12-31, G3, accepted until 12-netswitch).
    pub beside: Vec<String>,
    /// The networks the machine serves, by their links' names: a packet
    /// arriving on each, from a host of it, to the address only a
    /// default route leads to is forwarded by the way out -- or, with
    /// none, by no route.
    pub served: Vec<String>,
}

/// The hardware addresses the prober asks for names from, a claim's own
/// each ([`ASKING`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Asking {
    /// The client that holds [`HELD`] first.
    pub holding: &'static str,
    /// The client that asks for [`HELD`] after it.
    pub held: &'static str,
    /// The client that asks for [`PUBLISHED`].
    pub published: &'static str,
    /// The client that asks for the last label [`NEVER_GIVEN`].
    pub never_given: &'static str,
    /// The client that asks for the name of a machine of the project.
    pub reserved: &'static str,
    /// The client that asks for [`RELOADED`], and keeps it while the
    /// resolver is reloaded.
    pub reloaded: &'static str,
}

/// The hardware addresses the prober asks for names from: locally
/// administered and unicast, of no card, and each claim of a network's its
/// own -- so that the claims are asked beside each other, and no lease one
/// of them takes, nor the name it asks with, is another's.
pub const ASKING: Asking = Asking {
    holding: "02:00:00:00:4e:01",
    held: "02:00:00:00:4e:02",
    published: "02:00:00:00:4e:03",
    never_given: "02:00:00:00:4e:04",
    reserved: "02:00:00:00:4e:05",
    reloaded: "02:00:00:00:4e:06",
};

/// The label the prober asks for from both of its addresses, the first
/// first.
pub const HELD: &str = "atomos-prober";

/// The label the prober asks for, and keeps, while the machine reloads its
/// resolver ([`Check::NamesReloaded`]).
pub const RELOADED: &str = "atomos-reloaded";

/// The kind [`Check::NamesReloaded`] is written as, which `atomos test`
/// finds the claims it tells the machine `reloaded` of by.
pub const NAMES_RELOADED: &str = "names-reloaded";

/// A label the instance's domain commonly publishes a service under, which
/// the prober asks for to be named under its network's subdomain instead.
pub const PUBLISHED: &str = "mail";

/// Where a breaker keeps a network's file of names while it is changed.
const KEPT_NAMES: &str = "/run/atomos-broken-lease-names.conf";

/// Where a breaker keeps a network's part of Kea's configuration while it is
/// changed.
const KEPT_SUBNET: &str = "/run/atomos-broken-kea-subnet.json";

/// The file of what a served network's leases may be named.
#[must_use]
pub fn lease_names_file(network: &str) -> String {
    format!("{LEASE_NAMES}/{network}.conf")
}

/// The file a served network's part of Kea's configuration is.
#[must_use]
pub fn kea_subnet_file(network: &str) -> String {
    format!("{KEA_SUBNETS}/{network}.json")
}

/// The unit of the Kea that serves `network`: one for each network Kea
/// serves, bound to the network's unit of the XDP ingress program
/// (decision 0086).
#[must_use]
pub fn kea_unit(network: &str) -> String {
    format!("atomos-kea@{network}.service")
}

/// The configuration the Kea of `network` reads: its interface, its lease
/// file, and the network's part ([`kea_subnet_file`]).
#[must_use]
pub fn kea_configuration(network: &str) -> String {
    format!("/etc/kea/kea-dhcp4-{network}.conf")
}

/// How the configuration of a network's Kea has it open its sockets, a
/// line of [`kea_configuration`]'s file: once, as it starts, on the
/// interfaces it names, all of them or it ends failing -- and never again
/// while it runs. Kea 2.6.3 looks for interfaces anew at every retry of
/// its sockets and opens one that appeared since as its own
/// (`CfgIface::openSocketsForFamily`, fixed by ISC in 3.0.3 and 3.1.5,
/// its change 2440): a network's Kea that retried took a VLAN made after it
/// started, and the VLAN's own Kea found its port held (keavlan,
/// 2026-12-24). The breaker that brings that back holds its edit to it.
pub const KEA_SOCKETS: &str =
    "\"service-sockets-require-all\": true, \"service-sockets-max-retries\": 0";

/// How the interface list of the configuration of the Kea of `network`
/// reads, as [`kea_configuration`]'s file writes it: the breakers that
/// change it hold their edit to it.
#[must_use]
pub fn kea_interfaces(interfaces: &[&str]) -> String {
    let listed: Vec<String> = interfaces
        .iter()
        .map(|name| format!("\"{name}\""))
        .collect();
    if listed.is_empty() {
        return "\"interfaces\": [ ]".to_owned();
    }
    format!("\"interfaces\": [ {} ]", listed.join(", "))
}

/// The domain a network's leases are named under: its own subdomain under
/// the instance's domain -- the one it declares, or its name -- and never the
/// instance's domain itself, where a client's name could be a public one
/// (decision 0076). None for a network that hands no address out.
#[must_use]
fn lease_domain(network: &Network, domain: &str) -> Option<String> {
    network
        .dhcp
        .as_ref()
        .and(network.own_subdomain())
        .map(|own| format!("{}.{domain}", own.value))
}

/// What a client of a network this machine hands addresses out on is
/// named there (decision 0076): asked by the prober as a client asks, from a
/// hardware address of its own ([`ASKING`]), and then of the network's
/// resolver; broken through the file the service that names the leases
/// reads, as nothing else breaks it.
///
/// Every network this machine hands addresses out on: a name never given,
/// the name of a machine of the project that takes its address there, and
/// a name held by another lease, each asked for by a client that is not
/// given it.
fn lease_names(config: &Config) -> Vec<Expectation> {
    let Some(domain) = &config.domain else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for network in config
        .networks
        .iter()
        .filter(|network| network.role.value == Role::Provider)
    {
        let (Some(dhcp), Some(leased)) = (&network.dhcp, lease_domain(network, &domain.value))
        else {
            continue;
        };
        let on = &network.name.value;
        let origin = Origin::placed("networks.dhcp.range", &dhcp.range);
        // A client asking for a name the instance's domain may publish is
        // named under its network's subdomain, and the public name stays the
        // public one's.
        out.push(Expectation {
            id: format!("networks:lease_name_in_its_subdomain/{on}"),
            level: Level::Three,
            origin: origin.clone(),
            check: Check::NameRefused {
                network: on.clone(),
                name: format!("{PUBLISHED}.{}", domain.value),
                asking: ASKING.published.to_owned(),
                holder: None,
            },
            // The network's leases named under the instance's domain.
            breaker: named_under(on, &leased, &domain.value),
        });
        // The loopback's label: the view answers `wpad` and `isatap` absent
        // whatever a lease is named (roadmap M5.61), so only the last label
        // shows a lease named by one.
        let never = NEVER_GIVEN[2];
        out.push(Expectation {
            id: format!("networks:lease_name_never_given/{on}"),
            level: Level::Three,
            origin: origin.clone(),
            check: Check::NameRefused {
                network: on.clone(),
                name: format!("{never}.{leased}"),
                asking: ASKING.never_given.to_owned(),
                holder: None,
            },
            // The label taken off the network's list.
            breaker: names_edited(on, &format!("sed -i '/^refused {never}$/d'")),
        });
        // The first of the project's machines that takes its address there,
        // as the prober can stand in for one.
        if let Some(member) = network
            .neighbours
            .iter()
            .find(|neighbour| neighbour.address().is_none())
        {
            let name = format!("{}.{leased}", member.name);
            out.push(Expectation {
                id: format!("networks:lease_name_reserved/{on}/{}", member.name),
                level: Level::Three,
                origin: Origin::in_the_project("machines.name", Some(member.entered)),
                check: Check::NameRefused {
                    network: on.clone(),
                    name: name.clone(),
                    asking: ASKING.reserved.to_owned(),
                    holder: None,
                },
                // The name bound to the address that asks for it instead.
                breaker: names_edited(
                    on,
                    &format!(
                        "sed -i 's/^reserved {} .*$/reserved {name} {}/'",
                        name.replace('.', "\\."),
                        ASKING.reserved
                    ),
                ),
            });
        }
        out.push(Expectation {
            id: format!("networks:lease_name_held/{on}"),
            level: Level::Three,
            origin,
            check: Check::NameRefused {
                network: on.clone(),
                name: format!("{HELD}.{leased}"),
                asking: ASKING.held.to_owned(),
                holder: Some(ASKING.holding.to_owned()),
            },
            // The name bound to the address that asks for it second, which
            // the first is then refused.
            breaker: names_edited(
                on,
                &format!("echo 'reserved {HELD}.{leased} {}' >>", ASKING.held),
            ),
        });
        // A name a client keeps, still answered once the resolver was
        // reloaded and the reload systemd propagated is done.
        out.push(Expectation {
            id: format!("networks:lease_names_reloaded/{on}"),
            level: Level::Three,
            origin: Origin::placed("networks.dhcp.range", &dhcp.range),
            check: Check::NamesReloaded {
                network: on.clone(),
                name: format!("{RELOADED}.{leased}"),
                asking: ASKING.reloaded.to_owned(),
            },
            breaker: reload_ignored(),
        });
    }
    out
}

/// The service that names the leases deaf to the reload systemd propagates
/// to it from the resolver's: told it by a signal it does not handle, which
/// leaves it as it is, and the reload given up five seconds later -- the
/// resolver reloaded meanwhile forgets every name, and nobody tells it
/// again. A drop-in cannot take the propagation itself away: systemd
/// resets no list of dependencies (`systemd.unit(5)`). Mended with the
/// drop-in taken away and the service started again, which tells the
/// resolver every name as it starts.
fn reload_ignored() -> Breaker {
    let unit = format!("{}.service", super::NAMING);
    let drop_in = super::DropIn::new(&unit, super::BROKEN_DROP_IN);
    let breaks = drop_in.laid(&[(
        super::Section::Service,
        "ReloadSignal=SIGWINCH\nTimeoutStartSec=5\n",
    )]);
    let mends = drop_in.taken();
    Breaker::Commands {
        breaks,
        mends: format!("{mends} && systemctl restart {}", quoted(&unit)),
        outcome: Outcome::Otherwise,
    }
}

/// `network`'s leases named under `domain` rather than `leased`, its own
/// subdomain, as a machine that names them under the instance's domain
/// does -- and put back as it was. Both places say it: Kea qualifies the
/// label a client asks for with its network's domain as it writes the
/// lease, and the service that names the leases tells the resolver a lease
/// under its network's domain alone. Its file of names changed by itself,
/// the lease is Kea's, under the subdomain, and the service names it
/// nothing: the claim held while broken (stage 3 at 4ddb22d9).
///
/// Each edit is held to the line it makes before Kea starts again: a `sed`
/// that matches nothing -- a file whose format drifted -- changes nothing and
/// says nothing, and the claim would hold while broken again. The claim, a
/// name asked for as a client asks, meets another answer: the name given.
fn named_under(network: &str, leased: &str, domain: &str) -> Breaker {
    let names = quoted(&lease_names_file(network));
    let subnet = quoted(&kea_subnet_file(network));
    let leased = leased.replace('.', "\\.");
    let moved = domain.replace('.', "\\.");
    let kea = quoted(&kea_unit(network));
    Breaker::Commands {
        breaks: format!(
            "cp -p {names} {KEPT_NAMES} && cp -p {subnet} {KEPT_SUBNET} && sed -i \
             's/^\\(network .*\\) {leased} *$/\\1 {domain}/' {names} && grep -q \
             '^network .* {moved}$' {names} && sed -i \
             's/\\(\"ddns-qualifying-suffix\": \"\\){leased}\"/\\1{domain}\"/' {subnet} && \
             grep -qF '\"ddns-qualifying-suffix\": \"{domain}\"' {subnet} && systemctl restart \
             {kea}"
        ),
        mends: format!(
            "mv {KEPT_NAMES} {names} && mv {KEPT_SUBNET} {subnet} && systemctl restart {kea}"
        ),
        outcome: Outcome::Otherwise,
    }
}

/// The consumer network `name` among the interfaces the Kea of `served`,
/// the first network this machine serves, serves -- the edit held to the
/// line it makes -- and that Kea started again; its configuration kept
/// under `/run`, and put back. Its claim meets another answer: Kea serving
/// there.
fn serving_also(served: &str, name: &str) -> Breaker {
    let configuration = quoted(&kea_configuration(served));
    let kept = quoted(&format!("/run/atomos-broken-kea-{served}.conf"));
    let unit = quoted(&kea_unit(served));
    let serving = kea_interfaces(&[served]);
    let both = kea_interfaces(&[name, served]);
    Breaker::Commands {
        breaks: format!(
            "cp -p {configuration} {kept} && sed -i {} {configuration} && grep -qF {} \
             {configuration} && systemctl restart {unit}",
            quoted(&format!("s/{}/{}/", serving.replace('[', "\\["), both)),
            quoted(&both)
        ),
        mends: format!("mv {kept} {configuration} && systemctl restart {unit}"),
        outcome: Outcome::Otherwise,
    }
}

/// `network`'s file of lease names changed by `command`, the file's path after
/// it -- and put back as it was. Its claim, a name asked for as a client
/// asks, meets another answer: the name given.
fn names_edited(network: &str, command: &str) -> Breaker {
    let file = quoted(&lease_names_file(network));
    Breaker::Commands {
        breaks: format!("cp -p {file} {KEPT_NAMES} && {command} {file}"),
        mends: format!("mv {KEPT_NAMES} {file}"),
        outcome: Outcome::Otherwise,
    }
}

#[cfg(test)]
mod tests {
    use super::super::{Guarded, Outcome, Stopped, Why};
    use super::{Breaker, taking_the_voter};

    #[test]
    fn only_commands_and_units_held_stopped_take_the_voter() {
        // Requirement: decision 0148, amended 2026-12-26 -- on the network a
        // member's cluster speaks on, only a module's commands and its units
        // held stopped take the voter; the daemon's own breaker, which
        // changes a file and keeps the link, and a claim left unbroken stay
        // as they were. Technique: partition by the breaker's kind, each of
        // the four. Oracle: the decision.
        let commands = || Breaker::Commands {
            breaks: "ip link set lan0 down".to_owned(),
            mends: "ip link set lan0 up".to_owned(),
            outcome: Outcome::Silent,
        };
        assert_eq!(
            taking_the_voter(commands()),
            Breaker::TakesAVoter(Guarded::Commands {
                breaks: "ip link set lan0 down".to_owned(),
                mends: "ip link set lan0 up".to_owned(),
                outcome: Outcome::Silent,
            })
        );
        let stopped = || Stopped::units(["NetworkManager.service"], Outcome::Otherwise);
        assert_eq!(
            taking_the_voter(Breaker::Stopped(stopped())),
            Breaker::TakesAVoter(Guarded::Stopped(stopped()))
        );
        assert_eq!(taking_the_voter(Breaker::OfItsKind), Breaker::OfItsKind);
        let unbroken = Breaker::Unbreakable(Why::SetAtStart, "set as the link came up");
        assert_eq!(taking_the_voter(unbroken.clone()), unbroken);
    }
}
