// SPDX-License-Identifier: Apache-2.0

//! Which subsystem owns a machine's links (decision 0338): the atomos
//! Network Manager in place of NetworkManager where the machine's binding
//! was made for it -- the preview only the test world asks for -- its
//! account, its unit as decided.md's reconciler section and roadmap M21.3
//! and M21.4 derive each directive, and the one step the choice changes;
//! and, as an oracle, `systemd-analyze` scoring its unit under its ceiling.

mod common;

use std::collections::BTreeMap;

use atomos_config::machine::{Machine, NETWORK_MANAGER_UNIT, Profile, Subsystem};
use atomos_engine::plan::Auxiliary;
use atomos_modulekit::rootfs::Rootfs;
use atomos_modules::hardening::APPARMOR;
use atomos_modules::subsystem;
use atomos_network_manager::command_line::{COMMAND_LINE, ENGINE, RECONCILE};
use atomos_programs::NETWORK_MANAGER;
use atomos_testkit::command_line::{started, unit_commands};

use common::files::text;
use common::oracle::{laid_out, scratch};
use common::sandboxes::Nothing;
use common::units::{directives, unit_of, values_of};

/// The gateway's project: the private network it runs and the uplink the
/// internet reaches into -- the router of the preview's QEMU claim.
const PROJECT: &str = "\
domain: office.example.com
networks:
  - name: private
    range: 192.168.10.0/24
    vlan: 10
    subdomain: lan
    dhcp: 192.168.10.100-192.168.10.200
  - name: external
    internet: exposed
";

/// The gateway's own file: it runs `private`, goes out by `external`, and
/// runs its own resolver, which it asks.
const GATEWAY: &str = "\
dns:
  upstream: [9.9.9.9, 149.112.112.112]
networks:
  - network: private
    role: provider
  - network: external
vault:
  unlock: passphrase
";

/// The gateway bound to its machine for `subsystem`, by the same files
/// whichever it is: what the parameter changes alone.
fn bound_for(subsystem: Subsystem) -> atomos_config::schema::Config {
    let mut config = common::on(PROJECT, GATEWAY);
    config.subsystem = subsystem;
    config
        .bind(Machine {
            hostname: "gw".to_owned(),
            profiles: vec![Profile {
                path: "etc/systemd/network/10-atomos-private.link".to_owned(),
                mode: 0o644,
                contents: "[Match]\nPath=pci-0000:00:10.0\n\n[Link]\nName=private\n".to_owned(),
            }],
            bound: vec!["private".to_owned(), "external".to_owned()],
            tagged: Vec::new(),
            bonds: Vec::new(),
            sockets: vec![
                ("private".to_owned(), "pci-0000:00:10.0".to_owned()),
                ("external".to_owned(), "pci-0000:00:11.0".to_owned()),
            ],
        })
        .expect("bound");
    config
}

/// `config`, read from the file `from`, planned as a build plans it --
/// what its steps read gathered from its project's directory first --:
/// every step, as [`planned_steps`] gives them, or what refused it, said.
fn planned_from(
    from: &str,
    config: &atomos_config::schema::Config,
) -> Result<Vec<Planned>, String> {
    let said = |error: &dyn std::error::Error| atomos_error::said(error);
    let registry = atomos_modules::registry().map_err(|error| said(&error))?;
    let sources = std::path::Path::new(from)
        .parent()
        .filter(|directory| directory.is_dir())
        .map_or_else(
            common::nothing_to_read,
            atomos_modulekit::sources::Sources::new,
        );
    let asked = common::answers(
        config,
        &registry,
        &atomos_modulekit::material::Generated::default(),
    )
    .map_err(|error| said(&error))?;
    let mut auxiliary = asked
        .gather(&registry, &sources, None)
        .map_err(|error| said(&error))?;
    auxiliary.pin(atomos_feeds::floor::NAME, common::sandboxes::month_pinned());
    let plan = asked
        .derive(&registry, &auxiliary)
        .map_err(|error| said(&error))?;
    Ok(plan
        .steps
        .into_iter()
        .map(|planned| {
            (
                format!("{}: {}", planned.step.module, planned.step.summary),
                planned.step.inputs,
                planned.step.installs,
            )
        })
        .collect())
}

/// Every step of `config`'s plan, by its module and summary, with its
/// inputs and the packages it installs.
fn planned_steps(config: &atomos_config::schema::Config) -> Vec<Planned> {
    let registry = atomos_modules::registry().expect("it registers");
    let mut auxiliary = Auxiliary::new();
    auxiliary.pin(atomos_feeds::floor::NAME, common::sandboxes::month_pinned());
    atomos_engine::plan::derive(config, &registry, &auxiliary)
        .expect("a plan")
        .steps
        .into_iter()
        .map(|planned| {
            (
                format!("{}: {}", planned.step.module, planned.step.summary),
                planned.step.inputs,
                planned.step.installs,
            )
        })
        .collect()
}

/// One step: its module and summary, its inputs and its packages.
type Planned = (String, BTreeMap<String, String>, Vec<String>);

/// The backend's step among `steps`, where there is one; what the steps
/// that name the service owning the links say of it -- the firewall's,
/// which holds it back until its ruleset is loaded (O3), and the memory
/// module's, which keeps it as the network that must survive -- by their
/// module, the packages of the hardening module's step, which installs
/// `AppArmor`'s parser where a unit's profile is enforced (roadmap M4.9),
/// sorted and said as one, the profiles the one loader of the enforced
/// profiles loads, where its step is laid, sorted and said as one, and
/// whether the keyring's step answers the atomos Network Manager its
/// networks' secrets (decision 0032 as amended 2026-12-31); and every other
/// step with those taken out.
fn backend_apart(steps: Vec<Planned>) -> (Option<Planned>, Named, Vec<Planned>) {
    let (backend, rest): (Vec<_>, Vec<_>) = steps
        .into_iter()
        .partition(|(_, inputs, _)| inputs.contains_key("backend"));
    let backend = <[_; 1]>::try_from(backend).ok().map(|[backend]| backend);
    let mut named = BTreeMap::new();
    let (loading, rest): (Vec<_>, Vec<_>) = rest
        .into_iter()
        .partition(|(summary, _, _)| summary.starts_with(LOADING));
    for (_, inputs, _) in loading {
        let mut profiles: Vec<String> = inputs
            .get("enforced")
            .into_iter()
            .flat_map(|enforced| enforced.split_whitespace().map(str::to_owned))
            .collect();
        profiles.sort();
        named.insert("loader", profiles.join(" "));
    }
    // The accounts the networks module declares -- the atomos Network
    // Manager's where its service runs, the resolver's front's where the
    // gateway serves it -- which the accounts' owner makes (roadmap M3.207):
    // the step that realises them, by its summary.
    let (declared, mut rest): (Vec<_>, Vec<_>) = rest
        .into_iter()
        .partition(|(summary, _, _)| summary.starts_with("networks: Realise "));
    for (summary, _, _) in declared {
        named.insert("account", summary);
    }
    for (summary, inputs, installs) in &mut rest {
        if summary.starts_with("hardening: ") {
            let mut packages = std::mem::take(installs);
            packages.sort();
            named.insert("hardening", packages.join(" "));
        }
        for module in ["firewall", "memory"] {
            if summary.starts_with(&format!("{module}: "))
                && let Some(unit) = inputs.remove("network")
            {
                named.insert(module, unit);
            }
        }
        if summary.starts_with(KEYRING)
            && let Some(answered) = inputs.remove(NETWORK_SECRETS)
        {
            named.insert("keyring", answered);
        }
    }
    (backend, named, rest)
}

/// The summary of the hardening module's step that lays the one loader of
/// the enforced profiles.
const LOADING: &str = "hardening: Load the enforced AppArmor profiles";

/// The summary of the step that realises the accounts the networks module
/// declares, `count` of them: the atomos Network Manager's, where it owns
/// the links, and the resolver's front's, where the gateway serves DNS over
/// TLS (roadmap M3.207).
fn realise_step(count: usize) -> String {
    format!("networks: Realise the {count} resource(s) networks declares")
}

/// The profile of the resolver's front of DNS over TLS
/// (`atomos_modules::unbound::FRONT_UNIT`), enforced wherever the gateway
/// serves its network's DNS, whichever subsystem owns its links.
const FRONT: &str = "atomos-resolver-tls";

/// The summary of the keyring module's step that writes its units, which
/// says whether the keyring answers the atomos Network Manager its
/// networks' secrets (decision 0032 as amended 2026-12-31).
const KEYRING: &str = "keyring: Write the units that run atomos-keyring";

/// The input of [`KEYRING`]'s step that says the keyring answers the
/// networks' secrets, and what it says where it does.
const NETWORK_SECRETS: &str = "networks' secrets";

/// What the steps that name the service owning the links say, by module.
type Named = BTreeMap<&'static str, String>;

/// Two plans' steps by their summaries, and the steps that differ, each by
/// the inputs that do.
type Compared<'a> = (Vec<String>, Vec<String>, Vec<(&'a str, Vec<&'a String>)>);

/// The steps `others` and `previewed` -- one machine's, planned for each
/// subsystem -- compared ([`Compared`]).
fn steps_compared<'a>(others: &'a mut [Planned], previewed: &'a mut [Planned]) -> Compared<'a> {
    // By their summaries: the order the plan runs them in follows what each
    // reads and writes, which the backend's step changes.
    others.sort();
    previewed.sort();
    let summaries = |steps: &[Planned]| -> Vec<String> {
        steps
            .iter()
            .map(|(summary, _, _)| summary.clone())
            .collect()
    };
    let differ = others
        .iter()
        .zip(previewed.iter())
        .filter(|(one, other)| one != other)
        .map(|((summary, inputs, _), (_, previewed, _))| {
            (
                summary.as_str(),
                inputs
                    .keys()
                    .chain(previewed.keys())
                    .filter(|key| inputs.get(*key) != previewed.get(*key))
                    .collect(),
            )
        })
        .collect();
    (summaries(others), summaries(previewed), differ)
}

#[test]
fn the_subsystem_changes_the_backend_s_step_and_what_the_firewall_holds_back_and_no_other() {
    // Requirement: decision 0338 item 2 -- one function chooses and every
    // step that differs reads it; without the parameter nothing changes.
    // Technique: metamorphic -- the same machine, the same files, bound
    // once for each subsystem: every step but the backend's the same, its
    // inputs and its packages too, but for the unit the firewall holds
    // back until its ruleset is loaded (O3) and the memory module keeps
    // (the review's finding 1), the profiles the one loader loads: the
    // atomos Network Manager's, enforced (roadmap M4.9), beside the status
    // agent's and the authority's (decisions 0302 and 0297 point 4), the
    // waiter of the clock synchronised's (D-20261230-0038-3), which every
    // machine runs enforced, the keyring's answer of the networks' secrets
    // to it (decision 0032 as amended 2026-12-31), and the accounts the
    // networks module declares: the atomos Network Manager's under the
    // preview alone, beside the resolver's front's on both (roadmap M3.207).
    // Oracle: the relation itself, and the decision's words for what
    // differs.
    let (networkmanager, named, mut others) =
        backend_apart(planned_steps(&bound_for(Subsystem::NetworkManager)));
    let (preview, previewed_named, mut previewed) =
        backend_apart(planned_steps(&bound_for(Subsystem::AtomosNetworkManager)));
    let (networkmanager, preview) = (
        networkmanager.expect("NetworkManager's step"),
        preview.expect("the atomos Network Manager's step"),
    );
    let (summaries, previewed_summaries, differ) = steps_compared(&mut others, &mut previewed);
    assert_eq!(summaries, previewed_summaries, "the same steps");
    assert_eq!(differ, [], "the steps that differ, by the inputs that do");
    // The firewall holds back the service that owns the links; the memory
    // module keeps it as the network that must survive, and says so only
    // under the preview, its step otherwise today's; and the one loader
    // loads its enforced profile under the preview alone, beside the
    // profile of the resolver's front of DNS over TLS, which the gateway
    // serves either way, and the status agent's, the authority's and the
    // waiter's, which it loads on both, as the parser that loads them is
    // installed.
    assert_eq!(
        (named, previewed_named),
        (
            BTreeMap::from([
                ("account", realise_step(1)),
                ("firewall", "NetworkManager.service".to_owned()),
                ("hardening", APPARMOR.to_owned()),
                (
                    "loader",
                    format!("atomos-authority atomos-node-status {FRONT} atomos-time-synchronised")
                ),
            ]),
            BTreeMap::from([
                ("account", realise_step(2)),
                ("firewall", NETWORK_MANAGER_UNIT.to_owned()),
                ("hardening", APPARMOR.to_owned()),
                ("keyring", "answered".to_owned()),
                (
                    "loader",
                    format!(
                        "atomos-authority atomos-network-manager atomos-node-status {FRONT} \
                         atomos-time-synchronised"
                    )
                ),
                ("memory", NETWORK_MANAGER_UNIT.to_owned()),
            ])
        )
    );
    assert_eq!(
        networkmanager.0,
        "networks: Install NetworkManager to manage the interfaces"
    );
    assert_eq!(
        networkmanager.1.get("backend").map(String::as_str),
        Some("networkmanager")
    );
    assert_eq!(
        preview,
        (
            "networks: Install the atomos Network Manager to manage the interfaces".to_owned(),
            BTreeMap::from([
                (
                    "a check that fails for good".to_owned(),
                    "is said".to_owned()
                ),
                ("backend".to_owned(), "atomos-network-manager".to_owned()),
                ("resolution".to_owned(), "this machine".to_owned()),
            ]),
            vec!["iproute2".to_owned()],
        ),
        "its own unit and account, and `ip` alone of the packages"
    );
}

#[test]
fn every_configuration_planned_under_the_preview_differs_only_where_the_subsystem_is_read() {
    // Requirement: decision 0338 item 2 -- without the parameter nothing
    // changes, and under it only the steps that read the one function
    // differ. Technique: metamorphic over every configuration there is --
    // each example's and fixture project's machine, each machine file the
    // CLI's tests build, and the pairwise variants -- each planned once for
    // each subsystem, a superset of those the preview admits (the build
    // refuses the rest at its binding). Oracle: the relation itself, and
    // the decision's words for what differs: the backend's step, which is
    // there where the machine has a network, the unit the firewall holds
    // back, the network the memory module keeps, and AppArmor's parser,
    // installed for the atomos Network Manager's enforced profile where it
    // owns a network and no other unit's profile is enforced already
    // (roadmap M4.9), and the keyring's answer of the networks' secrets to
    // it where the machine runs a keyring (decision 0032 as amended
    // 2026-12-31).
    //
    // Read twice, the configuration being no value to copy: one of each
    // pair planned as it is, the other with the parameter. A machine the
    // planner refuses is refused alike under both.
    let mut planned = 0;
    for ((name, config), (_, mut previewed)) in common::projects::every_configuration()
        .into_iter()
        .zip(common::projects::every_configuration())
    {
        previewed.subsystem = Subsystem::AtomosNetworkManager;
        let (steps, previewed_steps) = match (
            planned_from(&name, &config),
            planned_from(&name, &previewed),
        ) {
            (Ok(steps), Ok(previewed_steps)) => (steps, previewed_steps),
            (Err(refused), Err(previewed_refused)) => {
                assert_eq!(refused, previewed_refused, "{name}: refused alike");
                continue;
            }
            (one, other) => panic!(
                "{name}: planned under one subsystem alone: {:?}, {:?}",
                one.err(),
                other.err()
            ),
        };
        planned += 1;
        let (backend, named, mut others) = backend_apart(steps);
        let (preview, previewed_named, mut previewed_rest) = backend_apart(previewed_steps);
        let (summaries, previewed_summaries, differ) =
            steps_compared(&mut others, &mut previewed_rest);
        assert_eq!(summaries, previewed_summaries, "{name}: the same steps");
        assert_eq!(differ, [], "{name}: the steps that differ");
        assert_eq!(
            (backend.is_some(), preview.is_some()),
            (!config.networks.is_empty(), !config.networks.is_empty()),
            "{name}: a backend's step where it has a network"
        );
        // Without a network, the firewall holds back nothing, whichever
        // subsystem it would be.
        let nothing = named.get("firewall").cloned().unwrap_or_default();
        let held_back = |unit: &str| {
            if config.networks.is_empty() {
                nothing.clone()
            } else {
                unit.to_owned()
            }
        };
        let hardening = named.get("hardening").cloned().unwrap_or_default();
        let mut enforcing: Vec<&str> = hardening.split_whitespace().collect();
        if !config.networks.is_empty() && !enforcing.contains(&APPARMOR) {
            enforcing.push(APPARMOR);
            enforcing.sort_unstable();
        }
        // The one loader loads the atomos Network Manager's profile beside
        // the others, where it owns links.
        let loaded = named.get("loader").cloned();
        let mut loading: Vec<String> = loaded
            .iter()
            .flat_map(|loaded| loaded.split_whitespace().map(str::to_owned))
            .collect();
        if !config.networks.is_empty() {
            loading.push("atomos-network-manager".to_owned());
            loading.sort_unstable();
        }
        let mut wanted = (
            BTreeMap::from([
                ("firewall", held_back("NetworkManager.service")),
                ("hardening", hardening.clone()),
            ]),
            BTreeMap::from([
                ("firewall", held_back(NETWORK_MANAGER_UNIT)),
                ("hardening", enforcing.join(" ")),
                ("memory", NETWORK_MANAGER_UNIT.to_owned()),
            ]),
        );
        // The accounts the networks module declares: the resolver's front's
        // on both sides, where the gateway serves it, and the atomos Network
        // Manager's beside it under the preview, where it owns links.
        let front = loaded
            .as_deref()
            .is_some_and(|loaded| loaded.split_whitespace().any(|profile| profile == FRONT));
        if front {
            wanted.0.insert("account", realise_step(1));
        }
        let accounts = usize::from(front) + usize::from(!config.networks.is_empty());
        if accounts > 0 {
            wanted.1.insert("account", realise_step(accounts));
        }
        if let Some(loaded) = loaded {
            wanted.0.insert("loader", loaded);
        }
        if !loading.is_empty() {
            wanted.1.insert("loader", loading.join(" "));
        }
        // The keyring, where the machine runs one, answers the atomos
        // Network Manager its networks' secrets where it owns links.
        if !config.networks.is_empty() && summaries.iter().any(|step| step == KEYRING) {
            wanted.1.insert("keyring", "answered".to_owned());
        }
        assert_eq!((named, previewed_named), wanted, "{name}");
    }
    assert!(planned > 40, "{planned} planned");
}

/// The gateway, bound for the atomos Network Manager, built.
fn previewed() -> Rootfs {
    let mut image = common::image();
    common::build_into(
        &mut image,
        &bound_for(Subsystem::AtomosNetworkManager),
        &Nothing,
    );
    image
}

#[test]
fn the_preview_s_image_carries_the_atomos_network_manager_s_account_unit_and_resolver() {
    // Requirement: decision 0338 items 2 and 3. Technique: scenario -- the
    // router of the QEMU claim, built. Oracle: the decision's list -- its
    // account in the account databases, its unit where systemd reads it,
    // its boot check, the bonding driver's option, and the resolver this
    // machine runs asked by itself.
    let image = previewed();
    let passwd = text(&image, "/etc/passwd");
    assert!(
        passwd
            .lines()
            .any(|line| line.starts_with(&format!("{}:x:", subsystem::ACCOUNT))),
        "{passwd}"
    );
    let unit = text(
        &image,
        &format!("/etc/systemd/system/{NETWORK_MANAGER_UNIT}"),
    );
    assert_eq!(
        directives(&unit).get("ExecStart"),
        Some(&format!("{} reconcile", NETWORK_MANAGER.path))
    );
    let bonding = text(&image, "/etc/modprobe.d/90-atomos-bonding.conf");
    assert!(
        bonding.ends_with("\noptions bonding max_bonds=0\n"),
        "{bonding}"
    );
    // Held back until the firewall's ruleset is loaded, and not started
    // without it (O3), as the firewall module holds back NetworkManager.
    let held = directives(&text(
        &image,
        &format!("/etc/systemd/system/{NETWORK_MANAGER_UNIT}.d/20-atomos-firewall.conf"),
    ));
    for directive in ["Requires", "After"] {
        assert_eq!(
            held.get(directive).map(String::as_str),
            Some("nftables.service"),
            "{directive}"
        );
    }
    let resolver = text(&image, "/etc/resolv.conf");
    assert!(resolver.contains("nameserver 127.0.0.1"), "{resolver}");
    assert!(
        image.exists(&format!(
            "/etc/systemd/system/multi-user.target.wants/{NETWORK_MANAGER_UNIT}"
        )),
        "started at every boot"
    );
}

#[test]
fn the_preview_s_atomos_network_manager_runs_under_its_profile_enforced_loaded_before_it() {
    // Requirement: roadmap M4.9, the coordinator's ruling of 2026-12-30 --
    // the atomos Network Manager holds CAP_NET_ADMIN and reads what
    // strangers send: its profile is enforced from its first start, with no
    // debt row. Technique: scenario -- the router of the QEMU claim, built.
    // Oracle: the enforced unit's form (docs/modules/hardening.md,
    // "Enforced profiles"): its profile laid, the unit attached to it
    // without `-`, and requiring and ordered after its loader, which runs
    // the parser on that file and on the resolver's front's, which the
    // gateway enforces whichever subsystem owns its links.
    let image = previewed();
    let profile = text(&image, "/etc/apparmor.d/atomos-network-manager");
    for rule in [
        "profile \"atomos-network-manager\" {",
        "  capability net_admin,",
        &format!("  {} r,", atomos_network_plan::PLACE),
        "  /run/systemd/notify w,",
        // What its trace saw it read beyond its plan: what the kernel says
        // of the cards -- under the device tree, whatever slots a machine's
        // cards are in. The accounts its callers' scopes are by it asks of
        // systemd's user database over the multiplexer's socket (decision
        // 0317), a local socket the kernel's AppArmor does not mediate.
        "  /etc/nftables.conf r,",
        "  /etc/ssl/openssl.cnf r,",
        "  /sys/class/net/** r,",
        "  /sys/bus/pci/devices/ r,",
        "  /sys/devices/** r,",
    ] {
        assert!(
            profile.lines().any(|line| line == rule),
            "{rule} in:\n{profile}"
        );
    }
    let unit = text(
        &image,
        &format!("/etc/systemd/system/{NETWORK_MANAGER_UNIT}"),
    );
    let loader = atomos_config::expectations::profiles_loader_unit();
    assert_eq!(
        values_of(&unit, "AppArmorProfile"),
        ["atomos-network-manager"],
        "{unit}"
    );
    for directive in ["Wants", "After"] {
        assert!(
            values_of(&unit, directive)
                .iter()
                .any(|units| units.split_whitespace().any(|named| named == loader)),
            "{directive}={loader} in:\n{unit}"
        );
    }
    let loading = directives(&text(&image, &format!("/etc/systemd/system/{loader}")));
    // Beside the authority's, which every image enforces (decision 0297
    // point 4), in the order of their names.
    let both = format!(
        "/usr/sbin/apparmor_parser --replace --skip-cache -- \
         /etc/apparmor.d/atomos-authority /etc/apparmor.d/atomos-network-manager \
         /etc/apparmor.d/atomos-node-status /etc/apparmor.d/{FRONT} \
         /etc/apparmor.d/atomos-time-synchronised"
    );
    assert_eq!(loading.get("ExecStart"), Some(&both));
    // Where NetworkManager owns the links, the one loader loads the
    // front's profile, the status agent's, the authority's and the
    // waiter's, which every machine runs enforced (decisions 0302 and 0297
    // point 4, D-20261230-0038-3).
    let mut shipped = common::image();
    common::build_into(
        &mut shipped,
        &bound_for(Subsystem::NetworkManager),
        &Nothing,
    );
    assert!(!shipped.exists("/etc/apparmor.d/atomos-network-manager"));
    let loading = directives(&text(&shipped, &format!("/etc/systemd/system/{loader}")));
    let front = format!(
        "/usr/sbin/apparmor_parser --replace --skip-cache -- /etc/apparmor.d/atomos-authority \
         /etc/apparmor.d/atomos-node-status /etc/apparmor.d/{FRONT} \
         /etc/apparmor.d/atomos-time-synchronised"
    );
    assert_eq!(loading.get("ExecStart"), Some(&front));
}

#[test]
fn the_places_its_unit_lets_it_read_are_the_ones_the_program_reads() {
    // Requirement: decision 0411 -- a read the trace shows goes into the
    // program's description: the places the manifest names are the
    // program's own. Technique: model equality with the program's
    // constants. Oracle: atomos-network-manager's own places.
    use atomos_network_manager::{netlink, program};
    assert_eq!(subsystem::KERNEL_LINKS, netlink::DEVICES);
    assert_eq!(
        std::path::Path::new(subsystem::PCI_DEVICES),
        std::path::Path::new(program::SYS).join("bus/pci/devices")
    );
    assert_eq!(
        subsystem::unit().program.readable,
        [
            atomos_network_plan::PLACE.to_owned(),
            subsystem::KERNEL_LINKS.to_owned(),
            subsystem::DEVICE_TREE.to_owned(),
            format!("-{}", subsystem::PCI_DEVICES),
            format!("-{}", subsystem::OPENSSL_CONFIGURATION),
            format!("-{}", atomos_ruleset::FILE),
            format!("-{}", atomos_connection_table::HANDSHAKES),
            format!("-{}", atomos_feeds::floor::SETS),
            // The pods' own addresses `ExplainPacket` reads on a member.
            format!("-{}", atomos_node::pods::DIRECTORY),
        ]
    );
}

#[test]
fn each_directive_of_the_atomos_network_manager_s_unit_is_the_one_decided() {
    // Requirement: decided.md's reconciler section and roadmap M21.3 and
    // M21.4's units (decision 0338 item 3). Technique: one assertion per
    // decided directive, over the unit as systemd reads it. Oracle: the
    // decision's list, and systemd.exec(5)/systemd.service(5)'s spelling.
    let unit = unit_of(&subsystem::unit());
    let said = directives(&unit);
    // The reconciler, by its command's word (its tree's `reconcile`).
    let start = format!("{} reconcile", NETWORK_MANAGER.path);
    for (directive, value) in [
        ("Type", "notify"),
        ("WatchdogSec", "30s"),
        ("User", subsystem::ACCOUNT),
        ("CapabilityBoundingSet", "CAP_NET_ADMIN CAP_NET_RAW"),
        ("AmbientCapabilities", "CAP_NET_ADMIN CAP_NET_RAW"),
        ("RestrictAddressFamilies", "AF_UNIX AF_NETLINK AF_PACKET"),
        ("RuntimeDirectory", "atomos-network-manager"),
        ("FileDescriptorStoreMax", "2"),
        ("NotifyAccess", "main"),
        ("ExecStart", start.as_str()),
    ] {
        assert_eq!(
            said.get(directive).map(String::as_str),
            Some(value),
            "{directive} in:\n{unit}"
        );
    }
    let after: Vec<&str> = unit
        .lines()
        .filter_map(|line| line.strip_prefix("After="))
        .flat_map(str::split_whitespace)
        .collect();
    assert!(after.contains(&"systemd-udev-trigger.service"), "{unit}");
    let before: Vec<&str> = unit
        .lines()
        .filter_map(|line| line.strip_prefix("Before="))
        .flat_map(str::split_whitespace)
        .collect();
    for ordered in ["network.target", "network-online.target"] {
        assert!(before.contains(&ordered), "{ordered} in:\n{unit}");
    }
}

/// Verifies: REQ-NET-665. Technique: partition -- each grant the packet
/// socket of a link's engine needs, the family and the capability, and
/// the IP it is still kept from, over the unit as systemd reads it.
/// Oracle: specification -- packet(7): a packet socket is opened in
/// `AF_PACKET`, by a process holding `CAP_NET_RAW`; `hosting::Host`'s
/// `socket`, which makes each link's and answers `EPERM` without the
/// capability; and systemd.exec(5): `RestrictAddressFamilies=` refuses
/// every family it does not name.
/// Escape: ESC-63.
#[test]
fn the_reconciler_may_make_the_packet_socket_it_hands_each_link_s_engine() {
    let unit = unit_of(&subsystem::unit());
    let said = directives(&unit);
    let words = |directive: &str| -> Vec<String> {
        said.get(directive)
            .into_iter()
            .flat_map(|value| value.split_whitespace())
            .map(str::to_owned)
            .collect()
    };
    for directive in ["CapabilityBoundingSet", "AmbientCapabilities"] {
        assert!(
            words(directive).contains(&"CAP_NET_RAW".to_owned()),
            "{directive} in:\n{unit}"
        );
    }
    assert!(
        words("RestrictAddressFamilies").contains(&"AF_PACKET".to_owned()),
        "{unit}"
    );
    // Nothing over IP: the packet sockets are the one way out it is given.
    for family in ["AF_INET", "AF_INET6"] {
        assert!(
            !words("RestrictAddressFamilies").contains(&family.to_owned()),
            "{family} in:\n{unit}"
        );
    }
    assert_eq!(
        said.get("IPAddressDeny").map(String::as_str),
        Some("any"),
        "{unit}"
    );
}

/// The directives of a unit that run a command, as systemd.service(5)
/// names them.
const COMMAND_LINES: [&str; 7] = [
    "ExecCondition",
    "ExecStartPre",
    "ExecStart",
    "ExecStartPost",
    "ExecReload",
    "ExecStop",
    "ExecStopPost",
];

/// Every command line of a unit `image` holds that starts the atomos
/// Network Manager, each with where it is: the words the program
/// receives after its path, as systemd reads them.
fn network_manager_starts(image: &Rootfs) -> Vec<(String, Vec<String>)> {
    let mut starts = Vec::new();
    for (path, _) in image.under("/etc/systemd/system") {
        let Some(unit) = image
            .read(&format!("/{path}"))
            .and_then(|bytes| std::str::from_utf8(bytes).ok())
        else {
            continue;
        };
        for directive in COMMAND_LINES {
            let commands =
                unit_commands(unit, directive).unwrap_or_else(|why| panic!("/{path}: {why}"));
            for (_, words) in commands {
                if let Some((program, words)) = words.split_first()
                    && program == NETWORK_MANAGER.path
                {
                    starts.push((format!("/{path}: {directive}"), words.to_vec()));
                }
            }
        }
    }
    starts
}

/// Verifies: REQ-ARG-17, REQ-NET-703. Technique: partition -- every
/// command line that starts the atomos Network Manager: its reconciler's
/// unit in the preview's image, and its engines' template. No case's
/// golden copy holds either, so `tests/started.rs`, which reads the golden
/// copies' start lines, reads neither. Oracle: specification -- the
/// program's own command tree, which refuses no word at all as "missing
/// command"; a unit it refuses is a network manager that never starts.
/// Escape: ESC-62.
#[test]
fn every_start_of_the_atomos_network_manager_is_read_by_its_own_tree() {
    let mut engines = Rootfs::new();
    atomos_modules::systemd::install(
        &mut engines,
        atomos_modules::systemd::ID,
        &atomos_modules::network_engines::unit(subsystem::ACCOUNT, 1),
    )
    .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let mut refused = Vec::new();
    let mut commands = BTreeMap::new();
    for image in [previewed(), engines] {
        for (place, words) in network_manager_starts(&image) {
            match started(&COMMAND_LINE, &words) {
                Ok(invocation) => {
                    *commands.entry(invocation.command().name).or_insert(0_usize) += 1;
                }
                Err(why) => refused.push(format!("{place}: {why}")),
            }
        }
    }
    assert_eq!(refused, Vec::<String>::new());
    assert_eq!(
        commands,
        BTreeMap::from([(ENGINE.name, 1), (RECONCILE.name, 1)])
    );
}

/// Verifies: REQ-NET-703. Technique: partition (a path it cannot start
/// without, one another service makes later). Oracle: specification
/// (systemd.exec(5): `ReadOnlyPaths=`, a path prefixed `-` left out while
/// it is not there).
#[test]
fn the_atomos_network_manager_reads_its_plan_its_traced_paths_and_a_member_s_pods_alone() {
    // Its plan, which it does not start without; what its trace saw it
    // read and the ruleset `ExplainPacket` evaluates against; and the pods'
    // own addresses k3s's unit writes once it started, which `ExplainPacket`
    // reads beside the ruleset that includes them -- read-only all.
    let unit = unit_of(&subsystem::unit());
    let read_only: Vec<&str> = unit
        .lines()
        .filter_map(|line| line.strip_prefix("ReadOnlyPaths="))
        .flat_map(str::split_whitespace)
        .collect();
    assert_eq!(
        read_only,
        [
            atomos_network_plan::PLACE.to_owned(),
            subsystem::KERNEL_LINKS.to_owned(),
            subsystem::DEVICE_TREE.to_owned(),
            format!("-{}", subsystem::PCI_DEVICES),
            format!("-{}", subsystem::OPENSSL_CONFIGURATION),
            format!("-{}", atomos_ruleset::FILE),
            format!("-{}", atomos_connection_table::HANDSHAKES),
            format!("-{}", atomos_feeds::floor::SETS),
            format!("-{}", atomos_node::pods::DIRECTORY),
        ],
        "{unit}"
    );
}

#[test]
fn a_machine_that_asks_whoever_answers_is_refused_under_the_preview() {
    // Requirement: decision 0338 item 2 -- no resolver's file linked to one
    // nobody writes: the reconciler learns no resolver before its engines
    // take leases. Technique: partition -- the machine that joins a network
    // somebody else runs. Oracle: the refusal's words.
    let mut config = common::on(
        "networks:\n  - name: office\n    internet: none\n",
        "networks:\n  - network: office\n",
    );
    config.subsystem = Subsystem::AtomosNetworkManager;
    config
        .bind(Machine {
            hostname: "laptop".to_owned(),
            profiles: Vec::new(),
            bound: vec!["office".to_owned()],
            tagged: Vec::new(),
            bonds: Vec::new(),
            sockets: vec![("office".to_owned(), "pci-0000:00:10.0".to_owned())],
        })
        .expect("bound");
    let mut image = common::image();
    let why = common::try_build_into(&mut image, &config, &Nothing).expect_err("refused");
    assert!(
        why.contains(
            "a machine that asks whoever answers on its networks, under the atomos Network \
             Manager, which learns no resolver before its engines take leases (roadmap M21.6)"
        ),
        "{why}"
    );
}

#[test]
#[ignore = "an oracle: needs systemd-analyze, and the mechanism stage runs it"]
#[expect(
    clippy::disallowed_macros,
    reason = "test code writes its own standard error, granted by place as clippy.toml's allow-print-in-tests grants the print lints (ci/owners.tsv)"
)]
fn systemd_analyze_scores_the_atomos_network_manager_s_unit_under_its_ceiling() {
    // Technique: an independent oracle -- systemd's own scoring of the
    // unit as the build writes it. Oracle: the ceiling the booted machine
    // is held to (`hardening:confined/atomos-network-manager.service`),
    // as its unit says the ceiling its walls derive.
    let image = previewed();
    let temporary = scratch("atomos-network-manager-unit-");
    let root = temporary.path();
    laid_out(
        &image,
        &["etc/systemd/system/", "etc/passwd", "etc/group"],
        root,
    );
    let laid = root.join(&NETWORK_MANAGER.path[1..]);
    std::fs::create_dir_all(laid.parent().expect("a directory")).expect("made");
    std::fs::write(&laid, b"").expect("laid");
    let unit = root.join(format!("etc/systemd/system/{NETWORK_MANAGER_UNIT}"));
    let ceiling =
        atomos_modules::systemd::exposure::said(&std::fs::read_to_string(&unit).expect("the unit"))
            .expect("a ceiling")
            .0;
    let scored = || {
        let out = atomos_testkit::run::Run::new("systemd-analyze")
            .args([
                "security".to_owned(),
                "--offline=true".to_owned(),
                format!("--root={}", root.display()),
                format!("--threshold={ceiling}"),
                NETWORK_MANAGER_UNIT.to_owned(),
            ])
            .env("LANG", "C")
            .timeout(atomos_testkit::timeout::Timeout::Start)
            .output()
            .expect("systemd-analyze runs");
        let said = String::from_utf8_lossy(&out.stdout).into_owned();
        let score = said
            .lines()
            .find(|line| line.contains("Overall exposure level"))
            .unwrap_or_else(|| panic!("no overall level in:\n{said}"))
            .to_owned();
        (out.status.success(), score, said)
    };
    let (under, score, said) = scored();
    assert!(under, "over {ceiling}: {score}\n{said}");
    eprintln!("{NETWORK_MANAGER_UNIT}: {score}");
    // The breaker: the same unit given `CAP_SYS_ADMIN` beside its two
    // capabilities crosses the ceiling.
    let written = std::fs::read_to_string(&unit).expect("the unit");
    assert!(
        written.contains("\nCapabilityBoundingSet=CAP_NET_ADMIN CAP_NET_RAW\n"),
        "{written}"
    );
    std::fs::write(
        &unit,
        written.replace(
            "\nCapabilityBoundingSet=CAP_NET_ADMIN CAP_NET_RAW\n",
            "\nCapabilityBoundingSet=CAP_NET_ADMIN CAP_NET_RAW CAP_SYS_ADMIN\n",
        ),
    )
    .expect("the unit, given more");
    let (under, score, said) = scored();
    assert!(
        !under,
        "under {ceiling} with CAP_SYS_ADMIN: {score}\n{said}"
    );
    eprintln!("{NETWORK_MANAGER_UNIT} with CAP_SYS_ADMIN: {score}");
}
