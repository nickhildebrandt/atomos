// SPDX-License-Identifier: Apache-2.0

//! The programs a claim runs on the machine it asks are programs the image
//! carries (archreview-r26 R26-6): derived from every claim's commands by
//! the one reader of them (`expectations::programs`), in every
//! configuration the repository keeps; and each script a shell runs for a
//! claim is one the image's shell, dash, reads.

mod common;

use std::collections::{BTreeMap, BTreeSet};

use atomos_config::expectations::{derive, programs};

use common::configurations;

/// The machines whose image the first base built from recipes is
/// (02-systembase: "the router example built from recipes boots and passes
/// its claims"), as [`configurations`] calls them: the office's gateway,
/// the router of the example projects, and its file server, the server
/// example.
const FIRST_IMAGES: [&str; 2] = ["office/gw01.atomos.yaml", "office/files.atomos.yaml"];

/// The claims of [`FIRST_IMAGES`] that still run a program the first image
/// does not carry, each with those programs: what 03-claimsrunner's typed
/// kinds replace, or the image comes to carry. A claim moved onto a kind of
/// its own leaves this table; one that comes to run another such program
/// fails until it is said here.
const AWAITING_KINDS: &[(&str, &[&str])] = &[
    // A question to a resolver, judged by what it answers: a kind that asks
    // DNS itself.
    ("dns:answers_for_the_world", &["dig"]),
    ("dns:explains_refusals", &["dig"]),
    ("dns:nothing_in_the_clear", &["dig"]),
    ("dns:reaches/149.112.112.112", &["dig"]),
    ("dns:reaches/9.9.9.9", &["dig"]),
    ("dns:refuses_forgeries", &["dig"]),
    ("dns:refuses_rebinding", &["dig"]),
    ("dns:resolves_through_itself", &["dig"]),
    ("dns:threats/feodo", &["dig"]),
    ("dns:threats/feodo/version", &["dig"]),
    ("dns:validates", &["dig"]),
    // The wall behind the resolver, its counter read once names are asked
    // of the resolver: the same kind that asks DNS itself.
    ("firewall:resolver_walled", &["dig"]),
    // A name asked of the network's resolver alone, in a mount namespace of
    // the claim's own, and the addresses it answers held to the machine's:
    // that kind of DNS, and the addresses by netlink.
    ("networks:named/private", &["ip"]),
    // The dial's lines in the journal ordered by awk
    // (`networks::DIALS_WITH_ITS_PASSWORD`): paid by a kind the daemon
    // answers from the journal itself, its entries read in order by
    // `atomos-journal`'s one reader.
    ("networks:pppoe_dials_with_its_password/external", &["awk"]),
    // The kernel's refusal of a 32-bit program, which bash says and dash
    // runs as a script instead.
    ("hardening:kernel/ia32", &["/mnt/i386", "bash"]),
    // A breaker that makes or takes links and rules: a typed breaker would
    // write route netlink as root on the machine, and its tests need a
    // network namespace with CAP_NET_ADMIN, which the gate's test programs
    // are not given -- left for that harness, and said.
    ("ingress:served/private", &["ip"]),
    ("networks:way_out/external", &["ip"]),
    ("networks:way_out/private", &["ip"]),
    // The manual reader, which the first image's list does not name.
    ("manuals:readable", &["man"]),
    ("storage:manual", &["man"]),
    // OpenSSL's own server and client, which a TLS session between them
    // asks the machine's policy of (`system::OPENSSL_POLICY`): the
    // `openssl` program, which the first image's list does not name.
    ("system:openssl-policy", &["openssl"]),
    // Asked from inside a login `su` opens: a kind the daemon answers in
    // the login's session.
    ("memory:logins/account", &["awk"]),
    ("memory:logins/dev_shm", &["awk"]),
    ("memory:logins/each", &["awk"]),
    ("memory:logins/tmp", &["awk"]),
    ("memory:logins/var_tmp", &["awk"]),
    // The host key agent's keys counted (makeshift M4.54).
    ("ssh:host_key_agent", &["awk"]),
    // The reboot witness (`state.rs`'s `outlived`).
    ("state:outlived/var/lib/atomos-feeds", &["awk"]),
    ("state:outlived/var/lib/kea", &["awk"]),
    ("state:outlived/var/lib/systemd/timers", &["awk"]),
    ("state:outlived/var/lib/systemd/timesync", &["awk"]),
    // Direct I/O's module parameter read where awk reads it
    // (`storage::direct_io_off`).
    ("storage:direct_io_off", &["awk"]),
    // The base kept serving while the layer above it is set upon, asked
    // with the layers' words (`layers::PRELUDE`) in bash: paid by a kind the
    // daemon measures itself -- the base's stall and pages read back summed
    // from the cgroup's files where awk sums them, the page size the
    // kernel hands every process (`AT_PAGESZ`) and its clock's ticks a
    // second, which the stolen time is counted in, where getconf says them, the
    // services' runs compared where diff does, and the addresses asked by
    // netlink where ip lists them.
    ("layers:floor", &["awk", "bash", "getconf"]),
    (
        "layers:lower_layers_serve",
        &["awk", "bash", "diff", "getconf", "ip"],
    ),
    ("layers:manager_share", &["awk", "bash", "getconf"]),
    ("layers:tasks_from_the_start", &["awk", "bash", "getconf"]),
    ("layers:killed_in_order", &["awk", "bash", "getconf"]),
    ("layers:workload_bounded", &["awk", "bash", "getconf"]),
    ("layers:workload_unpressed", &["awk", "bash", "getconf"]),
    // Each attack of the exhaustion catalogue, asked with the same words:
    // paid by the same kind, which starts the attack's units in the
    // workload's slice and judges the base as the layers' claims do.
    ("exhaustion:disk_fill", &["awk", "bash", "getconf"]),
    ("exhaustion:file_descriptors", &["awk", "bash", "getconf"]),
    ("exhaustion:fork_bomb", &["awk", "bash", "getconf"]),
    ("exhaustion:log_flood", &["awk", "bash", "getconf"]),
    ("exhaustion:memory_bomb", &["awk", "bash", "getconf"]),
    ("exhaustion:memory_files", &["awk", "bash", "getconf"]),
    ("exhaustion:thread_bomb", &["awk", "bash", "getconf"]),
    // Waits on the boot clock and the kernel's command line, in bash.
    ("target:root/hash", &["bash"]),
    ("target:root/hash_driver", &["awk", "bash"]),
    ("target:root/parity", &["bash"]),
    ("target:root/slot", &["bash"]),
    ("target:root/verified", &["bash"]),
    ("updates:blessed", &["bash"]),
    ("updates:slot", &["bash"]),
    ("updates:unpinned", &["bash"]),
    // An account held off the machine's disks, broken by the account put in
    // the `disk` group, whose line of `/etc/group` awk rewrites: paid by a
    // typed breaker that writes the group file itself.
    ("users:disks_refused/nick", &["awk"]),
];

#[test]
fn every_command_of_every_claim_is_read_by_the_one_reader() {
    let configurations = configurations();
    assert!(configurations.len() > 50, "{}", configurations.len());
    let mut unread = BTreeSet::new();
    let mut programs_found = BTreeSet::new();
    for (name, config) in &configurations {
        for claim in derive(config) {
            match programs::run_by(&claim) {
                Ok(found) => programs_found.extend(found),
                Err(why) => {
                    unread.insert(format!("{} as {name} makes it: {why}", claim.id));
                }
            }
        }
    }
    assert!(
        unread.is_empty(),
        "commands the reader cannot follow:\n{}",
        unread.into_iter().collect::<Vec<_>>().join("\n")
    );
    // The derivation reads what the claims are known to run.
    for known in ["systemctl", "sh", "grep", "nft"] {
        assert!(
            programs_found.contains(known),
            "{known}: {programs_found:?}"
        );
    }
}

#[test]
fn the_first_image_s_claims_run_only_programs_it_carries_but_those_awaiting_their_kinds() {
    let configurations = configurations();
    let mut foreign: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    let mut asked = 0;
    for image in FIRST_IMAGES {
        let (_, config) = configurations
            .iter()
            .find(|(name, _)| name == image)
            .unwrap_or_else(|| panic!("{image} is among the configurations"));
        for claim in derive(config) {
            asked += 1;
            let found = programs::run_by(&claim)
                .unwrap_or_else(|why| panic!("{}: {why}", claim.id))
                .into_iter()
                .filter(|program| !programs::carried(program));
            foreign.entry(claim.id.clone()).or_default().extend(found);
        }
    }
    foreign.retain(|_, programs| !programs.is_empty());
    assert!(asked > 200, "{asked}");
    let awaiting: BTreeMap<String, BTreeSet<String>> = AWAITING_KINDS
        .iter()
        .map(|(id, programs)| {
            (
                (*id).to_owned(),
                programs
                    .iter()
                    .map(|program| (*program).to_owned())
                    .collect(),
            )
        })
        .collect();
    let table: Vec<String> = foreign
        .iter()
        .map(|(id, programs)| {
            let programs: Vec<String> = programs.iter().map(|p| format!("{p:?}")).collect();
            format!("    ({id:?}, &[{}]),", programs.join(", "))
        })
        .collect();
    assert_eq!(
        foreign,
        awaiting,
        "the claims that run a program the image does not carry, as the table is to say \
         them:\n{}",
        table.join("\n")
    );
}

#[test]
fn every_script_a_claim_s_shell_runs_is_one_the_image_s_shell_reads() {
    let mut scripts: BTreeMap<String, String> = BTreeMap::new();
    for (name, config) in &configurations() {
        for claim in derive(config) {
            // A bash script is no first image's but where the register says
            // so (`AWAITING_KINDS`), and the rest stay as they are.
            for (shell, script) in programs::scripts(&claim) {
                if shell != "bash" {
                    scripts
                        .entry(script.into_owned())
                        .or_insert_with(|| format!("{} as {name} makes it", claim.id));
                }
            }
        }
    }
    assert!(scripts.len() > 100, "{}", scripts.len());
    let mut refused = Vec::new();
    for (script, made) in &scripts {
        let read = atomos_testkit::run::command("dash")
            .args(["-n", "-c", script])
            .output()
            .expect("dash, the image's shell, runs here");
        if !read.status.success() {
            refused.push(format!(
                "{made}: {}\n{script}",
                String::from_utf8_lossy(&read.stderr).trim()
            ));
        }
    }
    assert!(
        refused.is_empty(),
        "scripts dash does not read:\n{}",
        refused.join("\n\n")
    );
}
