// SPDX-License-Identifier: Apache-2.0

//! The ruleset loaded by the owner against the kernel, in a network of the
//! test process's own, which it administers
//! (`atomos_testkit::network_namespace::administered`): the value of
//! `atomos-netlink`'s `data/nft-netlink/constructs.nft` -- a rule of every
//! construct the firewall module writes -- compiled and loaded in the
//! take's one transaction, over a table of its name nft left unowned, and read back
//! from the kernel as the value; loaded again, changed, over the orphan
//! the last owner left, keeping the elements written into its sets and the
//! chains whose rules are as they were.

use std::collections::BTreeSet;
use std::os::fd::OwnedFd;
use std::process::ExitCode;

use atomos_error::said;
use atomos_firewall::compile::{Compiled, Machine, compile};
use atomos_firewall::declaration::{Declaration, Declared};
use atomos_firewall::owner::{Failed, Owner};
use atomos_netlink::nftables::batch::Ownership;
use atomos_netlink::nftables::rules::{Chain, Dump, Listed};
use atomos_netlink::nftables::sets::{Element, Field, Flags, Key, Set, Value};
use atomos_ruleset::rules::{self, Match, Term};
use atomos_syscall_process::Errno;
use atomos_testkit::namespaces::Test;

use kernel::{commit_on, dumped, held, port_of, socket, table};

#[path = "common/constructs.rs"]
mod constructs;
#[path = "common/declared.rs"]
mod declared;
#[path = "common/kernel.rs"]
mod kernel;

fn main() -> ExitCode {
    atomos_testkit::network_namespace::administered(&[
        Test {
            name: "the_loaded_ruleset_reads_back_from_the_kernel_as_the_value",
            body: the_loaded_ruleset_reads_back_from_the_kernel_as_the_value,
        },
        Test {
            name: "a_reload_keeps_the_sets_elements_and_the_chains_that_are_as_they_were",
            body: a_reload_keeps_the_sets_elements_and_the_chains_that_are_as_they_were,
        },
        Test {
            name: "every_declaration_the_module_builds_loads_and_reads_back_as_its_value",
            body: every_declaration_the_module_builds_loads_and_reads_back_as_its_value,
        },
    ])
}

const PASSWD: &str = "root:x:0:0::/root:/bin/sh\n";

/// The value of the fixture's table, named `name`: its account by name,
/// as the ruleset's reader reads one.
fn constructs_named(name: &str) -> rules::Table {
    let mut table = constructs::value();
    name.clone_into(&mut table.name);
    table
}

fn compiled(table: &rules::Table) -> Compiled {
    compile(
        table,
        &Machine {
            passwd: PASSWD,
            entries: None,
        },
    )
    .expect("compiled")
}

/// The declaration of `compiled`'s sets, none with writers.
fn sets_declared(compiled: &Compiled) -> Declaration {
    Declaration::new(
        compiled.table.clone(),
        compiled
            .sets
            .iter()
            .map(|(set, _)| Declared {
                set: set.clone(),
                writers: BTreeSet::new(),
            })
            .collect(),
    )
    .expect("a declaration")
}

/// The rules of the table `name`, as another socket reads them.
fn rules_of(name: &str) -> Vec<Listed> {
    dumped(&Dump::rules(&table(name)).expect("a name"))
}

/// Verifies: REQ-FIREWALL-206, REQ-FIREWALL-156, REQ-FIREWALL-155.
/// Technique: scenario. Oracle: the kernel's own read-back.
/// Over a table of its name that nft left unowned, with a chain of its
/// own, the owner's take loads the value in one transaction: the table is
/// made again owned and persistent, and the kernel's chains, rules,
/// objects and sets' elements read back as the value -- no drift, the
/// unowned table's chain gone with it.
fn the_loaded_ruleset_reads_back_from_the_kernel_as_the_value() {
    let name = "loaded";
    let stray = socket();
    commit_on(&stray, |batch| {
        batch
            .table(&table(name), Ownership::Shared)
            .expect("written")
            .chain(
                &table(name),
                &Chain {
                    name: "legacy".to_owned(),
                    base: None,
                },
            )
            .expect("written");
    })
    .expect("committed");
    assert!(held(name).is_some_and(|table| !table.owned));
    let ruleset = compiled(&constructs_named(name));
    let mut owner = Owner::take_loading(
        Owner::opened().expect("a socket"),
        sets_declared(&ruleset),
        Some(ruleset.clone()),
    )
    .expect("taken and loaded");
    let taken = held(name).expect("the table");
    assert!(taken.owned && taken.persist, "{taken:?}");
    assert_eq!(taken.owner, Some(port_of(&owner.socket())));
    assert_eq!(owner.drift().expect("read back"), Vec::new());
    assert_eq!(rules_of(name).len(), ruleset.rules.len());
    assert_eq!(ruleset.rules.len(), 57);
}

/// Verifies: REQ-FIREWALL-206, REQ-FIREWALL-156. Technique:
/// state-transition. Oracle: the kernel's own read-back.
/// The value loaded; an element written into its dynamic set while the
/// table is an orphan; the value loaded again by a new owner with the rules
/// of `output` taken away: the element is still there, the rules of every
/// other chain kept by their handles, and the kernel reads back as the new
/// value. Loaded once more with a limit changed, over a chain and a set
/// another wrote into the orphan, every chain's rules are made again -- a
/// rule refers to the limit --, the other's chain and set are taken away,
/// and the element still stays.
fn a_reload_keeps_the_sets_elements_and_the_chains_that_are_as_they_were() {
    let name = "reloaded";
    let mut value = constructs_named(name);
    let first = compiled(&value);
    let owner = Owner::take_loading(
        Owner::opened().expect("a socket"),
        sets_declared(&first),
        Some(first.clone()),
    )
    .expect("taken and loaded");
    drop(owner);
    let key = Key::of(Field::Ipv4);
    let element = Element::of(&key, &[Value::Ipv4([192, 0, 2, 7].into())]).expect("an element");
    let stray = socket();
    commit_on(&stray, |batch| {
        batch
            .add(&table(name), "ssh.admin", std::slice::from_ref(&element))
            .expect("written");
    })
    .expect("committed to the orphan");
    let before = rules_of(name);
    let output = value
        .chains
        .iter_mut()
        .find(|chain| chain.name == "output")
        .expect("the chain");
    output.rules.clear();
    let second = compiled(&value);
    let mut owner = Owner::take_loading(
        Owner::opened().expect("a socket"),
        sets_declared(&second),
        Some(second.clone()),
    )
    .expect("loaded again");
    assert_eq!(owner.drift().expect("read back"), Vec::new());
    assert_eq!(
        owner.elements("ssh.admin").expect("read"),
        vec![element.key.clone()]
    );
    let after = rules_of(name);
    let handles = |rules: &[Listed]| {
        rules
            .iter()
            .filter(|rule| rule.chain != "output")
            .map(|rule| rule.handle)
            .collect::<Vec<_>>()
    };
    assert_eq!(handles(&after), handles(&before), "the other chains kept");
    assert!(after.iter().all(|rule| rule.chain != "output"));
    drop(owner);
    strayed_into(&stray, name, &key);
    value.limits[0].rate.count += 1;
    let third = compiled(&value);
    let mut owner = Owner::take_loading(
        Owner::opened().expect("a socket"),
        sets_declared(&third),
        Some(third.clone()),
    )
    .expect("loaded a third time");
    assert_eq!(owner.drift().expect("read back"), Vec::new());
    assert_eq!(owner.ruleset(), Some(&third));
    assert_eq!(
        owner.elements("ssh.admin").expect("read"),
        vec![element.key.clone()]
    );
    let again = rules_of(name);
    assert_eq!(again.len(), third.rules.len());
    assert!(
        again
            .iter()
            .zip(&after)
            .all(|(again, after)| again.handle != after.handle),
        "every rule made again"
    );
    // The value's sets are the ones its rules look up, as its reader read
    // them.
    assert!(
        value
            .chains
            .iter()
            .flat_map(|chain| &chain.rules)
            .any(|rule| {
                rule.terms.iter().any(|term| {
            matches!(term, Term::Match(Match::Update { set, .. }) if set == "ssh.admin")
        })
            })
    );
}

/// A chain and a set of no value's, named `strayed`, written by `stray`
/// into the orphaned table `name`, its set of `key`.
fn strayed_into(stray: &OwnedFd, name: &str, key: &Key) {
    commit_on(stray, |batch| {
        batch
            .chain(
                &table(name),
                &Chain {
                    name: "strayed".to_owned(),
                    base: None,
                },
            )
            .expect("written")
            .declare(
                &table(name),
                &Set {
                    name: "strayed".to_owned(),
                    key: key.clone(),
                    flags: Flags::default(),
                    timeout: None,
                    size: None,
                    gc_interval: None,
                },
            )
            .expect("written");
    })
    .expect("committed to the orphan");
}

/// Verifies: REQ-FIREWALL-19, REQ-FIREWALL-206, REQ-FIREWALL-156.
/// Technique: scenario, every machine the module's tests and examples
/// build. Oracle: the kernel's own read-back.
/// Each declaration the firewall module builds -- the gateways' sets and
/// thresholds among them -- read as the owner reads it at its start, its
/// writers' accounts on the image, and loaded by an owner of its own with
/// the connection table's size known and not: the kernel reads back every
/// chain, rule, object and set of each as the value, no drift. Each is
/// loaded into a table of its own name, as the owner loads `atomos` on a
/// machine that booted with none; one whose transaction is beyond what a
/// socket may hold without the machine's `CAP_NET_ADMIN` is refused so,
/// and left to the QEMU tests, which load it as root.
fn every_declaration_the_module_builds_loads_and_reads_back_as_its_value() {
    let mut drifted = Vec::new();
    let (mut loaded, mut beyond) = (0, Vec::new());
    for (index, path) in declared::paths().iter().enumerate() {
        let mut written = declared::written(path);
        let passwd = declared::passwd(&written);
        for (take, entries) in [None, Some(1_048_576)].into_iter().enumerate() {
            let name = format!("declared-{index}-{take}");
            for table in &mut written.ruleset.tables {
                name.clone_into(&mut table.name);
            }
            let (declaration, absent) =
                atomos_firewall::file::declaration(&written, &passwd).expect("a declaration");
            assert_eq!(absent, Vec::new(), "{}", path.display());
            let ruleset = compile(
                written.table().expect("one table"),
                &Machine {
                    passwd: &passwd,
                    entries,
                },
            )
            .expect("compiled");
            let mut owner = match Owner::take_loading(
                Owner::opened().expect("a socket"),
                declaration,
                Some(ruleset.clone()),
            ) {
                Ok(owner) => owner,
                // A transaction beyond `net.core.wmem_max`: the owner forces
                // its buffers past it by `CAP_NET_ADMIN` of the machine,
                // which a test's namespace has not -- loaded as root by the
                // machine's QEMU tests instead (decision 0092).
                Err(Failed::Room(errno)) if errno == Errno::PERM => {
                    beyond.push(format!("{} ({entries:?})", path.display()));
                    continue;
                }
                Err(error) => panic!("{}: {}", path.display(), said(&error)),
            };
            let drift = owner.drift().expect("read back");
            if !drift.is_empty() {
                drifted.push(format!("{} ({entries:?}): {drift:?}", path.display()));
            }
            assert_eq!(
                rules_of(&name).len(),
                ruleset.rules.len(),
                "{}",
                path.display()
            );
            loaded += 1;
        }
    }
    assert_eq!(drifted, Vec::<String>::new(), "drifted");
    assert!(
        loaded >= 40,
        "{loaded}, beyond an unprivileged socket: {beyond:?}"
    );
}
