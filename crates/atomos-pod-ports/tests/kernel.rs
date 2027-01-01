// SPDX-License-Identifier: Apache-2.0

//! The plugin against the kernel, in a network of the test process's own,
//! which it administers (`atomos_testkit::network_namespace::administered`):
//! a bridge `cni0` with a pod's wire as its port, the table of the bridge's
//! family and its set declared over netlink as the firewall declares them,
//! and `ADD`, `CHECK`, `GC` and `DEL` run against them, the set read back
//! after each; before the table is there, `DEL` and `GC` find nothing to
//! take away and `ADD` is refused.
//!
//! **What the kernel requires.** A process with more than one thread is
//! refused a user namespace (`unshare(2)`), and libtest's harness starts
//! its threads before any test runs: the target is `harness = false`, and
//! its `main` enters the namespace on the one thread there is, then hands
//! the tests to the harness of decision 0104, `atomos-test-harness`.

use std::collections::BTreeSet;
use std::os::unix::fs::DirBuilderExt as _;
use std::path::Path;
use std::process::ExitCode;

use atomos_firewall::socket::Socket;
use atomos_netlink::nftables::batch::{Batch, Ownership};
use atomos_netlink::nftables::sets::{Flags, Set};
use atomos_netlink::route::{self, KernelKind};
use atomos_netlink::{InfoKind, LinkMessage, RouteNetlinkMessage};
use atomos_pod_ports::attachment::Attachment;
use atomos_pod_ports::binding::{self, Binding};
use atomos_pod_ports::directory::{Directory, Files};
use atomos_pod_ports::environment::{Command, Environment};
use atomos_pod_ports::kernel::{self, Kernel, Netlink};
use atomos_pod_ports::plugin::{Answer, answered};
use atomos_pod_ports::request;
use atomos_syscall::net::netlink::{NETFILTER, ROUTE};
use atomos_testkit::namespaces::Test;

fn main() -> ExitCode {
    atomos_testkit::network_namespace::administered(&[Test {
        name: "a_pod_s_port_is_held_in_the_kernel_s_set_from_add_to_del_and_gc",
        body: a_pod_s_port_is_held_in_the_kernel_s_set_from_add_to_del_and_gc,
    }])
}

/// The port the seed's previous result names, and its pod's end.
const PORT: &str = "veth59fa7aa1";

/// The seed `name` of the fuzz target `read_cni_request`.
fn seed(name: &str) -> Vec<u8> {
    std::fs::read(format!(
        "{}/../../fuzz/corpus/read_cni_request/{name}",
        env!("CARGO_MANIFEST_DIR")
    ))
    .expect("a seed")
}

/// What `command` of the pod `4f1c0e9a` answers with the configuration
/// `input`, against the kernel and `directory`.
fn asked(command: Command, input: &[u8], directory: &Path) -> Answer {
    let environment = Environment {
        command,
        attachment: command
            .of_one_attachment()
            .then(|| Attachment::new("4f1c0e9a", "eth0").expect("an attachment")),
    };
    answered(
        Ok(environment),
        Ok(input.to_vec()),
        Netlink::open,
        &Directory::at(directory),
    )
}

/// Whether the bridge `cni0` learns the sources of link-local frames, as
/// its link's dump says on a socket of the test's own.
fn learning() -> Option<bool> {
    let mut socket = Socket::open(ROUTE).expect("a socket");
    let links: Vec<RouteNetlinkMessage> = socket
        .dumped(&RouteNetlinkMessage::GetLink(LinkMessage::default()))
        .expect("the links");
    links
        .iter()
        .filter_map(route::link_in)
        .find_map(|link| match link.kind {
            KernelKind::Bridge {
                link_local_learning,
                ..
            } if link.name == "cni0" => link_local_learning,
            _ => None,
        })
}

/// The elements the set holds, read on a socket of the test's own.
fn held() -> Vec<Vec<u8>> {
    let mut kernel = Netlink::open().expect("the kernel");
    let mut keys = kernel
        .elements()
        .expect("the set")
        .into_iter()
        .map(|element| element.key)
        .collect::<Vec<_>>();
    keys.sort();
    keys
}

/// The table of the bridge's family and its set, declared as the firewall
/// declares them: shared, the set of no flags.
fn declared() {
    let mut socket = Socket::open(NETFILTER).expect("a socket");
    let table = kernel::table();
    let mut batch = Batch::new(socket.requests());
    batch
        .table(&table, Ownership::Shared)
        .expect("a table")
        .declare(
            &table,
            &Set {
                name: atomos_pod_ports_definition::SET.to_owned(),
                key: binding::key().expect("the key"),
                flags: Flags::default(),
                timeout: None,
                size: None,
            },
        )
        .expect("a set");
    let transaction = batch.ended();
    socket.commit(&transaction).expect("declared");
}

/// Verifies: REQ-FIREWALL-234. Technique: scenario. Oracle: observation.
/// Decided by: the kernel's own set and links, read back. Before the table is
/// declared, `DEL` and `GC` succeed with nothing to take away and `ADD` is
/// refused with the plugin's code 100, the bridge learning no link-local source
/// from it on. Once it is: `ADD` puts the pod's element into the set and its
/// file into the directory; `CHECK` holds both; the bridge's ports are its
/// pod's wire alone; `GC` keeps what the runtime holds and takes away an
/// element of a port the bridge no longer has; `DEL` takes the file and the
/// element away, again idempotently, and `CHECK` then fails.
fn a_pod_s_port_is_held_in_the_kernel_s_set_from_add_to_del_and_gc() {
    let made = |done: Result<(), atomos_testkit::card::Error>| {
        done.unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    };
    made(atomos_testkit::card::made("cni0", InfoKind::Bridge));
    made(atomos_testkit::card::wire(PORT, "eth0pod"));
    made(atomos_testkit::card::attached(PORT, "cni0"));
    let temporary = tempfile::TempDir::new_in(env!("CARGO_TARGET_TMPDIR")).expect("a directory");
    let directory = temporary.path().join("pods");
    // Made as systemd makes nftables.service's runtime directory, 0700.
    std::fs::DirBuilder::new()
        .mode(0o700)
        .create(&directory)
        .expect("the pods' directory");
    let added = seed("added.json");
    let collected = seed("collected.json");
    // A bridge made learns the sources of link-local frames, as Linux
    // makes every bridge.
    assert_eq!(learning(), Some(true));
    // No table yet: not available, nothing to take away, and nothing to
    // add to -- the file an `ADD` refused wrote taken away again; the
    // bridge learns no link-local source from that `ADD` on.
    let status = br#"{"cniVersion": "1.1.0"}"#;
    let unavailable = asked(Command::Status, status, &directory);
    assert!(
        unavailable.output.contains("\"code\":50"),
        "{}",
        unavailable.output
    );
    assert_eq!(asked(Command::Delete, &added, &directory).status, 0);
    assert_eq!(asked(Command::Collect, &collected, &directory).status, 0);
    let refused = asked(Command::Add, &added, &directory);
    assert_eq!(refused.status, 1);
    assert!(
        refused.output.contains("\"code\":100"),
        "{}",
        refused.output
    );
    assert_eq!(
        Directory::at(&directory).names().expect("listed"),
        Vec::<String>::new()
    );
    assert_eq!(learning(), Some(false));
    declared();
    assert_eq!(asked(Command::Status, status, &directory).status, 0);
    let answer = asked(Command::Add, &added, &directory);
    assert_eq!(answer.status, 0, "{}", answer.output);
    let request = request::read(&added).expect("the seed");
    let binding = Binding::of(&request.previous.expect("a result"), "cni0", |port| {
        port == PORT
    })
    .expect("a binding");
    let element = binding.element().expect("an element");
    assert_eq!(held(), std::slice::from_ref(&element.key));
    let files = Directory::at(&directory);
    assert_eq!(
        files.contents("4f1c0e9a.eth0.nft").expect("read"),
        Some(binding.file(&Attachment::new("4f1c0e9a", "eth0").expect("an attachment")))
    );
    assert_eq!(asked(Command::Check, &added, &directory).status, 0);
    let mut kernel = Netlink::open().expect("the kernel");
    assert_eq!(
        kernel.ports("cni0").expect("the links"),
        BTreeSet::from([PORT.as_bytes().to_vec()])
    );
    assert_eq!(kernel.ports("none0").expect("the links"), BTreeSet::new());
    // Again, the bridge already learning none, it is left as it is; a
    // bridge that is not there is said.
    kernel.unlearned("cni0").expect("unlearned");
    assert_eq!(learning(), Some(false));
    assert!(matches!(
        kernel.unlearned("none0"),
        Err(kernel::Error::Learning)
    ));
    // An element of a port the bridge no longer has, and a file of an
    // attachment the runtime no longer holds: `GC` takes both away.
    let mut gone = element.clone();
    gone.key[..16].copy_from_slice(b"vethgone\0\0\0\0\0\0\0\0");
    assert_eq!(binding::port_of(&gone), Some(b"vethgone".to_vec()));
    kernel.add(&gone).expect("added");
    files
        .write("dead0001.eth0.nft", "# gone\n")
        .expect("written");
    assert_eq!(held().len(), 2);
    assert_eq!(asked(Command::Collect, &collected, &directory).status, 0);
    assert_eq!(held(), std::slice::from_ref(&element.key));
    assert_eq!(files.names().expect("listed"), ["4f1c0e9a.eth0.nft"]);
    for _ in 0..2 {
        assert_eq!(
            asked(Command::Delete, &added, &directory),
            Answer {
                output: String::new(),
                status: 0
            }
        );
        assert_eq!(held(), Vec::<Vec<u8>>::new());
        assert_eq!(files.names().expect("listed"), Vec::<String>::new());
    }
    let unheld = asked(Command::Check, &added, &directory);
    assert!(unheld.output.contains("\"code\":101"), "{}", unheld.output);
    // A `DEL` without a previous result takes the element its file holds.
    assert_eq!(asked(Command::Add, &added, &directory).status, 0);
    assert_eq!(held(), std::slice::from_ref(&element.key));
    let bare = br#"{"cniVersion": "1.1.0", "bridge": "cni0"}"#;
    assert_eq!(asked(Command::Delete, bare, &directory).status, 0);
    assert_eq!(held(), Vec::<Vec<u8>>::new());
}
