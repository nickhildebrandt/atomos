// SPDX-License-Identifier: Apache-2.0

//! The owner against the kernel, in a network of the test process's own,
//! which it administers (`atomos_testkit::network_namespace::administered`):
//! the table taken owned and persistent with every declared set, read back
//! as declared; an allowed caller's element landing in its declared set and
//! nowhere else; a refused request changing nothing; another socket --
//! with the privilege root has over the namespace -- refused every change;
//! an owner started again adopting the table with its elements, and told
//! the port of another socket that adopted the orphan first; a set full
//! at its size.

use std::collections::BTreeSet;
use std::process::ExitCode;

use atomos_firewall::admission::{Denied, admitted};
use atomos_firewall::declaration::{Declaration, Declared};
use atomos_firewall::owner::{Drift, Failed, Owner};
use atomos_firewall_interface::call::{Change, Element};
use atomos_firewall_interface::reply::Refusal;
use atomos_netlink::flags::DUMP;
use atomos_netlink::nftables::batch::{Batch, Ownership, Refused};
use atomos_netlink::nftables::sets::{Field, Flags, Key, Set};
use atomos_netlink::nftables::{TableFamily, TableName, Tables};
use atomos_netlink::{Heard, Requests};
use atomos_syscall::net::RecvFlags;
use atomos_syscall::net::netlink::SocketAddrNetlink;
use atomos_testkit::namespaces::Test;

use kernel::{commit_on, held, port_of, socket, table, tables};

#[path = "common/kernel.rs"]
mod kernel;

fn main() -> ExitCode {
    atomos_testkit::network_namespace::administered(&[
        Test {
            name: "the_owner_takes_its_table_owned_and_persistent_with_every_declared_set",
            body: the_owner_takes_its_table_owned_and_persistent_with_every_declared_set,
        },
        Test {
            name: "an_allowed_caller_s_element_lands_in_its_set_and_nowhere_else",
            body: an_allowed_caller_s_element_lands_in_its_set_and_nowhere_else,
        },
        Test {
            name: "another_socket_changes_nothing_of_the_owner_s_table",
            body: another_socket_changes_nothing_of_the_owner_s_table,
        },
        Test {
            name: "an_owner_started_again_adopts_the_table_with_its_elements",
            body: an_owner_started_again_adopts_the_table_with_its_elements,
        },
        Test {
            name: "an_orphan_taken_by_another_socket_is_refused_the_owner_with_its_port",
            body: an_orphan_taken_by_another_socket_is_refused_the_owner_with_its_port,
        },
        Test {
            name: "a_set_holds_its_size_and_no_more",
            body: a_set_holds_its_size_and_no_more,
        },
        Test {
            name: "an_element_in_both_lists_is_there_after_and_a_refresh_keeps_its_new_timeout",
            body: an_element_in_both_lists_is_there_after_and_a_refresh_keeps_its_new_timeout,
        },
        Test {
            name: "a_change_admitted_by_another_declaration_is_refused_before_the_kernel",
            body: a_change_admitted_by_another_declaration_is_refused_before_the_kernel,
        },
        Test {
            name: "a_take_widens_its_buffers_and_is_refused_beyond_the_ceilings_without_the_privilege",
            body:
                a_take_widens_its_buffers_and_is_refused_beyond_the_ceilings_without_the_privilege,
        },
        Test {
            name: "an_owner_taken_again_on_its_kept_socket_holds_the_table_throughout",
            body: an_owner_taken_again_on_its_kept_socket_holds_the_table_throughout,
        },
        Test {
            name: "a_table_no_one_declared_is_drift_with_its_owner_s_port",
            body: a_table_no_one_declared_is_drift_with_its_owner_s_port,
        },
        Test {
            name: "each_call_is_answered_by_the_caller_s_user_and_the_kernel_s_read_back",
            body: each_call_is_answered_by_the_caller_s_user_and_the_kernel_s_read_back,
        },
    ])
}

/// The link agent's user, which may ask for `attested` and `steer`.
const AGENT: u32 = 990;

/// A user on no set's list.
const STRANGER: u32 = 1000;

/// The declaration of `name`: the link attestation's two sets of an
/// address and a port, the agent their writer, and a set no program
/// writes.
fn declaration(name: &str) -> Declaration {
    let pair = || Key::new(vec![Field::Ipv4, Field::Port]).expect("a key");
    let set = |name: &str, key: Key, writers: &[u32]| Declared {
        set: Set {
            name: name.to_owned(),
            key,
            flags: Flags {
                timeout: true,
                ..Flags::default()
            },
            timeout: None,
            size: Some(4),
            gc_interval: None,
        },
        writers: writers.iter().copied().collect::<BTreeSet<_>>(),
    };
    Declaration::new(
        table(name),
        vec![
            set("attested", pair(), &[AGENT]),
            set("steer", pair(), &[AGENT]),
            set("admin", Key::of(Field::Ipv4), &[]),
        ],
    )
    .expect("a declaration")
}

fn change(set: &str, address: &str) -> Change {
    Change {
        set: set.to_owned(),
        add: vec![Element {
            values: vec![address.to_owned(), "51820".to_owned()],
            timeout: Some(600),
        }],
        remove: Vec::new(),
    }
}

/// Verifies: REQ-FIREWALL-231. Technique: state-transition. Oracle:
/// specification, A-9 (the image's tables declared persist and adopted
/// with owner) and the row's read-back.
/// The owner takes its table owned by its socket's port and persistent,
/// with every declared set as declared: the kernel's tables say so to
/// another socket, and the owner's read-back finds no drift.
fn the_owner_takes_its_table_owned_and_persistent_with_every_declared_set() {
    let mut owner = Owner::take(declaration("taken")).expect("taken");
    let held = tables()
        .into_iter()
        .find(|held| held.name == "taken")
        .expect("the table");
    assert!(held.owned && held.persist);
    assert_eq!(held.owner, Some(owner.port().expect("a port")));
    assert_eq!(owner.drift().expect("read back"), Vec::new());
    for set in ["attested", "steer", "admin"] {
        assert_eq!(
            owner.elements(set).expect("read"),
            Vec::<Vec<u8>>::new(),
            "{set}"
        );
    }
}

/// Verifies: REQ-FIREWALL-230, REQ-FIREWALL-231. Technique: partition.
/// Oracle: specification, the contactbriefs addendum (an allow-listed
/// uid's element request lands in its declared set and nowhere else;
/// another uid's, and a request for an undeclared set, are refused).
fn an_allowed_caller_s_element_lands_in_its_set_and_nowhere_else() {
    let declaration = declaration("asked");
    let mut owner = Owner::take(declaration.clone()).expect("taken");
    let asked = change("attested", "192.0.2.7");
    let admitted_change = admitted(&asked, AGENT, &declaration).expect("admitted");
    owner.apply(&admitted_change).expect("held");
    assert_eq!(
        owner.elements("attested").expect("read"),
        [admitted_change.add()[0].key.clone()]
    );
    for other in ["steer", "admin"] {
        assert_eq!(
            owner.elements(other).expect("read"),
            Vec::<Vec<u8>>::new(),
            "{other}"
        );
    }
    assert!(matches!(
        admitted(&asked, STRANGER, &declaration),
        Err(Denied::NotAllowed)
    ));
    assert!(matches!(
        admitted(&change("pods_own", "192.0.2.8"), AGENT, &declaration),
        Err(Denied::Refusal(Refusal::NoSuchSet(_)))
    ));
    assert!(matches!(
        admitted(&change("admin", "192.0.2.8"), AGENT, &declaration),
        Err(Denied::NotAllowed)
    ));
    // Taken away again, it is gone; one taken that the set lacks is none.
    let taken = Change {
        set: "attested".to_owned(),
        add: Vec::new(),
        remove: vec![
            asked.add[0].clone(),
            change("attested", "192.0.2.9").add[0].clone(),
        ],
    };
    owner
        .apply(&admitted(&taken, AGENT, &declaration).expect("admitted"))
        .expect("held");
    assert_eq!(
        owner.elements("attested").expect("read"),
        Vec::<Vec<u8>>::new()
    );
}

/// Verifies: REQ-FIREWALL-231. Technique: state-transition. Oracle:
/// specification, A-9 (no other process, root included, changes or
/// flushes the tables).
/// Another socket of a process with the privilege over the namespace is
/// refused an element, the set emptied and the table declared, with
/// `EPERM`, and the owner's set is as it was.
#[expect(
    clippy::disallowed_methods,
    reason = "its test asks the kernel's packet filter over netlink, the crate's own family (ci/raw-datagram-senders.tsv)"
)]
fn another_socket_changes_nothing_of_the_owner_s_table() {
    let declaration = declaration("guarded");
    let mut owner = Owner::take(declaration.clone()).expect("taken");
    owner
        .apply(&admitted(&change("steer", "192.0.2.1"), AGENT, &declaration).expect("admitted"))
        .expect("held");
    let other = socket();
    let mut requests = Requests::default();
    let elements = admitted(&change("steer", "192.0.2.2"), AGENT, &declaration)
        .expect("admitted")
        .add()
        .to_vec();
    let builds: [fn(&mut Batch<'_>, &[atomos_netlink::nftables::sets::Element]); 3] = [
        |batch: &mut Batch<'_>, elements: &[atomos_netlink::nftables::sets::Element]| {
            batch
                .add(&table("guarded"), "steer", elements)
                .expect("written");
        },
        |batch: &mut Batch<'_>, _: &[atomos_netlink::nftables::sets::Element]| {
            batch.flush(&table("guarded"), "steer").expect("written");
        },
        |batch: &mut Batch<'_>, _: &[atomos_netlink::nftables::sets::Element]| {
            batch
                .table(&table("guarded"), Ownership::Shared)
                .expect("written");
        },
    ];
    for build in builds {
        let mut batch = Batch::new(&mut requests);
        build(&mut batch, &elements);
        let transaction = batch.ended();
        atomos_syscall::net::sendto(&other, transaction.bytes(), &SocketAddrNetlink::new(0, 0))
            .expect("sent");
        let mut buffer = vec![0; 64 * 1024];
        let (size, _) = atomos_syscall::net::recv(&other, &mut buffer, RecvFlags::empty())
            .expect("the refusal");
        let refused = transaction
            .answer()
            .read(&buffer[..size])
            .expect_err("refused");
        assert_eq!(refused.error().errno(), Some(libc::EPERM));
    }
    assert_eq!(owner.elements("steer").expect("read").len(), 1);
    assert_eq!(owner.drift().expect("read back"), Vec::new());
}

/// Verifies: REQ-FIREWALL-231. Technique: state-transition. Oracle:
/// specification, A-9 (the tables declared persist and adopted with
/// owner).
/// An owner that ends leaves its table orphaned with its elements; the
/// next owner adopts it on its own socket, keeping them, and its
/// read-back finds no drift; an owner of another declaration is told
/// the set that differs.
fn an_owner_started_again_adopts_the_table_with_its_elements() {
    let declared = declaration("again");
    let mut first = Owner::take(declared.clone()).expect("taken");
    first
        .apply(&admitted(&change("attested", "192.0.2.3"), AGENT, &declared).expect("admitted"))
        .expect("held");
    drop(first);
    let orphan = tables()
        .into_iter()
        .find(|held| held.name == "again")
        .expect("kept");
    assert!(orphan.persist && !orphan.owned && orphan.owner.is_none());
    // The kernel may give the new socket the port the first one left (a
    // process's first socket is bound to its process's number): the
    // adoption is told by the table's owner again being the socket's.
    let mut second = Owner::take(declared).expect("adopted");
    let adopted = tables()
        .into_iter()
        .find(|held| held.name == "again")
        .expect("kept");
    assert!(adopted.owned && adopted.persist);
    assert_eq!(adopted.owner, Some(second.port().expect("a port")));
    assert_eq!(second.elements("attested").expect("read").len(), 1);
    assert_eq!(second.drift().expect("read back"), Vec::new());
    drop(second);
    // A declaration whose set has another key is refused by the kernel
    // (`EEXIST`); one that lacks a set the table holds says it.
    let mut changed = declaration_with_admin_of(Field::Ipv6, "again");
    let refused = Owner::take(changed.clone()).expect_err("declared otherwise");
    assert!(
        matches!(
            &refused,
            Failed::Refused(Refused::At {
                change: atomos_netlink::nftables::batch::Change::Set(set),
                error,
                ..
            })
                if set == "admin" && error.errno() == Some(libc::EEXIST)
        ),
        "{refused:?}"
    );
    changed = Declaration::new(
        table("again"),
        declaration("again")
            .sets()
            .filter(|declared| declared.set.name != "admin")
            .cloned()
            .collect(),
    )
    .expect("a declaration");
    let refused = Owner::take(changed).expect_err("drift");
    assert!(
        matches!(&refused, Failed::NotHeld(drift) if drift == &[Drift::Undeclared("admin".to_owned())]),
        "{refused:?}"
    );
}

/// Verifies: REQ-FIREWALL-231. Technique: state-transition. Oracle:
/// specification, `nft_table_lookup` and `nf_tables_updtable`: the kernel
/// guards an orphan no more, and gives no owner to a table declared
/// without one.
/// While the table is orphaned another socket changes it and adopts it;
/// the owner started then is refused the table and told the adopter's
/// port; a table declared without an owner is never taken (`EOPNOTSUPP`).
fn an_orphan_taken_by_another_socket_is_refused_the_owner_with_its_port() {
    let declared = declaration("orphan");
    drop(Owner::take(declared.clone()).expect("taken"));
    let other = socket();
    let elements = admitted(&change("steer", "192.0.2.5"), AGENT, &declared)
        .expect("admitted")
        .add()
        .to_vec();
    commit_on(&other, |batch| {
        batch
            .add(&table("orphan"), "steer", &elements)
            .expect("written");
    })
    .expect("an orphan's change taken from any socket");
    commit_on(&other, |batch| {
        batch
            .table(&table("orphan"), Ownership::OwnedPersistent)
            .expect("written");
    })
    .expect("adopted by any socket");
    let address = atomos_syscall::net::getsockname(&other).expect("its address");
    let port = SocketAddrNetlink::try_from(address)
        .expect("a netlink address")
        .port();
    match Owner::take(declared) {
        Err(Failed::Adopted { port: told }) => assert_eq!(told, port),
        taken => panic!("{taken:?}"),
    }
    let shared = socket();
    commit_on(&shared, |batch| {
        batch
            .table(&table("shared"), Ownership::Shared)
            .expect("written");
    })
    .expect("created");
    let refused = Owner::take(declaration("shared")).expect_err("never owned");
    assert!(
        matches!(&refused, Failed::Refused(refused) if refused.error().errno() == Some(libc::EOPNOTSUPP)),
        "{refused:?}"
    );
}

/// Verifies: REQ-FIREWALL-229. Technique: boundary. Oracle:
/// specification, `nft_add_set_elem` (`ENFILE` beyond a set's size).
/// A set with writers holds its size and no more: the elements up to it
/// land; one beyond is refused by the kernel, the whole change with it,
/// and the set keeps what it held.
fn a_set_holds_its_size_and_no_more() {
    let declared = declaration("bounded");
    let mut owner = Owner::take(declared.clone()).expect("taken");
    let change_of = |lasts: std::ops::Range<u8>| Change {
        set: "steer".to_owned(),
        add: lasts
            .map(|last| Element {
                values: vec![format!("192.0.2.{last}"), "51820".to_owned()],
                timeout: None,
            })
            .collect(),
        remove: Vec::new(),
    };
    owner
        .apply(&admitted(&change_of(1..5), AGENT, &declared).expect("admitted"))
        .expect("four held");
    let refused = owner
        .apply(&admitted(&change_of(5..7), AGENT, &declared).expect("admitted"))
        .expect_err("full");
    assert!(
        matches!(&refused, Failed::Refused(refused) if refused.error().errno() == Some(libc::ENFILE)),
        "{refused:?}"
    );
    assert_eq!(owner.elements("steer").expect("read").len(), 4);
}

/// Verifies: REQ-FIREWALL-228, REQ-FIREWALL-231. Technique:
/// state-transition. Oracle: specification, the interface's description
/// ("one in both lists is there after") and `nft_add_set_elem`'s update
/// of an element's timeout.
/// An element both taken away and added by one change is there after it,
/// with the timeout it was added with; added again with another timeout
/// -- the agent's refresh -- it is held with the new one, and the dump says
/// it so.
fn an_element_in_both_lists_is_there_after_and_a_refresh_keeps_its_new_timeout() {
    const FIRST: u32 = 600;
    const REFRESHED: u32 = 1200;
    let declared = declaration("both");
    let mut owner = Owner::take(declared.clone()).expect("taken");
    let asked = |seconds: u32| Element {
        values: vec!["192.0.2.9".to_owned(), "51820".to_owned()],
        timeout: Some(seconds),
    };
    owner
        .apply(&admitted(&change("attested", "192.0.2.8"), AGENT, &declared).expect("admitted"))
        .expect("held");
    let both = Change {
        set: "attested".to_owned(),
        add: vec![asked(FIRST)],
        remove: vec![asked(FIRST)],
    };
    owner
        .apply(&admitted(&both, AGENT, &declared).expect("admitted"))
        .expect("held after both");
    let key = admitted(&both, AGENT, &declared).expect("admitted").add()[0]
        .key
        .clone();
    assert_eq!(owner.elements("attested").expect("read").len(), 2);
    assert!(owner.elements("attested").expect("read").contains(&key));
    let refresh = Change {
        set: "attested".to_owned(),
        add: vec![asked(REFRESHED)],
        remove: Vec::new(),
    };
    owner
        .apply(&admitted(&refresh, AGENT, &declared).expect("admitted"))
        .expect("held with its new timeout");
    let other = socket();
    let held = dumped_elements(&other, "both", "attested");
    let refreshed = held
        .iter()
        .find(|held| held.element.key == key)
        .expect("there");
    assert_eq!(
        refreshed.element.timeout,
        Some(std::time::Duration::from_secs(u64::from(REFRESHED)))
    );
}

/// Verifies: REQ-FIREWALL-230. Technique: partition. Oracle:
/// specification, the owner's own declaration.
/// A change admitted against another declaration reaches no kernel where
/// the owner's declares its set otherwise: a set the owner does not
/// declare, one no program writes, and one of another key are refused
/// before any transaction, and the sets hold what they held.
fn a_change_admitted_by_another_declaration_is_refused_before_the_kernel() {
    let declared = declaration("strange");
    let mut owner = Owner::take(declared).expect("taken");
    let set = |name: &str, key: Key| Declared {
        set: Set {
            name: name.to_owned(),
            key,
            flags: Flags::default(),
            timeout: None,
            size: Some(4),
            gc_interval: None,
        },
        writers: BTreeSet::from([AGENT]),
    };
    let other = Declaration::new(
        table("strange"),
        vec![
            set("macs", Key::of(Field::Ether)),
            set("admin", Key::of(Field::Ipv4)),
            set("steer", Key::of(Field::Ipv4)),
        ],
    )
    .expect("another declaration");
    for (name, value) in [
        ("macs", "02:00:5e:10:00:01"),
        ("admin", "192.0.2.1"),
        ("steer", "192.0.2.1"),
    ] {
        let asked = Change {
            set: name.to_owned(),
            add: vec![Element {
                values: vec![value.to_owned()],
                timeout: None,
            }],
            remove: Vec::new(),
        };
        let refused = owner
            .apply(&admitted(&asked, AGENT, &other).expect("admitted there"))
            .expect_err("not as the owner declares it");
        assert!(
            matches!(&refused, Failed::Undeclared(set) if set == name),
            "{refused:?}"
        );
    }
    for name in ["admin", "steer"] {
        assert_eq!(owner.elements(name).expect("read"), Vec::<Vec<u8>>::new());
    }
}

/// The declaration of `name` with `count` sets no program writes, each of
/// a name of the longest `nf_tables` holds.
fn with_sets(name: &str, count: usize) -> Declaration {
    Declaration::new(
        table(name),
        (0..count)
            .map(|number| Declared {
                set: Set {
                    name: format!("{number:0>255}"),
                    key: Key::of(Field::Ipv4),
                    flags: Flags::default(),
                    timeout: None,
                    size: None,
                    gc_interval: None,
                },
                writers: BTreeSet::new(),
            })
            .collect(),
    )
    .expect("a declaration")
}

/// Verifies: REQ-NETLINK-46, REQ-FIREWALL-231. Technique: fault-injection.
/// Oracle: specification, socket(7) and the acknowledgements' room.
/// A take whose answers need more than the socket keeps by default widens
/// its receive queue within the system's ceiling and is taken whole; one
/// whose batch or answers need more than the ceilings is refused its room
/// (`EPERM`) before anything is sent, in a namespace whose privilege is
/// not the machine's, and the table is not there.
fn a_take_widens_its_buffers_and_is_refused_beyond_the_ceilings_without_the_privilege() {
    let mut owner = Owner::take(with_sets("roomy", 300)).expect("taken in widened room");
    assert_eq!(owner.drift().expect("read back"), Vec::new());
    for (name, count) in [("answers", 700), ("batch", 1400)] {
        let refused = Owner::take(with_sets(name, count)).expect_err("beyond the ceilings");
        assert!(
            matches!(refused, Failed::Room(errno) if errno.raw_os_error() == libc::EPERM),
            "{name}: {refused:?}"
        );
        assert!(tables().iter().all(|held| held.name != name), "{name}");
    }
}

/// The elements of `set` of the table `name`, read on `socket`.
#[expect(
    clippy::disallowed_methods,
    reason = "its test asks the kernel's packet filter over netlink, the crate's own family (ci/raw-datagram-senders.tsv)"
)]
fn dumped_elements(
    socket: &std::os::fd::OwnedFd,
    name: &str,
    set: &str,
) -> Vec<atomos_netlink::nftables::sets::Held> {
    let request = Requests::default().framed(
        &atomos_netlink::nftables::sets::SetElements::of(&table(name), set).expect("names"),
        DUMP,
    );
    atomos_syscall::net::sendto(socket, request.bytes(), &SocketAddrNetlink::new(0, 0))
        .expect("sent");
    let mut answer = request.answer();
    let mut buffer = vec![0; 64 * 1024];
    let mut read = Vec::new();
    loop {
        let (size, _) = atomos_syscall::net::recv(socket, &mut buffer, RecvFlags::empty())
            .expect("queued before this receive");
        if answer
            .read(
                &buffer[..size],
                |list: atomos_netlink::nftables::sets::Elements| read.extend(list.elements),
            )
            .expect("the elements")
            == Heard::Dumped
        {
            return read;
        }
    }
}

/// The declaration of `name` with `admin` keyed by `field`.
fn declaration_with_admin_of(field: Field, name: &str) -> Declaration {
    Declaration::new(
        table(name),
        declaration(name)
            .sets()
            .map(|declared| {
                let mut declared = declared.clone();
                if declared.set.name == "admin" {
                    declared.set.key = Key::of(field);
                }
                declared
            })
            .collect(),
    )
    .expect("a declaration")
}

/// Verifies: REQ-FIREWALL-155, REQ-FIREWALL-231. Technique:
/// state-transition. Oracle: specification, decision 0450 point 1 (the
/// socket kept across a restart closes the orphan's window).
/// An owner's socket kept -- as systemd's store keeps it -- while the
/// owner ends keeps the table owned by its port, which no other socket may
/// change; the next owner taken on it -- what the first left unread on
/// it taken away first -- holds the table with its elements and the same
/// port, never an orphan between; a socket of another
/// protocol is refused before the kernel is asked, and the table stays
/// owned.
#[expect(
    clippy::disallowed_methods,
    reason = "its test asks the kernel's packet filter over netlink, the crate's own family (ci/raw-datagram-senders.tsv)"
)]
fn an_owner_taken_again_on_its_kept_socket_holds_the_table_throughout() {
    let declared = declaration("kept");
    let opened = Owner::opened().expect("a socket");
    let kept = opened.try_clone().expect("kept");
    let mut first = Owner::take_on(opened, declared.clone()).expect("taken");
    let port = first.port().expect("a port");
    assert_eq!(port, port_of(&kept));
    assert_eq!(first.found(), None, "a table no socket owned");
    first
        .apply(&admitted(&change("steer", "192.0.2.3"), AGENT, &declared).expect("admitted"))
        .expect("held");
    drop(first);
    let between = held("kept").expect("the table");
    assert!(between.owned && between.persist, "{between:?}");
    assert_eq!(between.owner, Some(port));
    let elements = admitted(&change("steer", "192.0.2.4"), AGENT, &declared)
        .expect("admitted")
        .add()
        .to_vec();
    let refused = commit_on(&socket(), |batch| {
        batch
            .add(&table("kept"), "steer", &elements)
            .expect("written");
    })
    .expect_err("refused to another socket while the kept one is open");
    assert_eq!(refused.error().errno(), Some(libc::EPERM));
    // The first owner ended between a request and its answer: what it
    // left unread is no answer of the next one's.
    let request = Requests::default().framed(&Tables, DUMP);
    atomos_syscall::net::sendto(&kept, request.bytes(), &SocketAddrNetlink::new(0, 0))
        .expect("sent");
    let mut again = Owner::take_on(kept, declared.clone()).expect("taken again");
    assert_eq!(again.port().expect("a port"), port);
    assert_eq!(
        again.found(),
        Some(port),
        "owned by its own socket throughout"
    );
    assert_eq!(held("kept").and_then(|held| held.owner), Some(port));
    assert_eq!(again.drift().expect("read back"), Vec::new());
    assert_eq!(
        again.elements("steer").expect("read"),
        [admitted(&change("steer", "192.0.2.3"), AGENT, &declared)
            .expect("admitted")
            .add()[0]
            .key
            .clone()]
    );
    let (stream, _peer) = std::os::unix::net::UnixStream::pair().expect("a pair");
    assert!(matches!(
        Owner::take_on(stream.into(), declared),
        Err(Failed::Socket(errno)) if errno == atomos_syscall_process::Errno::PROTONOSUPPORT
    ));
    assert_eq!(held("kept").and_then(|held| held.owner), Some(port));
}

/// Verifies: REQ-FIREWALL-156. Technique: partition, a table of another
/// family of the declared name, one owned by another socket, and the
/// declared one. Oracle: specification, decision 0450's consequences (a
/// table no one declared is drift once the whole namespace is listed).
/// The owner's report says every table of the namespace no one declared,
/// with the port of the socket that owns it, and the declared table as
/// declared says nothing; once they are gone it says nothing again.
fn a_table_no_one_declared_is_drift_with_its_owner_s_port() {
    let mut owner = Owner::take(declaration("reported")).expect("taken");
    let others = socket();
    commit_on(&others, |batch| {
        batch
            .table(
                &TableName {
                    family: TableFamily::Ipv4,
                    name: "reported".to_owned(),
                },
                Ownership::Owned,
            )
            .expect("written");
    })
    .expect("created");
    let report = owner.report().expect("read back");
    let stray = Drift::Table {
        table: TableName {
            family: TableFamily::Ipv4,
            name: "reported".to_owned(),
        },
        owner: Some(port_of(&others)),
    };
    assert!(report.contains(&stray), "{report:?}");
    assert!(
        !report.iter().any(|drift| matches!(
            drift,
            Drift::Table { table, .. } if table.family == TableFamily::Inet && table.name == "reported"
        )),
        "{report:?}"
    );
    // The table owned by the other socket goes with it, not persistent.
    drop(others);
    assert!(!owner.report().expect("read back").contains(&stray));
}

/// Verifies: REQ-FIREWALL-157, REQ-FIREWALL-230, REQ-FIREWALL-231.
/// Technique: decision-table, each caller and each answer. Oracle:
/// specification, the interface's description and decision 0450 point 4.
/// A writer's change is held and said with its counts; another user's is
/// refused `PermissionDenied` before the set is looked for; a set the
/// build did not declare is `NoSuchSet`, a text no value of the key
/// `ValueRefused`, a change the kernel refuses `NotApplied` with its errno
/// (a full set, `ENFILE`); a call of Varlink's own interface is answered
/// by it; each refusal is said with the caller's uid.
fn each_call_is_answered_by_the_caller_s_user_and_the_kernel_s_read_back() {
    use atomos_firewall::server::answered;
    use atomos_firewall_interface::call;
    use atomos_journal::Priority;

    let declared = declaration("served");
    let mut owner = Owner::take(declared).expect("taken");
    let mut asked = |change: &Change, uid| {
        let answer = answered(&call::call(change), uid, &mut owner);
        // Refusals of the caller's change, and only they, are the
        // caller's refusals: none of the owner's own failures comes here.
        assert_eq!(answer.refused, answer.reply.error.is_some(), "{answer:?}");
        (
            answer.reply.error.clone(),
            answer.reply.parameters.clone(),
            answer
                .said
                .map(|(priority, message, line)| (priority, message.id, line)),
        )
    };
    let (error, _, said) = asked(&change("steer", "192.0.2.10"), AGENT);
    assert_eq!(error, None);
    assert_eq!(
        said,
        Some((
            Priority::Info,
            "firewall-change-held",
            "set \"steer\" holds the change uid 990 asked: 1 added, 0 taken away".to_owned()
        ))
    );
    let (error, _, said) = asked(&change("steer", "192.0.2.11"), STRANGER);
    assert_eq!(
        error.as_deref(),
        Some("org.varlink.service.PermissionDenied")
    );
    assert_eq!(
        said,
        Some((
            Priority::Notice,
            "firewall-change-refused",
            "a change asked by uid 1000 was refused: uid 1000 writes no set the build declares, \
             or not set \"steer\""
                .to_owned()
        ))
    );
    let (error, _, _) = asked(&change("admin", "192.0.2.11"), AGENT);
    assert_eq!(
        error.as_deref(),
        Some("org.varlink.service.PermissionDenied")
    );
    let (error, parameters, said) = asked(&change("stear", "192.0.2.11"), AGENT);
    assert_eq!(error.as_deref(), Some("de.ts13.atomos.Firewall.NoSuchSet"));
    assert_eq!(
        parameters.get("set").and_then(|set| set.as_str()),
        Some("stear")
    );
    assert_eq!(
        said.map(|said| said.2),
        Some(
            "a change asked by uid 990 was refused: the build declares no set \"stear\"".to_owned()
        )
    );
    let (error, _, said) = asked(&change("steer", "192.0.2.256"), AGENT);
    assert_eq!(
        error.as_deref(),
        Some("de.ts13.atomos.Firewall.ValueRefused")
    );
    assert_eq!(
        said.map(|said| said.2),
        Some(
            "a change asked by uid 990 was refused: value 1 of element 1 is no value of the set's \
             key"
            .to_owned()
        )
    );
    // The set holds 4: three more fill it, and the fifth is refused whole.
    for last in 12..15 {
        let (error, _, _) = asked(&change("steer", &format!("192.0.2.{last}")), AGENT);
        assert_eq!(error, None);
    }
    let (error, parameters, said) = asked(&change("steer", "192.0.2.15"), AGENT);
    assert_eq!(error.as_deref(), Some("de.ts13.atomos.Firewall.NotApplied"));
    assert_eq!(
        parameters.get("errno").and_then(atomos_json::Value::as_i64),
        Some(i64::from(libc::ENFILE))
    );
    let (priority, _, line) = said.expect("said");
    assert_eq!(priority, Priority::Notice);
    assert!(
        line.starts_with("a change asked by uid 990 was refused: "),
        "{line}"
    );
    varlink_s_own_calls_are_answered(&mut owner);
}

/// A call of Varlink's own interface answered by `owner`'s server, by any
/// user, and said nowhere; a method the interface does not have refused.
fn varlink_s_own_calls_are_answered(owner: &mut Owner) {
    use atomos_firewall::server::answered;
    use atomos_varlink::message::Call;

    let info = answered(
        &Call::new("org.varlink.service.GetInfo", atomos_json::Map::new()),
        STRANGER,
        owner,
    );
    assert_eq!(info.reply.error, None);
    assert!(info.said.is_none() && !info.refused);
    let unknown = answered(
        &Call::new("de.ts13.atomos.Firewall.Flush", atomos_json::Map::new()),
        AGENT,
        owner,
    );
    assert_eq!(
        unknown.reply.error.as_deref(),
        Some("org.varlink.service.MethodNotFound")
    );
    assert!(
        unknown.refused,
        "a call of no method of its is the caller's refusal"
    );
}
