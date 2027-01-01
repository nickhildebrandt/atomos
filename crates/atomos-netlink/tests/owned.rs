// SPDX-License-Identifier: Apache-2.0

//! `nf_tables`' own answers to transactions framed by `atomos-netlink`, in
//! a network of the test process's own, which it administers
//! (`atomos_testkit::network_namespace::administered`): a table owned by
//! the socket that declared it refuses every change from another and is
//! read by any; it goes with its socket, or, persistent, stays orphaned
//! until a socket adopts it; a batch refused at any change changes
//! nothing; a set declared again keeps its elements; ten thousand
//! elements land in one transaction of several messages; ranges,
//! timeouts and a set of ranges of a concatenation read back as written;
//! a transaction as large as its room says the socket's buffers hold is
//! answered whole, one larger refused at its send; a ruleset -- sets,
//! objects, chains and a rule of every construct the firewall module
//! writes, each with its sets of its own -- lands in one transaction and
//! reads back as it was sent; a rule is taken away by its handle and
//! others placed after a kept one in one transaction, in their order; and
//! a ruleset's transaction refused leaves the rules as they were.
//!
//! The kernel answers a batch within the `sendmsg` that carries it
//! (`nfnetlink_rcv_batch` runs in the sender's context) and a dump's next
//! part within the receive before it, so the sockets never wait: an
//! answer that has not come when it is read fails at once (CONTRIBUTING
//! §5d rules 35, 38).

mod common;

use std::collections::{BTreeMap, BTreeSet};
use std::net::{Ipv4Addr, Ipv6Addr};
use std::os::fd::OwnedFd;
use std::process::ExitCode;
use std::time::Duration;

use atomos_netlink::flags::DUMP;
use atomos_netlink::nftables::batch::{
    ANSWER_ROOM, Batch, Change, Ownership, Refused, Transaction,
};
use atomos_netlink::nftables::expressions::{
    Expression, Limit, ObjectKind, SetReference, Unit, Verdict,
};
use atomos_netlink::nftables::rules::{
    Base, Chain, ChainKind, Dump, Hook, Listed, Named, Object, Policy, Position, ReadChain,
    ReadObject, Rule, Timeouts,
};
use atomos_netlink::nftables::sets::{
    self, Element, Elements, Field, Flags, Key, Range, Read, Set, SetElements, Sets, Value,
};
use atomos_netlink::nftables::{NfTables, Table, TableFamily, TableName, Tables};
use atomos_netlink::{Heard, Payload, Readable, Requests};
use atomos_syscall::net::netlink::{NETFILTER, SocketAddrNetlink, Switch};
use atomos_syscall::net::sockopt;
use atomos_syscall::net::{RecvFlags, Waiting};
use atomos_testkit::namespaces::Test;

fn main() -> ExitCode {
    atomos_testkit::network_namespace::administered(&[
        Test {
            name: "an_owned_table_refuses_every_change_from_another_socket_and_is_read_by_any",
            body: an_owned_table_refuses_every_change_from_another_socket_and_is_read_by_any,
        },
        Test {
            name: "an_owned_table_goes_with_its_socket_and_a_persistent_one_is_adopted",
            body: an_owned_table_goes_with_its_socket_and_a_persistent_one_is_adopted,
        },
        Test {
            name: "a_batch_refused_at_any_change_changes_nothing",
            body: a_batch_refused_at_any_change_changes_nothing,
        },
        Test {
            name: "a_set_declared_again_keeps_its_elements_and_one_declared_otherwise_is_refused",
            body: a_set_declared_again_keeps_its_elements_and_one_declared_otherwise_is_refused,
        },
        Test {
            name: "ten_thousand_elements_land_in_one_transaction_and_read_back",
            body: ten_thousand_elements_land_in_one_transaction_and_read_back,
        },
        Test {
            name: "ranges_and_timeouts_read_back_as_written",
            body: ranges_and_timeouts_read_back_as_written,
        },
        Test {
            name: "a_transaction_is_answered_whole_within_its_room_and_refused_beyond_it",
            body: a_transaction_is_answered_whole_within_its_room_and_refused_beyond_it,
        },
        Test {
            name: "a_ruleset_lands_in_one_transaction_and_reads_back_as_it_was_sent",
            body: a_ruleset_lands_in_one_transaction_and_reads_back_as_it_was_sent,
        },
        Test {
            name: "a_rule_is_taken_by_its_handle_and_others_placed_after_a_kept_one_in_order",
            body: a_rule_is_taken_by_its_handle_and_others_placed_after_a_kept_one_in_order,
        },
        Test {
            name: "a_ruleset_s_transaction_refused_leaves_the_rules_as_they_were",
            body: a_ruleset_s_transaction_refused_leaves_the_rules_as_they_were,
        },
    ])
}

/// A socket of `nf_tables`: its own numbers, bound, never waiting, asking
/// the kernel to say why it refuses and to echo no refused request whole.
struct Socket {
    socket: OwnedFd,
    requests: Requests,
}

impl Socket {
    fn new() -> Self {
        let socket =
            atomos_syscall::net::netlink::socket(NETFILTER, Waiting::Returns).expect("a socket");
        atomos_syscall::net::bind(&socket, &SocketAddrNetlink::new(0, 0)).expect("bound");
        for switch in [
            Switch::ExtendedAcknowledgement,
            Switch::CappedAcknowledgement,
        ] {
            atomos_syscall::net::netlink::set_switch(&socket, switch, true).expect("switched");
        }
        Self {
            socket,
            requests: Requests::default(),
        }
    }

    /// The socket's netlink port, which the kernel names an owned table's
    /// owner by.
    fn port(&self) -> u32 {
        let address = atomos_syscall::net::getsockname(&self.socket).expect("its address");
        SocketAddrNetlink::try_from(address)
            .expect("a netlink address")
            .port()
    }

    /// The transaction `build` writes, on this socket's numbers.
    fn transaction(&mut self, build: impl FnOnce(&mut Batch<'_>)) -> Transaction {
        let mut batch = Batch::new(&mut self.requests);
        build(&mut batch);
        batch.ended()
    }

    /// The transaction `build` writes, committed.
    fn change(&mut self, build: impl FnOnce(&mut Batch<'_>)) -> Result<(), Refused> {
        let transaction = self.transaction(build);
        self.commit(&transaction)
    }

    /// `transaction` sent in one datagram and its answer read to its end.
    #[expect(
        clippy::disallowed_methods,
        reason = "its test asks the kernel over netlink, the crate's own family (ci/raw-datagram-senders.tsv)"
    )]
    fn commit(&mut self, transaction: &Transaction) -> Result<(), Refused> {
        atomos_syscall::net::sendto(
            &self.socket,
            transaction.bytes(),
            &SocketAddrNetlink::new(0, 0),
        )
        .expect("sent whole");
        let mut answer = transaction.answer();
        let mut buffer = vec![0; 64 * 1024];
        loop {
            let (size, _) =
                atomos_syscall::net::recv(&self.socket, &mut buffer, RecvFlags::empty())
                    .expect("the kernel's answer, queued before this receive");
            if answer.read(&buffer[..size])? == Heard::Acknowledged {
                return Ok(());
            }
        }
    }

    /// Every message of the dump `request` asks.
    fn dumped<Q: Payload, T: Readable>(&mut self, request: &Q) -> Vec<T> {
        self.answered(request).0
    }

    /// Every message of the dump `request` asks, and the datagrams of the
    /// kernel's answer one after the other.
    #[expect(
        clippy::disallowed_methods,
        reason = "its test asks the kernel over netlink, the crate's own family (ci/raw-datagram-senders.tsv)"
    )]
    fn answered<Q: Payload, T: Readable>(&mut self, request: &Q) -> (Vec<T>, Vec<u8>) {
        let request = self.requests.framed(request, DUMP);
        atomos_syscall::net::sendto(&self.socket, request.bytes(), &SocketAddrNetlink::new(0, 0))
            .expect("sent");
        let mut answer = request.answer();
        let mut buffer = vec![0; 64 * 1024];
        let mut read = Vec::new();
        let mut said = Vec::new();
        loop {
            let (size, _) =
                atomos_syscall::net::recv(&self.socket, &mut buffer, RecvFlags::empty())
                    .expect("the kernel's answer, queued before this receive");
            said.extend_from_slice(&buffer[..size]);
            // A datagram the reader refuses is shown whole: what the
            // kernel said is the evidence of the refusal.
            match answer.read(&buffer[..size], |message| read.push(message)) {
                Ok(Heard::Dumped) => return (read, said),
                Ok(_) => {}
                Err(refused) => panic!("the dump: {refused:?}, of {:02x?}", &buffer[..size]),
            }
        }
    }

    /// The tables of the namespace.
    fn tables(&mut self) -> Vec<Table> {
        self.dumped(&Tables)
            .into_iter()
            .map(|NfTables::Table(table)| table)
            .collect()
    }

    /// The chains of `table`: the kernel says those of every table of its
    /// family, whatever table the dump names.
    fn chains(&mut self, table: &TableName) -> Vec<ReadChain> {
        let read: Vec<ReadChain> = self.dumped(&Dump::chains(table).expect("a name"));
        read.into_iter()
            .filter(|chain| match chain {
                ReadChain::Chain { table: of, .. } | ReadChain::Foreign { table: of, .. } => {
                    *of == table.name
                }
            })
            .collect()
    }

    /// The rules of `table`, in their chains' order.
    fn rules(&mut self, table: &TableName) -> Vec<Listed> {
        self.dumped(&Dump::rules(table).expect("a name"))
    }

    /// The elements of `set` of `table`, in every message of the dump.
    fn elements(&mut self, table: &TableName, set: &str) -> Vec<sets::Held> {
        self.dumped(&SetElements::of(table, set).expect("names"))
            .into_iter()
            .flat_map(|message: Elements| message.elements)
            .collect()
    }
}

/// A set's timeout and an element's, in the milliseconds the kernel's
/// attributes say them in.
const SET_TIMEOUT: u64 = 600_000;
const ELEMENT_TIMEOUT: u64 = 30_000;
/// A minute, in the milliseconds the kernel's attributes say one in: a
/// set's sweep, and the timeout of a set whose elements pass within one.
const MINUTE: u64 = 60_000;

fn table(name: &str) -> TableName {
    TableName {
        family: TableFamily::Inet,
        name: name.to_owned(),
    }
}

fn ipv4_set(name: &str) -> Set {
    Set {
        name: name.to_owned(),
        key: Key::of(Field::Ipv4),
        flags: Flags::default(),
        timeout: None,
        size: None,
        gc_interval: None,
    }
}

fn address(number: u32) -> Element {
    Element::of(
        &Key::of(Field::Ipv4),
        &[Value::Ipv4(Ipv4Addr::from(number))],
    )
    .expect("a key")
}

/// The changes that declare `name` with `ownership` and a set `listed`
/// holding `elements`.
fn declared<'a>(
    name: &'a str,
    ownership: Ownership,
    elements: &'a [Element],
) -> impl FnOnce(&mut Batch<'_>) + 'a {
    move |batch| {
        batch
            .table(&table(name), ownership)
            .expect("a table")
            .declare(&table(name), &ipv4_set("listed"))
            .expect("a set")
            .add(&table(name), "listed", elements)
            .expect("elements");
    }
}

/// The errno of a refusal.
fn errno(refused: &Refused) -> Option<i32> {
    refused.error().errno()
}

/// Verifies: REQ-NETLINK-44. Technique: state-transition. Oracle: specification.
/// `NFT_TABLE_F_OWNER` (`nf_tables_api.c`, `nft_table_lookup`): a socket
/// that did not declare the table is refused every change of it with
/// `EPERM` -- an element, the set emptied, the table declared again --
/// while it reads the table, with its owner's port, and the set's
/// elements; the owner itself changes it.
fn an_owned_table_refuses_every_change_from_another_socket_and_is_read_by_any() {
    let mut owner = Socket::new();
    owner
        .change(declared("owned", Ownership::Owned, &[address(1)]))
        .expect("the owner's table");
    let mut other = Socket::new();
    let transaction = other.transaction(|batch| {
        batch
            .add(&table("owned"), "listed", &[address(2)])
            .expect("an element");
    });
    let refused = other
        .commit(&transaction)
        .expect_err("another socket's element");
    assert_eq!(errno(&refused), Some(libc::EPERM));
    assert!(matches!(
        refused,
        Refused::At {
            index: 0,
            change: Change::Add(_),
            ..
        }
    ));
    let transaction = other.transaction(|batch| {
        batch.flush(&table("owned"), "listed").expect("a flush");
    });
    assert_eq!(
        errno(&other.commit(&transaction).expect_err("a flush")),
        Some(libc::EPERM)
    );
    let transaction = other.transaction(|batch| {
        batch
            .table(&table("owned"), Ownership::Owned)
            .expect("a table");
    });
    assert_eq!(
        errno(&other.commit(&transaction).expect_err("a taking")),
        Some(libc::EPERM)
    );
    let read = other.tables();
    let held_table = read
        .iter()
        .find(|table| table.name == "owned")
        .expect("read by any socket");
    assert!(held_table.owned && !held_table.persist);
    assert_eq!(held_table.owner, Some(owner.port()));
    let held = other.elements(&table("owned"), "listed");
    assert_eq!(held.len(), 1);
    assert_eq!(held[0].element, address(1));
    // The owner's own change is taken.
    let transaction = owner.transaction(|batch| {
        batch
            .add(&table("owned"), "listed", &[address(2)])
            .expect("an element");
    });
    owner.commit(&transaction).expect("the owner's element");
    assert_eq!(owner.elements(&table("owned"), "listed").len(), 2);
}

/// Verifies: REQ-NETLINK-44. Technique: state-transition. Oracle: specification.
/// An owned table goes when its socket closes; a persistent one
/// (`NFT_TABLE_F_PERSIST`, Linux 6.9) stays orphaned with its elements,
/// changed by nobody's socket in particular, until a socket declares it
/// owned again and so adopts it, after which others are refused again.
fn an_owned_table_goes_with_its_socket_and_a_persistent_one_is_adopted() {
    let mut reader = Socket::new();
    let mut fleeting = Socket::new();
    fleeting
        .change(declared("fleeting", Ownership::Owned, &[]))
        .expect("a table");
    assert!(reader.tables().iter().any(|table| table.name == "fleeting"));
    drop(fleeting);
    assert!(!reader.tables().iter().any(|table| table.name == "fleeting"));

    let mut first = Socket::new();
    first
        .change(declared("kept", Ownership::OwnedPersistent, &[address(7)]))
        .expect("a table");
    drop(first);
    let tables = reader.tables();
    let orphan = tables
        .iter()
        .find(|table| table.name == "kept")
        .expect("kept");
    assert!(orphan.persist && !orphan.owned && orphan.owner.is_none());
    assert_eq!(reader.elements(&table("kept"), "listed").len(), 1);

    let mut second = Socket::new();
    let transaction = second.transaction(|batch| {
        batch
            .table(&table("kept"), Ownership::OwnedPersistent)
            .expect("a table");
    });
    second.commit(&transaction).expect("adopted");
    let tables = reader.tables();
    let adopted = tables
        .iter()
        .find(|table| table.name == "kept")
        .expect("kept");
    assert!(adopted.owned && adopted.persist);
    assert_eq!(adopted.owner, Some(second.port()));
    let held = reader.elements(&table("kept"), "listed");
    assert_eq!(
        held.into_iter()
            .map(|held| held.element)
            .collect::<Vec<_>>(),
        [address(7)]
    );
    let transaction = reader.transaction(|batch| {
        batch
            .add(&table("kept"), "listed", &[address(8)])
            .expect("an element");
    });
    assert_eq!(
        errno(&reader.commit(&transaction).expect_err("refused")),
        Some(libc::EPERM)
    );
}

/// Verifies: REQ-NETLINK-46. Technique: state-transition. Oracle: specification.
/// A batch is one transaction (`nfnetlink_rcv_batch` aborts every change
/// where one is refused): a new table, its set and elements whose last
/// change names a set not there leave nothing behind, the refusal named at
/// that change with `ENOENT`; and elements added to a table there before
/// are not there after such a batch.
fn a_batch_refused_at_any_change_changes_nothing() {
    let mut socket = Socket::new();
    let transaction = socket.transaction(|batch| {
        batch
            .table(&table("never"), Ownership::Owned)
            .expect("a table")
            .declare(&table("never"), &ipv4_set("listed"))
            .expect("a set")
            .add(&table("never"), "listed", &[address(1), address(2)])
            .expect("elements")
            .add(&table("never"), "absent", &[address(3)])
            .expect("elements");
    });
    let refused = socket.commit(&transaction).expect_err("a set not there");
    assert_eq!(errno(&refused), Some(libc::ENOENT));
    assert!(
        matches!(&refused, Refused::At { index: 3, change: Change::Add(set), .. } if set == "absent")
    );
    assert!(!socket.tables().iter().any(|table| table.name == "never"));

    socket
        .change(declared("standing", Ownership::Owned, &[address(1)]))
        .expect("a table");
    let transaction = socket.transaction(|batch| {
        batch
            .add(&table("standing"), "listed", &[address(2)])
            .expect("an element")
            .add(&table("standing"), "absent", &[address(3)])
            .expect("an element");
    });
    assert!(socket.commit(&transaction).is_err());
    assert_eq!(
        socket
            .elements(&table("standing"), "listed")
            .into_iter()
            .map(|held| held.element)
            .collect::<Vec<_>>(),
        [address(1)]
    );
}

/// Verifies: REQ-NETLINK-45. Technique: state-transition. Oracle: specification.
/// A set declared again as it is keeps every element -- what a change of
/// the ruleset that keeps its sets relies on (the coordinator's ruling of
/// 2026-12-24 20:44) --; declared with another key it is refused
/// (`EEXIST`); an element taken that the set lacks is passed over, one it
/// holds taken.
fn a_set_declared_again_keeps_its_elements_and_one_declared_otherwise_is_refused() {
    let mut socket = Socket::new();
    socket
        .change(declared("again", Ownership::Owned, &[address(1)]))
        .expect("a table");
    socket
        .change(declared("again", Ownership::Owned, &[]))
        .expect("declared again");
    assert_eq!(socket.elements(&table("again"), "listed").len(), 1);
    let transaction = socket.transaction(|batch| {
        batch
            .declare(
                &table("again"),
                &Set {
                    key: Key::of(Field::Ipv6),
                    ..ipv4_set("listed")
                },
            )
            .expect("a set");
    });
    assert_eq!(
        errno(&socket.commit(&transaction).expect_err("another key")),
        Some(libc::EEXIST)
    );
    let transaction = socket.transaction(|batch| {
        batch
            .remove(&table("again"), "listed", &[address(9)])
            .expect("a removal");
    });
    socket.commit(&transaction).expect("passed over");
    let transaction = socket.transaction(|batch| {
        batch
            .remove(&table("again"), "listed", &[address(1)])
            .expect("a removal");
    });
    socket.commit(&transaction).expect("taken");
    assert_eq!(
        socket.elements(&table("again"), "listed"),
        Vec::<sets::Held>::new()
    );
    let read: Vec<Read> = socket.dumped(&Sets::of(&table("again")).expect("a name"));
    assert_eq!(
        read,
        [Read::Set {
            table: "again".to_owned(),
            set: ipv4_set("listed")
        }]
    );
}

/// Verifies: REQ-NETLINK-45. Technique: boundary. Oracle: specification.
/// Ten thousand addresses -- three lists' worth -- added in one
/// transaction land whole, and the set's dump, in as many parts as the
/// kernel sends, reads back exactly them; emptied in one change, it holds
/// none.
fn ten_thousand_elements_land_in_one_transaction_and_read_back() {
    let mut socket = Socket::new();
    let elements = (0..10_000_u32)
        .map(|number| address(0x0a00_0000 + number))
        .collect::<Vec<_>>();
    let transaction = socket.transaction(declared("many", Ownership::Owned, &elements));
    assert_eq!(transaction.changes(), 2 + 3);
    socket.commit(&transaction).expect("ten thousand");
    let read = socket
        .elements(&table("many"), "listed")
        .into_iter()
        .map(|held| held.element)
        .collect::<BTreeSet<_>>();
    assert_eq!(read, elements.into_iter().collect::<BTreeSet<_>>());
    let transaction = socket.transaction(|batch| {
        batch.flush(&table("many"), "listed").expect("a flush");
    });
    socket.commit(&transaction).expect("emptied");
    assert_eq!(
        socket.elements(&table("many"), "listed"),
        Vec::<sets::Held>::new()
    );
}

/// Verifies: REQ-NETLINK-42, REQ-NETLINK-43. Technique: scenario. Oracle: specification.
/// An interval set's ranges -- two that touch, one up to the greatest
/// address -- read back as the ranges written, merged; an element's
/// timeout reads back with what it has left, no more than it.
fn ranges_and_timeouts_read_back_as_written() {
    let mut socket = Socket::new();
    let key = Key::of(Field::Ipv4);
    let given = [
        Range {
            first: 0x0a00_0000,
            last: 0x0aff_ffff,
        },
        Range {
            first: 0x0b00_0000,
            last: 0x0b00_00ff,
        },
        Range {
            first: 0xc0a8_0001,
            last: 0xc0a8_0001,
        },
        Range {
            first: 0xe000_0000,
            last: 0xffff_ffff,
        },
    ];
    let ranged = Set {
        flags: Flags {
            interval: true,
            ..Flags::default()
        },
        ..ipv4_set("ranged")
    };
    let timed = Set {
        flags: Flags {
            timeout: true,
            ..Flags::default()
        },
        timeout: Some(Duration::from_millis(SET_TIMEOUT)),
        ..ipv4_set("timed")
    };
    let mut lasting = address(5);
    lasting.timeout = Some(Duration::from_millis(ELEMENT_TIMEOUT));
    let transaction = socket.transaction(|batch| {
        batch
            .table(&table("shaped"), Ownership::Owned)
            .expect("a table")
            .declare(&table("shaped"), &ranged)
            .expect("a set")
            .add(
                &table("shaped"),
                "ranged",
                &sets::intervals(&key, &given, None).expect("ranges"),
            )
            .expect("ranges")
            .declare(&table("shaped"), &timed)
            .expect("a set")
            .add(&table("shaped"), "timed", &[lasting.clone()])
            .expect("an element");
    });
    socket.commit(&transaction).expect("shaped");
    let read = socket
        .elements(&table("shaped"), "ranged")
        .into_iter()
        .map(|held| held.element)
        .collect::<Vec<_>>();
    assert_eq!(
        sets::ranges(&key, &read).expect("ranges"),
        sets::merged(&given)
    );
    let held = socket.elements(&table("shaped"), "timed");
    assert_eq!(held.len(), 1);
    assert_eq!(held[0].element, lasting);
    let left = held[0].left.expect("a timeout has time left");
    assert!(left <= Duration::from_millis(ELEMENT_TIMEOUT), "{left:?}");
    // A set of ranges of a concatenation -- an address and a port, the
    // kernel's `pipapo` -- is declared as `nf_tables` takes it, its
    // fields' lengths described, and read back as declared.
    let pairs = Set {
        key: Key::new(vec![Field::Ipv4, Field::Port]).expect("a key"),
        flags: Flags {
            interval: true,
            ..Flags::default()
        },
        size: Some(64),
        gc_interval: None,
        ..ipv4_set("pairs")
    };
    socket
        .change(|batch| {
            batch.declare(&table("shaped"), &pairs).expect("a set");
        })
        .expect("declared");
    let declared: Vec<Read> = socket.dumped(&Sets::of(&table("shaped")).expect("a name"));
    for set in [timed, pairs] {
        assert!(
            declared.contains(&Read::Set {
                table: "shaped".to_owned(),
                set: set.clone()
            }),
            "{set:?} in {declared:?}"
        );
    }
}

/// Verifies: REQ-NETLINK-46. Technique: boundary. Oracle: specification,
/// `netlink_sendmsg` (`EMSGSIZE` for a datagram beyond the send buffer
/// less 32 bytes) and the acknowledgements' buffers.
/// On buffers widened to the system's ceilings, a transaction of as many
/// changes as its room says the receive queue holds is answered whole,
/// each change acknowledged -- an acknowledgement's room is no less than
/// the kernel charges --; one of as many elements as the send buffer holds
/// lands whole; one element more is refused at its send, the set as it
/// was.
#[expect(
    clippy::disallowed_methods,
    reason = "its test asks the kernel over netlink, the crate's own family (ci/raw-datagram-senders.tsv)"
)]
fn a_transaction_is_answered_whole_within_its_room_and_refused_beyond_it() {
    let mut socket = Socket::new();
    sockopt::set_socket_send_buffer_size(&socket.socket, 1 << 30).expect("asked");
    sockopt::set_socket_recv_buffer_size(&socket.socket, 1 << 30).expect("asked");
    let send = sockopt::socket_send_buffer_size(&socket.socket).expect("kept");
    let receive = sockopt::socket_recv_buffer_size(&socket.socket).expect("kept");
    socket
        .change(declared("roomy", Ownership::Owned, &[]))
        .expect("declared");
    // As many changes as the receive queue's room holds, an element each.
    let changes = u32::try_from((receive - 4096) / ANSWER_ROOM - 1).expect("a count");
    let many = socket.transaction(|batch| {
        for number in 0..changes {
            batch
                .add(&table("roomy"), "listed", &[address(number)])
                .expect("an element");
        }
    });
    assert_eq!(many.changes(), usize::try_from(changes).expect("a count"));
    assert!(many.room().receive <= receive, "{receive}");
    socket.commit(&many).expect("every change acknowledged");
    // As many elements as the send buffer holds, each of sixteen bytes at
    // least: found between none and more than the buffer's bytes' worth.
    let elements = |count: u32| {
        (0..count)
            .map(|number| address(0x0100_0000 + number))
            .collect::<Vec<_>>()
    };
    let mut requests = Requests::default();
    let mut filling = |count: u32| {
        let mut batch = Batch::new(&mut requests);
        batch
            .add(&table("roomy"), "listed", &elements(count))
            .expect("elements");
        batch.ended()
    };
    let (mut fits, mut beyond) = (0, u32::try_from(send / 16 + 1).expect("a count"));
    while beyond - fits > 1 {
        let middle = fits + (beyond - fits) / 2;
        if filling(middle).room().send <= send {
            fits = middle;
        } else {
            beyond = middle;
        }
    }
    let over = filling(beyond);
    assert_eq!(
        atomos_syscall::net::sendto(&socket.socket, over.bytes(), &SocketAddrNetlink::new(0, 0))
            .map_err(atomos_syscall_process::Errno::raw_os_error),
        Err(libc::EMSGSIZE)
    );
    let largest = socket.transaction(|batch| {
        batch
            .add(&table("roomy"), "listed", &elements(fits))
            .expect("elements");
    });
    socket.commit(&largest).expect("landed whole");
    assert_eq!(
        socket.elements(&table("roomy"), "listed").len(),
        usize::try_from(changes + fits).expect("a count")
    );
}

/// A set of `key` declared as the firewall module declares one the rules
/// fill as packets pass: dynamic, at most 65,535 elements, each kept ten
/// minutes, looked over every minute.
fn passing(name: &str, field: Field) -> Set {
    Set {
        name: name.to_owned(),
        key: Key::of(field),
        flags: Flags {
            timeout: true,
            dynamic: true,
            ..Flags::default()
        },
        timeout: Some(Duration::from_millis(SET_TIMEOUT)),
        size: Some(65_535),
        gc_interval: Some(Duration::from_millis(MINUTE)),
    }
}

/// A base chain of `hook` at `priority`.
fn base(name: &str, kind: ChainKind, hook: Hook, priority: i32, policy: Policy) -> Chain {
    Chain {
        name: name.to_owned(),
        base: Some(Base {
            kind,
            hook,
            priority,
            policy,
        }),
    }
}

/// The ruleset of `data/nft-netlink/constructs.nft` in one transaction on
/// `table`, owned: its sets and their elements, its objects, its chains
/// and its rules, in that order.
fn constructs(table: &TableName) -> impl FnOnce(&mut Batch<'_>) + '_ {
    move |batch| {
        batch.table(table, Ownership::Owned).expect("a table");
        for set in constructs_sets() {
            batch.declare(table, &set).expect("a set");
        }
        let bogons = sets::intervals(
            &Key::of(Field::Ipv4),
            &[
                Range {
                    first: 0,
                    last: 0x00ff_ffff,
                },
                Range {
                    first: 0x0a00_0000,
                    last: 0x0aff_ffff,
                },
                Range {
                    first: 0xc000_0008,
                    last: 0xc000_0008,
                },
                Range {
                    first: 0xe000_0000,
                    last: 0xffff_ffff,
                },
            ],
            None,
        )
        .expect("ranges");
        let documentation = u128::from(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 0));
        let bogons_6 = sets::intervals(
            &Key::of(Field::Ipv6),
            &[
                Range {
                    first: documentation,
                    last: documentation | (u128::MAX >> 32),
                },
                Range {
                    first: u128::from(Ipv6Addr::new(0x4000, 0, 0, 0, 0, 0, 0, 0)),
                    last: u128::MAX,
                },
            ],
            None,
        )
        .expect("ranges");
        let home = Element::of(
            &Key::of(Field::Interface),
            &[Value::interface("home").expect("a name")],
        )
        .expect("an element");
        batch
            .add(table, "bogons", &bogons)
            .expect("elements")
            .add(table, "bogons.6", &bogons_6)
            .expect("elements")
            .add(table, "ipv6.links", &[home])
            .expect("an element");
        for object in objects() {
            batch.object(table, &object).expect("an object");
        }
        for chain in chains() {
            batch.chain(table, &chain).expect("a chain");
        }
        for rule in common::rules() {
            batch.rule(table, &rule, Position::Last).expect("a rule");
        }
    }
}

/// The named sets of `constructs.nft`.
fn constructs_sets() -> Vec<Set> {
    let timed_minute = Set {
        timeout: Some(Duration::from_millis(MINUTE)),
        gc_interval: None,
        ..passing("own.external", Field::Ipv4)
    };
    let concurrent = Set {
        flags: Flags {
            dynamic: true,
            ..Flags::default()
        },
        timeout: None,
        gc_interval: None,
        ..passing("atomos_concurrent", Field::Ipv4)
    };
    let constant = |name: &str, field: Field, interval: bool| Set {
        name: name.to_owned(),
        key: Key::of(field),
        flags: Flags {
            constant: true,
            interval,
            ..Flags::default()
        },
        timeout: None,
        size: None,
        gc_interval: None,
    };
    let feodo = Set {
        flags: Flags {
            interval: true,
            ..Flags::default()
        },
        ..ipv4_set("blocked.feodo")
    };
    vec![
        passing("ssh.admin", Field::Ipv4),
        passing("served.dhcp.private", Field::Ether),
        passing("ssh.admin.6", Field::Ipv6),
        concurrent,
        passing("network.private.peer_attempts", Field::Ipv4),
        constant("bogons", Field::Ipv4, true),
        constant("bogons.6", Field::Ipv6, true),
        constant("ipv6.links", Field::Interface, false),
        feodo,
        timed_minute,
    ]
}

/// The objects of `constructs.nft`.
fn objects() -> Vec<Named> {
    let named = |name: &str, object| Named {
        name: name.to_owned(),
        object,
    };
    vec![
        named("clear.unbound", Object::Counter),
        named(
            "handshakes.home.tcp80",
            Object::Limit(Limit {
                rate: 68,
                unit: Unit::Second,
                burst: 5,
                bytes: false,
                over: true,
            }),
        ),
        named(
            "carried.lab",
            Object::Limit(Limit {
                rate: 1_280_000,
                unit: Unit::Second,
                burst: 131_072,
                bytes: true,
                over: true,
            }),
        ),
        named(
            "translated",
            Object::Timeouts(Timeouts {
                family: 2,
                protocol: 6,
                // CTA_TIMEOUT_TCP_ESTABLISHED.
                policy: BTreeMap::from([(3, 7_440)]),
            }),
        ),
        named(
            "translated.udp",
            Object::Timeouts(Timeouts {
                family: 2,
                protocol: 17,
                // CTA_TIMEOUT_UDP_UNREPLIED and _REPLIED.
                policy: BTreeMap::from([(1, 30), (2, 180)]),
            }),
        ),
    ]
}

/// The chains of `constructs.nft`.
fn chains() -> Vec<Chain> {
    vec![
        base(
            "boundary",
            ChainKind::Filter,
            Hook::Prerouting,
            -500,
            Policy::Accept,
        ),
        base(
            "fragments",
            ChainKind::Filter,
            Hook::Prerouting,
            -450,
            Policy::Accept,
        ),
        base(
            "early",
            ChainKind::Filter,
            Hook::Prerouting,
            -300,
            Policy::Accept,
        ),
        base(
            "early_output",
            ChainKind::Filter,
            Hook::Output,
            -300,
            Policy::Accept,
        ),
        base("input", ChainKind::Filter, Hook::Input, 0, Policy::Drop),
        base("forward", ChainKind::Filter, Hook::Forward, 0, Policy::Drop),
        base("output", ChainKind::Filter, Hook::Output, 0, Policy::Accept),
        base(
            "translation",
            ChainKind::Nat,
            Hook::Postrouting,
            100,
            Policy::Accept,
        ),
    ]
}

impl Socket {
    /// What `listed` holds where `sent` holds a set of its own: that set's
    /// elements as the kernel holds them, under the name it gave it, as
    /// ranges where its elements are ranges; every other expression as it
    /// was sent.
    fn holds(&mut self, table: &TableName, sent: &Rule, listed: &Listed) -> bool {
        if sent.chain != listed.chain || sent.expressions.len() != listed.expressions.len() {
            return false;
        }
        sent.expressions
            .iter()
            .zip(&listed.expressions)
            .all(|(sent, read)| match (sent, read) {
                (
                    Expression::Lookup {
                        source,
                        set: SetReference::Anonymous(own),
                        destination,
                        inverted,
                    },
                    Expression::Lookup {
                        source: read_source,
                        set: SetReference::Named(name),
                        destination: read_destination,
                        inverted: read_inverted,
                    },
                ) => {
                    let held: Vec<Element> = self
                        .elements(table, name)
                        .into_iter()
                        .map(|held| held.element)
                        .collect();
                    let same_elements = if own.interval {
                        sets::ranges(&own.key, &held) == sets::ranges(&own.key, &own.elements)
                    } else {
                        held.iter().collect::<BTreeSet<_>>()
                            == own.elements.iter().collect::<BTreeSet<_>>()
                    };
                    name.starts_with("__")
                        && same_elements
                        && (source, destination, inverted)
                            == (read_source, read_destination, read_inverted)
                }
                (sent, read) => sent == read,
            })
    }
}

/// Verifies: REQ-NETLINK-48, REQ-NETLINK-49. Technique: scenario. Oracle:
/// the kernel's own read-back.
/// The ruleset of `constructs.nft` -- sets and their elements, a counter,
/// two limits and two timeout policies, eight chains of five hooks and
/// three types, 57 rules of every construct with their sets of their own
/// -- lands in one transaction, and the kernel's dumps read it back as it
/// was sent: every chain, every object (each timeout said among the
/// kernel's own for every other state), and every rule in its chain's
/// order with its expressions, its own sets' elements among them.
fn a_ruleset_lands_in_one_transaction_and_reads_back_as_it_was_sent() {
    let mut socket = Socket::new();
    let table = table("constructs");
    socket.change(constructs(&table)).expect("committed");
    let read_chains: Vec<Chain> = socket
        .chains(&table)
        .into_iter()
        .map(|read| match read {
            ReadChain::Chain { chain, .. } => chain,
            ReadChain::Foreign { name, .. } => panic!("a chain read as foreign: {name}"),
        })
        .collect();
    assert_eq!(read_chains, chains());
    let read_objects: Vec<ReadObject> = socket.dumped(&Dump::objects(&table).expect("a name"));
    let read_objects: BTreeMap<String, Object> = read_objects
        .into_iter()
        .map(|read| match read {
            ReadObject::Object { named, .. } => (named.name, named.object),
            ReadObject::Foreign { name, .. } => panic!("an object read as foreign: {name}"),
        })
        .collect();
    for sent in objects() {
        let read = read_objects.get(&sent.name).expect("the object read");
        match (&sent.object, read) {
            (Object::Timeouts(sent), Object::Timeouts(read)) => {
                assert!(sent.held_in(read), "{sent:?} in {read:?}");
            }
            (sent, read) => assert_eq!(sent, read),
        }
    }
    assert_eq!(read_objects.len(), objects().len());
    let listed = socket.rules(&table);
    let sent = common::rules();
    assert_eq!(listed.len(), sent.len());
    // The kernel says the rules chain by chain, in the order the chains
    // were declared; each chain's in its own order.
    let mut by_chain: Vec<&Rule> = Vec::new();
    for chain in chains() {
        by_chain.extend(sent.iter().filter(|rule| rule.chain == chain.name));
    }
    for (index, (sent, listed)) in by_chain.iter().zip(&listed).enumerate() {
        assert!(
            socket.holds(&table, sent, listed),
            "rule {index}: sent {sent}\nread {:?}",
            listed.expressions
        );
    }
}

/// A rule of `chain` that accepts packets of the mark `mark`.
fn marked(chain: &str, mark: u32) -> Rule {
    Rule {
        chain: chain.to_owned(),
        expressions: vec![
            Expression::Meta {
                key: atomos_netlink::nftables::expressions::MetaKey::Mark,
                destination: common::reg(1),
            },
            Expression::Compare {
                source: common::reg(1),
                comparison: atomos_netlink::nftables::expressions::Comparison::Equal,
                data: mark.to_ne_bytes().to_vec(),
            },
            Expression::Immediate {
                destination: atomos_netlink::nftables::expressions::Register::VERDICT,
                data: atomos_netlink::nftables::expressions::Immediate::Verdict(Verdict::Accept),
            },
        ],
    }
}

/// The marks the rules of `table` accept, in their order.
fn marks(socket: &mut Socket, table: &TableName) -> Vec<u32> {
    socket
        .rules(table)
        .iter()
        .map(|listed| match listed.expressions.get(1) {
            Some(Expression::Compare { data, .. }) => {
                u32::from_ne_bytes(data.as_slice().try_into().expect("a mark"))
            }
            other => panic!("no mark: {other:?}"),
        })
        .collect()
}

/// Verifies: REQ-NETLINK-48. Technique: state-transition. Oracle: the
/// kernel's own read-back.
/// A chain of rules 1, 2, 3; then, in one transaction, rule 2 taken away
/// by its handle and 4 and 5 placed after rule 1 -- the first by its
/// handle, the second after the one the transaction placed before it --
/// leave 1, 4, 5, 3; one placed first goes before them all.
fn a_rule_is_taken_by_its_handle_and_others_placed_after_a_kept_one_in_order() {
    let mut socket = Socket::new();
    let table = table("placed");
    let chain = base("input", ChainKind::Filter, Hook::Input, 0, Policy::Accept);
    socket
        .change(|batch| {
            batch
                .table(&table, Ownership::Owned)
                .expect("a table")
                .chain(&table, &chain)
                .expect("a chain");
            for mark in [1, 2, 3] {
                batch
                    .rule(&table, &marked("input", mark), Position::Last)
                    .expect("a rule");
            }
        })
        .expect("committed");
    let handles: Vec<u64> = socket
        .rules(&table)
        .iter()
        .map(|rule| rule.handle)
        .collect();
    socket
        .change(|batch| {
            batch
                .delete_rule(&table, "input", handles[1])
                .expect("a deletion")
                .rule(&table, &marked("input", 4), Position::After(handles[0]))
                .expect("a rule")
                .rule(&table, &marked("input", 5), Position::AfterWritten)
                .expect("a rule")
                .rule(&table, &marked("input", 6), Position::First)
                .expect("a rule");
        })
        .expect("committed");
    assert_eq!(marks(&mut socket, &table), [6, 1, 4, 5, 3]);
    let mut requests = atomos_netlink::Requests::default();
    let mut batch = Batch::new(&mut requests);
    assert!(matches!(
        batch.rule(&table, &marked("input", 7), Position::AfterWritten),
        Err(atomos_netlink::nftables::batch::Unwritable::Unplaced)
    ));
}

/// Verifies: REQ-NETLINK-48, REQ-NETLINK-46. Technique: state-transition.
/// Oracle: the kernel's own read-back.
/// A transaction that takes a rule away, declares an object and a chain
/// and places a rule that looks up a set the table does not have is
/// refused at that rule (`ENOENT`), and the table's rules, chains and
/// objects are as they were; the chain, the object and the set taken away
/// in a transaction of their own, after the rules that use them, leave
/// the table empty.
fn a_ruleset_s_transaction_refused_leaves_the_rules_as_they_were() {
    let mut socket = Socket::new();
    let table = table("refused");
    let chain = base("input", ChainKind::Filter, Hook::Input, 0, Policy::Accept);
    socket
        .change(|batch| {
            batch
                .table(&table, Ownership::Owned)
                .expect("a table")
                .declare(&table, &ipv4_set("listed"))
                .expect("a set")
                .chain(&table, &chain)
                .expect("a chain")
                .rule(&table, &marked("input", 1), Position::Last)
                .expect("a rule");
        })
        .expect("committed");
    let before = socket.rules(&table);
    let absent = Rule {
        chain: "input".to_owned(),
        expressions: vec![
            Expression::Meta {
                key: atomos_netlink::nftables::expressions::MetaKey::Mark,
                destination: common::reg(1),
            },
            Expression::Lookup {
                source: common::reg(1),
                set: SetReference::Named("absent".to_owned()),
                destination: None,
                inverted: false,
            },
        ],
    };
    let transaction = socket.transaction(|batch| {
        batch
            .delete_rule(&table, "input", before[0].handle)
            .expect("a deletion")
            .object(
                &table,
                &Named {
                    name: "counted".to_owned(),
                    object: Object::Counter,
                },
            )
            .expect("an object")
            .chain(
                &table,
                &Chain {
                    name: "jumped".to_owned(),
                    base: None,
                },
            )
            .expect("a chain")
            .rule(&table, &absent, Position::Last)
            .expect("a rule");
    });
    let refused = socket.commit(&transaction).expect_err("a set not there");
    assert_eq!(errno(&refused), Some(libc::ENOENT));
    assert!(
        matches!(&refused, Refused::At { index: 3, change: Change::Rule(chain), .. } if chain == "input")
    );
    assert_eq!(socket.rules(&table), before);
    assert_eq!(socket.chains(&table).len(), 1);
    let read: Vec<ReadObject> = socket.dumped(&Dump::objects(&table).expect("a name"));
    assert_eq!(read, Vec::new());

    socket
        .change(|batch| {
            batch
                .delete_rule(&table, "input", before[0].handle)
                .expect("a deletion")
                .delete_chain(&table, "input")
                .expect("a deletion")
                .delete_set(&table, "listed")
                .expect("a deletion");
        })
        .expect("committed");
    assert_eq!(socket.chains(&table), Vec::new());
    let read: Vec<Read> = socket.dumped(&Sets::of(&table).expect("a name"));
    assert_eq!(read, Vec::new());
    an_object_and_its_table_are_taken_away(&mut socket, &table);
}

/// An object declared in `table`, then taken away with the table in one
/// transaction: the table is gone.
fn an_object_and_its_table_are_taken_away(socket: &mut Socket, table: &TableName) {
    socket
        .change(|batch| {
            batch
                .object(
                    table,
                    &Named {
                        name: "counted".to_owned(),
                        object: Object::Counter,
                    },
                )
                .expect("an object");
        })
        .expect("committed");
    socket
        .change(|batch| {
            batch
                .delete_object(table, ObjectKind::Counter.number(), "counted")
                .expect("a deletion")
                .delete_table(table)
                .expect("a deletion");
        })
        .expect("committed");
    assert!(!socket.tables().iter().any(|held| held.name == table.name));
}
