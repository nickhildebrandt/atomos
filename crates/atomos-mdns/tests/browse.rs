// SPDX-License-Identifier: Apache-2.0

//! A browse against responders of the test's own on the loopback, never
//! the network's mDNS group: one that answers in two rounds, after which
//! the browse ends for quiet; one that floods; one that leaves a follow-up
//! unanswered and one that stays silent, both waited for to the window's
//! end; one of IPv6; and a destination no query reaches. The queries of
//! these tests together stay within the pace every browse of the process
//! shares (the pace's own test is `tests/pace.rs`, a process of its own;
//! the groups' tests are `tests/groups.rs`, another).

mod common;

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, UdpSocket};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use atomos_dns::message::{Data, Flag, Message, TYPE_PTR, TYPE_SRV, TYPE_TXT};
use atomos_error::said;
use atomos_mdns::browse::{
    ANSWERS_KEPT, Browse, Found, INSTANCES_KEPT, QUIET, Unasked, WINDOW, missing,
};
use atomos_syscall_process::Errno;
use atomos_syscall_process::limit::{Resource, Rlimit, getrlimit, setrlimit};
use atomos_testkit::listening::Transport;
use atomos_testkit::sockets;
use atomos_testkit::timeout::Timeout;

use common::{
    Responder, complete, instance, name, question, record, reply, responding, sent, uscan,
};

/// A browse for [`uscan`] of `responder` within `window`, run: what it
/// found, and how long it took -- never longer than the window, and the
/// harness's bound on an answer past it.
fn browsed(responder: &Responder, window: Duration) -> (Found, Duration) {
    let started = Instant::now();
    let found = Browse::new(vec![uscan()], window)
        .to(responder.address)
        .run()
        .unwrap_or_else(|error| panic!("the browse failed: {}", said(&error)));
    let took = started.elapsed();
    assert!(
        took < window + Timeout::Answer.duration(),
        "the browse ends with its window: {took:?}"
    );
    (found, took)
}

/// The inode of the one socket this process holds that is bound to `port`
/// and waits for datagrams, as the kernel's socket diagnostics and the
/// process's descriptors say it.
fn socket_on(port: u16) -> u64 {
    let held = sockets::descriptors()
        .unwrap_or_else(|error| panic!("the descriptors could not be read: {}", said(&error)));
    let bound = sockets::bound(Transport::Udp, port)
        .unwrap_or_else(|error| panic!("the sockets could not be read: {}", said(&error)));
    let ours: Vec<u64> = bound
        .iter()
        .map(|socket| socket.inode)
        .filter(|inode| held.contains(inode))
        .collect();
    assert_eq!(
        ours.len(),
        1,
        "one socket of the browse's on {port}: {bound:?}"
    );
    ours[0]
}

#[test]
fn a_browse_asks_again_for_what_the_first_answer_leaves_out_and_ends_once_all_is_heard() {
    let canon = instance("Canon LiDE 400");
    let host = name("Canon-LiDE-400.local");
    let socket = Arc::new(Mutex::new(None));
    let responder = Responder::started({
        let (canon, host, socket) = (canon.clone(), host.clone(), Arc::clone(&socket));
        move |query, from, responding| {
            if query
                .questions
                .iter()
                .any(|question| question.kind == TYPE_PTR)
            {
                // While the browse waits for this answer, its socket is
                // there to be found.
                let inode = socket_on(from.port());
                *socket.lock().expect("the inode's place") = Some(inode);
                let pointer = record(&uscan(), Data::Pointer(canon.clone()));
                sent(responding, &reply(query, vec![pointer], Vec::new()), from);
                return;
            }
            let answers = vec![
                record(
                    &canon,
                    Data::Service {
                        priority: 0,
                        weight: 0,
                        port: 8080,
                        target: host.clone(),
                    },
                ),
                record(
                    &canon,
                    Data::Text(vec![b"rs=eSCL".to_vec(), b"ty=Canon LiDE 400".to_vec()]),
                ),
            ];
            let additionals = vec![
                record(
                    &host,
                    Data::Address6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 7)),
                ),
                record(&host, Data::Address4(Ipv4Addr::new(192, 0, 2, 7))),
            ];
            sent(responding, &reply(query, answers, additionals), from);
        }
    });
    // A window no load runs a browse to while it ends for quiet: the end
    // for quiet is told from the end at the window by which it came first,
    // never by a span of the clock a loaded machine's scheduler outlasts.
    let window = Timeout::Answer.duration();
    let (found, took) = browsed(&responder, window);
    let heard = responder.ended();
    assert!(
        took >= QUIET && took < window,
        "ended for quiet, before its window: {took:?}"
    );
    let queries: Vec<&Message> = heard.iter().map(|(query, _)| query).collect();
    assert_eq!(queries.len(), 2, "a round and its follow-up: {queries:?}");
    assert_eq!(queries[0].questions, [question(&uscan(), TYPE_PTR)]);
    assert_eq!(
        queries[1].questions,
        [question(&canon, TYPE_TXT), question(&canon, TYPE_SRV)]
    );
    assert!(
        queries.iter().all(|query| query.id != 0
            && !query.flags.has(Flag::Response)
            && query.answers.is_empty()),
        "legacy unicast queries, each with an identifier: {queries:?}"
    );
    assert_ne!(queries[0].id, queries[1].id);
    assert_eq!(found.passed_over, 0);
    assert_eq!(found.instances.len(), 1, "{found:?}");
    let found = &found.instances[0];
    assert_eq!(found.name, canon);
    assert_eq!(found.instance, "Canon LiDE 400");
    assert_eq!(found.service, uscan());
    assert_eq!(found.host, host);
    assert_eq!(found.port, 8080);
    assert_eq!(
        found.addresses,
        [
            IpAddr::V4(Ipv4Addr::new(192, 0, 2, 7)),
            IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 7)),
        ]
    );
    assert_eq!(
        found.text.value_text("ty").as_deref(),
        Some("Canon LiDE 400")
    );
    // Nothing is left of the browse's socket once it returned (SC-2): no
    // descriptor of the process names it (§5d rule 42).
    assert!(
        heard.iter().all(|(_, from)| *from == heard[0].1),
        "one socket, one port"
    );
    let inode = socket
        .lock()
        .expect("the inode's place")
        .expect("the browse's socket found while it waited");
    let held = sockets::descriptors()
        .unwrap_or_else(|error| panic!("the descriptors could not be read: {}", said(&error)));
    assert!(!held.contains(&inode), "the browse's socket is still held");
}

#[test]
fn a_flood_is_held_to_the_bounds_and_what_is_no_answer_is_passed_over() {
    let responder = Responder::started(|query, from, socket| {
        // An answer from another port than the one asked.
        let other = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).expect("another port");
        sent(
            &other,
            &reply(
                query,
                complete("Elsewhere", "elsewhere.local", 1),
                Vec::new(),
            ),
            from,
        );
        // No message; an answer to a query never sent -- the browse sends
        // this one query alone, as the test asserts, so no identifier but
        // its own is one it sent; a datagram longer than a message may be;
        // a query, not a response.
        sent(socket, b"\x00\x01not a message", from);
        let stranger = Message {
            id: !query.id,
            ..query.clone()
        };
        sent(
            socket,
            &reply(
                &stranger,
                complete("Stranger", "stranger.local", 2),
                Vec::new(),
            ),
            from,
        );
        sent(socket, &[0; 9_001], from);
        let asking = Message {
            id: query.id,
            ..Message::default()
        };
        sent(socket, &asking.bytes().expect("written"), from);
        // An instance whose TXT record is longer than kept, first by name.
        let mut big = complete("Scanner 000 big", "big.local", 3);
        big.push(record(
            &instance("Scanner 000 big"),
            Data::Text(vec![vec![b'x'; 255]; 6]),
        ));
        sent(socket, &reply(query, big, Vec::new()), from);
        // Seventy complete instances, ten to a response.
        let indices: Vec<u8> = (0..70).collect();
        for ten in indices.chunks(10) {
            let records = ten
                .iter()
                .flat_map(|index| {
                    complete(
                        &format!("Scanner {index:02}"),
                        &format!("host-{index}.local"),
                        *index,
                    )
                })
                .collect();
            sent(socket, &reply(query, records, Vec::new()), from);
        }
    });
    let (found, _) = browsed(&responder, WINDOW);
    let heard = responder.ended();
    assert_eq!(
        heard.len(),
        1,
        "nothing left to ask after the first answers"
    );
    assert_eq!(found.passed_over, 5, "{found:?}");
    let names: Vec<&str> = found
        .instances
        .iter()
        .map(|found| found.instance.as_str())
        .collect();
    let expected: Vec<String> = (0..INSTANCES_KEPT)
        .map(|index| format!("Scanner {index:02}"))
        .collect();
    assert_eq!(
        names, expected,
        "the first {INSTANCES_KEPT} by name, the refused one left out"
    );
}

#[test]
fn a_browse_whose_follow_up_goes_unanswered_waits_its_whole_window() {
    let responder = Responder::started(|query, from, socket| {
        if query
            .questions
            .iter()
            .any(|question| question.kind == TYPE_PTR)
        {
            let pointer = record(&uscan(), Data::Pointer(instance("Mute")));
            sent(socket, &reply(query, vec![pointer], Vec::new()), from);
        }
    });
    let window = WINDOW / 3;
    let (found, took) = browsed(&responder, window);
    let heard = responder.ended();
    assert!(
        took >= window,
        "a question open, no end for quiet: {took:?}"
    );
    assert_eq!(heard.len(), 2, "the round and its follow-up");
    assert_eq!(found.instances, []);
}

#[test]
fn a_silent_network_is_waited_for_its_window_and_nothing_is_found() {
    let responder = Responder::started(|_, _, _| {});
    let window = WINDOW / 3;
    let (found, took) = browsed(&responder, window);
    let heard = responder.ended();
    assert!(took >= window, "no answer, no end for quiet: {took:?}");
    assert_eq!(
        heard
            .iter()
            .map(|(query, _)| query.questions.clone())
            .collect::<Vec<_>>(),
        [vec![question(&uscan(), TYPE_PTR)]],
        "the first question, once"
    );
    assert_eq!(
        found,
        Found {
            instances: Vec::new(),
            passed_over: 0,
            unsent: 0,
        }
    );
}

#[test]
fn a_query_that_cannot_be_sent_ends_the_browse_with_its_cause() {
    // The broadcast address, which a socket not allowed to broadcast is
    // refused before anything is sent.
    let error = Browse::new(vec![uscan()], WINDOW)
        .to(SocketAddr::from((Ipv4Addr::BROADCAST, 9)))
        .run()
        .expect_err("no query sent");
    assert!(matches!(error, Unasked::Unsent { .. }), "{}", said(&error));
    let whole = said(&error);
    let message = "a query could not be sent: ";
    assert!(
        whole.starts_with(message) && whole.len() > message.len(),
        "the kernel's cause said with it: {whole}"
    );
}

#[test]
fn a_browse_told_an_ipv6_address_asks_it_from_a_socket_of_ipv6() {
    let responder = Responder::started_at(
        SocketAddr::from((Ipv6Addr::LOCALHOST, 0)),
        |query, from, socket| {
            sent(
                socket,
                &reply(query, complete("Six", "six.local", 6), Vec::new()),
                from,
            );
        },
    );
    let (found, _) = browsed(&responder, WINDOW);
    let heard = responder.ended();
    assert_eq!(heard.len(), 1, "{heard:?}");
    assert!(heard[0].1.is_ipv6(), "{heard:?}");
    let names: Vec<&str> = found
        .instances
        .iter()
        .map(|found| found.instance.as_str())
        .collect();
    assert_eq!(names, ["Six"]);
    assert_eq!((found.passed_over, found.unsent), (0, 0));
}

/// Set, to a test's name, where that test runs in a process of its own:
/// one whose limit of descriptors it lowers.
const ALONE: &str = "ATOMOS_MDNS_BROWSE_ALONE";

/// Whether this process is the one the test `name` runs alone in.
fn is_alone(name: &str) -> bool {
    std::env::var_os(ALONE).is_some_and(|alone| alone == name)
}

/// The test `name` run again, alone, in a process of its own, which it
/// must pass.
fn run_alone(name: &str) {
    let out = atomos_testkit::run::command("timeout")
        .arg(Timeout::Start.duration().as_secs().to_string())
        .arg(std::env::current_exe().expect("the test's own binary"))
        .args(["--exact", name, "--nocapture", "--test-threads=1"])
        .env(ALONE, name)
        // The bound `timeout` is handed, past the testkit's strictest.
        .timeout(Timeout::Start)
        .output()
        .expect("timeout is installed");
    let said = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(out.status.success(), "{said}");
    assert!(said.contains("1 passed"), "{said}");
}

/// This process allowed descriptors below `limit` alone from now on.
fn descriptors_below(limit: u64) {
    let current = getrlimit(Resource::Nofile)
        .unwrap_or_else(|error| panic!("the limit could not be read: {}", said(&error)));
    let lowered = Rlimit {
        current: Some(limit),
        ..current
    };
    setrlimit(Resource::Nofile, lowered)
        .unwrap_or_else(|error| panic!("the limit could not be set: {}", said(&error)));
}

#[test]
fn a_browse_that_may_open_no_socket_says_so() {
    let name = "a_browse_that_may_open_no_socket_says_so";
    if !is_alone(name) {
        run_alone(name);
        return;
    }
    // No descriptor may be opened from here on: the browse's first socket
    // is refused, before anything is asked of anybody.
    descriptors_below(0);
    let error = Browse::new(vec![uscan()], WINDOW)
        .to(SocketAddr::from((Ipv4Addr::LOCALHOST, 9)))
        .run()
        .expect_err("no socket");
    assert!(
        matches!(
            &error,
            Unasked::Unbound { source }
                if source.raw_os_error() == Some(Errno::MFILE.raw_os_error())
        ),
        "{}",
        said(&error)
    );
}

#[test]
fn a_browse_whose_wait_the_kernel_refuses_says_so() {
    let name = "a_browse_whose_wait_the_kernel_refuses_says_so";
    if !is_alone(name) {
        run_alone(name);
        return;
    }
    // The responder lowers the process's limit below the browse's two
    // sockets before it answers: once the answer is read, the browse's next
    // wait for both is refused (poll(2): `EINVAL`, more descriptors than the
    // limit). The responder is never told to end -- that would take a
    // descriptor -- and ends with the process.
    let responder = Responder::started_at(
        SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
        |query, from, socket| {
            descriptors_below(1);
            let pointer = record(&uscan(), Data::Pointer(instance("Refused")));
            sent(socket, &reply(query, vec![pointer], Vec::new()), from);
        },
    );
    let error = Browse::new(vec![uscan()], WINDOW * 4)
        .to(responder.address)
        .run()
        .expect_err("the wait refused");
    assert!(
        matches!(
            &error,
            Unasked::Unheard { source }
                if source.raw_os_error() == Some(Errno::INVAL.raw_os_error())
        ),
        "{}",
        said(&error)
    );
}

#[test]
#[ignore = "a measurement: run it with --ignored when the browse's handling of answers changes"]
fn the_answers_a_browse_keeps_are_gathered_as_they_come() {
    // The most answers a browse keeps, each of four complete instances.
    let answers: Vec<Vec<_>> = (0..ANSWERS_KEPT)
        .map(|index| {
            (0..4)
                .flat_map(|part| {
                    let label = format!("Scanner {index:03}-{part}");
                    complete(&label, &format!("host-{index}-{part}.local"), 1)
                })
                .collect()
        })
        .collect();
    // Asked again over every answer for each answer, as a browse once did.
    let messages: Vec<Message> = answers
        .iter()
        .map(|records| Message {
            flags: responding(),
            answers: records.clone(),
            ..Message::default()
        })
        .collect();
    let started = Instant::now();
    let asked: usize = (1..=messages.len())
        .map(|count| missing(&messages[..count], &[uscan()]).len())
        .sum();
    let quadratic = started.elapsed();
    assert_eq!(asked, 0);
    let responder = Responder::started(move |query, from, socket| {
        for (index, records) in answers.iter().enumerate() {
            sent(socket, &reply(query, records.clone(), Vec::new()), from);
            // A pause now and then, so that the socket's buffer holds
            // what the browse has not read yet.
            if index % 16 == 15 {
                #[expect(
                    clippy::disallowed_methods,
                    reason = "debt (ci/pauses.tsv): the browse's socket read down before the \
                              responder sends more, assumed after 1 ms every 16 answers; the event \
                              it should wait on instead: the browse's reads, told to the \
                              responder, or the socket's queue as SIOCINQ reads it"
                )]
                std::thread::sleep(Duration::from_millis(1));
            }
        }
    });
    let (found, took) = browsed(&responder, WINDOW * 4);
    responder.ended();
    assert_eq!(found.passed_over, 0);
    assert_eq!(found.instances.len(), INSTANCES_KEPT);
    println!(
        "{ANSWERS_KEPT} answers: asked again over all of them each time {quadratic:?}; \
         a browse that gathers them as they come {:?} past its quiet spell",
        took.saturating_sub(QUIET)
    );
}
