// SPDX-License-Identifier: Apache-2.0

//! What atomos asks of the real world, measured and never gating (§5d rule
//! 33): the router of `acceptance::router` on QEMU's user network, the one
//! place atomos asks the real Quad9 over TLS, by the name the product pins
//! and the trust store the image ships (measurement 0176); and the time
//! servers `atomos init` recommends, asked by the time service's own client
//! (measurement 0394). Whether either holds depends on the world outside
//! and on how it judges the address the host goes out by -- on 2026-12-21
//! Quad9 refused every query from one build machine's, plain and over TLS
//! -- which no gate may: behind the `real-world` feature no gating stage
//! runs; stage 3's `measurements` stage runs them and records what they
//! said.
//!
//! And the one place a build asks DB-IP for its month of countries: the
//! threat feeds' gateway built with a lock list that pins nothing, so that
//! the build fetches this month's -- or the month before's, where this
//! month's is not posted yet -- and pins it. Whether DB-IP answers, and in
//! how long, no gate may depend on either: the gateway's own test pins a
//! made-up month the harness keeps (`acceptance::threats`).

#![cfg(feature = "real-world")]
#![expect(
    clippy::print_stdout,
    reason = "a test's own lines, which cargo's test harness holds and shows with the test, are no tool's output (CONTRIBUTING.md §6b)"
)]

use std::path::Path;
use std::time::Instant;

use atomos_testkit::qemu::{Machine, plain, user_network, workspace};
use atomos_testkit::timeout::Timeout;
use atomos_time::configuration::{Configuration, Server};
use atomos_time::hypervisor::{DEVICE, Device};
use atomos_time::program::{self, Context};
use atomos_time::synchronise::{Resolvers, Synchroniser};
use atomos_time_record::{State, Status};

use crate::acceptance::booted::{it_handed_over, reported, tail};
use crate::acceptance::building::{built_answering, enrolled_firmware, its_lock_list};
use crate::acceptance::kept::vault_secret;
use crate::acceptance::router::{router_building, the_router, the_router_s_project};
use crate::acceptance::threats::guarding_gateway_s_project;
use crate::acceptance::vaulted::{PASSPHRASE, named};

/// What the router cannot make true where its way out is the real world:
/// its resolver asks the real world rather than the one the prober signs.
const IN_THE_REAL_WORLD: &[(&str, &str)] = &[
    (
        "dns:validates",
        "the real world's a.root-servers.net is in a zone nobody signed, so no answer for it \
         is marked checked",
    ),
    (
        "dns:refuses_forgeries",
        "and the real world has no bogus.example to refuse, only a name that is not there",
    ),
    (
        "dns:explains_refusals",
        "and so no refusal of bogus.example to explain",
    ),
];

/// The claims of the router's that ask the real world over TLS, which the
/// measurement requires: each upstream reached on port 853, its certificate
/// checked for the name it proves against the trust store the image ships,
/// and a name nobody here serves answered through it.
const OVER_TLS: [&str; 2] = ["dns:reaches/", "dns:answers_for_the_world"];

/// The claims of the router's that ask the world beyond its way out, said
/// as they were answered, the measurement's record: its resolver's, the
/// threat feed it fetches for its zones, its clock's, and the sets its
/// firewall fills from the feeds it fetches.
const OF_THE_WORLD: [&str; 11] = [
    "dns:reaches/",
    "dns:over_tls",
    "dns:tls_protocol",
    "dns:answers_for_the_world",
    "dns:refuses_rebinding",
    "dns:validates",
    "dns:refuses_forgeries",
    "dns:explains_refusals",
    "dns:threats/fetched/",
    "time:synchronised",
    "firewall:blocked/",
];

#[test]
#[ignore = "a measurement: run it with --ignored when DoT to the real Quad9 from the host is in question; stage 3's measurements stage runs it (measurement 0176)"]
fn a_router_asks_the_real_quad9_over_tls() {
    // Measurement 0176: the router of the gate test, alone, its way out
    // QEMU's user network, its two private cards on wires nobody connects
    // to. Each claim it makes of the world is said as answered; its
    // resolver's over TLS must hold, and those IN_THE_REAL_WORLD names must
    // fail, so that the list stays the true one.
    let at = workspace();
    let (project, settings) = the_router_s_project(&at);
    router_building(&at, &project, &settings);
    let own = vault_secret(&project, "passphrase_router");
    let in_the_real_world = named(IN_THE_REAL_WORLD);
    let router = Machine::start(
        &enrolled_firmware(&at.join("keys"), &at),
        &at,
        &the_router(&at, &own, user_network(), &in_the_real_world),
    );
    let said = plain(&router.until(&["TESTD summary"], Timeout::Boot.duration()));
    assert!(
        said.contains("TESTD summary"),
        "the router did not answer for itself:\n{}",
        tail(&said)
    );
    it_handed_over(&said);
    the_real_world_answered(&said);
}

#[test]
#[ignore = "a measurement: run it with --ignored when what DB-IP serves as its month of countries is in question; stage 3's measurements stage runs it"]
fn a_build_pins_this_month_of_db_ip_s_countries() {
    // The threat feeds' gateway, its page narrowed to fifteen countries,
    // built with a lock list that pins nothing: the build asks DB-IP for
    // this month's IP to Country Lite -- the month before's, where DB-IP has
    // not posted this one yet -- and pins it in the lock list it leaves,
    // at an address the module asks for and no larger than it takes. What
    // it pinned is said, the record: the address, the size, the SHA-256.
    let at = workspace();
    let gateway = guarding_gateway_s_project(&at);
    built_answering(
        &at,
        &gateway.display().to_string(),
        (false, None),
        &[PASSPHRASE],
    );
    let lock = its_lock_list(&at);
    let pinned = lock
        .download(atomos_feeds::floor::NAME)
        .expect("the build pinned DB-IP's month");
    let pin = &pinned.pin;
    println!(
        "DB-IP's month of countries, pinned: {}, {} bytes, SHA-256 {}",
        pin.url, pin.size, pin.sha256
    );
    let wanted = atomos_modulekit::download::Wanted {
        name: atomos_feeds::floor::NAME,
        template: atomos_feeds::floor::TEMPLATE,
        most: atomos_feeds::floor::MOST,
        sha256: None,
    };
    assert!(
        wanted.admits(&pin.url) && pin.size <= wanted.most,
        "pinned at an address or of a size the module does not ask for: {} {}",
        pin.url,
        pin.size
    );
}

/// What the router said of the real world: every claim of [`OF_THE_WORLD`]
/// printed as it was answered -- the record -- those of [`OVER_TLS`] held,
/// and those [`IN_THE_REAL_WORLD`] names failed.
fn the_real_world_answered(said: &str) {
    let reported = reported(said);
    let mut answered: Vec<(&str, &str)> = Vec::new();
    for line in &reported {
        let Some((verdict, rest)) = line
            .strip_prefix("TESTD ")
            .and_then(|rest| rest.split_once(' '))
        else {
            continue;
        };
        let id = rest.split([' ', '\t']).next().unwrap_or_default();
        if matches!(verdict, "ok" | "failed")
            && OF_THE_WORLD
                .iter()
                .any(|name| atomos_test_world::selection::names(name, id))
        {
            println!("{line}");
            answered.push((verdict, id));
        }
    }
    for prefix in OVER_TLS {
        let asked: Vec<&str> = answered
            .iter()
            .filter(|(_, id)| atomos_test_world::selection::names(prefix, id))
            .map(|(verdict, _)| *verdict)
            .collect();
        assert!(
            !asked.is_empty() && asked.iter().all(|verdict| *verdict == "ok"),
            "{prefix} did not hold in the real world -- a resolver outside may refuse the \
             address this host goes out by:\n{}",
            reported.join("\n")
        );
    }
    for (claim, _) in IN_THE_REAL_WORLD {
        assert!(
            answered.contains(&("failed", claim)),
            "{claim} held in the real world, and IN_THE_REAL_WORLD says it cannot:\n{}",
            reported.join("\n")
        );
    }
}

#[test]
#[ignore = "a measurement: run it with --ignored when the recommended time servers' answers to atomos's own client are in question; stage 3's measurements stage runs it (measurement 0394)"]
fn the_recommended_time_servers_answer_the_time_service_s_own_client() {
    // Measurement 0394: the servers `atomos init` recommends
    // (`atomos_config::choices::TIME_SERVERS`), asked as a machine of a new
    // project asks them -- the time service's own synchroniser, its key
    // exchange over the machine's trust store, its NTS requests and its
    // selection by operator, the names asked of the host's resolvers with
    // checking disabled, the image's date that of a build that knows no
    // archive's state -- with no steerer to hand a step to. Every server must
    // agree keys, answer with a time proven by them, and be taken by the
    // selection as agreeing with the others once the filters have their
    // first samples (eight, a request every 16 s); the record the
    // synchroniser writes is printed whole, the measurement's record.
    let directory = tempfile::TempDir::new_in(env!("CARGO_TARGET_TMPDIR")).expect("a directory");
    let machine = Context::of_the_machine();
    let context = Context {
        configuration: directory.path().join("time.yaml"),
        status: directory.path().join("status"),
        socket: directory.path().join("steer"),
        saved: directory.path().join("clock"),
        ..machine
    };
    let configuration = Configuration {
        servers: atomos_config::choices::TIME_SERVERS
            .iter()
            .map(|name| Server {
                name: (*name).to_owned(),
                nearby: false,
            })
            .collect(),
        hypervisor: None,
        epoch: atomos_config::debian::image_date(None),
    };
    let suffixes = program::suffixes(&context.suffixes)
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let client = atomos_cryptography::tls::NtsClient::machine()
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let mut synchroniser = Synchroniser::new(
        &configuration,
        &suffixes,
        client,
        Resolvers::of(context.resolvers.clone()),
        &context,
        0.0,
    );
    let mut unread = Device::at(Path::new(DEVICE));
    let mut journal = Vec::new();
    let started = Instant::now();
    // All seven agreed after 248 s on 2026-12-25, where the first eight
    // samples are asked 16 s apart (measurement 0394): five minutes left too
    // little room, so the bound is a scenario's.
    let deadline = started + Timeout::Scenario.duration();
    // Rounds until every server agrees with the others, or the bound is
    // out; the moment each first gave a proven time is said.
    let mut answered_at: Vec<Option<std::time::Duration>> = vec![None; configuration.servers.len()];
    let recorded = loop {
        synchroniser.round(&mut unread, Timeout::Answer.duration() / 100, &mut journal);
        let record = Status::read(&std::fs::read_to_string(&context.status).unwrap_or_default())
            .unwrap_or_default();
        for (index, source) in record.sources.iter().enumerate() {
            if source.offset.is_some() && answered_at[index].is_none() {
                answered_at[index] = Some(started.elapsed());
            }
        }
        let agreeing = record.sources.len() == configuration.servers.len()
            && record
                .sources
                .iter()
                .all(|source| source.state == State::Agreeing);
        if agreeing || Instant::now() >= deadline {
            break record;
        }
    };
    println!("{}", recorded.written());
    for (server, at) in configuration.servers.iter().zip(&answered_at) {
        println!(
            "first proven time of {}: {at:?} after the start",
            server.name
        );
    }
    println!("all agreeing after {:?}", started.elapsed());
    println!("{}", String::from_utf8_lossy(&journal));
    // Four operators, two of them to agree (decision 0207).
    assert_eq!(recorded.quorum, 2, "{}", recorded.written());
    let unanswered: Vec<String> = recorded
        .sources
        .iter()
        .filter(|source| source.state != State::Agreeing || source.offset.is_none())
        .map(|source| {
            format!(
                "{}: {}, {}",
                source.name,
                source.state.word(),
                source.reason.as_deref().unwrap_or("-")
            )
        })
        .collect();
    assert!(
        recorded.sources.len() == configuration.servers.len() && unanswered.is_empty(),
        "a recommended server was not taken as agreeing by the time service's own client \
         within its bound:\n{}\n{}",
        unanswered.join("\n"),
        String::from_utf8_lossy(&journal)
    );
}
