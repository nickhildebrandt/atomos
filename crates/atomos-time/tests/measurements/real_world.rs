// SPDX-License-Identifier: Apache-2.0

//! What the time service asks of the real world, measured and never gating
//! (§5d rule 33): the time servers `atomos init` recommends, asked by the
//! time service's own client (measurement 0394). Whether it holds depends
//! on the servers and on how they judge the address the host goes out by,
//! which no gate may: behind the `real-world` feature no gating stage runs;
//! stage 3's `measurements` stage runs it and records what it said.

use std::os::fd::OwnedFd;
use std::path::Path;
use std::sync::Arc;
use std::time::{Instant, SystemTime};

use atomos_cryptography::tls::revocation::{
    Checked, Description, Digest, Judgement, Reason, Revocation, Verdict,
};
use atomos_journal::notify::Systemd;
use atomos_testkit::timeout::Timeout;
use atomos_time::configuration::{Configuration, Server};
use atomos_time::hypervisor::{CLOCKS, DEVICE, Device};
use atomos_time::program::{self, Context};
use atomos_time::steering::{Bounds, Steerer};
use atomos_time::synchronise::{Resolvers, Synchroniser};
use atomos_time_record::{State, Status};

use crate::common::steering::{Model, NANOSECONDS, listening};

/// The revocation source the measurement hands its client: it asks what
/// the servers answer, not whether a certificate is revoked -- a source
/// that holds no list and answers every chain not known, as
/// atomos-cryptography's checks over the world's servers hand theirs.
struct NoList;

impl Revocation for NoList {
    fn judge(&self, _: &Description, _: SystemTime) -> Judgement {
        self.standing_of(&[0; 32], SystemTime::now())
    }

    fn standing_of(&self, _: &Digest, _: SystemTime) -> Judgement {
        Judgement {
            verdict: Verdict::Unknown {
                reason: Reason::NoList,
            },
            late: None,
        }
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
    // archive's state -- its steps and frequencies handed to a steerer over a
    // model of the kernel, so that what it asks is made and no filter starts
    // again for a request nobody took. Every server must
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
        names_over_tls: None,
    };
    let suffixes = program::suffixes(&context.suffixes)
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let client = atomos_cryptography::tls::NtsClient::machine(Checked::By(Arc::new(NoList)))
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let mut synchroniser = Synchroniser::new(
        &configuration,
        &suffixes,
        client,
        Resolvers::of(context.resolvers.clone()),
        &context,
        0.0,
    );
    let mut unread = Device::at(Path::new(DEVICE), Path::new(CLOCKS));
    let mut journal = Vec::new();
    // The steerer at the context's socket, over a kernel that is the host's
    // clock as it stands now and takes every change.
    let (listener, _opened, owner, mut steerer) = steering(&context, configuration.epoch);
    let mut steerer_said = Vec::new();
    let started = Instant::now();
    // All seven agreed after 248 s on 2026-12-25 with no steerer, where the
    // first eight samples are asked 16 s apart (measurement 0394): five
    // minutes left too little room, so the bound is a scenario's.
    let deadline = started + Timeout::Scenario.duration();
    // Rounds until every server agrees with the others, or the bound is
    // out; the moment each first gave a proven time is said.
    let mut answered_at: Vec<Option<std::time::Duration>> = vec![None; configuration.servers.len()];
    let recorded = std::thread::scope(|scope| {
        let served = scope.spawn(|| steered(&listener, owner, &mut steerer, &mut steerer_said));
        let recorded = loop {
            synchroniser.round(&mut unread, Timeout::Answer.duration() / 100, &mut journal);
            let record =
                Status::read(&std::fs::read_to_string(&context.status).unwrap_or_default())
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
        // The synchroniser's connection closed and the listener shut end
        // the steerer.
        drop(synchroniser);
        atomos_syscall::net::shutdown(&listener, atomos_syscall::net::Shutdown::Both)
            .expect("shut");
        let _ = served.join();
        recorded
    });
    println!("{}", String::from_utf8_lossy(&steerer_said));
    println!("{}", recorded.written());
    for (server, at) in configuration.servers.iter().zip(&answered_at) {
        println!(
            "first proven time of {}: {at:?} after the start",
            server.name
        );
    }
    println!("all agreeing after {:?}", started.elapsed());
    println!("{}", String::from_utf8_lossy(&journal));
    // Five operators, two of them to agree at the least (decision 0207).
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

/// The steerer served on `listener` for `owner` until the socket closes,
/// what it says written to `said`, and its beat told to nobody: a
/// measurement's steerer runs without a watchdog.
fn steered(
    listener: &OwnedFd,
    owner: u32,
    steerer: &mut Steerer<Model>,
    said: &mut Vec<u8>,
) -> std::process::ExitCode {
    program::steer(listener, owner, steerer, (said, &mut Systemd::default()))
}

/// The steerer's socket at `context`'s, the owner it answers, and a
/// steerer over a model of the kernel that is the host's clock as it stands
/// now and takes every change, held to the bounds of an image of `epoch`.
fn steering(context: &Context, epoch: i64) -> (OwnedFd, std::fs::File, u32, Steerer<Model>) {
    let directory = context.socket.parent().expect("the socket's directory");
    let (listener, opened) = listening(directory);
    let owner = program::owner(&context.socket)
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("after 1970");
    let steerer = Steerer::new(
        Model {
            wall: i64::try_from(now.as_secs()).expect("seconds") * NANOSECONDS
                + i64::from(now.subsec_nanos()),
            changes: Vec::new(),
        },
        Bounds::of_the_image(epoch),
    );
    (listener, opened, owner, steerer)
}
