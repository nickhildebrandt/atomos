// SPDX-License-Identifier: Apache-2.0

//! The service's loop with its process's table of descriptors full: the
//! model's socket fails to accept, rests out of the loop's wait for a
//! pause that doubles, says the run of failures at the error level as it
//! doubles, and takes the waiting client once a descriptor is freed.
//!
//! The table is the whole process's, so the test runs again in a child of
//! its own (`atomos_testkit::descriptors`). It is a test binary of its own
//! as well: a child is started as a copy of the process (`fork(2)`, or
//! `posix_spawn(3)`'s `clone(2)`), which holds every descriptor of the
//! process until its `exec(2)`, and a test beside it in one binary that
//! closes its end of a socket would leave its peer's end open meanwhile --
//! `tests/program.rs`'s engine, dropped, went unseen in the round after it
//! 4 times in 300 runs beside this test, and never alone.

mod common;

use std::collections::BTreeSet;
use std::time::{Duration, Instant};

use atomos_json::json;
use atomos_network_manager::netlink::{Error, Waited};
use atomos_network_manager::program::Waiting;
use atomos_serving::accepting::FIRST_PAUSE;
use atomos_syscall::event::PollFd;
use atomos_syscall::time::Timespec;
use atomos_testkit::timeout::Timeout;

use common::{Around, CARDS, Fake, call};

/// The waiting of a loop whose socket rests: a wait as the service's own --
/// `poll(2)` of the descriptors the loop hands it, for as long as the loop
/// allows, or a test's answer time where the loop bounds nothing, which no
/// wait the test holds reaches -- on a clock of its own, moved on by each
/// wait's bound; each wait recorded, how long it was allowed and how many
/// of its descriptors were ready as it ended. The kernel announces nothing.
struct Polling {
    waits: Vec<(Option<Duration>, usize)>,
    started: Instant,
    passed: Duration,
}

impl Default for Polling {
    fn default() -> Self {
        Self {
            waits: Vec::new(),
            started: Instant::now(),
            passed: Duration::ZERO,
        }
    }
}

impl Waiting for Polling {
    #[expect(
        clippy::disallowed_methods,
        reason = "a test's own wait for its peer's descriptor, granted by its file (ci/owners.tsv, decision 0149)"
    )]
    fn wait(&mut self, watched: &[PollFd<'_>], longest: Option<Duration>) -> Result<Waited, Error> {
        const ANSWER: Duration = Timeout::Answer.duration();
        let mut polled = watched.to_vec();
        let bound = Timespec::from(longest.unwrap_or(ANSWER));
        let ready = atomos_syscall::event::poll(&mut polled, Some(&bound))
            .map_err(|errno| Error::Socket(errno.into()))?;
        self.waits.push((longest, ready));
        self.passed += longest.unwrap_or_default();
        Ok(Waited {
            announced: false,
            ready: ready > 0,
        })
    }

    fn downs(&mut self) -> BTreeSet<u32> {
        BTreeSet::new()
    }

    fn notes(&mut self) -> Vec<String> {
        Vec::new()
    }

    fn now(&self) -> Instant {
        self.started + self.passed
    }

    fn wall(&self) -> u64 {
        common::WALL + self.passed.as_secs()
    }
}

/// The test that runs alone in a child, its table of descriptors full.
const CHILD: &str = "ATOMOS_NETWORK_MANAGER_DESCRIPTORS_CHILD";

#[test]
fn a_socket_out_of_descriptors_rests_out_of_the_loop_s_wait_and_takes_the_freed_one() {
    let name = "a_socket_out_of_descriptors_rests_out_of_the_loop_s_wait_and_takes_the_freed_one";
    if std::env::var_os(CHILD).is_none() {
        let output =
            atomos_testkit::run::Run::new(std::env::current_exe().expect("the test binary"))
                .args(["--exact", name, "--test-threads=1"])
                .env(CHILD, "1")
                .timeout(Timeout::Answer)
                .stderr_to_stdout()
                .output()
                .expect("the test again");
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stdout)
        );
        return;
    }
    let mut fake = Fake::with_cards(&CARDS);
    let mut around = Around::default();
    let socket = format!("the model's socket {}", around.socket.display());
    let mut client = around.client();
    let mut full = atomos_testkit::descriptors::Full::held();
    // Four failures to accept the waiting client, in seven rounds.
    let mut polling = Polling::default();
    let (code, journal) = around.ran_waiting(&mut fake, Some(&mut polling), 7);
    assert_eq!(code, 0, "{journal}");
    // After each failure the socket rests: the wait is bounded by what is
    // left of the pause, and nothing is ready, though the client waits;
    // the pause past, the socket is ready at once.
    let waits = std::mem::take(&mut polling.waits);
    assert_eq!(waits.len(), 6, "{waits:?}");
    for (pause, pair) in [FIRST_PAUSE, FIRST_PAUSE * 2, FIRST_PAUSE * 4]
        .into_iter()
        .zip(waits.chunks(2))
    {
        let [(rest, 0), (None, 1)] = pair else {
            panic!("a rest, then the socket ready: {waits:?}");
        };
        assert!(rest.is_some_and(|rest| rest <= pause), "{waits:?}");
    }
    // Said at the error level at the first, second and fourth failure.
    let refused = |times: u32, pause: u32| {
        format!(
            "<3>[connection-not-accepted] {socket}: a connection could not be accepted, {times} \
             time(s) in a row: Too many open files (os error 24); asked again in {pause} ms"
        )
    };
    let said: Vec<&str> = journal
        .lines()
        .filter(|line| line.contains(&socket))
        .collect();
    assert_eq!(said, [refused(1, 10), refused(2, 20), refused(4, 80)]);
    // One descriptor freed: the fourth pause waited out, the client taken,
    // and the run's end said.
    full.free();
    let (code, journal) = around.ran_waiting(&mut fake, Some(&mut polling), 3);
    assert_eq!(code, 0, "{journal}");
    let [(rest, 0), (None, 1)] = polling.waits.as_slice() else {
        panic!("the last rest, then the socket ready: {:?}", polling.waits);
    };
    assert!(rest.is_some_and(|rest| rest <= FIRST_PAUSE * 8));
    let said: Vec<&str> = journal
        .lines()
        .filter(|line| line.contains(&socket))
        .collect();
    assert_eq!(
        said,
        [format!(
            "<6>[accepting-again] {socket}: accepting again, after 4 failure(s) in a row"
        )]
    );
    assert_eq!(around.server.watched().len(), 2, "the client is held");
    // The table as it was: the client is answered.
    drop(full);
    client
        .send(
            &call(
                "de.ts13.atomos.NetworkManager.Configured",
                json!({ "networks": ["lan"] }),
            ),
            Vec::new(),
            Timeout::Answer.duration(),
        )
        .expect("sent");
    around.ran(&mut fake, 1);
    let answer = client
        .receive(Timeout::Answer.duration())
        .expect("an answer");
    assert_eq!(answer.reply.error, None, "{:?}", answer.reply);
}
