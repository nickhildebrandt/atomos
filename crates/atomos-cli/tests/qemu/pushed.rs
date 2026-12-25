// SPDX-License-Identifier: Apache-2.0

//! `atomos publish` pushing to a machine, stage 3 (decision 0098): a
//! machine a generation behind pushed each barrier in turn, each hop
//! started and marked good before the next; a publication cut off while it
//! pushes and run again, going on where the machine is -- each hop a
//! reboot the administrator's client meets with the one key the project
//! made for the machine's receiver, its identity, which no reboot changes;
//! a publication for another machine of the project refused by the client
//! on the key the machine answers with, and, the client's pin taken away,
//! by the machine's own receiver, nothing written; and clients without an
//! administrator's certificate -- one that speaks no TLS, one whose
//! certificate a key the machine does not admit issued -- refused at the
//! handshake, before the receiver reads a byte of theirs. Each boots a
//! machine of `acceptance::slots`, the image it ends on breaking each of
//! its claims once it asked them all (Q-230).

use std::io::{Read as _, Write as _};
use std::net::TcpStream;

use atomos_cryptography::tls::admission::Asked;
use atomos_cryptography::tls::{Pin, Pinned, Uninterrupted};
use atomos_testkit::qemu::{Machine, plain, workspace};
use atomos_testkit::timeout::Timeout;

use crate::acceptance::atomos_test::broke_as_it_should;
use crate::acceptance::booted::{reported_at, starts_answered, tail};
use crate::acceptance::slots::{
    Started, Update, a_generation_behind, after_the_last, held_with_the_updater, starting,
    updated_breaking, writes_said,
};

/// What `machine`, booted to break what it claims (Q-230), said of its
/// start `start` (`reported_at`): its serial line once that start was
/// reported -- before anything was broken -- and all that start's daemon
/// answered once it was told to break each claim that held, and ended that
/// run.
fn broken_at(machine: &mut Machine, start: usize) -> (String, String) {
    reported_at(machine, start, Timeout::Scenario.duration());
    let said = plain(&machine.said());
    machine.broken(Timeout::Scenario.duration());
    let answered = machine.answered();
    let at_start = atomos_test_world::answer::boots(&answered)
        .get(start)
        .copied()
        .unwrap_or_default()
        .to_owned();
    (said, at_start)
}

/// The start of `machine` its serial line shows `atomos-init` saying
/// `started` at, within `patience`: how many starts its daemon said it
/// began at as that line is said ([`starts_answered`]). That is the
/// start's first stage -- its daemon begins only once it has come up --
/// and the start before it ended with the machine's reset: however many
/// starts went before, which depends on where a push was cut off and
/// whether a start's daemon began before the next push restarted it, the
/// count is theirs whatever either daemon said when.
fn starting_at(machine: &Machine, started: &str, patience: std::time::Duration) -> usize {
    let start = std::cell::Cell::new(None);
    let said = machine.waiting_for(&format!("{started:?}"), patience, |said| {
        let begun = plain(said).contains(started);
        if begun && start.get().is_none() {
            start.set(Some(starts_answered(machine)));
        }
        begun
    });
    start
        .get()
        .unwrap_or_else(|| panic!("never said {started:?}:\n{}", tail(&plain(&said))))
}

/// What a machine pushed to the version asked for holds besides the
/// updater's own claims: its slot and its mark of good, and that no process
/// of its update units holds a capability while it waits for the clock --
/// the raise's wait asked with the clock unset (decision 0078, block
/// `clockwait`).
const UPDATED: [&str; 3] = [
    "updates:slot",
    "updates:blessed",
    "updates:clock_wait_unprivileged",
];

#[test]
fn a_machine_a_generation_behind_is_pushed_each_barrier_and_each_proven_first() {
    // Decision 0098, research/update-compatibility.md section 5: the
    // version on the disk, the first of the next generation kept as a
    // publication to another machine left it, and a version of the
    // generation after published -- the barrier pushed first, started and
    // marked good, and only then the version asked for.
    let at = workspace();
    let (update, barrier) = a_generation_behind(&at);
    let Started { mut machine, port } = update.started(&at);
    reported_at(&machine, 0, Timeout::Boot.duration());
    let publishing = update.publishing(port);
    let ended = starting(&update.after);
    // The version asked for, at the start of its daemon's it began at.
    let start = starting_at(&machine, &ended, Timeout::Scenario.duration() * 2);
    let (said, answered) = broken_at(&mut machine, start);
    let at_each = [&update.before, &barrier, &update.after].map(|version| {
        said.find(&starting(version))
            .unwrap_or_else(|| panic!("{version} never started:\n{}", tail(&said)))
    });
    assert!(
        at_each.is_sorted(),
        "not started in their order:\n{}",
        tail(&said)
    );
    assert_eq!(writes_said(&said), 2, "{}", tail(&said));
    let booted = after_the_last(&said, &ended);
    held_with_the_updater(&answered, &UPDATED);
    broke_as_it_should(booted, &answered, &[]);
    let (published, publication) = publishing.ended(Timeout::Scenario);
    assert!(published, "{publication}");
    let (first, then) = (
        publication.find(&format!("Push {barrier} to flipped")),
        publication.find(&format!("Push {} to flipped", update.after)),
    );
    assert!(first.is_some() && first < then, "{publication}");
}

#[test]
fn a_publication_cut_off_while_it_pushes_and_run_again_goes_on_where_the_machine_is() {
    // Decision 0098: the run ended as an administrator's interrupt ends it
    // once it began pushing the barrier -- what the machine was sent of it
    // cleared, or written whole where it had all of it -- and run again:
    // it waits for what the machine runs, pushes only the hops it still
    // needs, and ends on the version asked for.
    let at = workspace();
    let (update, barrier) = a_generation_behind(&at);
    let Started { mut machine, port } = update.started(&at);
    reported_at(&machine, 0, Timeout::Boot.duration());
    let publishing = update.publishing(port);
    let pushing = format!("Push {barrier} to flipped");
    let until = std::time::Instant::now() + Timeout::Scenario.duration();
    while !publishing.said().contains(&pushing) {
        assert!(
            std::time::Instant::now() < until,
            "never began pushing:\n{}",
            publishing.said()
        );
        #[expect(
            clippy::disallowed_methods,
            reason = "debt (ci/pauses.tsv): the publication's `Push <barrier> to flipped` line, its output read again every 50 ms; the event it should wait on instead: the line as the publication writes it, its pipe read until the line by the thread that collects it"
        )]
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
    let cut = publishing.cut_off();
    assert!(!cut.contains("proven and marked good\n"), "{cut}");
    let again = update.publishing(port);
    let ended = starting(&update.after);
    // The version asked for, at the start of its daemon's it began at.
    let start = starting_at(&machine, &ended, Timeout::Scenario.duration() * 2);
    let (said, answered) = broken_at(&mut machine, start);
    // The barrier written once -- by the run cut off, where it had all of
    // it, or by the run again -- and the version after it once.
    assert_eq!(writes_said(&said), 2, "{}", tail(&said));
    assert!(said.contains(&starting(&barrier)), "{}", tail(&said));
    let booted = after_the_last(&said, &ended);
    held_with_the_updater(&answered, &UPDATED);
    broke_as_it_should(booted, &answered, &[]);
    let (published, publication) = again.ended(Timeout::Scenario);
    assert!(published, "{publication}");
    assert!(
        publication.contains(&format!(
            "flipped runs {}, proven and marked good",
            update.after
        )),
        "{publication}"
    );
}

#[test]
fn a_publication_for_another_machine_is_refused_by_its_key_and_by_the_machine_s_receiver() {
    // Decision 0098, the machine's identity: a publication of another
    // machine of the project, sent to this one's address, meets a receiver
    // whose key is not the one the project made for the machine it is for
    // -- an impostor, to the client -- and goes no further than the
    // handshake, shown nothing and said nothing. And with the client made
    // to accept this machine's key for the other's, the receiver refuses
    // it all the same: the certificate names the machine it is for, and a
    // machine's receiver admits the administrators for its own name alone. Neither reads a
    // report, nothing is written; the machine runs on, every claim
    // holding, each breaker broke it.
    let at = workspace();
    let update = updated_breaking(&at, Update::AsBuilt, [true, false]);
    let Started { mut machine, port } = update.started(&at);
    let (said, answered) = broken_at(&mut machine, 0);
    let (published, publication) = update.publishing_elsewhere(port).ended(Timeout::Scenario);
    assert!(!published, "{publication}");
    assert!(
        publication.contains("where the project made"),
        "{publication}"
    );
    assert!(
        !publication.contains("took no certificate of yours"),
        "{publication}"
    );
    assert!(!publication.contains("Push "), "{publication}");
    let (published, publication) = update
        .publishing_elsewhere_unpinned(port)
        .ended(Timeout::Scenario);
    assert!(!published, "{publication}");
    assert!(
        // Named as the client knows the machine it addressed: the one the
        // publication is for.
        publication.contains("elsewhere took no certificate of yours for report:elsewhere"),
        "{publication}"
    );
    assert!(!publication.contains("Push "), "{publication}");
    // A while for anything the refusal might have started: an answer's
    // patience waited out, whatever was said by then, or less when a
    // write or a second start is said, which fails at once below.
    let again = starting(&update.before);
    let later = plain(
        &machine
            .try_waiting_for(Timeout::Answer.duration(), |said| {
                let said = plain(said);
                writes_said(&said) > 0 || said.matches(&again).count() > 1
            })
            .unwrap_or_else(|unheard| unheard.said),
    );
    assert_eq!(writes_said(&later), 0, "{}", tail(&later));
    assert_eq!(later.matches(&again).count(), 1);
    held_with_the_updater(&answered, &["updates:slot"]);
    broke_as_it_should(&said, &answered, &[]);
}

/// Seconds since 1970, now.
fn now() -> i64 {
    i64::try_from(
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("after 1970")
            .as_secs(),
    )
    .expect("in range")
}

/// What the receiver behind `port` of the loopback answers a client that
/// sends `sent` before any handshake: everything it says until it ends.
fn answered_plainly(port: u16, sent: &[u8]) -> Vec<u8> {
    let mut stream = Uninterrupted::new(
        TcpStream::connect(("127.0.0.1", port)).expect("connected"),
        Timeout::Answer.duration(),
    );
    stream.write_all(sent).expect("sent");
    let mut answer = Vec::new();
    // A reset is an end as good as any.
    let _ = stream.read_to_end(&mut answer);
    answer
}

#[test]
fn a_client_without_an_administrator_s_certificate_is_refused_before_any_byte_is_read() {
    // Decision 0098, the receiver: mutual TLS is made before anything of a
    // connection's is read, and a client shows a certificate an admitted
    // administrator's key issued or is shown nothing. A client that speaks
    // the writer's protocol with no TLS at all, and one whose certificate
    // a key the machine does not admit issued under the administrator's
    // own name for the machine's own principal: each refused at the
    // handshake, the refusal in the machine's journal, no writer started,
    // nothing written; the machine runs on, every claim holding, each
    // breaker broke it.
    let at = workspace();
    let update = updated_breaking(&at, Update::AsBuilt, [true, false]);
    let Started { mut machine, port } = update.started(&at);
    let (said, answered) = broken_at(&mut machine, 0);
    // No handshake: at most a TLS alert record (content type 21), never a
    // line of the writer's.
    let answer = answered_plainly(port, b"manifest\n");
    assert!(
        answer.first().is_none_or(|kind| *kind == 21),
        "{:?}",
        String::from_utf8_lossy(&answer)
    );
    // A stranger's certificate, held to the machine's own key: the
    // handshake ends on the client's side, and its first read meets the
    // receiver's refusal.
    let pin = Pin::read(
        &std::fs::read_to_string(
            update
                .second
                .join("atomos.project.keys/receiver-flipped.pem"),
        )
        .expect("the receiver's key, as the project made it"),
    )
    .expect("a pin");
    let stranger = atomos_vault::administrator::PrivateKey::generate().expect("a key");
    let credential = atomos_vault::administrator::admission::issued(
        &stranger,
        &Asked {
            administrator: "tester",
            principal: "update:flipped",
            from: now() - 300,
            until: now() + 600,
        },
    )
    .expect("issued");
    let stream = Uninterrupted::new(
        TcpStream::connect(("127.0.0.1", port)).expect("connected"),
        Timeout::Answer.duration(),
    );
    let read = Pinned::new(&pin, &credential)
        .expect("a client")
        .connect("flipped", stream)
        .map(|mut tls| tls.read_to_end(&mut Vec::new()));
    assert!(matches!(read, Err(_) | Ok(Err(_))), "{read:?}");
    // Both refusals in the journal, and nothing after them.
    let later = plain(&machine.waiting_for(
        "\"atomos-update: refused \" twice",
        Timeout::Answer.duration(),
        |said| plain(said).matches("atomos-update: refused ").count() >= 2,
    ));
    assert_eq!(
        later.matches("atomos-update: refused ").count(),
        2,
        "{}",
        tail(&later)
    );
    assert!(!later.contains("pushes a version"), "{}", tail(&later));
    assert_eq!(writes_said(&later), 0, "{}", tail(&later));
    held_with_the_updater(&answered, &["updates:slot"]);
    broke_as_it_should(&said, &answered, &[]);
}
