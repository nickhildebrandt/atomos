// SPDX-License-Identifier: Apache-2.0

//! `atomos publish` pushing to a machine, stage 3 (decision 0098): a
//! machine a generation behind pushed each barrier in turn, each hop
//! started and marked good before the next; a publication cut off while it
//! pushes and run again, going on where the machine is; a push whose
//! line is cut in the middle of its system, taken up where it was cut by
//! the next, which carries the rest alone, and one whose rest the
//! publication hands over changed under the same name, refused and never
//! stitched, the system written whole by the push after it -- each hop a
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
use std::path::{Path, PathBuf};

use atomos_cryptography::tls::admission::Asked;
use atomos_cryptography::tls::{Pin, Pinned, Uninterrupted};
use atomos_testkit::line::Line;
use atomos_testkit::qemu::{Machine, plain, workspace};
use atomos_testkit::timeout::Timeout;

use crate::acceptance::atomos_test::broke_as_it_should;
use crate::acceptance::booted::{every_claim_it_makes_about_itself, tail};
use crate::acceptance::slots::{
    Started, Update, Updated, a_generation_behind, after_the_last, held_with_the_updater, starting,
    until_said, updated, updated_breaking, writes_said,
};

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
    let Started { machine, port } = update.started(&at);
    until_said(&machine, "TESTD summary", Timeout::Boot.duration());
    let publishing = update.publishing(port);
    let ended = starting(&update.after);
    let said = plain(&machine.waiting_for(
        &format!("TESTD broken summary after the last {ended:?}"),
        Timeout::Scenario.duration() * 2,
        |said| after_the_last(&plain(said), &ended).contains("TESTD broken summary"),
    ));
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
    held_with_the_updater(booted, &UPDATED);
    broke_as_it_should(booted, &[]);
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
    // once it began pushing the barrier -- what the machine was sent of its
    // system kept and taken up (0067 as amended 2026-12-25), or written
    // whole where it had all of it -- and run again:
    // it waits for what the machine runs, pushes only the hops it still
    // needs, and ends on the version asked for.
    let at = workspace();
    let (update, barrier) = a_generation_behind(&at);
    let Started { machine, port } = update.started(&at);
    until_said(&machine, "TESTD summary", Timeout::Boot.duration());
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
    let said = plain(&machine.waiting_for(
        &format!("TESTD broken summary after the last {ended:?}"),
        Timeout::Scenario.duration() * 2,
        |said| after_the_last(&plain(said), &ended).contains("TESTD broken summary"),
    ));
    // The barrier written once -- by the run cut off, where it had all of
    // it, or by the run again -- and the version after it once.
    assert_eq!(writes_said(&said), 2, "{}", tail(&said));
    assert!(said.contains(&starting(&barrier)), "{}", tail(&said));
    let booted = after_the_last(&said, &ended);
    held_with_the_updater(booted, &UPDATED);
    broke_as_it_should(booted, &[]);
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

/// The files of `update`'s version the publication keeps once it laid it,
/// beside the machine's keys, and where the build put them: its system,
/// its verity partition and its UKI.
fn kept_parts_of(update: &Updated) -> ([PathBuf; 3], [u64; 3]) {
    let kept = update.second.join("keys/published").join(&update.after);
    let files = ["root.raw", "root-verity.raw", "efi"]
        .map(|extension| kept.join(format!("{}.{extension}", update.after)));
    let sizes = ["root.raw", "root-verity.raw", "efi"].map(|extension| {
        std::fs::metadata(update.image.with_extension(extension))
            .expect("a part of the build")
            .len()
    });
    (files, sizes)
}

/// `update` pushed to the machine behind `port` through a line cut once
/// it carried half the system: the publication ended, unpublished, and the
/// machine's writer said it kept what it wrote. What the machine said.
fn cut_in_its_system(update: &Updated, machine: &Machine, port: u16) -> String {
    let (_, [system, ..]) = kept_parts_of(update);
    let line = Line::start(port, Some(system / 2));
    let (published, publication) = update.publishing(line.port()).ended(Timeout::Scenario);
    assert!(!published, "{publication}");
    assert!(
        line.carried().contains(&(system / 2)),
        "{:?}",
        line.carried()
    );
    let kept = format!("asking for the {}.root.raw, cut after ", update.after);
    let said = plain(&machine.waiting_for(
        &format!("{kept:?}"),
        Timeout::Answer.duration(),
        |said| plain(said).contains(&kept),
    ));
    assert!(said.contains(&kept), "{}", tail(&said));
    said
}

/// What `update`'s publication said it handed over of its system past the
/// beginning the machine holds: the bytes held, and those left.
fn taken_up_at(publication: &str, update: &Updated, system: u64) -> (u64, u64) {
    let file = format!("{}.root.raw", update.after);
    let said = publication
        .lines()
        .find_map(|line| {
            line.split_once("flipped holds the first ")
                .map(|(_, said)| said.to_owned())
        })
        .unwrap_or_else(|| panic!("nothing taken up:\n{publication}"));
    let held = format!(" of the {system} bytes of {file}: the ");
    let (first, rest) = said.split_once(&held).unwrap_or_else(|| panic!("{said:?}"));
    let left = rest
        .strip_suffix(" left alone are handed over")
        .unwrap_or_else(|| panic!("{said:?}"));
    (
        first.parse().expect("a byte"),
        left.parse().expect("a count"),
    )
}

/// Verifies: REQ-UPDATE-218, REQ-UPDATE-219, REQ-UPDATE-220. Technique: fault-injection, scenario. Oracle: observation.
#[test]
fn a_push_whose_line_is_cut_in_its_system_is_taken_up_and_the_rest_alone_carried() {
    // Decisions 0067 and 0098 as amended 2026-12-25 (D-20261224-0545-5):
    // the line between the publication and the machine cut once it carried
    // half the system -- the writer keeps what it wrote, synced and noted
    // on the ESP, and nothing starts the slot -- and the publication run
    // again: the machine asks for the system from where it holds it, the
    // publication says so, and the line carries the rest, the verity
    // partition, the UKI and the conversation around them alone, counted
    // at the line. The version is written once, starts and is marked good,
    // every claim holding.
    let at = workspace();
    let update = updated(&at, Update::AsBuilt);
    let Started { machine, port } = update.started(&at);
    until_said(&machine, "TESTD summary", Timeout::Boot.duration());
    let said = cut_in_its_system(&update, &machine, port);
    assert_eq!(writes_said(&said), 0, "{}", tail(&said));
    let (_, [system, verity, uki]) = kept_parts_of(&update);
    let line = Line::start(port, None);
    let publishing = update.publishing(line.port());
    let ended = starting(&update.after);
    let said = plain(&machine.waiting_for(
        &format!("TESTD summary after the last {ended:?}"),
        Timeout::Scenario.duration() * 2,
        |said| after_the_last(&plain(said), &ended).contains("TESTD summary"),
    ));
    let (published, publication) = publishing.ended(Timeout::Scenario);
    assert!(published, "{publication}");
    let (held, left) = taken_up_at(&publication, &update, system);
    assert!(held > 0 && held <= system / 2, "{held} of {system}");
    assert_eq!(held + left, system);
    assert!(
        said.contains(&format!(
            "the system of {} was taken up at byte {held}",
            update.after
        )),
        "{}",
        tail(&said)
    );
    // Counted at the line: the push's connection carried the rest and the
    // two other parts, framed in pieces and in TLS's records -- 24 bytes
    // a record of 16 KiB at most, 4 a piece of a mebibyte -- and the
    // conversation around them, never the system's beginning again.
    let carried = line.carried().into_iter().max().expect("a connection");
    let files = left + verity + uki;
    assert!(
        carried >= files && carried <= files + files / 256 + (1 << 20),
        "{carried} carried for {files} bytes of files"
    );
    assert_eq!(writes_said(&said), 1, "{}", tail(&said));
    let booted = after_the_last(&said, &ended);
    held_with_the_updater(booted, &UPDATED);
    every_claim_it_makes_about_itself(booted, &[], 20);
    marked_good(&publication, &update);
}

/// That `publication` says the machine runs `update`'s version, proven
/// and marked good.
fn marked_good(publication: &str, update: &Updated) {
    assert!(
        publication.contains(&format!(
            "flipped runs {}, proven and marked good",
            update.after
        )),
        "{publication}"
    );
}

/// The memory peaks in bytes, in order, that systemd says of the units and
/// slices whose names hold one of `names` as each ends (`...: Consumed 695ms
/// CPU time, 176.3M memory peak.`) in what a machine `said`.
fn memory_peaks(said: &str, names: &[&str]) -> Vec<u64> {
    said.lines()
        .filter(|line| line.contains(": Consumed ") && names.iter().any(|name| line.contains(name)))
        .filter_map(|line| {
            let (before, _) = line.split_once(" memory peak")?;
            let said = before.rsplit([' ', ',']).next()?;
            let unit = said.chars().last()?;
            let figure: f64 = said[..said.len() - 1].parse().ok()?;
            let scale = match unit {
                'B' => 1.0,
                'K' => 1024.0,
                'M' => 1024.0 * 1024.0,
                'G' => 1024.0 * 1024.0 * 1024.0,
                _ => return None,
            };
            #[expect(
                clippy::cast_possible_truncation,
                clippy::cast_sign_loss,
                reason = "a memory peak systemd says, a positive figure far below u64's bound"
            )]
            Some((figure * scale) as u64)
        })
        .collect()
}

/// The byte at `at` of the file at `path` changed, or changed back.
fn flipped_at(path: &Path, at: u64) {
    use std::os::unix::fs::FileExt as _;
    let file = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(path)
        .expect("the publication's copy");
    let mut byte = [0u8];
    file.read_exact_at(&mut byte, at).expect("read");
    byte[0] ^= 0xff;
    file.write_all_at(&byte, at).expect("written");
    file.sync_all().expect("synced");
}

/// Verifies: REQ-UPDATE-221, REQ-UPDATE-222. Technique: fault-injection, scenario. Oracle: observation.
#[test]
fn a_rest_changed_under_the_same_name_is_refused_never_stitched_and_written_whole_after() {
    // Decision 0067 as amended 2026-12-25: the line cut in the system, and
    // the publication's own copy of the system changed past the cut before
    // it runs again, under the same name and manifest -- the machine takes
    // its beginning up, the whole is not the manifest's, and it is refused:
    // the slot cleared, nothing written, nothing started, and the version
    // not noted as one not to be taken again. The copy mended, the
    // publication run a third time: the system asked from its start,
    // written whole, started and marked good.
    let at = workspace();
    let update = updated(&at, Update::AsBuilt);
    let Started { machine, port } = update.started(&at);
    until_said(&machine, "TESTD summary", Timeout::Boot.duration());
    cut_in_its_system(&update, &machine, port);
    let ([kept, ..], [system, ..]) = kept_parts_of(&update);
    flipped_at(&kept, system - 1);
    let (published, publication) = update.publishing(port).ended(Timeout::Scenario);
    assert!(!published, "{publication}");
    let refused = format!(
        "flipped could not write {}: the system taken up at byte ",
        update.after
    );
    assert!(
        publication.contains(&refused)
            && publication.contains("does not complete it as the manifest says"),
        "{publication}"
    );
    taken_up_at(&publication, &update, system);
    flipped_at(&kept, system - 1);
    let publishing = update.publishing(port);
    let ended = starting(&update.after);
    let said = plain(&machine.waiting_for(
        &format!("TESTD summary after the last {ended:?}"),
        Timeout::Scenario.duration() * 2,
        |said| after_the_last(&plain(said), &ended).contains("TESTD summary"),
    ));
    let (published, publication) = publishing.ended(Timeout::Scenario);
    assert!(published, "{publication}");
    assert!(
        !publication.contains("flipped holds the first "),
        "{publication}"
    );
    assert_eq!(writes_said(&said), 1, "{}", tail(&said));
    assert_eq!(said.matches(&ended).count(), 1, "{}", tail(&said));
    // Each of the three pushes' writers -- half the system, its rest
    // refused, the whole -- wrote past the page cache (measurement 0371):
    // none was charged as much memory as half the system, which a write
    // through the cache is (176.3M and 89.3M, the writers of the run before
    // 0371's choice). systemd says a unit's memory peak as it ends where it
    // is worth a mention -- 64 MiB, or a second of the processor -- so a
    // writer past the cache is said by its slice alone, or not at all; that
    // it is said where it is, the update's other units show.
    assert!(
        !memory_peaks(
            &said,
            &["atomos-update-raise", "atomos\\x2dupdate\\x2dreceive"]
        )
        .is_empty(),
        "{}",
        tail(&said)
    );
    let peaks = memory_peaks(
        &said,
        &["atomos-update-push-", "atomos\\x2dupdate\\x2dpush"],
    );
    assert!(
        peaks.iter().all(|peak| *peak < system / 2),
        "{peaks:?} of a system of {system} bytes"
    );
    let booted = after_the_last(&said, &ended);
    held_with_the_updater(booted, &UPDATED);
    every_claim_it_makes_about_itself(booted, &[], 20);
    marked_good(&publication, &update);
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
    let Started { machine, port } = update.started(&at);
    let said = until_said(
        &machine,
        "TESTD broken summary",
        Timeout::Scenario.duration(),
    );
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
    held_with_the_updater(&said, &["updates:slot"]);
    broke_as_it_should(&said, &[]);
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
    let Started { machine, port } = update.started(&at);
    let said = until_said(
        &machine,
        "TESTD broken summary",
        Timeout::Scenario.duration(),
    );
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
    held_with_the_updater(&said, &["updates:slot"]);
    broke_as_it_should(&said, &[]);
}
