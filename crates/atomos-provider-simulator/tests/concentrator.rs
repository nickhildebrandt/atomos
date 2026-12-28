// SPDX-License-Identifier: Apache-2.0

//! The concentrator as QEMU meets it: its two cards' sockets, frames on them,
//! and what comes back -- a session brought up as a machine brings one up,
//! and IP carried between it and the world beyond, both ways.

use std::os::unix::net::UnixDatagram;
use std::path::{Path, PathBuf};
use std::sync::mpsc::{Receiver, RecvTimeoutError};
use std::time::{Duration, Instant};

use atomos_cryptography::tls::Uninterrupted;
use atomos_provider_simulator::{BEYOND, Concentrator, MACHINE, PROVIDER, Proof, Terms};
use atomos_qemu::directory::Directory;
use atomos_qemu::machine::Network;
use atomos_secret::SecretBox;
use atomos_testkit::timeout::Timeout;

const CARD: [u8; 6] = [0x52, 0x54, 0x00, 0x00, 0x03, 0x01];
const WORLD: [u8; 6] = [0x52, 0x54, 0x00, 0x00, 0x31, 0x01];

/// A card's end, as QEMU binds it from what the concentrator says its network
/// is: its own socket, and the concentrator's it sends to.
struct Card {
    socket: UnixDatagram,
    remote: PathBuf,
}

impl Card {
    /// The card plugged into `network`, as a hypervisor started in
    /// `place`'s directory has it: bound at its end, sending to the
    /// concentrator's, each by its address there.
    fn of(place: &Place, network: &Network) -> Self {
        let Network::Datagram { local, remote } = network else {
            panic!("a concentrator's card is on a datagram network: {network:?}");
        };
        let address = |socket: &Path| place.open.address(socket).expect("an address");
        let socket = UnixDatagram::bind(address(local)).expect("the card's end");
        Self {
            socket,
            remote: address(remote),
        }
    }

    #[expect(
        clippy::disallowed_methods,
        reason = "the test sends a frame to the concentrator's card as QEMU does (ci/datagram-senders.tsv)"
    )]
    fn send(&self, frame: &[u8]) {
        self.socket.send_to(frame, &self.remote).expect("sent");
    }

    /// The next frame that arrives within `patience` -- a stop and a
    /// continue of the test's process never cutting the wait short -- or
    /// why none did.
    fn within(&self, patience: Duration) -> std::io::Result<Vec<u8>> {
        let mut frame = [0u8; 2048];
        let length = Uninterrupted::new(&self.socket, patience)
            .received(|socket| socket.recv(&mut frame))?;
        Ok(frame[..length].to_vec())
    }

    fn receive(&self) -> Vec<u8> {
        self.within(Timeout::Answer.duration()).expect("an answer")
    }

    /// Frames until one `wanted` says is it.
    fn until(&self, wanted: impl Fn(&[u8]) -> bool) -> Vec<u8> {
        for _ in 0..16 {
            let frame = self.receive();
            if wanted(&frame) {
                return frame;
            }
        }
        panic!("not among sixteen frames");
    }
}

fn ethernet(to: [u8; 6], from: [u8; 6], ethertype: u16, payload: &[u8]) -> Vec<u8> {
    [&to[..], &from, &ethertype.to_be_bytes(), payload].concat()
}

fn pppoe(code: u8, session: u16, body: &[u8]) -> Vec<u8> {
    let length = u16::try_from(body.len()).expect("short").to_be_bytes();
    [&[0x11, code][..], &session.to_be_bytes(), &length, body].concat()
}

fn ppp(protocol: u16, code: u8, id: u8, data: &[u8]) -> Vec<u8> {
    let length = u16::try_from(data.len() + 4).expect("short").to_be_bytes();
    [&protocol.to_be_bytes()[..], &[code, id], &length, data].concat()
}

/// A frame of the session, from the machine.
fn session(ppp: &[u8]) -> Vec<u8> {
    ethernet([0xff; 6], CARD, 0x8864, &pppoe(0, 1, ppp))
}

fn ipv4(from: [u8; 4], to: [u8; 4]) -> Vec<u8> {
    [
        &[0x45, 0, 0, 24, 0, 0, 0, 0, 64, 17, 0, 0][..],
        &from,
        &to,
        b"data",
    ]
    .concat()
}

fn arp(operation: u16, sender: [u8; 6], from: [u8; 4], target: [u8; 6], to: [u8; 4]) -> Vec<u8> {
    [
        &[0, 1, 8, 0, 6, 4][..],
        &operation.to_be_bytes(),
        &sender,
        &from,
        &target,
        &to,
    ]
    .concat()
}

/// A provider that lets in `atomos` with the ISP's password, by PAP.
fn terms(beyond: bool) -> Terms {
    Terms {
        account: "atomos".to_owned(),
        password: SecretBox::new(Box::from(&b"the ISP's password"[..])),
        proof: Proof::Pap,
        beyond,
    }
}

/// A directory of the test's own, where the concentrator and the cards bind
/// their sockets: under `CARGO_TARGET_TMPDIR`, and deeper still, so that its
/// path alone is longer than a socket's address holds wherever the checkout
/// lies -- a run's directory under a deep cache. The concentrator binds and
/// sends through its descriptor, and the cards, as QEMU started there would,
/// by their names in it: here by its descriptor too.
struct Place {
    open: Directory,
    _directory: tempfile::TempDir,
}

impl Place {
    fn new(name: &str) -> Self {
        let directory = tempfile::Builder::new()
            .prefix(&format!("atomos-pppoe-{name}-"))
            .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
            .expect("a directory");
        let deep = atomos_testkit::qemu::deeper_than_an_address(directory.path());
        Self {
            open: Directory::open(&deep).expect("the directory opened"),
            _directory: directory,
        }
    }

    /// The directory.
    fn path(&self) -> PathBuf {
        self.open.path().to_owned()
    }
}

/// What a control packet's `frame` carries after its header: its options.
fn carried(frame: &[u8]) -> &[u8] {
    let length = usize::from(u16::from_be_bytes([frame[24], frame[25]]));
    &frame[26..22 + length]
}

/// Up, as a machine brings a session up -- each layer in its turn, as RFC
/// 1661 section 3 orders them: discovery; LCP, the machine's request and
/// the provider's acknowledged, which asks for PAP; the account and the
/// password; and IPCP, the provider's request and the machine's
/// acknowledged, the machine's asking for what the provider hands out.
fn bring_up(machine: &Card) {
    asked_for_the_password(machine);
    let accepted = the_password_answered(machine);
    assert_eq!(accepted[22], 2, "PAP accepted");
    let told = machine.until(|frame| frame[20..22] == [0x80, 0x21] && frame[22] == 1);
    assert_eq!(
        carried(&told),
        [&[3, 6][..], &PROVIDER.octets()].concat(),
        "the provider's own address"
    );
    machine.send(&session(&ppp(0x8021, 2, told[23], carried(&told))));
    let ipcp = [
        &[3, 6][..],
        &MACHINE.octets(),
        &[129, 6],
        &BEYOND.octets(),
        &[131, 6],
        &BEYOND.octets(),
    ]
    .concat();
    machine.send(&session(&ppp(0x8021, 1, 2, &ipcp)));
    let taken = machine.until(|frame| frame[20..22] == [0x80, 0x21] && frame[22] == 2);
    assert_eq!(taken[23], 2, "IPCP acknowledged");
}

/// Discovery and LCP, as [`bring_up`] begins: the provider asks for PAP,
/// and the machine agreed.
fn asked_for_the_password(machine: &Card) {
    machine.send(&ethernet([0xff; 6], CARD, 0x8863, &pppoe(0x19, 0, &[])));
    let confirmed = machine.until(|frame| frame[12..14] == [0x88, 0x63]);
    assert_eq!(confirmed[15], 0x65, "PADS");
    machine.send(&session(&ppp(0xc021, 1, 1, &[5, 6, 1, 2, 3, 4])));
    let (mut acknowledged, mut asked) = (false, None);
    while !acknowledged || asked.is_none() {
        let frame = machine.until(|frame| frame[20..22] == [0xc0, 0x21]);
        match frame[22] {
            1 => asked = Some(frame),
            2 => acknowledged = true,
            other => panic!("LCP's code {other} where a request and an Ack belong"),
        }
    }
    let asked = asked.expect("the provider's LCP request");
    assert_eq!(&carried(&asked)[..4], &[3, 4, 0xc0, 0x23], "PAP asked for");
    machine.send(&session(&ppp(0xc021, 2, asked[23], carried(&asked))));
}

/// The account and its password sent by PAP: the provider's answer.
fn the_password_answered(machine: &Card) -> Vec<u8> {
    let pap = [&[6][..], b"atomos", &[18], b"the ISP's password"].concat();
    machine.send(&session(&ppp(0xc023, 1, 1, &pap)));
    machine.until(|frame| frame[20..22] == [0xc0, 0x23])
}

/// Verifies: REQ-PPPOE-13. Technique: state-transition. Oracle:
/// specification. The provider refuses an account on the wire until it
/// takes it again -- what a machine is to wait out (quirk Q-11) -- and a
/// test is told each verdict, with its time, to count a machine's tries by
/// at the provider: RFC 1334's Authenticate-Nak and -Ack.
#[test]
fn a_refused_account_is_refused_on_the_wire_until_taken_again_and_each_verdict_is_told() {
    let place = Place::new("refused");
    let concentrator = Concentrator::start(&place.path(), terms(false)).expect("started");
    let machine = Card::of(&place, concentrator.card());
    concentrator.refuse_the_account();
    asked_for_the_password(&machine);
    let refused = the_password_answered(&machine);
    assert_eq!(refused[22], 3, "PAP refused, with its password");
    let patience = Timeout::Answer.duration();
    let (at, taken) = concentrator.verdict(0, patience).expect("a verdict");
    assert!(!taken, "refused");
    assert_eq!(
        concentrator.verdict(1, Duration::ZERO),
        None,
        "only one yet"
    );
    concentrator.take_the_account_again();
    let accepted = the_password_answered(&machine);
    assert_eq!(accepted[22], 2, "PAP accepted");
    let (then, taken) = concentrator.verdict(1, patience).expect("a verdict");
    assert!(taken && then >= at, "taken, after the refusal");
    assert_eq!(concentrator.verdicts(), [(at, false), (then, true)]);
    let said: Vec<String> = concentrator
        .seen()
        .into_iter()
        .filter(|line| line.starts_with("PAP ") || line.starts_with("the account"))
        .collect();
    assert_eq!(
        said,
        [
            "the account is refused",
            "PAP refused: account \"atomos\", a password of 18 bytes",
            "the account is taken again",
            "PAP accepted",
        ]
    );
}

/// Verifies: REQ-PPPOE-10. Technique: scenario. Oracle: specification.
/// A session brought up as a machine brings one up carries IPv4 out to the
/// world beyond and back into the session, the concentrator answering for
/// the machine's address, and its sockets go with it.
#[test]
fn a_session_carries_ip_to_the_world_beyond_and_back() {
    let place = Place::new("beyond");
    let at = place.path();
    let concentrator = Concentrator::start(&at, terms(true)).expect("started");
    let machine = Card::of(&place, concentrator.card());
    let world = Card::of(&place, concentrator.beyond().expect("a world beyond"));
    assert_eq!(concentrator.machine_at(), None, "no session yet");
    bring_up(&machine);
    assert_eq!(concentrator.machine_at(), Some(MACHINE));

    // Out: the world asked for first, then the packet to it.
    let out = ipv4(MACHINE.octets(), [9, 9, 9, 9]);
    machine.send(&session(&[&0x0021_u16.to_be_bytes()[..], &out].concat()));
    let asked = world.receive();
    assert_eq!(&asked[12..14], &[0x08, 0x06], "who is the world beyond");
    let theirs = asked[6..12].to_vec();
    world.send(&ethernet(
        theirs.clone().try_into().expect("six bytes"),
        WORLD,
        0x0806,
        &arp(2, WORLD, BEYOND.octets(), [0; 6], PROVIDER.octets()),
    ));
    let carried = world.receive();
    assert_eq!(&carried[..6], &WORLD);
    assert_eq!(&carried[14..], &out[..]);

    // Back: the machine's address answered for, and the packet into the
    // session.
    world.send(&ethernet(
        [0xff; 6],
        WORLD,
        0x0806,
        &arp(1, WORLD, BEYOND.octets(), [0; 6], MACHINE.octets()),
    ));
    let answered = world.receive();
    assert_eq!(&answered[12..14], &[0x08, 0x06]);
    assert_eq!(&answered[22..28], &theirs[..], "the concentrator's card");
    let back = ipv4([9, 9, 9, 9], MACHINE.octets());
    world.send(&ethernet(
        theirs.try_into().expect("six bytes"),
        WORLD,
        0x0800,
        &back,
    ));
    let into = machine.until(|frame| frame[20..22] == [0x00, 0x21]);
    assert_eq!(&into[..6], &CARD);
    assert_eq!(&into[22..], &back[..]);

    let seen = concentrator.seen();
    assert!(
        seen.contains(&"IPCP up, the machine at 203.0.113.2".to_owned()),
        "{seen:?}"
    );
    assert!(
        seen.iter()
            .any(|line| line.starts_with("the world beyond at ")),
        "{seen:?}"
    );
    drop(concentrator);
    assert!(
        !socket_left(&at),
        "its sockets go with it: {:?}",
        std::fs::read_dir(&at).map(Iterator::count)
    );
}

/// Verifies: REQ-PPPOE-10. Technique: state-transition. Oracle: specification.
/// Down a dead line, nothing the world beyond sends reaches the machine;
/// once the line is back, the same packet does. Nothing is asserted after
/// a while (§5d rule 44): the world's frames are handled one at a time, in
/// the order they came, and what one carries into the session is sent
/// before the next is answered -- so once the world has the answer to an
/// ARP request sent after the packet down the dead line, that packet has
/// been carried or dropped. Back, the same packet and then another are
/// sent, and the machine's first two IP frames are those two: one carried
/// down the dead line would have come first.
#[test]
fn down_a_dead_line_nothing_the_world_sends_reaches_the_machine_until_it_is_back() {
    let place = Place::new("deadworld");
    let at = place.path();
    let concentrator = Concentrator::start(&at, terms(true)).expect("started");
    let machine = Card::of(&place, concentrator.card());
    let world = Card::of(&place, concentrator.beyond().expect("a world beyond"));
    bring_up(&machine);
    // The concentrator's card toward the world, as it answers for the
    // machine's address.
    let asked = ethernet(
        [0xff; 6],
        WORLD,
        0x0806,
        &arp(1, WORLD, BEYOND.octets(), [0; 6], MACHINE.octets()),
    );
    let answer = |frame: &[u8]| frame[12..14] == [0x08, 0x06] && frame[21] == 2;
    world.send(&asked);
    let answered = world.until(answer);
    let theirs: [u8; 6] = answered[22..28].try_into().expect("six bytes");
    let back = ethernet(theirs, WORLD, 0x0800, &ipv4([9, 9, 9, 9], MACHINE.octets()));
    let after = ethernet(theirs, WORLD, 0x0800, &ipv4([9, 9, 9, 8], MACHINE.octets()));

    concentrator.go_silent();
    world.send(&back);
    // Answered even down a dead line: the packet before it handled.
    world.send(&asked);
    world.until(answer);
    // Back: the same packet carried into the session, and nothing before it.
    concentrator.speak_again();
    world.send(&back);
    world.send(&after);
    let into = machine.until(|frame| frame[20..22] == [0x00, 0x21]);
    assert_eq!(&into[22..], &back[14..], "nothing down a dead line");
    let next = machine.until(|frame| frame[20..22] == [0x00, 0x21]);
    assert_eq!(&next[22..], &after[14..], "nothing down a dead line");
    drop(concentrator);
}

/// The machine's LCP echo request on session 1, `id` its identifier: a
/// question the concentrator answers whenever the line is up, after
/// whatever it answered before it -- its frames from the machine are
/// answered one at a time, in the order they came.
fn echo(id: u8) -> Vec<u8> {
    session(&ppp(0xc021, 9, id, b"mmmmdata"))
}

/// Whether `frame` is the concentrator's LCP echo reply to `id`.
fn echoed(frame: &[u8], id: u8) -> bool {
    frame.len() > 23 && frame[20..22] == [0xc0, 0x21] && frame[22] == 10 && frame[23] == id
}

/// A Host-Uniq tag (RFC 2516) holding `value`: what a machine's discovery
/// carries for the concentrator to echo, telling one answer from another.
fn host_uniq(value: &[u8]) -> Vec<u8> {
    let length = u16::try_from(value.len()).expect("short").to_be_bytes();
    [&[0x01, 0x03][..], &length, value].concat()
}

/// Waits until the concentrator tells `line` on `told`
/// ([`Concentrator::lines_said`]), its word that it has handled a frame: each
/// line as it says it, each waited for within the answer's category.
fn said(told: &Receiver<String>, line: &str) {
    let mut heard = Vec::new();
    loop {
        match atomos_testkit::waited::received(told, Timeout::Answer) {
            Ok(said) if said == line => return,
            Ok(said) => heard.push(said),
            Err(RecvTimeoutError::Timeout) => {
                panic!("never said {line:?} within its bound: {heard:?}")
            }
            Err(RecvTimeoutError::Disconnected) => {
                panic!("never said {line:?}, the concentrator gone: {heard:?}")
            }
        }
    }
}

/// Verifies: REQ-PPPOE-10. Technique: scenario. Oracle: specification.
/// Without a world beyond, a session comes up all the same and carries
/// nothing, and the concentrator says nothing of the account. Nothing more
/// is asserted after its event, never after a while (§5d rule 44): the
/// packet is followed by an LCP echo request, which the concentrator
/// answers after anything it answered the packet with, so the first frame
/// back is the echo's reply. Nothing else comes between: the concentrator
/// sends the machine nothing unasked but a hang-up's frames -- no echo
/// request of its own, no timer, no resend -- and `bring_up` takes every
/// frame its questions were answered with.
#[test]
fn without_a_world_beyond_the_session_comes_up_and_carries_nothing() {
    let place = Place::new("alone");
    let at = place.path();
    let concentrator = Concentrator::start(&at, terms(false)).expect("started");
    assert_eq!(concentrator.beyond(), None);
    // Said by its sockets, and nothing of its account or password.
    let said = format!("{concentrator:?}");
    assert!(
        said.starts_with("Concentrator { card: Datagram { local: ")
            && said.ends_with("beyond: None, .. }"),
        "{said}"
    );
    assert_eq!(
        concentrator.card(),
        &Network::Datagram {
            local: at.join("card.sock"),
            remote: at.join("provider.sock"),
        }
    );
    let machine = Card::of(&place, concentrator.card());
    bring_up(&machine);
    machine.send(&session(
        &[
            &0x0021_u16.to_be_bytes()[..],
            &ipv4(MACHINE.octets(), [9, 9, 9, 9]),
        ]
        .concat(),
    ));
    machine.send(&echo(7));
    let first = machine.receive();
    assert!(echoed(&first, 7), "nothing back before the echo: {first:?}");
    drop(concentrator);
}

/// Verifies: REQ-PPPOE-10, REQ-PPPOE-13. Technique: scenario. Oracle:
/// specification. A provider that hangs up tells LCP and ends the session on
/// the machine's wire; a dead line answers nothing but sees what comes, and
/// a line back answers again -- and each look of the machine's for a
/// provider is kept with its time, answered or not, for a test to count its
/// dials by where no password is reached. Nothing is asserted after a while
/// (§5d rule 44): the question asked while the line is dead is let back
/// only once the concentrator has said it went unanswered, and the first
/// answer after the line is back carries the tag of the question asked
/// since -- one to the question asked while dead would have come first.
/// Nothing else comes between: the concentrator sends the machine nothing
/// unasked but the hang-up's two frames, taken before -- no echo request of
/// its own, no timer, no resend.
#[test]
fn a_provider_that_hangs_up_says_so_and_a_dead_line_answers_nothing_until_it_is_back() {
    let place = Place::new("ugly");
    let at = place.path();
    let concentrator = Concentrator::start(&at, terms(false)).expect("started");
    let machine = Card::of(&place, concentrator.card());
    bring_up(&machine);

    // Hung up: LCP told, then the session ended, on the machine's wire --
    // and the machine at no address until it dials again.
    assert_eq!(concentrator.machine_at(), Some(MACHINE));
    concentrator.hang_up();
    assert_eq!(concentrator.machine_at(), None);
    let told = machine.receive();
    assert_eq!(
        (&told[12..14], &told[20..22], told[22]),
        (&[0x88, 0x64][..], &[0xc0, 0x21][..], 5),
        "LCP's terminate request"
    );
    let ended = machine.receive();
    assert_eq!(
        (&ended[12..14], ended[15]),
        (&[0x88, 0x63][..], 0xa7),
        "PADT"
    );

    // A dead line: the machine's question whether it is there goes
    // unanswered, and is seen; once it is back, it is answered again --
    // and the first answer is to the question asked since, never to the
    // one asked while it was dead.
    let lines = concentrator.lines_said();
    concentrator.go_silent();
    let (dead, back) = (host_uniq(b"dead"), host_uniq(b"back"));
    machine.send(&ethernet([0xff; 6], CARD, 0x8863, &pppoe(0x09, 0, &dead)));
    said(&lines, "unanswered: PADI");
    concentrator.speak_again();
    machine.send(&ethernet([0xff; 6], CARD, 0x8863, &pppoe(0x09, 0, &back)));
    let offered = machine.receive();
    assert_eq!(
        (&offered[12..14], offered[15]),
        (&[0x88, 0x63][..], 0x07),
        "PADO"
    );
    assert!(
        offered.windows(back.len()).any(|tag| tag == back),
        "nothing back while the line was dead: {offered:?}"
    );
    // Two looks -- the session was dialled by a PADR alone --: the dead
    // line's, and the one answered again.
    let patience = Timeout::Answer.duration();
    let last = concentrator.look(1, patience).expect("the second look");
    let looks = concentrator.looks();
    assert_eq!(looks.len(), 2, "{looks:?}");
    assert!(looks[0] <= last && looks[1] == last, "{looks:?}");
    assert_eq!(concentrator.look(2, Duration::ZERO), None, "only two yet");

    let seen = concentrator.seen();
    for step in [
        "hung up session 1",
        "the line went dead",
        "unanswered: PADI",
        "the line is back",
    ] {
        assert!(seen.contains(&step.to_owned()), "{step}: {seen:?}");
    }
    drop(concentrator);
}

/// Verifies: REQ-PPPOE-10, REQ-PPPOE-1. Technique: scenario. Oracle: specification.
/// A provider that hangs up asking for another method asks the next
/// session for it first, on the wire as its RFC names it.
#[test]
fn a_provider_that_hangs_up_asking_for_another_method_asks_the_next_session_for_it_first() {
    // The session after asks MS-CHAPv1 first, on the wire as RFC 2433 names
    // it, where the first was asked PAP: one boot is held to declining both
    // methods no machine may agree to.
    let place = Place::new("asking");
    let at = place.path();
    let concentrator = Concentrator::start(&at, terms(false)).expect("started");
    let machine = Card::of(&place, concentrator.card());
    bring_up(&machine);
    concentrator.hang_up_asking(Proof::MsChapV1);
    let ended = machine.until(|frame| frame[12..14] == [0x88, 0x63]);
    assert_eq!(ended[15], 0xa7, "PADT");

    machine.send(&ethernet([0xff; 6], CARD, 0x8863, &pppoe(0x19, 0, &[])));
    let confirmed = machine.until(|frame| frame[12..14] == [0x88, 0x63]);
    assert_eq!(
        (confirmed[15], &confirmed[16..18]),
        (0x65, &[0, 2][..]),
        "PADS, session 2"
    );
    let magic = [5, 6, 1, 2, 3, 4];
    machine.send(&ethernet(
        [0xff; 6],
        CARD,
        0x8864,
        &pppoe(0, 2, &ppp(0xc021, 1, 1, &magic)),
    ));
    let asked = machine.until(|frame| frame[20..22] == [0xc0, 0x21] && frame[22] == 1);
    assert_eq!(
        &asked[26..31],
        &[3, 5, 0xc2, 0x23, 0x80],
        "MS-CHAPv1 asked first"
    );
    drop(concentrator);
}

/// Whether any of the concentrator's own sockets is still in `at`.
fn socket_left(at: &Path) -> bool {
    ["provider.sock", "beyond.sock"]
        .iter()
        .any(|name| at.join(name).exists())
}

/// Verifies: REQ-PPPOE-11. Technique: fault-injection. Oracle: specification.
/// A concentrator whose directory is not there is not started, saying so.
#[test]
fn a_concentrator_whose_directory_is_not_there_is_not_started() {
    let place = Place::new("missing");
    let refused = Concentrator::start(&place.path().join("missing"), terms(true))
        .expect_err("no directory to bind in");
    assert_eq!(refused.kind(), std::io::ErrorKind::NotFound);
}

/// Verifies: REQ-PPPOE-11. Technique: fault-injection. Oracle: specification.
/// A concentrator whose end toward the world cannot be bound is not
/// started, saying so; without a world beyond, its machine's end alone is.
#[test]
fn a_concentrator_whose_end_toward_the_world_cannot_be_bound_is_not_started() {
    let place = Place::new("blocked");
    // A directory where its end toward the world would be bound, which no
    // earlier run's socket is and which is not taken away.
    std::fs::create_dir_all(place.path().join("beyond.sock/inside")).expect("made");
    let refused = Concentrator::start(&place.path(), terms(true)).expect_err("its end taken");
    assert_eq!(refused.kind(), std::io::ErrorKind::AddrInUse);
    // Without a world beyond, the machine's end alone: started.
    assert!(Concentrator::start(&place.path(), terms(false)).is_ok());
}

/// State transition, oracle RFC 1332 (a session carries IP once IPCP is
/// acknowledged): a wait for the machine's address, begun on another
/// thread and waiting in `futex(2)` on the concentrator's condition
/// variable -- as `proc_pid_syscall(5)` says, never in a pause of its own
/// -- before the session is brought up, is woken by the concentrator's
/// word that it came up, long before its bound, and says the address.
#[test]
fn a_wait_for_the_machine_s_address_is_woken_when_its_session_comes_up() {
    let place = Place::new("waited");
    let concentrator = Concentrator::start(&place.path(), terms(false)).expect("started");
    let machine = Card::of(&place, concentrator.card());
    let bound = Timeout::Answer.duration();
    let began = Instant::now();
    let (named, name) = std::sync::mpsc::channel();
    let at = std::thread::scope(|scope| {
        let waiting = scope.spawn(|| {
            named
                .send(atomos_testkit::blocked::this_thread())
                .expect("the test waits");
            concentrator.machine_at_by(began + bound)
        });
        let thread = name.recv().expect("named");
        assert!(
            atomos_testkit::blocked::blocked_in(
                &thread,
                atomos_testkit::blocked::Call::Futex,
                bound
            ),
            "the wait waits on the condition variable"
        );
        bring_up(&machine);
        waiting.join().expect("the wait ended")
    });
    assert_eq!(at, Some(MACHINE));
    assert!(
        began.elapsed() < bound,
        "woken by the session, not the bound"
    );
    // And said as words on its descriptor, one a frame answered, for a wait
    // on descriptors: read away, nothing is left until the next.
    let told = std::os::unix::net::UnixDatagram::from(
        concentrator.told().try_clone_to_owned().expect("a copy"),
    );
    let mut word = [0_u8; 8];
    assert_eq!(told.recv(&mut word).expect("a word"), 1);
    while told.recv(&mut word).is_ok() {}
    assert_eq!(
        told.recv(&mut word).map_err(|error| error.kind()),
        Err(std::io::ErrorKind::WouldBlock)
    );
}

/// Boundary value: a wait for the machine's address with no session ends
/// at its deadline, not before, and says none; a deadline already passed
/// says what is at once.
#[test]
fn a_wait_for_a_session_that_does_not_come_up_ends_at_its_deadline_with_none() {
    let place = Place::new("unwaited");
    let concentrator = Concentrator::start(&place.path(), terms(false)).expect("started");
    let short = Duration::from_millis(50);
    let began = Instant::now();
    assert_eq!(concentrator.machine_at_by(began + short), None);
    assert!(began.elapsed() >= short, "{:?}", began.elapsed());
    assert_eq!(concentrator.machine_at_by(Instant::now()), None);
}
