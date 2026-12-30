// SPDX-License-Identifier: Apache-2.0

//! What `serve-scanners` does on the machine it runs in: the card changed
//! by `ip`, each scanner stood up at its address and logged as it hears,
//! the group joined on port 5353 and every query heard there answered by
//! each scanner from its own address, as [`super::responder`] has it, and
//! the test's orders done -- the machine's own work, which a booted machine
//! alone has (the network namespace behind a guest, `ip`, port 5353), and
//! which the scanners' QEMU acceptance runs; what decides -- the arguments
//! and orders read, each scanner's faults, the records, answers and delays
//! made, and every line said of them -- is the modules beside it, covered
//! whole by their tests.

use std::io::{BufRead, PipeReader};
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4, UdpSocket};
use std::sync::{Arc, Mutex, PoisonError};
use std::thread::JoinHandle;
use std::time::Duration;

use atomos_device_simulator::PATIENCE;
use atomos_escl_simulator::{Device, Log, Scanner};
use atomos_interface_name::InterfaceName;
use atomos_json::{Value, json};
use atomos_mdns::browse::{MULTICAST, PORT as MDNS};
use atomos_syscall::net::sockopt::{
    set_ip_multicast_if, set_ip_multicast_ttl, set_socket_reuseaddr,
};
use atomos_syscall::net::{AddressFamily, SocketType, bind, socket};
use atomos_syscall_process::netdevice::name_to_index;

use super::responder::{self, Advertised, Due};
use super::{Named, Order, failed, faults, host, monotonic, page, said_of, stamped, standing};

/// The port of a scanner's eSCL over TLS, as devices have it.
const PORT: u16 = 443;

/// How long `ip` is given to change the card.
const CHANGING: Duration = Duration::from_secs(30);

/// The largest message the responder takes (RFC 6762 section 17).
const LONGEST: usize = 9_000;

/// The hop limit of every mDNS packet (RFC 6762 section 11).
const HOPS: u32 = 255;

/// `fields` said on a line of its own, the moment now beside them.
#[expect(
    clippy::print_stdout,
    reason = "a program inside an image answers the unit, the serial line or the socket that runs it on its standard streams, never a person (CONTRIBUTING.md §6b)"
)]
fn say(fields: &Value) {
    println!("{}", stamped(fields, monotonic()));
}

/// `ip` with `arguments`, which change the card.
fn ip(arguments: &[&str]) -> Result<(), String> {
    let argv: Vec<&str> = std::iter::once("ip")
        .chain(arguments.iter().copied())
        .collect();
    let ran = crate::answer::output_within(&argv, CHANGING)?;
    super::changed(&argv, ran.worked, &ran.said)
}

/// Each scanner as the network learns of it, and the socket it answers
/// from: port 5353 of its own address.
type Voices = Arc<Mutex<Vec<(Advertised, Arc<UdpSocket>)>>>;

/// `serve-scanners CARD SCANNER...`: the scanners named, `first` and the
/// `others`, stood up on `card`, published and logged, and the orders
/// `input` gives done, until it ends -- and then every thread it started
/// waited for, the responder's and each scanner's log, so that it ends as
/// one program, whatever it did. The first is the one whose address the
/// responder joins the group from.
///
/// # Errors
///
/// A card that could not be changed, a scanner that could not be stood up
/// or moved, or an order that does not read.
pub(crate) fn serve(
    card: &str,
    (first, others): (Named, Vec<Named>),
    input: impl BufRead,
) -> Result<(), String> {
    let mut named: Vec<Named> = std::iter::once(first).chain(others).collect();
    for scanner in &named {
        ip(&["address", "add", &scanner.on_card(), "dev", card])?;
    }
    ip(&["link", "set", "dev", card, "up"])?;
    let mut stood: Vec<Scanner> = Vec::new();
    let mut logs = Vec::new();
    for (offset, scanner) in named.iter().enumerate() {
        let (scanner, log) = stood_up(offset + 1, *scanner)?;
        stood.push(scanner);
        logs.push(log);
    }
    let (heard, index) = joined(card, first.address)?;
    let mut voices = Vec::new();
    for (offset, scanner) in named.iter().enumerate() {
        let advertised = Advertised {
            index: offset + 1,
            at: SocketAddrV4::new(scanner.address, PORT),
        };
        voices.push((advertised, Arc::new(voice(scanner.address, index)?)));
    }
    let voices: Voices = Arc::new(Mutex::new(voices));
    let (woken, waking) = std::io::pipe().map_err(failed("a pipe"))?;
    say(&json!({ "mdns": "listening", "card": card, "group": MULTICAST.to_string() }));
    let answers = std::thread::spawn({
        let voices = Arc::clone(&voices);
        move || answering(&heard, &voices, &woken)
    });
    let done = orders(input, card, index, &mut named, &mut stood, &voices);
    // The responder told to end, by a byte in its pipe -- it ends once each
    // answer it holds is sent -- and each scanner's log by its scanner
    // gone; a thread that panicked has said so.
    responder::end(waking);
    let _ = answers.join();
    drop(stood);
    for log in logs {
        let _ = log.join();
    }
    done?;
    say(&json!({ "ended": "the orders ended" }));
    Ok(())
}

/// The orders `input` gives done on the scanners `stood` -- `named` as
/// they now stand, the responder's `voices`, on `card` of the number
/// `index` -- until it ends.
///
/// # Errors
///
/// An order that does not read, or that could not be done.
fn orders(
    input: impl BufRead,
    card: &str,
    index: u32,
    named: &mut [Named],
    stood: &mut [Scanner],
    voices: &Voices,
) -> Result<(), String> {
    for line in input.lines() {
        let line = line.map_err(failed("the orders"))?;
        if let Some(order) = Order::read(&line, stood.len())? {
            done(order, card, index, named, stood, voices)?;
        }
    }
    Ok(())
}

/// `order` done, as [`orders`] has it.
///
/// # Errors
///
/// Where the card or the scanner could not be changed.
fn done(
    order: Order,
    card: &str,
    index: u32,
    named: &mut [Named],
    stood: &mut [Scanner],
    voices: &Voices,
) -> Result<(), String> {
    match order {
        // A number `Order::read` took is one of the scanners standing.
        Order::Move(number, address, prefix) => {
            if let (Some(scanner), Some(was)) =
                (stood.get_mut(number - 1), named.get(number - 1).copied())
            {
                let to = Named {
                    address,
                    prefix,
                    held: was.held,
                };
                ip(&["address", "add", &to.on_card(), "dev", card])?;
                scanner
                    .moved_to(SocketAddr::from((address, PORT)))
                    .map_err(failed(format!("scanner {number}")))?;
                let moved = (
                    Advertised {
                        index: number,
                        at: SocketAddrV4::new(address, PORT),
                    },
                    Arc::new(voice(address, index)?),
                );
                voices.lock().unwrap_or_else(PoisonError::into_inner)[number - 1] = moved;
                ip(&["address", "del", &was.on_card(), "dev", card])?;
                named[number - 1] = to;
                say(&json!({
                    "scanner": number,
                    "moved": SocketAddr::from((address, PORT)).to_string(),
                    "from": SocketAddr::from((was.address, PORT)).to_string(),
                }));
            }
        }
        Order::Link(up) => {
            let asked = monotonic();
            ip(&["link", "set", "dev", card, if up { "up" } else { "down" }])?;
            say(&json!({ "link": if up { "up" } else { "down" }, "asked": asked }));
        }
    }
    Ok(())
}

/// The scanner numbered `index` stood up as `scanner` names it, said, and
/// logged from now on: it, and the thread that logs it.
///
/// # Errors
///
/// Where it could not be stood up.
fn stood_up(index: usize, scanner: Named) -> Result<(Scanner, JoinHandle<()>), String> {
    let page = page(index);
    // Its port is set, so the address it listens at is the one it is told.
    let at = SocketAddr::from((scanner.address, PORT));
    let stood = Scanner::start_tls_at(
        at,
        Device::lide_400().with_pages(1, &page, "image/jpeg"),
        faults(scanner),
        &host(index),
    )
    .map_err(failed(format!("scanner {index}")))?;
    say(&standing(index, scanner, at, stood.fingerprint(), &page));
    let log = logged(index, stood.log());
    Ok((stood, log))
}

/// The socket every query is heard on: port 5353 of every address, joined
/// to the IPv4 group on `card` by its address `first` -- the kernel keeps
/// the card, whatever becomes of the address -- and the card's number.
///
/// # Errors
///
/// A name no card can have, or what the kernel said where it could not
/// be made so.
fn joined(card: &str, first: Ipv4Addr) -> Result<(UdpSocket, u32), String> {
    // A name no card can have is said as the kernel's refusal of a card
    // that is not there is: the card, and why.
    let name = InterfaceName::read(card.as_bytes()).map_err(failed(card))?;
    let heard = mdns_socket(Ipv4Addr::UNSPECIFIED)?;
    let index = name_to_index(&heard, &name).map_err(failed(card))?;
    heard
        .join_multicast_v4(&super::group_v4()?, &first)
        .map_err(failed(format!("the group on {card}")))?;
    Ok((heard, index))
}

/// Every request the scanner numbered `index` hears, read from its `log`
/// and said as it hears it, on a thread of its own for as long as the
/// scanner stands: the thread waits for the scanner's word, each wait
/// bounded by [`PATIENCE`], and ends when the scanner is gone. A wait that
/// ends unanswered is a scanner nobody asked meanwhile, which a standing
/// scanner may well be: the thread waits again.
fn logged(index: usize, log: Log) -> JoinHandle<()> {
    std::thread::spawn(move || {
        let mut heard = 0;
        loop {
            match log.after(heard, PATIENCE) {
                Ok(Some(new)) => {
                    for request in &new {
                        say(&json!({ "scanner": index, "heard": request }));
                    }
                    heard += new.len();
                }
                Ok(None) => break,
                Err(_quiet) => {}
            }
        }
    })
}

/// Every query heard on `socket` -- port 5353, joined to the group --
/// answered by each scanner `voices` holds now, from its own socket, after
/// its own delay, a line said for each, as [`responder::heard`] has it;
/// until `woken` says the orders ended, or the socket fails, which is said
/// once every answer still waiting out its delay is sent and said.
fn answering(socket: &UdpSocket, voices: &Voices, woken: &PipeReader) {
    let mut datagram = vec![0; LONGEST];
    let mut sending: Vec<JoinHandle<()>> = Vec::new();
    let why = loop {
        match responder::next(socket, woken, &mut datagram) {
            Ok((length, from)) => {
                // An answer already sent has nothing left to wait for.
                sending.retain(|answer| !answer.is_finished());
                sending.extend(answered(&datagram[..length], from, voices));
            }
            Err(why) => break why,
        }
    };
    // A thread that panicked has said so.
    for answer in sending {
        let _ = answer.join();
    }
    say(&responder::ended(&why));
}

/// The query `datagram`, heard from `from`, answered by each scanner
/// `voices` holds now, each on a thread of its own after its delay: the
/// threads.
fn answered(datagram: &[u8], from: SocketAddr, voices: &Voices) -> Vec<JoinHandle<()>> {
    let now = voices
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .clone();
    let scanners: Vec<Advertised> = now.iter().map(|(scanner, _)| *scanner).collect();
    let (line, due) = responder::heard(datagram, from, &scanners);
    if let Some(line) = line {
        say(&line);
    }
    due.into_iter()
        .map(|answer| {
            let voice = Arc::clone(&now[answer.position].1);
            std::thread::spawn(move || sent(&voice, &answer))
        })
        .collect()
}

/// `due` sent from `voice` once its delay has passed, and said.
fn sent(voice: &UdpSocket, due: &Due) {
    #[expect(
        clippy::disallowed_methods,
        reason = "protocol timer (RFC 6762, section 6): the responder's own delay before it answers, a time the standard asks of it, which no event ends"
    )]
    std::thread::sleep(due.delay);
    let sent = due
        .response
        .multicast_bytes()
        .map_err(said_of)
        .and_then(|bytes| voice.send_to(&bytes, due.to).map_err(said_of));
    say(&responder::sent(
        due,
        voice.local_addr().ok(),
        sent.err().as_deref(),
    ));
}

/// A socket of port 5353 at `address`, which shares the port with the
/// others: the group's at every address, and each scanner's at its own.
///
/// # Errors
///
/// What the kernel said where it could not be made so.
fn mdns_socket(address: Ipv4Addr) -> Result<UdpSocket, String> {
    let at = SocketAddrV4::new(address, MDNS);
    let made = socket(AddressFamily::INET, SocketType::DGRAM, None)
        .and_then(|made| set_socket_reuseaddr(&made, true).map(|()| made))
        .and_then(|made| bind(&made, &at).map(|()| made))
        .map_err(failed(at))?;
    Ok(UdpSocket::from(made))
}

/// The socket a scanner at `address` answers from: port 5353 of its own
/// address, so that an answer comes from the device it is about; its
/// multicast sent out of the card numbered `card` from that address, and
/// every packet with the hop limit RFC 6762 section 11 asks for.
///
/// # Errors
///
/// What the kernel said where it could not be made so.
fn voice(address: Ipv4Addr, card: u32) -> Result<UdpSocket, String> {
    let voice = mdns_socket(address)?;
    set_ip_multicast_if(&voice, card, address)
        .and_then(|()| set_ip_multicast_ttl(&voice, HOPS))
        .map_err(failed(address))?;
    voice.set_ttl(HOPS).map_err(failed(address))?;
    Ok(voice)
}

#[cfg(test)]
mod tests {
    use std::net::{Ipv4Addr, SocketAddrV4, UdpSocket};
    use std::sync::{Arc, Mutex};
    use std::time::Instant;

    use atomos_dns::message::{CLASS_IN, Message, Question, TYPE_PTR};
    use atomos_testkit::timeout::Timeout;

    use super::super::responder::{self, Advertised, SERVICE};
    use super::{LONGEST, PORT, Voices, answering, joined};

    // Requirement: serve-scanners ends as one program, every thread it
    // started waited for: an answer the responder holds back for its delay
    // when it is told to end is sent and said before it ends, not cut off
    // with the program. Technique: state transition -- a query heard, then
    // the responder told to end within the answer's delay (20 ms at the
    // least). Oracle: specification -- the answer is on the asker's socket
    // the moment the responder has ended, and no thread holds the
    // scanner's socket any more.
    #[test]
    fn an_answer_waiting_out_its_delay_is_sent_before_the_responder_ends() {
        let heard = UdpSocket::bind("127.0.0.1:0").expect("a socket");
        let asked_at = heard.local_addr().expect("bound");
        let asker = UdpSocket::bind("127.0.0.1:0").expect("a socket");
        asker.set_nonblocking(true).expect("not blocking");
        let voice = Arc::new(UdpSocket::bind("127.0.0.1:0").expect("a socket"));
        let scanner = Advertised {
            index: 1,
            at: SocketAddrV4::new(Ipv4Addr::LOCALHOST, PORT),
        };
        let voices: Voices = Arc::new(Mutex::new(vec![(scanner, Arc::clone(&voice))]));
        // The test's and the responder's.
        let held = Arc::strong_count(&voice);
        let (woken, waking) = std::io::pipe().expect("a pipe");
        let responder = std::thread::spawn({
            let voices = Arc::clone(&voices);
            move || answering(&heard, &voices, &woken)
        });
        let query = Message {
            id: 0x1234,
            questions: vec![Question {
                name: SERVICE.parse().expect("a name"),
                kind: TYPE_PTR,
                class: CLASS_IN,
            }],
            ..Message::default()
        };
        asker
            .send_to(&query.bytes().expect("written"), asked_at)
            .expect("sent");
        // The query heard: the responder holds the scanner's socket once
        // more, for the answer it is to send -- or, on a machine slow
        // enough, has sent it already.
        let deadline = Instant::now() + Timeout::Answer.duration();
        while Arc::strong_count(&voice) == held && asker.peek_from(&mut [0; 1]).is_err() {
            assert!(Instant::now() < deadline, "the query unheard");
            std::thread::yield_now();
        }
        responder::end(waking);
        responder.join().expect("the responder ended");
        let mut answer = vec![0; LONGEST];
        let (length, from) = asker
            .recv_from(&mut answer)
            .expect("the answer, sent before the responder ended");
        assert_eq!(from, voice.local_addr().expect("bound"), "from the scanner");
        let answer = atomos_mdns::message::read(&answer[..length]).expect("an answer");
        assert_eq!(answer.id, 0x1234, "the query's");
        assert_eq!(answer.answers.len(), 1, "a pointer to itself");
        assert_eq!(Arc::strong_count(&voice), held, "no thread holds it");
    }

    // Requirement: a card's name no card can have is said as a card that
    // is not there is, the card first, before a socket is asked of the
    // kernel. Technique: error guessing -- a slash in the name. Oracle:
    // specification -- the name read's own refusal, after the card.
    #[test]
    fn a_card_no_card_can_be_is_refused_naming_it() {
        let why = joined("wan/0", Ipv4Addr::LOCALHOST).expect_err("no name");
        assert!(why.starts_with("wan/0: `/` at offset 3 "), "{why}");
    }
}
