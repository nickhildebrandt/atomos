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

use atomos_escl_simulator::{Device, Log, Scanner};
use atomos_mdns::browse::{MULTICAST, PORT as MDNS};
use atomos_syscall::net::netdevice::name_to_index;
use atomos_syscall::net::sockopt::{
    set_ip_multicast_if, set_ip_multicast_ttl, set_socket_reuseaddr,
};
use atomos_syscall::net::{AddressFamily, SocketType, bind, socket};
use serde_json::{Value, json};

use super::responder::{self, Advertised, Due};
use super::{
    Named, Order, failed, faults, host, monotonic, page, said_of, stamped, standing, told,
};

/// The port of a scanner's eSCL over TLS, as devices have it.
const PORT: u16 = 443;

/// How long `ip` is given to change the card.
const CHANGING: Duration = Duration::from_secs(30);

/// The largest message the responder takes (RFC 6762 section 17).
const LONGEST: usize = 9_000;

/// The hop limit of every mDNS packet (RFC 6762 section 11).
const HOPS: u32 = 255;

/// `fields` said on a line of its own, the moment now beside them.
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

/// `serve-scanners`: the scanners `arguments` name stood up, published and
/// logged, and the orders `input` gives done, until it ends -- and then
/// every thread it started waited for, the responder's and each scanner's
/// log, so that it ends as one program, whatever it did.
///
/// # Errors
///
/// Other arguments, a card that could not be changed, a scanner that could
/// not be stood up or moved, or an order that does not read.
pub(crate) fn serve(arguments: &[String], input: impl BufRead) -> Result<(), String> {
    let (card, mut named) = told(arguments)?;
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
    let (heard, index) = joined(card, named[0].address)?;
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
    // The responder told to end, by a byte in its pipe, and each scanner's
    // log by its scanner gone; a thread that panicked has said so.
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
    let stood = Scanner::start_tls_at(
        SocketAddr::from((scanner.address, PORT)),
        Device::lide_400().with_pages(1, &page, "image/jpeg"),
        faults(scanner),
        &host(index),
    )
    .map_err(failed(format!("scanner {index}")))?;
    say(&standing(
        index,
        scanner,
        stood.address(),
        stood.fingerprint(),
        &page,
    ));
    let log = logged(index, stood.log());
    Ok((stood, log))
}

/// The socket every query is heard on: port 5353 of every address, joined
/// to the IPv4 group on `card` by its address `first` -- the kernel keeps
/// the card, whatever becomes of the address -- and the card's number.
///
/// # Errors
///
/// What the kernel said where it could not be made so.
fn joined(card: &str, first: Ipv4Addr) -> Result<(UdpSocket, u32), String> {
    let heard = mdns_socket(Ipv4Addr::UNSPECIFIED)?;
    let index = name_to_index(&heard, card).map_err(failed(card))?;
    heard
        .join_multicast_v4(&super::group_v4()?, &first)
        .map_err(failed(format!("the group on {card}")))?;
    Ok((heard, index))
}

/// Every request the scanner numbered `index` hears, read from its `log`
/// and said as it hears it, on a thread of its own for as long as the
/// scanner stands: the thread waits for the scanner's word alone, and ends
/// when the scanner is gone.
fn logged(index: usize, log: Log) -> JoinHandle<()> {
    std::thread::spawn(move || {
        let mut heard = 0;
        while let Some(new) = log.after(heard) {
            for request in &new {
                say(&json!({ "scanner": index, "heard": request }));
            }
            heard += new.len();
        }
    })
}

/// Every query heard on `socket` -- port 5353, joined to the group --
/// answered by each scanner `voices` holds now, from its own socket, after
/// its own delay, a line said for each, as [`responder::heard`] has it;
/// until `woken` says the orders ended, or the socket fails, which is said.
fn answering(socket: &UdpSocket, voices: &Voices, woken: &PipeReader) {
    let mut datagram = vec![0; LONGEST];
    let why = loop {
        match responder::next(socket, woken, &mut datagram) {
            Ok((length, from)) => answered(&datagram[..length], from, voices),
            Err(why) => break why,
        }
    };
    say(&responder::ended(&why));
}

/// The query `datagram`, heard from `from`, answered by each scanner
/// `voices` holds now, each on a thread of its own after its delay.
fn answered(datagram: &[u8], from: SocketAddr, voices: &Voices) {
    let now = voices
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .clone();
    let scanners: Vec<Advertised> = now.iter().map(|(scanner, _)| *scanner).collect();
    let (line, due) = responder::heard(datagram, from, &scanners);
    if let Some(line) = line {
        say(&line);
    }
    for answer in due {
        let voice = Arc::clone(&now[answer.position].1);
        std::thread::spawn(move || sent(&voice, &answer));
    }
}

/// `due` sent from `voice` once its delay has passed, and said.
fn sent(voice: &UdpSocket, due: &Due) {
    std::thread::sleep(due.delay);
    let sent = due
        .response
        .bytes()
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
/// multicast sent out of the card numbered `card`, and every packet with
/// the hop limit RFC 6762 section 11 asks for.
///
/// # Errors
///
/// What the kernel said where it could not be made so.
fn voice(address: Ipv4Addr, card: u32) -> Result<UdpSocket, String> {
    let voice = mdns_socket(address)?;
    set_ip_multicast_if(&voice, card)
        .and_then(|()| set_ip_multicast_ttl(&voice, HOPS))
        .map_err(failed(address))?;
    voice.set_ttl(HOPS).map_err(failed(address))?;
    Ok(voice)
}
