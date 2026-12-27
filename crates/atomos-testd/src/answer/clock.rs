// SPDX-License-Identifier: Apache-2.0

//! The claim about the clock as a server (Q-091): asked for the time the way
//! a client asks, it answers.

use atomos_error::said;

use super::Answer;

/// The claim about the clock as a server: asked for the time the way a client
/// asks, it answers (Q-091).
pub(super) fn about_the_clock(kind: &str, fields: &[&str]) -> Option<Answer> {
    let ("ntp-answers", [address]) = (kind, fields) else {
        return None;
    };
    let Ok(address) = address.parse::<std::net::Ipv4Addr>() else {
        return Some(Answer::Failed(format!(
            "{address:?} is not an address to ask for the time"
        )));
    };
    Some(
        asked_for_the_time(std::net::SocketAddrV4::new(address, NTP))
            .map_or_else(Answer::Failed, |()| Answer::Ok),
    )
}

/// The port a clock answers on.
pub(crate) const NTP: u16 = 123;

/// How long an answer may take. A clock on this machine answers in well under
/// a millisecond, and a claim that is asked again while the machine settles
/// needs no long wait each time.
const ANSWER_WITHIN: std::time::Duration = std::time::Duration::from_secs(2);

/// Ask, and take only a server's answer to this request: mode 4, with the
/// request's transmit time given back as its origin, which is how a client
/// tells its answer from any other packet (RFC 5905, 8). Whether the clock is
/// synchronised is not asked -- one with nobody to ask yet answers all the
/// same, and says so in its answer.
pub(crate) fn asked_for_the_time(server: std::net::SocketAddrV4) -> Result<(), String> {
    let asking = |what: &str, error: std::io::Error| {
        format!("asking {server} for the time: {what}: {}", said(&error))
    };
    let socket = std::net::UdpSocket::bind((std::net::Ipv4Addr::UNSPECIFIED, 0))
        .map_err(|error| asking("a socket to ask from", error))?;
    socket
        .connect(server)
        .map_err(|error| asking("a way there", error))?;

    // Version 4, mode 3 -- a client -- and as the transmit time this moment,
    // which no other request carries.
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default();
    let mut origin = [0_u8; 8];
    origin[..4].copy_from_slice(&now.as_secs().to_be_bytes()[4..]);
    origin[4..].copy_from_slice(&now.subsec_nanos().to_be_bytes());
    let mut request = [0_u8; 48];
    request[0] = 0x23;
    request[40..].copy_from_slice(&origin);
    // A signal is no answer and no refusal: a child of this daemon ending
    // while it waits interrupts the wait, and the wait goes on.
    let again = |error: &std::io::Error| error.kind() == std::io::ErrorKind::Interrupted;
    loop {
        match socket.send(&request) {
            Err(error) if again(&error) => {}
            sent => break sent,
        }
    }
    .map_err(|error| asking("the request", error))?;

    let mut answer = [0_u8; 512];
    let length = atomos_cryptography::tls::Uninterrupted::new(&socket, ANSWER_WITHIN)
        .received(|socket| socket.recv(&mut answer))
        .map_err(|error| asking("no answer", error))?;
    let answer = &answer[..length];
    if answer.len() < request.len() {
        return Err(format!(
            "{server} answered with {length} bytes, which is not a time"
        ));
    }
    if answer[0] & 0b111 != 4 {
        return Err(format!(
            "{server} answered in mode {}, which is not a server's",
            answer[0] & 0b111
        ));
    }
    if answer[24..32] != origin {
        return Err(format!(
            "{server} answered, and not this request: its origin is not the time it was asked at"
        ));
    }
    Ok(())
}
