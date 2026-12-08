// SPDX-License-Identifier: Apache-2.0

//! The assertion daemon running inside the guest.
//!
//! It reads the claims the build derived from the configuration, asks the
//! machine about each of them, and says what it found. It is in **test images
//! only**: a shipped image contains neither this binary nor anything that
//! talks to it ([§5](../../../CONTRIBUTING.md)).
//!
//! That is also why it runs without the hardening baseline every other unit
//! gets. A checker confined to what the hardening allows it to see would be
//! answering a different question from the one it was asked — and it is in no
//! image an operator ever boots.
//!
//! Handed another machine's claims through QEMU's firmware configuration
//! device, it is also the prober on the other end of that machine's wires
//! (Q-144, [`probe`]): what the machine itself can only say is asked
//! elsewhere -- a port from a network, traffic between two -- it asks from
//! there. To be the network a machine joins and what a probe reaches, it runs
//! itself again inside a network namespace, as `serve-dhcp` and `listen`; to
//! be the world's resolvers, as `serve-dns`; and to be the provider the
//! machine keeps its domain with, as `serve-update` and, behind socat's TLS,
//! `serve-provider` ([`provider`]). On a machine that joins a WLAN it stands
//! for the access point, as `air`: a simulated radio of its own, bridged to
//! the prober's wire ([`radios`]). A TLS server of the machine's it audits
//! from there as `audit-tls` ([`tls`]).
//!
//! The format it reads and the report it writes are one document,
//! [`docs/boot/testd.md`](../../../docs/boot/testd.md), because the other half
//! of both is in a crate this one may not depend on (§5).

#![forbid(unsafe_code)]
#![warn(missing_docs)]

mod answer;
mod asked;
mod boxes;
mod breaking;
mod claim;
mod dhcp;
mod dns;
mod full;
mod json;
mod nft;
mod page;
mod probe;
mod provider;
mod radios;
mod tls;
mod tunnels;

use std::process::ExitCode;

/// Where the build puts the claims.
const CLAIMS: &str = "/usr/lib/atomos/expectations";

/// The claims a run leaves out (Q-187), a claim's id a line: the system
/// credential `atomos test` hands the machine through its firmware, which
/// systemd keeps here.
const LEFT_OUT: &str = "/run/credentials/@system/atomos.left-out";

/// The claims the breaking run answers and does not break, an id a line
/// (measurement 0073).
const UNBROKEN: &str = "/run/credentials/@system/atomos.unbroken";

/// The claims a test knows fail where it boots the machine -- a world it
/// does not stand for, a partner it boots later -- each an id, or the
/// beginning of ids ending in `/` or `:`, apart by spaces or lines: a
/// system credential, as
/// [`LEFT_OUT`] is. Each is asked and said as any other, and only not waited
/// for while the machine settles, which a claim that cannot hold there would
/// hold up to the end every round.
const FAILING: &str = "/run/credentials/@system/atomos.failing";

/// How long a machine is given to settle: a claim about what it does that
/// fails is asked again, once a second, until this long after its round
/// started. A machine that was just started is still arriving -- a lease on
/// its way, a socket getting its network's name, a service binding it -- and
/// what is claimed is the machine it settles into, not the moment before.
///
/// As long as Caddy takes to try again for a certificate it could not keep,
/// and a margin: a minute after it failed, when the storage cleaning Debian's
/// Caddy 2.6.2 does as it starts took the certificate's directory away while
/// it was being saved -- about once in fifteen boots under load. Before, it
/// was as long as NetworkManager waits for a lease before it gives up, its
/// default `ipv4.dhcp-timeout` of 45 s, which this still covers: over a bond
/// in LACP a lease takes about twenty seconds -- the bond carries nothing for
/// the eight its aggregator selection takes, and by then the DHCP client has
/// backed off to its next try.
const SETTLING: std::time::Duration = std::time::Duration::from_secs(90);

/// How long `systemctl reboot` is given to hand the reboot to systemd, which
/// is all it does before it returns.
const REBOOTING: std::time::Duration = std::time::Duration::from_secs(30);

fn main() -> ExitCode {
    let arguments: Vec<String> = std::env::args().collect();
    // What the prober runs inside a network namespace: this daemon again, to
    // be the network a machine joins, or to be what a probe reaches.
    match arguments.get(1).map(String::as_str) {
        Some("serve-dhcp") => return serving(&arguments[2..]),
        Some("listen") => return listening(&arguments[2..]),
        Some("serve-dns") => return answering(&arguments[2..]),
        Some("serve-update") => return updating(&arguments[2..]),
        Some("serve-provider") => return providing(&arguments[2..]),
        Some("ask-time") => return asking_the_time(&arguments[2..]),
        // What a server of the machine's shows a client there (Q-249).
        Some("audit-tls") => return tls::audit(&arguments[2..]),
        // And whether a site refuses a client that shows no certificate.
        Some("refused-tls") => return tls::refused(&arguments[2..]),
        // And whether PostgreSQL refuses a client that shows none (Q-264).
        Some("refused-postgres") => return tls::refused_postgres(&arguments[2..]),
        // And whether a client is let in with its certificate (Q-264).
        Some("connects-postgres") => return tls::connects_postgres(&arguments[2..]),
        // And whether its certificate is trusted, as a browser trusts it.
        Some("trusted-tls") => return tls::trusted(&arguments[2..]),
        // And on a machine that joins a WLAN, the access points the test
        // stands for, before NetworkManager looks for them.
        Some("air") => return radios::air(&arguments[2..]),
        // How long a connection to the machine takes, as a client waits for
        // it (Q-256).
        Some("time-connections") => return probe::time_connections(&arguments[2..]),
        // From the test's device on a container network, a datagram for
        // the machine to count as it crosses.
        Some("knock") => {
            return match boxes::knock(&arguments[2..]) {
                Ok(()) => ExitCode::SUCCESS,
                Err(why) => {
                    eprintln!("knock: {why}");
                    ExitCode::FAILURE
                }
            };
        }
        _ => {}
    }
    let path = arguments
        .get(1)
        .cloned()
        .unwrap_or_else(|| CLAIMS.to_owned());

    let Ok(contents) = std::fs::read_to_string(&path) else {
        // Not a failed claim: a machine with no claims on it is a machine
        // nobody asked anything about, and saying that clearly is the answer.
        println!("TESTD nothing {path} could not be read");
        return ExitCode::FAILURE;
    };

    let (mut claims, unreadable) = claim::read(&contents);
    claim::leave_out(
        &mut claims,
        &std::fs::read_to_string(LEFT_OUT).unwrap_or_default(),
    );
    // The test's own devices in the machine's tunnels, before anything is
    // asked through them (Q-251), and on the networks its containers join.
    tunnels::keep();
    boxes::keep();
    let failing = std::fs::read_to_string(FAILING).unwrap_or_default();
    let (held, failed) = round(&claims, &unreadable, &failing);

    // Asked for on this boot: every claim that held, broken, asked again, and
    // mended (Q-230) -- at once, or once told to on the daemon's line, where it
    // has one, so that a prober can finish asking first.
    let breakers = std::fs::read_to_string(breaking::BREAKERS).unwrap_or_default();
    let unbroken = std::fs::read_to_string(UNBROKEN).unwrap_or_default();
    let broke = !breaking::asked()
        || asked::present()
        || breaking::run_over(&claims, &held, (&breakers, &unbroken));

    // A machine handed another machine's claims, networks and wires is the
    // prober on the other end of them (Q-144): it asks what that machine
    // could only say was asked elsewhere.
    let probed = probe::handed().is_none_or(|handed| probe::run_handed(&handed));

    // Asked on its line, where whoever runs the machine has one to the
    // daemon: a round of its own each time -- the machine after something was
    // done to it -- the breaking run, and one claim broken and mended while a
    // prober asks it.
    let mut rounds = 1;
    let mut one_by_one = breaking::OneByOne::new(&breakers);
    asked::serve(|command| match command {
        asked::Command::Round => {
            rounds += 1;
            println!("TESTD round {rounds}");
            let _ = round(&claims, &[], &failing);
        }
        asked::Command::Breaking if breaking::asked() => {
            let _ = breaking::run_over(&claims, &held, (&breakers, &unbroken));
        }
        asked::Command::Break(id) => said(
            "broke",
            &id,
            claim::by_id(&claims, &id).map_or_else(
                || Err("no such claim".to_owned()),
                |claim| one_by_one.broke(claim),
            ),
        ),
        asked::Command::Mend(id) => said("mended", &id, one_by_one.mended(&id)),
        // Started again cleanly, as an operator would: the daemon answers
        // on the way up as at the first boot. Said first, as nothing is
        // after.
        asked::Command::Reboot => {
            println!("TESTD rebooting");
            match answer::output_within(&["systemctl", "reboot"], REBOOTING) {
                Ok(ran) if ran.worked => {}
                Ok(ran) => println!("TESTD rebooting failed\t{}", ran.said.trim()),
                Err(why) => println!("TESTD rebooting failed\t{why}"),
            }
        }
        // Its access points, on a machine that joins a WLAN: off the air,
        // and on it again.
        asked::Command::Aired(on) => said("air", if on { "on" } else { "off" }, radios::aired(on)),
        // Each place it writes to full, and emptied again (Q-265).
        asked::Command::Full => full::fill_each(),
        // Its wall clock, for the world to keep the same (Q-266).
        asked::Command::Clock(None) => println!(
            "TESTD clock {}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |since| since.as_secs())
        ),
        asked::Command::Breaking
        | asked::Command::Clock(Some(_))
        | asked::Command::Ask(_)
        | asked::Command::At(..)
        | asked::Command::Gone(_)
        | asked::Command::Back(_) => {}
    });
    if failed == 0 && probed && broke {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    }
}

/// Whether the claim `id` is one of those [`FAILING`] names: itself, or
/// one a name ending in `/` or `:` begins -- not every id a name happens to
/// begin, which would take a claim's settling from a claim nobody named.
fn told_failing(failing: &str, id: &str) -> bool {
    failing
        .split_whitespace()
        .any(|named| id == named || (named.ends_with(['/', ':']) && id.starts_with(named)))
}

/// What came of breaking or mending the claim `id`, said as the daemon says
/// it: `TESTD <word> <id>`, and after a tab why nothing was, where nothing
/// was.
fn said(word: &str, id: &str, came: Result<(), String>) {
    match came {
        Ok(()) => println!("TESTD {word} {id}"),
        Err(why) => println!("TESTD {word} {id}\t{why}"),
    }
}

/// Answer every claim, a line each and a summary -- asking again what the
/// machine does, while it fails, until it has settled -- with a line for each
/// line of the claims file that could not be read. Each claim's line is said
/// as soon as its answer is final, so that whoever watches sees every claim
/// as it is answered rather than all of them at the end. Which claims held,
/// and how many failed.
fn round(
    claims: &[claim::Claim],
    unreadable: &[claim::Unreadable],
    failing: &str,
) -> (Vec<bool>, usize) {
    for bad in unreadable {
        println!("TESTD failed <line {}>\t{}", bad.line, bad.why);
    }

    let started = std::time::Instant::now();
    // What a file says does not change while the machine settles; what the
    // machine does may. Only those are asked again, and only while they fail
    // -- and not those the test said fail where it runs.
    let unsettled = |claim: &claim::Claim, answer: &answer::Answer| {
        claim.live
            && !told_failing(failing, &claim.id)
            && matches!(
                answer,
                answer::Answer::Failed(_) | answer::Answer::Unbuilt(_)
            )
    };
    // The operator's own tests are asked once, as the machine has come up:
    // after what it does has settled -- a test asked of another machine of
    // its project, once the networks they share answer it. Every other claim
    // is asked now, and said at once where nothing would change its answer.
    let mut answers: Vec<Option<answer::Answer>> = vec![None; claims.len()];
    let mut said = vec![false; claims.len()];
    for (index, claim) in claims.iter().enumerate() {
        if claim.operators() {
            continue;
        }
        let answer = answer::about(claim);
        if !unsettled(claim, &answer) {
            tell(claim, &answer);
            said[index] = true;
        }
        answers[index] = Some(answer);
    }
    let waiting = |answers: &[Option<answer::Answer>], said: &[bool]| {
        claims
            .iter()
            .zip(answers)
            .zip(said)
            .any(|((claim, answer), said)| {
                !said
                    && answer
                        .as_ref()
                        .is_some_and(|answer| unsettled(claim, answer))
            })
    };
    while started.elapsed() < SETTLING && waiting(&answers, &said) {
        std::thread::sleep(std::time::Duration::from_secs(1));
        for (index, claim) in claims.iter().enumerate() {
            if said[index] || answers[index].is_none() {
                continue;
            }
            let answer = answer::about(claim);
            if !unsettled(claim, &answer) {
                tell(claim, &answer);
                said[index] = true;
            }
            answers[index] = Some(answer);
        }
    }
    // What is left: the operator's own tests, asked now, and what did not
    // settle in the time given, said as it last answered.
    let answers: Vec<answer::Answer> = claims
        .iter()
        .zip(answers)
        .zip(&said)
        .map(|((claim, answer), said)| {
            let answer = answer.unwrap_or_else(|| answer::about(claim));
            if !said {
                tell(claim, &answer);
            }
            answer
        })
        .collect();

    let held: Vec<bool> = answers
        .iter()
        .map(|answer| matches!(answer, answer::Answer::Ok))
        .collect();
    let count = |word: &str| {
        answers
            .iter()
            .filter(|answer| answer.word() == word)
            .count()
    };
    let failed = count("failed") + unreadable.len();
    println!(
        "TESTD summary {} answered, {failed} failed, {} elsewhere, {} unbuilt",
        count("ok"),
        count("elsewhere"),
        count("unbuilt")
    );
    (held, failed)
}

/// One claim's answer, said as the daemon says it. The origin travels with
/// the answer: a claim that failed is a line somebody wrote, and the first
/// question is always which one (§6).
fn tell(claim: &claim::Claim, answer: &answer::Answer) {
    let detail = answer.detail();
    let separator = if detail.is_empty() { "" } else { "\t" };
    println!(
        "TESTD {} {} [{}]{separator}{detail}",
        answer.word(),
        claim.id,
        claim.origin
    );
}

/// `serve-dhcp <own> <address> <prefix> <taken>`.
fn serving(arguments: &[String]) -> ExitCode {
    let parsed = match arguments {
        [own, address, prefix, taken] => own
            .parse()
            .ok()
            .zip(address.parse().ok())
            .zip(prefix.parse().ok())
            .map(|((own, address), prefix)| {
                (
                    dhcp::Offer {
                        own,
                        address,
                        prefix,
                    },
                    taken,
                )
            }),
        _ => None,
    };
    let Some((offer, taken)) = parsed else {
        eprintln!("serve-dhcp <own address> <address handed out> <prefix> <file it is written to>");
        return ExitCode::FAILURE;
    };
    match dhcp::serve(offer, std::path::Path::new(taken)) {
        Ok(()) => ExitCode::SUCCESS,
        Err(why) => {
            eprintln!("serve-dhcp: {why}");
            ExitCode::FAILURE
        }
    }
}

/// `listen <address> <tcp/port or udp/port>...`.
fn listening(arguments: &[String]) -> ExitCode {
    let parsed = arguments
        .split_first()
        .and_then(|(address, ports)| Some((address.parse().ok()?, ports)));
    let Some((address, ports)) = parsed else {
        eprintln!("listen <address> <tcp/port or udp/port>...");
        return ExitCode::FAILURE;
    };
    match probe::listen(address, ports) {
        Ok(()) => ExitCode::SUCCESS,
        Err(why) => {
            eprintln!("listen: {why}");
            ExitCode::FAILURE
        }
    }
}

/// `ask-time <address>`: whether the clock there answers a time request,
/// as a client asks it -- what the prober runs in a network's namespace to
/// ask the machine's clock from there.
fn asking_the_time(arguments: &[String]) -> ExitCode {
    let Some(address) = arguments
        .first()
        .and_then(|address| address.parse::<std::net::Ipv4Addr>().ok())
    else {
        eprintln!("ask-time <address>");
        return ExitCode::FAILURE;
    };
    match answer::asked_for_the_time(std::net::SocketAddrV4::new(address, answer::NTP)) {
        Ok(()) => ExitCode::SUCCESS,
        Err(why) => {
            eprintln!("{why}");
            ExitCode::FAILURE
        }
    }
}

/// `serve-update <address:port> <directory>`: the zone's primary server of
/// the provider whose terms are in the directory.
fn updating(arguments: &[String]) -> ExitCode {
    let [at, directory] = arguments else {
        eprintln!("serve-update <address:port> <the provider's directory>");
        return ExitCode::FAILURE;
    };
    match provider::serve(at, std::path::Path::new(directory)) {
        Ok(()) => ExitCode::SUCCESS,
        Err(why) => {
            eprintln!("serve-update: {why}");
            ExitCode::FAILURE
        }
    }
}

/// `serve-provider <directory> [address]`: one request socat hands on the
/// standard input, from the address it names in `SOCAT_PEERADDR`, answered
/// on the standard output -- dyndns2's update, and, with `address`, the
/// address the request came from wherever else it asks.
fn providing(arguments: &[String]) -> ExitCode {
    let (directory, address) = match arguments {
        [directory] => (directory, false),
        [directory, address] if address == "address" => (directory, true),
        _ => {
            eprintln!("serve-provider <the provider's directory> [address]");
            return ExitCode::FAILURE;
        }
    };
    let peer = std::env::var("SOCAT_PEERADDR")
        .ok()
        .and_then(|peer| peer.parse().ok());
    match provider::https(
        std::path::Path::new(directory),
        address,
        peer,
        std::io::stdin().lock(),
        std::io::stdout().lock(),
    ) {
        Ok(()) => ExitCode::SUCCESS,
        Err(why) => {
            eprintln!("serve-provider: {why}");
            ExitCode::FAILURE
        }
    }
}

/// `serve-dns <address>`.
fn answering(arguments: &[String]) -> ExitCode {
    let (Some(address), Some(zone)) = (
        arguments.first().and_then(|address| address.parse().ok()),
        arguments
            .get(1)
            .and_then(|file| std::fs::read_to_string(file).ok()),
    ) else {
        eprintln!("serve-dns <address> <the world's zone>");
        return ExitCode::FAILURE;
    };
    match dns::serve(address, &zone) {
        Ok(()) => ExitCode::SUCCESS,
        Err(why) => {
            eprintln!("serve-dns: {why}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    /// A loopback port nothing listens on, which stays so while the socket is
    /// held: bound and never listening, so the kernel answers a connect with a
    /// reset, and no other program on the host can take it. A port bound and
    /// given back can be taken before a test looks (it was, in a commit tier).
    pub(crate) fn nobody_listens() -> (rustix::fd::OwnedFd, std::net::SocketAddrV4) {
        use rustix::net::{AddressFamily, SocketType};
        let held =
            rustix::net::socket(AddressFamily::INET, SocketType::STREAM, None).expect("a socket");
        rustix::net::bind(
            &held,
            &std::net::SocketAddrV4::new(std::net::Ipv4Addr::LOCALHOST, 0),
        )
        .expect("a free port");
        let at =
            std::net::SocketAddrV4::try_from(rustix::net::getsockname(&held).expect("its port"))
                .expect("an IPv4 address");
        (held, at)
    }

    #[test]
    fn a_port_nobody_listens_on_refuses_and_stays_taken() {
        let (held, at) = nobody_listens();
        let refused = std::net::TcpStream::connect(at).expect_err("nobody listens");
        assert_eq!(refused.kind(), std::io::ErrorKind::ConnectionRefused);
        assert_eq!(
            std::net::TcpListener::bind(at)
                .map_err(|error| error.kind())
                .err(),
            Some(std::io::ErrorKind::AddrInUse),
            "no other program takes it"
        );
        drop(held);
    }

    #[test]
    fn a_claim_told_failing_is_named_or_begun_by_a_word_ending_its_part() {
        let failing = "dns:validates\nnetworks:aggregated/ boot:machine_id_kept\n";
        for id in [
            "dns:validates",
            "networks:aggregated/private",
            "boot:machine_id_kept",
        ] {
            assert!(super::told_failing(failing, id), "{id}");
        }
        for id in [
            "dns:refuses_forgeries",
            "networks:up/private",
            "dns:valid",
            "boot:machine_id_kept_after_reset",
        ] {
            assert!(!super::told_failing(failing, id), "{id}");
        }
        assert!(!super::told_failing("", "dns:validates"));
        assert!(!super::told_failing(" \n", "dns:validates"));
    }
}
