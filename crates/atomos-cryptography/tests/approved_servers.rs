// SPDX-License-Identifier: Apache-2.0

//! The check of the CI's over the servers atomos approves below the strict
//! level (`approved::APPROVED`, the owner's answer of 2026-12-29 02:41 to
//! he-1): each asked again, as what atomos fetches for its need asks it,
//! and the check failed the day one agrees a post-quantum exchange -- then
//! its approval goes. A server that does not answer is said, and fails
//! nothing: the check is of what a server agrees, not whether it is up.

#[path = "common/no_list.rs"]
mod no_list;

use std::net::{TcpStream, ToSocketAddrs as _};
use std::sync::Arc;
use std::time::Duration;

use atomos_cryptography::approved::{APPROVED, Approved};
use atomos_cryptography::policy::{HIGHEST, MIDDLE};
use atomos_cryptography::tls::revocation::Checked;
use atomos_cryptography::tls::{Client, Uninterrupted};
use atomos_testkit::timeout::Timeout;

use no_list::NoList;

/// How long a server is given to connect and to answer each step: an
/// answer from the world's.
const WITHIN: Duration = Timeout::Answer.duration();

/// The port every approved server is asked at: HTTPS's.
const HTTPS: u16 = 443;

/// What the server of `approved` agreed with `client`, the client of its
/// need, at the first of its addresses that answers, or why nothing.
fn agreed_at_https(client: &Client, approved: &Approved) -> Result<String, String> {
    let host = approved.host;
    let mut why = format!("{host} has no address");
    for address in (host, HTTPS)
        .to_socket_addrs()
        .map_err(|error| atomos_error::said(&error))?
    {
        match TcpStream::connect_timeout(&address, WITHIN) {
            Ok(socket) => {
                let stream = client
                    .connect(host, Uninterrupted::new(socket, WITHIN))
                    .map_err(|error| atomos_error::said(&error))?;
                let group = stream.group().unwrap_or_default().to_owned();
                stream.close();
                return Ok(group);
            }
            Err(error) => why = format!("{address}: {}", atomos_error::said(&error)),
        }
    }
    Err(why)
}

/// Requirement: no server atomos approves below the strict level agrees a
/// post-quantum exchange yet, or its approval is to go. Technique: each
/// server asked by the machine's client for its need, which offers the
/// post-quantum groups first. Oracle: the group agreed.
#[test]
#[expect(
    clippy::disallowed_macros,
    reason = "test code writes its own standard error, granted by place as clippy.toml's allow-print-in-tests grants the print lints (ci/owners.tsv)"
)]
fn no_server_atomos_approves_agrees_a_post_quantum_exchange_yet() {
    let mut risen = Vec::new();
    for approved in APPROVED {
        let host = approved.host;
        let client = Client::machine_for(approved.need, Checked::By(Arc::new(NoList)))
            .expect("the machine's client for the need");
        match agreed_at_https(&client, approved) {
            Ok(group) if group == HIGHEST || group == MIDDLE => {
                risen.push(format!("{host}: {group}"));
            }
            Ok(group) => eprintln!("{host}: {group}, as measured on {}", approved.measured.on),
            Err(why) => eprintln!("{host}: not asked -- {why}"),
        }
    }
    assert!(
        risen.is_empty(),
        "{} agree a post-quantum exchange now: take their approval out of APPROVED \
         (crates/atomos-cryptography/src/approved.rs)",
        risen.join(", ")
    );
}
