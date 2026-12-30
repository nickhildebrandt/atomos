// SPDX-License-Identifier: Apache-2.0

//! The check of the CI's over a category in which no server atomos
//! recommends agrees the strict level yet (`approved::PUBLIC_TIME`, the
//! owner's answer of 2026-12-29 02:45 to he-1): each of its servers asked
//! again, as the machine's client asks it, and the check failed the day one
//! agrees a post-quantum exchange -- then the category's minimum rises. A
//! server that does not answer is said, and fails nothing: the check is of
//! what a server agrees, not whether it is up.

#[path = "common/no_list.rs"]
mod no_list;

use std::net::{TcpStream, ToSocketAddrs as _};
use std::sync::Arc;
use std::time::Duration;

use atomos_cryptography::approved::PUBLIC_TIME;
use atomos_cryptography::policy::{HIGHEST, MIDDLE};
use atomos_cryptography::tls::revocation::Checked;
use atomos_cryptography::tls::{Dates, NtsClient, Uninterrupted};
use atomos_testkit::timeout::Timeout;

use no_list::NoList;

/// How long a server is given to connect and to answer each step: an
/// answer from the world's.
const WITHIN: Duration = Timeout::Answer.duration();

/// What `host` agreed with the machine's client, or why nothing.
fn agreed(client: &NtsClient, host: &str) -> Result<String, String> {
    let address = (host, PUBLIC_TIME.port)
        .to_socket_addrs()
        .map_err(|error| atomos_error::said(&error))?
        .next()
        .ok_or_else(|| format!("{host} has no address"))?;
    let socket =
        TcpStream::connect_timeout(&address, WITHIN).map_err(|error| atomos_error::said(&error))?;
    let dates = Dates {
        floor: 0,
        unsynchronised: false,
    };
    let (stream, _) = client
        .connect(host, Uninterrupted::new(socket, WITHIN), dates)
        .map_err(|error| atomos_error::said(&error))?;
    let group = stream.group().unwrap_or_default().to_owned();
    stream.close();
    Ok(group)
}

/// Requirement: no public time server atomos recommends agrees a
/// post-quantum exchange yet, or the category's minimum is to rise.
/// Technique: each server asked by the machine's client, which offers the
/// post-quantum groups first. Oracle: the group agreed.
#[test]
#[expect(
    clippy::disallowed_macros,
    reason = "test code writes its own standard error, granted by place as clippy.toml's allow-print-in-tests grants the print lints (ci/owners.tsv)"
)]
fn no_public_time_server_atomos_recommends_agrees_a_post_quantum_exchange_yet() {
    let client = NtsClient::machine(Checked::By(Arc::new(NoList))).expect("the machine's client");
    let mut risen = Vec::new();
    for host in PUBLIC_TIME.servers {
        match agreed(&client, host) {
            Ok(group) if group == HIGHEST || group == MIDDLE => {
                risen.push(format!("{host}: {group}"));
            }
            Ok(group) => eprintln!(
                "{host}: {group}, as measured on {}",
                PUBLIC_TIME.measured.on
            ),
            Err(why) => eprintln!("{host}: not asked -- {why}"),
        }
    }
    assert!(
        risen.is_empty(),
        "{} agree a post-quantum exchange now: raise the minimum of {} \
         (crates/atomos-cryptography/src/approved.rs) from {}, with the measurement and its day",
        risen.join(", "),
        PUBLIC_TIME.name,
        PUBLIC_TIME.minimum.word()
    );
}
