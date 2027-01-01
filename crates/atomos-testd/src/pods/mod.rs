// SPDX-License-Identifier: Apache-2.0

//! A cluster member's pods, as the claims `k3s:pod_ports` and
//! `k3s:pods_share` make and drive them (decision 0148 as amended
//! 2026-12-31, roadmap M5.157; attack-r26): no image and no container -- a
//! network namespace the claim makes, given its network by the cluster's
//! own chain of CNI plugins as the container runtime gives a pod's sandbox
//! one (`pod-network`, [`network`]), and from inside it what a pod's
//! process sends: a frame written whole by a packet socket, as a process
//! holding `CAP_NET_RAW` or a `KubeVirt` guest on bridge binding writes it
//! (`send-frame`, [`frames`]), a datagram by its kernel, connections waited
//! for and counted, and a flood of new ones ([`connections`]).
//!
//! Each verb prints one line, what it did, or fails saying why. And on the
//! daemon's line, the SYNs the member sends to the API servers and those
//! that arrive at its own, counted over a while ([`reconnects`]), and a pod
//! containerd does not hold, made and read a while after: whether a `GC`
//! of the container runtime's took it away ([`stale`]).

mod connections;
mod frames;
mod network;
pub(crate) mod reconnects;
pub(crate) mod stale;

use std::io::Write;

/// `pod-network`: a pod's network made or taken away by the chain of CNI
/// plugins ([`network::verb`]).
const POD_NETWORK: &str = "pod-network";

/// `send-frame`: one frame, written whole ([`frames::verb`]).
const SEND_FRAME: &str = "send-frame";

/// `send-datagram`: one datagram, by the kernel
/// ([`connections::send_datagram`]).
const SEND_DATAGRAM: &str = "send-datagram";

/// `connections`: connections waited for and counted
/// ([`connections::connections`]).
const CONNECTIONS: &str = "connections";

/// `flood-connections`: new connections, none waited for
/// ([`connections::flood`]).
const FLOOD_CONNECTIONS: &str = "flood-connections";

/// The pods' verbs.
pub(crate) const VERBS: [&str; 5] = [
    POD_NETWORK,
    SEND_FRAME,
    SEND_DATAGRAM,
    CONNECTIONS,
    FLOOD_CONNECTIONS,
];

/// The command `verb` run with `arguments` on this machine, its line
/// written to `out`.
///
/// # Errors
///
/// What the command failed with, or a line `out` did not take; a `verb`
/// that is none of [`VERBS`] is said as such.
pub(crate) fn verb(verb: &str, arguments: &[String], out: &mut dyn Write) -> Result<(), String> {
    let said = match verb {
        POD_NETWORK => network::verb(
            arguments,
            &network::plugin_run,
            std::path::Path::new(network::KEPT),
        ),
        SEND_FRAME => frames::verb(arguments, &frames::on_card),
        SEND_DATAGRAM => connections::send_datagram(arguments),
        CONNECTIONS => connections::connections(arguments, &connections::connected),
        FLOOD_CONNECTIONS => connections::flood(arguments, &connections::connected),
        other => Err(format!("{other} is no command of the pods'")),
    }?;
    writeln!(out, "{said}").map_err(|error| atomos_error::said(&error))
}

#[cfg(test)]
mod tests {
    use super::{VERBS, verb};

    /// Verifies: M5.157. Technique: partition. Oracle: specification.
    ///
    /// each of the pods' verbs is run by its name, and says its line or why it
    /// failed; a name that is none of them is said as such. Inputs: each verb
    /// with arguments it refuses, one that works, and a name of none. Decided
    /// by: each verb's own refusal and line.
    #[test]
    fn each_verb_runs_by_its_name_and_says_its_line() {
        let mut out = Vec::new();
        for name in VERBS {
            assert!(
                verb(name, &[], &mut out).is_err_and(|why| why.starts_with("takes ")),
                "{name}"
            );
        }
        assert_eq!(
            verb("dig", &[], &mut out),
            Err("dig is no command of the pods'".to_owned())
        );
        assert_eq!(out, Vec::<u8>::new());
        let socket = std::net::UdpSocket::bind("127.0.0.1:0").expect("bound");
        let port = socket.local_addr().expect("its address").port().to_string();
        let arguments: Vec<String> = ["127.0.0.1", &port, "w"]
            .into_iter()
            .map(str::to_owned)
            .collect();
        assert_eq!(verb("send-datagram", &arguments, &mut out), Ok(()));
        assert_eq!(
            String::from_utf8(out).expect("text"),
            format!("sent 1 bytes to 127.0.0.1:{port}\n")
        );
        let mut full: &mut [u8] = &mut [];
        assert!(
            verb("send-datagram", &arguments, &mut full).is_err(),
            "a line not taken is said"
        );
    }
}
