// SPDX-License-Identifier: Apache-2.0

//! What the machine's kernel counted of the handshakes it was sent, said
//! beside `tracked` on the daemon's line (docs/boot/testd.md): asked before
//! and after the prober floods the machine, so that a client the SYN proxy
//! lost or handed on late is said with what the machine counted meanwhile
//! -- the proxy's cookies, the listeners' queues and what overflowed them
//! -- where only the machine sees it. The prober sees what answered; only
//! the machine sees what it dropped.
//!
//! Each part is read from the kernel's `/proc/net`: the SYN proxy's
//! statistics, one row per processor in hexadecimal, summed; the TCP
//! extension counters of `netstat` that say a listener's queue or its
//! cookies; and each listening socket's accept queue, what `ss -ltn` shows
//! as `Recv-Q`, from `tcp` and `tcp6`. The most a queue holds, `ss`'s
//! `Send-Q` of a listener, is said by `inet_diag` alone and not here.

use std::collections::BTreeMap;
use std::path::Path;

/// Where the kernel says what it counted of its network.
pub(crate) const NET: &str = "/proc/net";

/// The TCP extension counters said, of `netstat`'s `TcpExt`: what overflowed
/// or was dropped at a listener, and the SYN cookies sent, taken back and
/// refused.
pub(crate) const TCP_EXT: [&str; 7] = [
    "ListenOverflows",
    "ListenDrops",
    "SyncookiesSent",
    "SyncookiesRecv",
    "SyncookiesFailed",
    "TCPReqQFullDrop",
    "TCPReqQFullDoCookies",
];

/// The state `/proc/net/tcp` says a listening socket is in: `TCP_LISTEN`.
const LISTEN: &str = "0A";

/// What the kernel under `net` -- its `/proc/net` -- counted, said as words
/// with a space between two, each `<part>.<name>=<count>`: the SYN proxy's
/// counts but its `entries`, always none, as `synproxy.syn_received=50012`;
/// the [`TCP_EXT`] counters as `TcpExt.ListenOverflows=0`; and each
/// listening port's accept queue as `listen.22=0`, summed over its sockets.
/// A part that could not be read is said as `synproxy=unread`,
/// `TcpExt=unread` or `listen=unread`.
pub(crate) fn words(net: &str) -> String {
    let read = |name: &str| std::fs::read_to_string(Path::new(net).join(name)).ok();
    let mut said = Vec::new();
    match read("stat/synproxy").as_deref().and_then(synproxy) {
        Some(counts) => said.extend(
            counts
                .into_iter()
                .map(|(name, count)| format!("synproxy.{name}={count}")),
        ),
        None => said.push("synproxy=unread".to_owned()),
    }
    match read("netstat").as_deref().map(tcp_ext) {
        Some(counts) if !counts.is_empty() => said.extend(
            counts
                .into_iter()
                .map(|(name, count)| format!("TcpExt.{name}={count}")),
        ),
        _ => said.push("TcpExt=unread".to_owned()),
    }
    let mut queues = BTreeMap::new();
    let mut any = false;
    for name in ["tcp", "tcp6"] {
        if let Some(written) = read(name) {
            any = true;
            listening(&written, &mut queues);
        }
    }
    if any {
        said.extend(
            queues
                .into_iter()
                .map(|(port, queued)| format!("listen.{port}={queued}")),
        );
    } else {
        said.push("listen=unread".to_owned());
    }
    said.join(" ")
}

/// The SYN proxy's counts as `/proc/net/stat/synproxy` says them, `written`:
/// a header naming each column, then a row for each processor of its counts
/// in hexadecimal -- summed over the rows, in the header's order, its
/// `entries` left out. None where the header names nothing or a row holds
/// what is no count or more or fewer than it names.
fn synproxy(written: &str) -> Option<Vec<(String, u64)>> {
    let mut lines = written.lines();
    let names: Vec<&str> = lines.next()?.split_whitespace().collect();
    if names.is_empty() {
        return None;
    }
    let mut sums = vec![0_u64; names.len()];
    for row in lines.filter(|row| !row.trim().is_empty()) {
        let counts: Vec<&str> = row.split_whitespace().collect();
        if counts.len() != names.len() {
            return None;
        }
        for (sum, count) in sums.iter_mut().zip(counts) {
            *sum = sum.saturating_add(u64::from_str_radix(count, 16).ok()?);
        }
    }
    Some(
        names
            .into_iter()
            .zip(sums)
            .filter(|(name, _)| *name != "entries")
            .map(|(name, sum)| (name.to_owned(), sum))
            .collect(),
    )
}

/// The [`TCP_EXT`] counters `/proc/net/netstat` says, `written`: its line
/// of `TcpExt:` names and the line of their values after it -- in
/// [`TCP_EXT`]'s order, each the kernel says; none where it says no such
/// lines.
fn tcp_ext(written: &str) -> Vec<(String, u64)> {
    let mut lines = written
        .lines()
        .filter_map(|line| line.strip_prefix("TcpExt:"));
    let (Some(names), Some(values)) = (lines.next(), lines.next()) else {
        return Vec::new();
    };
    let said: BTreeMap<&str, u64> = names
        .split_whitespace()
        .zip(values.split_whitespace())
        .filter_map(|(name, value)| Some((name, value.parse().ok()?)))
        .collect();
    TCP_EXT
        .iter()
        .filter_map(|name| Some(((*name).to_owned(), *said.get(name)?)))
        .collect()
}

/// Each listening socket `/proc/net/tcp` or `tcp6` says, `written`, its
/// accept queue -- the `rx_queue` of a socket in the [`LISTEN`] state --
/// added to its local port's in `queues`.
fn listening(written: &str, queues: &mut BTreeMap<u16, u64>) {
    for line in written.lines().skip(1) {
        let fields: Vec<&str> = line.split_whitespace().collect();
        let [_, local, _, state, rx_tx, ..] = fields.as_slice() else {
            continue;
        };
        if *state != LISTEN {
            continue;
        }
        let port = local
            .rsplit_once(':')
            .and_then(|(_, port)| u16::from_str_radix(port, 16).ok());
        let received = rx_tx
            .split_once(':')
            .and_then(|(_, received)| u64::from_str_radix(received, 16).ok());
        if let (Some(port), Some(received)) = (port, received) {
            let queue = queues.entry(port).or_insert(0);
            *queue = queue.saturating_add(received);
        }
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use super::{listening, synproxy, tcp_ext, words};

    /// `/proc/net/stat/synproxy` of a machine of two processors, as Linux
    /// writes it.
    const SYNPROXY: &str = "entries\t\tsyn_received\tcookie_invalid\tcookie_valid\t\
                            cookie_retrans\tconn_reopened\n\
                            00000000 0000c350 00000002 0000000a 00000001 00000000\n\
                            00000000 00000010 00000000 00000001 00000000 00000000\n";

    /// `/proc/net/netstat`'s two lines of TCP extensions, a counter not
    /// said among them, and `IpExt`'s after them.
    const NETSTAT: &str = "TcpExt: SyncookiesSent SyncookiesRecv SyncookiesFailed \
                           PruneCalled ListenOverflows ListenDrops TCPReqQFullDoCookies \
                           TCPReqQFullDrop\n\
                           TcpExt: 0 9 2 5 3 4 0 1\n\
                           IpExt: InNoRoutes\nIpExt: 7\n";

    /// `/proc/net/tcp` with SSH's listener, two connections waiting to be
    /// accepted, one connection established at the port, and a listener at
    /// 53.
    const TCP: &str = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when \
                       retrnsmt   uid  timeout inode\n\
                       \x20  0: 00000000:0016 00000000:0000 0A 00000000:00000002 00:00000000 \
                       00000000     0        0 1001 1 0 100 0 0 10 0\n\
                       \x20  1: 0100000A:0016 0200000A:C350 01 00000000:00000005 00:00000000 \
                       00000000     0        0 1002 1 0 20 4 30 10 -1\n\
                       \x20  2: 00000000:0035 00000000:0000 0A 00000000:00000000 00:00000000 \
                       00000000     0        0 1003 1 0 100 0 0 10 0\n";

    /// `/proc/net/tcp6` with SSH's listener of IPv6, one connection waiting.
    const TCP6: &str = "  sl  local_address                         remote_address \
                        st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n\
                        \x20  0: 00000000000000000000000000000000:0016 \
                        00000000000000000000000000000000:0000 0A 00000000:00000001 \
                        00:00000000 00000000     0        0 1004 1 0 100 0 0 10 0\n";

    #[test]
    fn the_syn_proxy_s_counts_are_summed_over_its_processors_its_entries_left_out() {
        assert_eq!(
            synproxy(SYNPROXY),
            Some(vec![
                ("syn_received".to_owned(), 50_016),
                ("cookie_invalid".to_owned(), 2),
                ("cookie_valid".to_owned(), 11),
                ("cookie_retrans".to_owned(), 1),
                ("conn_reopened".to_owned(), 0),
            ])
        );
        // A row of what is no count, or of fewer columns than named.
        assert_eq!(synproxy("entries syn_received\n0 many\n"), None);
        assert_eq!(synproxy("entries syn_received\n0\n"), None);
        assert_eq!(synproxy(""), None);
    }

    #[test]
    fn the_tcp_extensions_said_are_the_listener_s_and_the_cookies_in_their_order() {
        assert_eq!(
            tcp_ext(NETSTAT),
            [
                ("ListenOverflows".to_owned(), 3),
                ("ListenDrops".to_owned(), 4),
                ("SyncookiesSent".to_owned(), 0),
                ("SyncookiesRecv".to_owned(), 9),
                ("SyncookiesFailed".to_owned(), 2),
                ("TCPReqQFullDrop".to_owned(), 1),
                ("TCPReqQFullDoCookies".to_owned(), 0),
            ]
        );
        assert_eq!(
            tcp_ext("IpExt: InNoRoutes\nIpExt: 7\n"),
            Vec::<(String, u64)>::new()
        );
    }

    #[test]
    fn a_port_s_accept_queue_is_its_listeners_of_either_family_and_no_connection_s() {
        let mut queues = BTreeMap::new();
        listening(TCP, &mut queues);
        listening(TCP6, &mut queues);
        assert_eq!(queues, BTreeMap::from([(22, 3), (53, 0)]));
    }

    #[test]
    fn what_the_kernel_counted_is_said_as_words_and_what_it_did_not_as_unread() {
        let net = tempfile::tempdir().expect("a directory of the test's own");
        let at = net.path().to_string_lossy().into_owned();
        assert_eq!(words(&at), "synproxy=unread TcpExt=unread listen=unread");
        std::fs::create_dir(net.path().join("stat")).expect("made");
        for (name, written) in [
            ("stat/synproxy", SYNPROXY),
            ("netstat", NETSTAT),
            ("tcp", TCP),
        ] {
            std::fs::write(net.path().join(name), written).expect("written");
        }
        assert_eq!(
            words(&at),
            "synproxy.syn_received=50016 synproxy.cookie_invalid=2 synproxy.cookie_valid=11 \
             synproxy.cookie_retrans=1 synproxy.conn_reopened=0 TcpExt.ListenOverflows=3 \
             TcpExt.ListenDrops=4 TcpExt.SyncookiesSent=0 TcpExt.SyncookiesRecv=9 \
             TcpExt.SyncookiesFailed=2 TcpExt.TCPReqQFullDrop=1 TcpExt.TCPReqQFullDoCookies=0 \
             listen.22=2 listen.53=0"
        );
    }
}
