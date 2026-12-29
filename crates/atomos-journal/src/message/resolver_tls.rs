// SPDX-License-Identifier: Apache-2.0

//! The messages of atomos-resolver-tls, the router's front of DNS over TLS,
//! which hands each query of port 853 to Unbound on the loopback.

use super::declaration::messages;

messages! {
    /// The front serves DNS over TLS: what it was given, as it starts.
    DNS_OVER_TLS_SERVING = {
        id: "dns-over-tls-serving",
        message_id: 0x06f8_481d_4c28_4a03_ae49_9010_f7e4_107a,
        kind: Information,
        category: Build,
        title: "The router serves DNS over TLS",
        explanation: "atomos-resolver-tls took the sockets systemd binds for it on port 853 \
                      and Unbound's account from the account database, and serves DNS over \
                      TLS: each query is asked of Unbound on the loopback, over a connection \
                      whose other end Unbound's account holds, as many connections at once as \
                      the entry says, shared among the served networks it names. It serves \
                      while it holds a certificate valid by the machine's clock; where it \
                      holds none, it says so apart, as dns-over-tls-no-valid-certificate.",
        remedy: "Nothing.",
        finding: None,
    };

    /// The front stopped serving, or could not start: it ends.
    DNS_OVER_TLS_STOPPED = {
        id: "dns-over-tls-stopped",
        message_id: 0xdb01_5a68_fccb_44fd_8bea_6054_de3d_6f68,
        kind: Operational,
        category: Reliability,
        title: "The router's DNS over TLS stopped",
        explanation: "atomos-resolver-tls ended with status 1, for the reason the entry \
                      gives: systemd handed it no socket, Unbound's account is not in the \
                      account database, a socket's thread could not be made, or a socket \
                      accepts no more. Clients that ask over TLS are not answered until it \
                      starts again; systemd starts it again, and port 53 answers meanwhile. \
                      A certificate not given, or not valid now, ends nothing: the front \
                      stays up and says it as dns-over-tls-no-valid-certificate.",
        remedy: "Read the reason. A socket that accepts no more, again and again, lacks a \
                 resource of the kernel's.",
        finding: None,
    };

    /// A connection was closed at once: its client's place, or its network's
    /// share, is full.
    DNS_OVER_TLS_CROWDED = {
        id: "dns-over-tls-crowded",
        message_id: 0x2a6c_2027_0d4a_447b_8d8e_2af8_6271_dbfd,
        kind: Operational,
        category: Reliability,
        title: "A connection over TLS was closed at once, its place full",
        explanation: "A client's connection to port 853 was closed before its handshake, as \
                      the entry says: the client already holds as many connections as one \
                      client may, or its network's share of Unbound's connections is full \
                      with none waiting that could give way -- or the service could not \
                      hold a second handle of its socket, by which a full share closes the \
                      connection that waited longest, as when it holds as many files open \
                      as it may. ATOMOS_PEER_ADDRESS names the client, by its address and \
                      port.",
        remedy: "Nothing, where it is seldom. Where one client says it often, see what it \
                 runs: a client that opens many connections and keeps them is one too many \
                 for its network's share.",
        finding: None,
    };

    /// A connection waiting for a query was closed for a new one of its
    /// network's.
    DNS_OVER_TLS_GIVEN_WAY = {
        id: "dns-over-tls-given-way",
        message_id: 0x62e8_fc8c_d2be_4445_a190_61ea_80b5_3687,
        kind: Information,
        category: Build,
        title: "A connection over TLS waiting for a query gave way",
        explanation: "Its network's share of Unbound's connections was full, and a new \
                      connection of the network's took the place of this one, which had \
                      waited longest for a query. Its client opens a new connection when it \
                      next asks. ATOMOS_PEER_ADDRESS names the client, by its address and \
                      port.",
        remedy: "Nothing, where it is seldom; often, the network's clients keep more \
                 connections open than its share holds.",
        finding: None,
    };

    /// A connection ended by its client's side: closed, cut short, or slow.
    DNS_OVER_TLS_CLIENT_ENDED = {
        id: "dns-over-tls-client-ended",
        message_id: 0x40d2_5d0a_2ffd_4fad_908a_a172_503c_3e97,
        kind: Information,
        category: Build,
        title: "A connection over TLS ended on its client's side",
        explanation: "A client's connection ended before the client closed it as a DNS \
                      client does, for the reason the entry gives: its handshake failed or \
                      came too late, it was cut short inside a query, or a query took longer \
                      than its deadline to arrive. ATOMOS_PEER_ADDRESS names the client, by \
                      its address and port.",
        remedy: "Nothing, where it is seldom: a client that leaves or a network that drops \
                 a packet ends one. Where one client says it often, see its clock and its \
                 TLS library: a handshake it fails again and again is a client's that \
                 trusts no certificate of the project's.",
        finding: None,
    };

    /// A connection ended on Unbound's side: no answer, or no end of
    /// Unbound's.
    DNS_OVER_TLS_UNANSWERED = {
        id: "dns-over-tls-unanswered",
        message_id: 0x3f91_5bbc_fa58_4a7f_aad4_f18b_c6c5_a6a0,
        kind: Operational,
        category: Reliability,
        title: "A query over TLS was not answered by Unbound",
        explanation: "A client's connection ended with its query unanswered, for the reason \
                      the entry gives: Unbound refused the connection or did not take it in \
                      five seconds, ended it twice, or answered too late -- or the other end \
                      of the connection was not held by Unbound's account, so that nothing \
                      was sent to it; or the connection's own addresses could not be read. \
                      Nothing else is asked, in the clear or otherwise. ATOMOS_PEER_ADDRESS \
                      names the client, by its address and port.",
        remedy: "See whether Unbound runs (`systemctl status unbound.service`). Where the \
                 entry says the other end was another account's, a program of that \
                 account bound Unbound's port of the loopback while Unbound was stopped: \
                 find it by the port and stop it.",
        finding: None,
    };

    /// A connection was closed at once: no thread could be made for it.
    DNS_OVER_TLS_THREADLESS = {
        id: "dns-over-tls-threadless",
        message_id: 0xd80d_9d13_5f61_494f_b8bd_5808_7a28_8135,
        kind: Operational,
        category: Reliability,
        title: "A connection over TLS was closed at once, no thread made",
        explanation: "A client's connection to port 853 was closed before its handshake: \
                      the thread that serves it could not be made, as the entry says. \
                      ATOMOS_PEER_ADDRESS names the client, by its address and port.",
        remedy: "The machine or the service lacks memory or threads: see its other \
                 entries, and the unit's limits.",
        finding: None,
    };

    /// The front stopped serving: it holds no certificate valid by the
    /// machine's clock, and closes each connection before its handshake.
    DNS_OVER_TLS_NO_VALID_CERTIFICATE = {
        id: "dns-over-tls-no-valid-certificate",
        message_id: 0xea6f_645e_dfdd_4561_b8f5_247e_e931_d9a2,
        kind: Operational,
        category: Reliability,
        title: "The router's DNS over TLS serves nothing, no certificate valid now",
        explanation: "atomos-resolver-tls holds no certificate valid by the machine's clock: \
                      the one the keyring gave it has ended or has not begun yet, by the dates \
                      the entry gives against what the clock says -- or none was given, or \
                      none a server could be made of. It presents no certificate outside its \
                      validity, and it does not end: it closes each connection to port 853 \
                      before its handshake, judges again at each connection and at each \
                      certificate it is given, and says once when it serves again \
                      (dns-over-tls-serving-again). A clock that is wrong -- a dead battery, \
                      or not synchronised yet -- makes a good certificate look ended or not \
                      begun; it is served again once the clock is set right. Clients that ask \
                      over TLS are not answered meanwhile; port 53 answers.",
        remedy: "See the clock first (`timedatectl`): once the time service sets it right, \
                 the front serves again by itself. Where the certificate has ended by a \
                 clock that is right, see the keyring's entries: it issues nothing once the \
                 machine's issuing intermediate has ended, and an update that delivers a new \
                 one is wanted (decision 0392). A certificate not given is the keyring's \
                 too: see its entries of the same start, and whether the vault is open.",
        finding: None,
    };

    /// The front serves again: it holds a certificate valid by the
    /// machine's clock once more.
    DNS_OVER_TLS_SERVING_AGAIN = {
        id: "dns-over-tls-serving-again",
        message_id: 0xb389_9804_3e3b_4a87_876f_0c55_4b40_01d9,
        kind: Information,
        category: Build,
        title: "The router's DNS over TLS serves again",
        explanation: "atomos-resolver-tls, which served no connection for want of a \
                      certificate valid by the machine's clock \
                      (dns-over-tls-no-valid-certificate), holds one again -- a new \
                      certificate given, or the clock set right -- and serves each connection \
                      to port 853 again, under the certificate whose dates the entry gives.",
        remedy: "Nothing.",
        finding: None,
    };
}
