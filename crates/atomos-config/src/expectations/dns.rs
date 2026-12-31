// SPDX-License-Identifier: Apache-2.0

//! Expectations derived from the `dns` block, and from what the machine does
//! about its own names.
//!
//! Two claims per resolver and two about the machine as a whole. The per-
//! resolver ones are ordinary — the configuration says where to ask, and the
//! running system asks there. Of the two about the machine, one is that it
//! answers for names in the world, and the other is the one that matters:
//! **the machine asks nowhere else**. A resolver list that is added to by whatever the
//! network handed out is a machine that talks to a resolver nobody chose, and
//! nothing about it looks wrong.

use std::fmt::Write as _;

// The ports a resolver is asked on: in the clear (RFC 1035 section 4.2),
// and over TLS (RFC 7858).
use atomos_dns::{PORT, TLS_PORT};

use super::{
    Breaker, Check, Expectation, Level, Origin, Outcome, Section, answers, dropped_in,
    dropped_on_the_way_out, dropped_on_the_way_out_and, quoted, request_taken, world,
};
use crate::schema::Config;
use crate::schema::dns::{Forwarding, RESOLVER_UNIT, Resolution};
use crate::schema::networks::Served;

/// The names the world answers, by what each is for.
pub(super) const REACHED: &str = world::REACHED.0;
const REBINDING: &str = world::REBINDING.0;
const FORGED: &str = world::FORGED.0;

/// What the world answers a name with, as `dig` prints it.
fn answered((_, address): (&str, [u8; 4])) -> String {
    std::net::Ipv4Addr::from(address).to_string()
}

/// The resolver's configuration, the machine's half of it: written by the
/// unbound module, with where it forwards and what it checks.
const CONFIGURATION: &str = "/etc/unbound/unbound.conf";

/// The resolver's fragment of the threat protection: the zones it asks, and
/// whose clients each is for (decision 0089).
const THREATS: &str = "/etc/unbound/atomos.d/20-threats.conf";

/// Where this machine asks, and where it does not; and that its fetcher of
/// the feeds, wherever it runs, asks again soon what it could not reach.
pub(super) fn derive(config: &Config) -> Vec<Expectation> {
    let mut out = asking(config);
    out.extend(retried(config));
    out.extend(served_over_tls(config));
    out
}

/// Where this machine serves DNS over TLS (Q-634): on each network it runs
/// and serves the DNS of (roadmap M3.172), port 853 serves a certificate
/// for its name there that the instance's root vouches for -- asked from
/// that network, as a client there asks -- and what it shows a client there
/// holds as every TLS server of the machine's does (Q-249: TLS 1.3 alone,
/// the hybrid, decision 0066), `dot` agreed by ALPN; and the keyring's
/// table issues the resolver its certificate at every start; served
/// wherever the internal CA certifies its names on those networks
/// ([`crate::schema::dns::served_names`]), as its clock is over NTS on
/// those it serves time on (Q-263).
fn served_over_tls(config: &Config) -> Vec<Expectation> {
    use crate::schema::time::served_name;
    if crate::schema::dns::served_names(config).is_none() {
        return Vec::new();
    }
    let runs: Vec<&crate::schema::networks::Network> = config
        .networks
        .iter()
        .filter(|network| network.serves(Served::Dns))
        .collect();
    let mut out: Vec<Expectation> = runs
        .iter()
        .filter_map(|network| {
            let name = served_name(config, network)?;
            let on = &network.name.value;
            let origin = Origin::placed("networks.role", &network.role);
            Some([
                Expectation {
                    breaker: Breaker::OfItsKind,
                    id: format!("dns:served_over_tls/{on}"),
                    level: Level::Four,
                    origin: origin.clone(),
                    check: Check::Certified(super::CertFrom {
                        network: on.clone(),
                        on: on.clone(),
                        name: name.clone(),
                        port: TLS_PORT,
                        valid_for: None,
                        answered: true,
                    }),
                },
                Expectation {
                    breaker: Breaker::OfItsKind,
                    id: format!("dns:served_over_tls_audited/{on}"),
                    level: Level::Four,
                    origin,
                    check: Check::TlsAudited(super::TlsFrom {
                        network: on.clone(),
                        on: on.clone(),
                        name,
                        port: TLS_PORT,
                        speaks: super::Speaks::Dot,
                        // The front takes no declared exception: it serves
                        // the hybrid exchange alone, whatever the project
                        // excepts for the name's other servers.
                        excepted: false,
                    }),
                },
            ])
        })
        .flatten()
        .collect();
    // Unbound's port of the front, which believes the header a connection
    // begins with of whoever connects (measured on Unbound 1.26.3,
    // 2026-12-28): another account's connection to it refused at once by
    // the firewall, the front's account's reached, and a name asked over
    // TLS -- through the front, on its own connection there -- answered;
    // and of a datagram, which it takes there too (measured 2026-12-29):
    // another account's, with a header that names a client, unanswered,
    // the front's account's answered. Each broken by the firewall's rule for
    // its protocol taken away.
    if let Some((first, address)) = runs.first().zip(
        crate::schema::dns::served_addresses(config)
            .first()
            .cloned(),
    ) {
        out.push(reserved_for_the_front(first, &address));
        out.push(datagrams_reserved_for_the_front(first, &address));
        out.push(answered_by_unbound_alone(first, &address));
        out.push(proxied_to_unbound_alone(first, &address));
    }
    // What the walls cannot see: a frame a packet socket writes passes no
    // output hook, and one addressed to the loopback is a martian where
    // neither setting lets it in (measured 2026-12-29).
    out.extend(runs.first().copied().map(frames_to_the_loopback_martian));
    // Issued at every start: one at least, as it runs a network.
    out.extend(runs.first().map(|first| Expectation {
        breaker: Breaker::OfItsKind,
        id: "dns:served_over_tls_given".to_owned(),
        level: Level::One,
        origin: Origin::placed("networks.role", &first.role),
        check: Check::FileContains {
            path: crate::schema::dns::served_table(),
            needle: format!(
                "\nissue\t{}\t{}\t{}\t",
                crate::schema::dns::SERVED_UNIT,
                crate::schema::dns::SERVED_CERTIFICATE,
                crate::schema::dns::SERVED_KEY
            ),
        },
    }));
    out
}

/// `dns:proxied_for_the_front_alone`: on a machine that serves DNS over
/// TLS, Unbound's port of the front reached by the front's account alone,
/// as the firewall's rules for it say -- `nobody`'s connection refused, the
/// front's account's not, and `localhost` asked over TLS of `address`,
/// one of the machine's on the networks it runs, through the front,
/// answered. `first` is the first network it runs, whose role the claim
/// is said of.
fn reserved_for_the_front(first: &crate::schema::networks::Network, address: &str) -> Expectation {
    use crate::schema::dns::{SERVED_ACCOUNT, SERVED_PROXIED};
    let asked = |account: &str| {
        format!(
            "$(setpriv --reuid={account} --regid={account} --clear-groups dig +tcp +tries=1 \
             +time=3 -p {SERVED_PROXIED} @127.0.0.1 localhost A 2>&1)"
        )
    };
    Expectation {
        breaker: super::firewall::without_rules("output", &format!("tcp dport {SERVED_PROXIED}")),
        id: "dns:proxied_for_the_front_alone".to_owned(),
        level: Level::Three,
        origin: Origin::placed("networks.role", &first.role),
        check: Check::CommandSucceeds {
            argv: vec![
                "sh".to_owned(),
                "-c".to_owned(),
                format!(
                    "other={}; case \"$other\" in *'connection refused'*) ;; *) echo \"nobody \
                     reached port {SERVED_PROXIED}: $other\"; exit 1;; esac; front={}; case \
                     \"$front\" in *'connection refused'*) echo \"{SERVED_ACCOUNT} was refused \
                     port {SERVED_PROXIED}\"; exit 1;; esac; dig +tls +tries=1 +time=5 +short \
                     @{address} localhost A | grep -qxF 127.0.0.1",
                    asked("nobody").replace("--regid=nobody", "--regid=nogroup"),
                    asked(SERVED_ACCOUNT),
                ),
            ],
        },
    }
}

/// `dns:proxied_datagrams_for_the_front_alone`: on a machine that serves
/// DNS over TLS, Unbound's port of the front sent datagrams by the front's
/// account alone, as the firewall's rule for it says -- `nobody`'s, its
/// header naming `address`, one of the machine's on the networks it runs,
/// as its client, not answered; the front's account's same datagram
/// answered, so that Unbound is seen to take datagrams there at all.
/// `first` is the first network it runs, whose role the claim is said of.
fn datagrams_reserved_for_the_front(
    first: &crate::schema::networks::Network,
    address: &str,
) -> Expectation {
    use crate::schema::dns::{SERVED_ACCOUNT, SERVED_PROXIED};
    let asked = |account: &str, group: &str| {
        format!(
            "$(setpriv --reuid={account} --regid={group} --clear-groups dig +notcp +tries=1 \
             +time=3 +proxy={address}#4000-127.0.0.1#{SERVED_PROXIED} -p {SERVED_PROXIED} \
             @127.0.0.1 localhost A 2>&1)"
        )
    };
    Expectation {
        breaker: super::firewall::without_rules("output", &format!("udp dport {SERVED_PROXIED}")),
        id: "dns:proxied_datagrams_for_the_front_alone".to_owned(),
        level: Level::Three,
        origin: Origin::placed("networks.role", &first.role),
        check: Check::CommandSucceeds {
            argv: vec![
                "sh".to_owned(),
                "-c".to_owned(),
                format!(
                    "other={}; case \"$other\" in *'status:'*) echo \"nobody's datagram to port \
                     {SERVED_PROXIED} was answered: $other\"; exit 1;; esac; front={}; case \
                     \"$front\" in *'status:'*) ;; *) echo \"{SERVED_ACCOUNT}'s datagram to port \
                     {SERVED_PROXIED} was not answered: $front\"; exit 1;; esac",
                    asked("nobody", "nogroup"),
                    asked(SERVED_ACCOUNT, SERVED_ACCOUNT),
                ),
            ],
        },
    }
}

/// The kernel's settings that make a frame for the loopback a martian on
/// every interface where it arrives, the loopback among them.
const MARTIAN_SETTINGS: [&str; 2] = ["accept_local", "route_localnet"];

/// `dns:proxied_frames_martian`: on a machine that serves DNS over TLS,
/// neither `accept_local` nor `route_localnet` set on any interface --
/// `all`, `default`, and each the kernel holds. Root and an account
/// holding `CAP_NET_RAW` -- Kea's, `_kea`, today -- can write a frame by a
/// packet socket, which passes no output hook and so no wall of Unbound's
/// port of the front; such a frame addressed to `127.0.0.1` is dropped as
/// a martian before input while both are 0, and reaches the port only
/// where both are 1 (measured on Linux 6.12, 2026-12-29). Broken by both
/// set on the loopback; `first` is the first network the machine runs,
/// whose role the claim is said of.
fn frames_to_the_loopback_martian(first: &crate::schema::networks::Network) -> Expectation {
    let settings = MARTIAN_SETTINGS.join(" ");
    let on_lo = |value: &str| {
        MARTIAN_SETTINGS
            .iter()
            .map(|setting| super::setting_written(&format!("net/ipv4/conf/lo/{setting}"), value))
            .collect::<Vec<_>>()
            .join(" && ")
    };
    Expectation {
        breaker: Breaker::Commands {
            breaks: on_lo("1"),
            mends: on_lo("0"),
            outcome: Outcome::Otherwise,
        },
        id: "dns:proxied_frames_martian".to_owned(),
        level: Level::Two,
        origin: Origin::placed("networks.role", &first.role),
        check: Check::CommandSucceeds {
            argv: vec![
                "sh".to_owned(),
                "-c".to_owned(),
                format!(
                    "open=; for setting in {settings}; do for file in \
                     /proc/sys/net/ipv4/conf/*/$setting; do value=$(cat \"$file\"); [ \"$value\" = \
                     0 ] || open=\"$open $file=$value\"; done; done; [ -z \"$open\" ] || {{ echo \
                     \"a frame for the loopback is let in by:$open\"; exit 1; }}"
                ),
            ],
        },
    }
}

/// The impostor of a claim of Unbound's port of the front: `nobody`, bound
/// to the port while Unbound is stopped, writing every connection a whole
/// DNS answer over TCP, its length first -- twelve bytes, an answer of no
/// question -- as a unit of its own, `atomos-claim-impostor`.
const IMPOSTOR: &str = "atomos-claim-impostor";

/// The commands that stop Unbound and bind [`IMPOSTOR`] to its port of the
/// front, and those that take it away and start Unbound again, then wait
/// until a name asked over TLS of `address` is answered.
fn with_an_impostor(address: &str) -> (String, String) {
    use crate::schema::dns::SERVED_PROXIED;
    let forged = r"\000\014\000\000\201\200\000\000\000\000\000\000\000\000";
    (
        format!(
            "systemctl stop {RESOLVER_UNIT} || exit 1; systemd-run --quiet --collect \
             --unit={IMPOSTOR} -p User=nobody -p Group=nogroup systemd-socket-activate \
             --listen=127.0.0.1:{SERVED_PROXIED} --accept --inetd printf '{forged}'; sleep 1"
        ),
        format!(
            "systemctl stop {IMPOSTOR}; systemctl start {RESOLVER_UNIT}; answered() {{ for _ in \
             1 2 3 4 5 6 7 8 9 10; do dig +tls +tries=1 +time=3 +short @{address} localhost A | \
             grep -qxF 127.0.0.1 && return 0; sleep 1; done; echo \"Unbound did not answer once \
             started again\"; return 1; }}"
        ),
    )
}

/// `dns:answered_by_unbound_alone`: on a machine that serves DNS over TLS,
/// what leaves Unbound's port of the front is Unbound's alone, as the
/// firewall's rules for it say -- the wall, the second layer before the
/// front's own question (`dns:proxied_to_unbound_alone`). With Unbound
/// stopped and [`IMPOSTOR`] bound to the port, the front's account,
/// connecting there itself, is given not a byte: the impostor's
/// handshake's SYN-ACK is dropped, and the connection is never made. Once
/// Unbound is started again, a name asked over TLS of `address`, one of the
/// machine's on the networks it runs, is answered. Broken by the
/// firewall's rules for the port's answers taken away, which let the
/// impostor's answer through. `first` is the first network it runs, whose
/// role the claim is said of.
fn answered_by_unbound_alone(
    first: &crate::schema::networks::Network,
    address: &str,
) -> Expectation {
    use crate::schema::dns::{SERVED_ACCOUNT, SERVED_PROXIED};
    let (impostor, unbound) = with_an_impostor(address);
    Expectation {
        breaker: super::firewall::without_rules("output", &format!("sport {SERVED_PROXIED}")),
        id: "dns:answered_by_unbound_alone".to_owned(),
        level: Level::Three,
        origin: Origin::placed("networks.role", &first.role),
        check: Check::CommandSucceeds {
            argv: vec![
                "sh".to_owned(),
                "-c".to_owned(),
                format!(
                    "{impostor}; given=$(setpriv --reuid={SERVED_ACCOUNT} \
                     --regid={SERVED_ACCOUNT} --clear-groups timeout 5 bash -c 'exec \
                     3<>/dev/tcp/127.0.0.1/{SERVED_PROXIED} && head -c 14 <&3' 2>/dev/null | wc \
                     -c); {unbound}; [ \"$given\" = 0 ] || {{ echo \"the impostor's answer \
                     reached {SERVED_ACCOUNT}: $given bytes\"; answered; exit 1; }}; answered"
                ),
            ],
        },
    }
}

/// `dns:proxied_to_unbound_alone`: on a machine that serves DNS over TLS,
/// the front sends nothing on a connection to Unbound's port whose other
/// end the kernel does not say is Unbound's account's
/// (`atomos_resolver_tls::peer`). With Unbound stopped, [`IMPOSTOR`] bound
/// to the port, and the kernel answering every handshake with a SYN cookie
/// for the claim's moment (`net.ipv4.tcp_syncookies` 2) -- whose SYN-ACK has
/// no socket and passes the firewall's wall, so that the impostor's
/// handshake completes, as under a flood of SYNs, and whose answer, once
/// its process has written it and gone, its orphaned socket sends again
/// with no owner, past the wall too (measured on Linux 6.12, 2026-12-29) --
/// a query sent over TLS to `address`, one of the machine's on the
/// networks it runs, is given back not a byte through the front, which
/// never took the impostor's end. Once the setting is put back and
/// Unbound started again, a name asked there is answered. No breaker of
/// its own: the question is the front's program's, which nothing on the
/// machine changes; its unit tests show it failing, with an asker of their
/// own and against the kernel. `first` is the first network it runs, whose
/// role the claim is said of.
fn proxied_to_unbound_alone(
    first: &crate::schema::networks::Network,
    address: &str,
) -> Expectation {
    let (impostor, unbound) = with_an_impostor(address);
    let query = r"\000\005query";
    let cookies = "/proc/sys/net/ipv4/tcp_syncookies";
    Expectation {
        breaker: Breaker::Unbreakable(
            super::Why::Elsewhere,
            "the front's question of whose a connection's other end is lies in its program, in \
             the verified image, which nothing on the machine writes; its unit tests show it \
             refusing another account's end and root's, with an asker of their own and against \
             the kernel",
        ),
        id: "dns:proxied_to_unbound_alone".to_owned(),
        level: Level::Three,
        origin: Origin::placed("networks.role", &first.role),
        check: Check::CommandSucceeds {
            argv: vec![
                "sh".to_owned(),
                "-c".to_owned(),
                format!(
                    "was=$(cat {cookies}) || exit 1; {impostor}; echo 2 > {cookies}; \
                     given=$(printf '{query}' | timeout 15 openssl s_client -quiet -ign_eof \
                     -connect {address}:{TLS_PORT} 2>/dev/null | wc -c); echo \"$was\" > \
                     {cookies}; {unbound}; [ \"$given\" = 0 ] || {{ echo \"the impostor's \
                     answer reached the client through the front: $given bytes\"; answered; \
                     exit 1; }}; answered"
                ),
            ],
        },
    }
}

/// Where this machine asks, and where it does not.
fn asking(config: &Config) -> Vec<Expectation> {
    let mut out = itself(config);
    out.extend(of_the_project(config));
    out.extend(of_the_project_alone(config));
    let Some(dns) = config.forwards_to().map(|dns| &dns.value) else {
        out.extend(alone(config));
        return out;
    };
    // The block as a whole has no line of its own; the list it holds does,
    // and the block exists for it. Never empty: the check step asks for two.
    let block = Origin::written("dns.upstream", dns.upstream.first().map(crate::schema::at));

    // The name the resolvers prove, written or following from resolvers
    // atomos knows: none only where `tls_name: none` asks in the clear.
    let proven = dns.proven_name();
    for resolver in &dns.upstream {
        let address = &resolver.value;
        let origin = Origin::placed("dns.upstream", resolver);

        out.push(Expectation {
            breaker: Breaker::OfItsKind,
            id: format!("dns:upstream/{address}"),
            level: Level::One,
            origin: origin.clone(),
            check: Check::FileContains {
                path: CONFIGURATION.to_owned(),
                // Over TLS, the port and the name the resolver proves follow.
                needle: format!(
                    "forward-addr: {address}{}\n",
                    proven
                        .as_ref()
                        .map_or_else(String::new, |name| format!("@{TLS_PORT}#{}", name.value))
                ),
            },
        });

        // The live half: the resolver was not merely written down, it is one
        // this machine can use -- every one is one it has a way to, or the
        // file was refused (Q-268). Level four, from the network, because
        // "can this machine reach that resolver" is a question about the
        // machine's own network and not about the one the build ran on.
        // Over TLS, as the resolver asks it: on port 853, its certificate
        // checked against the machine's trust store for the name it proves.
        let asked = Check::CommandOutputContains {
            argv: proven.as_ref().map_or_else(
                || {
                    vec![
                        "dig".to_owned(),
                        "+time=3".to_owned(),
                        "+tries=1".to_owned(),
                        "+short".to_owned(),
                        format!("@{address}"),
                        REACHED.to_owned(),
                    ]
                },
                |name| {
                    vec![
                        "dig".to_owned(),
                        "+time=3".to_owned(),
                        "+tries=1".to_owned(),
                        "+short".to_owned(),
                        "+tls".to_owned(),
                        "+tls-ca".to_owned(),
                        format!("+tls-hostname={}", name.value),
                        format!("@{address}"),
                        REACHED.to_owned(),
                    ]
                },
            ),
            needle: answered(world::REACHED),
        };
        out.push(Expectation {
            breaker: dropped_on_the_way_out(&format!(
                "ip daddr {address} {}",
                if proven.is_some() {
                    format!("tcp dport {TLS_PORT}")
                } else {
                    format!("udp dport {PORT}")
                }
            )),
            id: format!("dns:reaches/{address}"),
            level: Level::Four,
            origin,
            // Over TLS, asked once the boot's wait for the clock is over:
            // a certificate is checked by the clock, which a machine set by
            // servers of its network's sets only once that network answers.
            check: if proven.is_some() {
                super::time::after_the_clock(config, asked)
            } else {
                asked
            },
        });
    }

    // Asked nowhere else: forwarded, and never resolved from the root by the
    // resolver itself when the resolvers named do not answer -- which would
    // be a resolver nobody chose, asking servers nobody named.
    out.push(Expectation {
        breaker: Breaker::OfItsKind,
        id: "dns:asks_nowhere_else".to_owned(),
        level: Level::One,
        // The block as a whole rather than one resolver: what is claimed is
        // that this is the only place the machine's resolvers come from.
        origin: block.clone(),
        check: Check::FileContains {
            path: CONFIGURATION.to_owned(),
            needle: "forward-first: no\n".to_owned(),
        },
    });

    out.extend(over_tls(dns));
    if dns.dnssec.is_none() {
        out.extend(authenticated(config, &block));
    }
    out.extend(unpredictable(config, dns));
    out.extend(of_the_world(config, dns, block));
    out.extend(threats(config));
    out
}

/// The networks this machine's resolver answers the clients of: each its
/// ruleset opens the resolver on, in the configuration's order, once.
fn served(config: &Config) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for opening in crate::openings::openings(config) {
        if *opening.of() == crate::openings::Of::Resolver
            && !out.iter().any(|served| served == opening.network())
        {
            out.push(opening.network().to_owned());
        }
    }
    out
}

/// The resolver's validator taken out for a moment, its other modules
/// kept: `respip` before the iterator, which every machine that asks
/// upstream runs for its response policy zones (decision 0089), and
/// without which Unbound refuses its configuration and stops (stage 3 at
/// 28ae9d3e) -- what breaks every claim that the resolver checks.
fn without_its_validator() -> Breaker {
    told_the_resolver(&["server:", "    module-config: \"respip iterator\""])
}

/// A name, asked from a network of this machine's resolver as a client
/// asks: what [`Check::Resolves`] asks of it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NameFrom {
    /// The network it is asked from.
    pub network: String,
    /// The network whose address of this machine is asked.
    pub on: String,
    /// The name.
    pub name: String,
    /// An address it is to be answered with, among any others.
    pub address: Option<String>,
    /// Whether the answer is to be authenticated.
    pub dnssec: bool,
    /// Whether it is to resolve: answered with an address, or `address`
    /// among them -- else answered with no address, or not `address`.
    pub answered: bool,
}

/// A type of records a client asks a resolver for, as [`Check::Authenticated`]
/// asks it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RecordKind {
    /// An IPv4 address (RFC 1035).
    A,
    /// DANE's association of a TLS server's certificate (RFC 6698).
    Tlsa,
}

impl RecordKind {
    /// Its mnemonic, as `dig` takes and prints it.
    #[must_use]
    pub const fn word(self) -> &'static str {
        match self {
            Self::A => "A",
            Self::Tlsa => "TLSA",
        }
    }
}

/// What a client of each network the resolver serves is given of DNSSEC
/// (Q-151), where the resolver checks: a name of the world's signed zone,
/// and DANE's TLSA record of its port 443 (RFC 6698), each with the
/// signature over it beside it and the answer marked authenticated -- the
/// resolver passing on what a client may check itself, and vouching for
/// what it checked (TR-03148-P TP.G.4.1 and TP.G.5.1). Broken by taking
/// the validator out, after which it vouches for nothing.
fn authenticated(config: &Config, block: &Origin) -> Vec<Expectation> {
    let mut out = Vec::new();
    for network in served(config) {
        for (name, kind) in [
            (world::DANE.0, RecordKind::A),
            (world::CERTIFIED, RecordKind::Tlsa),
        ] {
            out.push(Expectation {
                breaker: without_its_validator(),
                id: format!("dns:authenticated/{network}/{}", kind.word()),
                level: Level::Four,
                origin: block.clone(),
                check: Check::Authenticated {
                    network: network.clone(),
                    on: network.clone(),
                    name: name.to_owned(),
                    kind,
                },
            });
        }
    }
    out
}

/// How many names the claim that the resolver's questions are
/// unpredictable asks: two hundred, at which a resolver that draws well
/// misses RFC 5452's bounds far less than once in a billion and one that
/// draws badly misses them ([`atomos_dns::forgery`]).
const ASKED: u16 = 200;

/// That the questions the resolver sends in the clear are unpredictable
/// (RFC 5452; TR-03148-P TP.G.3.1), where `tls_name: none` asks the
/// resolvers in the clear: asked from the first network it serves, by
/// [`ASKED`] names the world delegates unsigned, each new, so that the
/// world sees a question for every one -- its source port and its ID
/// drawn as RFC 5452 asks, the ports from
/// [`crate::schema::dns::QUESTION_PORTS`]. What it asks over TLS a forger
/// off the path cannot see or answer. The project's own zones, which a
/// machine on a network another machine of its project runs asks that
/// machine in the clear (`Config::project_zones`), it asks with the same
/// draws, the same Unbound's; the claim asks the world's resolvers alone,
/// which the prober stands for. Broken by narrowing the ports the resolver
/// may draw from to one.
fn unpredictable(config: &Config, dns: &crate::schema::dns::Dns) -> Option<Expectation> {
    let clear = dns.in_the_clear()?;
    let network = served(config).into_iter().next()?;
    let pinned = crate::schema::dns::one_question_port();
    let pinned: Vec<&str> = pinned.iter().map(String::as_str).collect();
    Some(Expectation {
        breaker: told_the_resolver(&pinned),
        id: "dns:unpredictable".to_owned(),
        level: Level::Four,
        origin: Origin::placed("dns.tls_name", clear),
        check: Check::Unpredictable {
            network: network.clone(),
            on: network,
            zone: world::UNSIGNED.0.to_owned(),
            asked: ASKED,
            ports: crate::schema::dns::QUESTION_PORTS,
        },
    })
}

/// What the resolver refuses as the threat feeds list it (decision 0089),
/// asked of the running machine: each feed's canary -- a name of atomos's
/// own the fetcher writes into every version it keeps -- refused with the
/// answer a refusal gives, NXDOMAIN with recursion said unavailable, and the
/// refusal logged under the feed's word; which is only true once the feed
/// was fetched from the world, checked, kept and read by the resolver. Broken
/// by an answer of the resolver's own for the canary, which it gives before
/// any zone of a policy's. Each feed's kept version said in the versions'
/// zone, which `atomos dns why` asks. And each name the project's
/// `allowances` lets through for a client of the machine, in its zone.
fn threats(config: &Config) -> Vec<Expectation> {
    // A machine with a `dns` block is protected by the project's feeds of
    // names and addresses: where the project takes none, nothing is refused.
    let protection = crate::threats::derived(config);
    let written = config.threats.as_ref().map(crate::schema::at);
    if protection.feeds.is_empty() {
        return vec![turned_off(written)];
    }
    let mut out: Vec<Expectation> = protection
        .feeds
        .iter()
        .flat_map(|feed| [refused(config, *feed), version(*feed)])
        .collect();
    // Which feeds the fetcher is told: those the project's `threats` names,
    // a keyed one where its key reaches the fetcher -- each from its entry,
    // a keyed one from its key.
    for threat in config.threats.iter().flat_map(|threats| &threats.value) {
        let Some(feed) = threat.of().filter(|feed| protection.feeds.contains(feed)) else {
            continue;
        };
        // The collection at its URL, which is what is fetched; a keyed
        // feed at its key, without which it waits; a free one at its word.
        let origin = match (&threat.collection, &threat.key) {
            (Some(url), _) => Origin::placed("threats.collection", url),
            (None, Some(key)) => Origin::placed("threats.key", key),
            (None, None) => Origin::written("threats.feed", threat.at()),
        };
        out.push(Expectation {
            breaker: Breaker::OfItsKind,
            id: format!("dns:threats/fetched/{}", feed.word()),
            level: Level::One,
            origin,
            check: Check::FileContains {
                path: atomos_feeds::settings::FILE.to_owned(),
                needle: format!("feed {}\n", feed.word()),
            },
        });
    }
    for (index, allowed) in protection.allowed.iter().enumerate() {
        out.extend(let_through(index, allowed));
    }
    // Each allowance the project narrows to other machines: let through by
    // none of this machine's zones.
    out.extend(
        config
            .allowances
            .iter()
            .map(crate::threats::Allowed::of)
            .filter(|allowed| !allowed.holds_on(config.known_as()))
            .map(|allowed| not_let_through_here(&allowed)),
    );
    // A changed zone read again, however late in the loader's run.
    out.extend((!protection.feeds.is_empty()).then(|| {
        request_taken(
            crate::threats::LOADER,
            atomos_feeds::program::CHANGED,
            "dns:threats/request_taken",
            Origin::defaulted("dns"),
        )
    }));
    out
}

/// That the fetcher is started again where it could not reach a publisher
/// -- a network that came up late -- as systemd loaded its unit: on the
/// program's status for it alone, after one, two, four and eight minutes.
/// Claimed wherever the fetcher runs -- for the resolver, the firewall's
/// sets or a service's countries (decisions 0089 and 0092) -- and from what
/// makes it run. Broken by a drop-in that takes the status away, after which
/// no run is started again.
fn retried(config: &Config) -> Option<Expectation> {
    use atomos_feeds::program::{FIRST_RETRY, LAST_RETRY, RETRIES, RETRY};
    let fetched = crate::threats::fetched(config)?;
    let unit = format!("{}.service", crate::threats::FETCHER);
    let origin = if crate::threats::of(config).is_some() {
        Origin::defaulted("dns")
    } else if fetched.blocked.is_empty() {
        Origin::defaulted("services.countries")
    } else {
        Origin::defaulted("firewall.routes")
    };
    Some(Expectation {
        breaker: dropped_in(&unit, Section::Service, "RestartForceExitStatus=\n"),
        id: "dns:threats/retried".to_owned(),
        level: Level::Two,
        origin,
        check: answers(
            &format!(
                "for property in RestartForceExitStatus RestartUSec RestartSteps \
                 RestartMaxDelayUSec; do systemctl show -P \"$property\" {unit}; done"
            ),
            &format!("{RETRY}\n{FIRST_RETRY}\n{}\n{LAST_RETRY}", RETRIES - 1),
        ),
    })
}

/// That a machine whose project takes no feed of names or addresses -- its
/// `threats` at `written`, where the file writes it -- refuses nothing as a
/// threat: no file of the resolver's configuration opens a response policy
/// zone. Asked of every file under the
/// resolver's directory, the fragments it includes with them, by `grep`'s
/// own answer -- 1, it ran and found none -- so that a directory it could
/// not read fails the claim. Broken by a zone of a policy's given to the
/// resolver, which reads it without its file and refuses nothing.
fn turned_off(written: Option<crate::error::Location>) -> Expectation {
    Expectation {
        breaker: told_the_resolver(&[
            "rpz:",
            concat!(
                "    name: \"",
                atomos_namespace::domain!("broken", "threats"),
                ".\""
            ),
            "    zonefile: \"/run/atomos-broken.rpz\"",
        ]),
        id: "dns:threats/off".to_owned(),
        level: Level::One,
        origin: Origin::written("threats", written),
        check: Check::CommandSucceeds {
            argv: vec![
                "sh".to_owned(),
                "-c".to_owned(),
                "grep -rqx 'rpz:' /etc/unbound; test $? -eq 1".to_owned(),
            ],
        },
    }
}

/// That the resolver refuses `feed`'s canary, and logs it: the feed fetched,
/// checked, kept and read.
fn refused(config: &Config, feed: atomos_feeds::feed::Feed) -> Expectation {
    let canary = feed.canary();
    let word = feed.word();
    Expectation {
        breaker: told_the_resolver(&[
            "server:",
            &format!("    local-data: \"{canary}. 300 IN A 127.0.0.1\""),
        ]),
        id: format!("dns:threats/{word}"),
        level: Level::Four,
        origin: Origin::written("threats", config.threats.as_ref().map(crate::schema::at)),
        check: Check::CommandSucceeds {
            argv: vec![
                "sh".to_owned(),
                "-c".to_owned(),
                // The refusal's line waited for: unbound writes it as it
                // answers, and journald reads it from unbound's stream after.
                format!(
                    "said=$(dig +time=3 +tries=1 {canary}) && printf '%s\\n' \"$said\" | \
                     grep -q 'status: NXDOMAIN' && printf '%s\\n' \"$said\" | grep -q \
                     'flags: qr aa rd;' && {}",
                    super::reading::says(
                        &format!("--boot --unit={RESOLVER_UNIT} --output=cat"),
                        &[&quoted(&format!(
                            "rpz: applied [{word}] {canary}. rpz-nxdomain"
                        ))],
                        super::reading::LATE
                    )
                ),
            ],
        },
    }
}

/// That the resolver says `feed`'s kept version, since when and how many
/// entries, as a TXT record of the versions' zone: what `atomos dns why`
/// shows. Broken by an answer of the resolver's own for the name.
fn version(feed: atomos_feeds::feed::Feed) -> Expectation {
    let name = feed.version();
    Expectation {
        breaker: told_the_resolver(&[
            "server:",
            &format!("    local-data: \"{name}. 300 IN TXT nothing\""),
        ]),
        id: format!("dns:threats/{}/version", feed.word()),
        level: Level::Four,
        origin: Origin::defaulted("dns"),
        check: Check::CommandSucceeds {
            argv: vec![
                "sh".to_owned(),
                "-c".to_owned(),
                format!(
                    "dig +time=3 +tries=1 +short TXT {name} | grep -qE '^\"since=[0-9]+ \
                     entries=[0-9]+\"$'"
                ),
            ],
        },
    }
}

/// What the build writes for the `index`th allowance, `allowed`: the name let
/// through, why, and for whom -- each claim at the allowance's line of the
/// project's file, its one home.
fn let_through(index: usize, allowed: &crate::threats::Allowed) -> Vec<Expectation> {
    let mut out = Vec::new();
    let zone = format!(
        "/etc/unbound/policies/allow-{}.{}.rpz",
        index + 1,
        atomos_feeds::zone::ATOMOS
    );
    // Each claim at the value it is of, in the project's file, which writes
    // every allowance.
    let written = |id: String,
                   (field, at): (&str, crate::error::Location),
                   path: &str,
                   needle: String| Expectation {
        breaker: Breaker::OfItsKind,
        id,
        level: Level::One,
        origin: Origin::in_the_project(field, Some(at)),
        check: Check::FileContains {
            path: path.to_owned(),
            needle,
        },
    };
    let id = format!("dns:threats/allows/{}", allowed.name);
    out.push(written(
        id.clone(),
        ("allowances.name", allowed.at),
        &zone,
        format!("\n{} CNAME rpz-passthru.\n", allowed.name),
    ));
    // Why, in the zone the name is let through by, for whoever reads it
    // -- and in the log of every answer, which names the zone.
    out.push(written(
        format!("{id}/because"),
        ("allowances.because", allowed.because_at),
        &zone,
        format!(
            "; Let through by the project's allowances: {}: {}\n",
            allowed.name,
            allowed.reason()
        ),
    ));
    // For whom: the zone held to the tags of the networks named, and to no
    // client's where none is.
    if let Some(networks_at) = allowed.networks_at {
        out.push(written(
            format!("{id}/for"),
            ("allowances.networks", networks_at),
            THREATS,
            format!(
                "    zonefile: \"{zone}\"\n    tags: \"{}\"\n",
                allowed.tags().join(" ")
            ),
        ));
    }
    out
}

/// The allowance `allowed`, narrowed by its `machines` to machines this
/// one is not among: no zone of the resolver's here lets its name through
/// -- the narrowing, claimed where it narrows, at the allowance's line of
/// the project's file.
fn not_let_through_here(allowed: &crate::threats::Allowed) -> Expectation {
    // Broken by a zone of its own that lets the name through, beside the
    // machine's; mended by taking it away.
    let breaker_zone = "/etc/unbound/policies/allow-breaker.rpz";
    Expectation {
        breaker: Breaker::Commands {
            breaks: format!(
                "printf '\\n%s CNAME rpz-passthru.\\n' '{}' > {breaker_zone}",
                allowed.name
            ),
            mends: format!("rm -f {breaker_zone}"),
            outcome: Outcome::Otherwise,
        },
        id: format!("dns:threats/allows/{}/not-here", allowed.name),
        level: Level::One,
        origin: Origin::in_the_project("allowances.machines", allowed.machines_at),
        check: Check::CommandOutputExcludes {
            // Every zone of the names let through, read whole; none at all
            // is read as nothing, which lets nothing through.
            argv: [
                "find",
                "/etc/unbound/policies",
                "-name",
                "allow-*.rpz",
                "-exec",
                "cat",
                "{}",
                "+",
            ]
            .map(str::to_owned)
            .to_vec(),
            needle: format!("\n{} CNAME rpz-passthru.\n", allowed.name),
        },
    }
}

/// Over TLS -- under the name `dns.tls_name` writes, or the one resolvers
/// atomos knows prove -- nothing in the clear: every question to a resolver
/// goes to port 853, over TLS 1.3 alone.
fn over_tls(dns: &crate::schema::dns::Dns) -> Vec<Expectation> {
    let Some(name) = dns.proven_name() else {
        return Vec::new();
    };
    let field = if dns.tls_name.is_some() {
        "dns.tls_name"
    } else {
        "dns.upstream"
    };
    encrypted(Origin::placed(field, &name))
}

/// What a resolver that asks over TLS alone claims, from `origin`: the
/// zones it forwards asked over TLS -- TLS 1.3 alone, as the cryptography
/// standard has every client of atomos's, being the machine's OpenSSL
/// configuration's (`system:openssl-policy`) -- and nothing in the clear
/// beyond the machine.
fn encrypted(origin: Origin) -> Vec<Expectation> {
    let written = |id: &str, needle: &str| Expectation {
        breaker: Breaker::OfItsKind,
        id: id.to_owned(),
        level: Level::One,
        origin: origin.clone(),
        check: Check::FileContains {
            path: CONFIGURATION.to_owned(),
            needle: needle.to_owned(),
        },
    };
    vec![
        // TLS 1.3 alone, as the cryptography standard has every client of
        // atomos's, is the machine's OpenSSL configuration's, which
        // `system:openssl-policy` asks: Unbound's own `tls-protocols` holds
        // only the TLS it serves.
        written("dns:over_tls", "forward-tls-upstream: yes\n"),
        nothing_in_the_clear(origin),
    ]
}

/// The test daemon, which asks the resolver what Debian's client is not
/// in an image to ask (decision 0313).
const TESTD: &str = super::reading::TESTD;

/// The table of nftables' the claim that nothing leaves in the clear counts
/// in, for the claim's moment.
const COUNTED: &str = "atomos_claimed";

/// A zone of a policy's told the resolver without the zone forwarded at its
/// name that covers it: the hole of rootleak (2026-12-26), through which a
/// name beneath it is resolved from the root's servers in the clear. What
/// breaks the claim that nothing leaves in the clear.
const UNCOVERED: [&str; 3] = [
    "rpz:",
    concat!(
        "    name: \"",
        atomos_namespace::domain!("uncovered"),
        ".\""
    ),
    "    zonefile: \"/run/atomos-broken.rpz\"",
];

/// The label each name the claim asks beneath a zone begins with: a name
/// no zone holds.
pub(super) const UNHELD: &str = "unheld-by-any-zone";

/// That with its resolvers over TLS out of reach -- the project's among
/// them, which it asks over TLS too (Q-634) -- the machine says nothing to
/// port 53 beyond itself, across its resolver's start: Unbound started
/// again, every zone it holds as an authority -- the zones of a policy's,
/// each beside the zone forwarded at its name that keeps Unbound from
/// resolving a name beneath it from the root's servers in the clear
/// (rootleak, 2026-12-26) -- asked for a name it does not hold, and a name
/// of the world's, while what reaches port 853 is refused at once, as a
/// resolver that is not listening refuses it, and what would leave for port
/// 53 is counted and kept from the wire. The zones are asked by Unbound's
/// own list of them, so that a zone added later is asked too -- asked, and
/// the resolvers it found out of reach forgotten at the end, by the test
/// daemon over Unbound's control socket through atomos's own client
/// (`list-auth-zones`, `flush-infra`, decision 0313), as no image carries
/// Debian's. Broken by a zone of a policy's told the resolver without its
/// cover.
fn nothing_in_the_clear(origin: Origin) -> Expectation {
    Expectation {
        breaker: told_the_resolver(&UNCOVERED),
        id: "dns:nothing_in_the_clear".to_owned(),
        level: Level::Four,
        origin,
        check: Check::CommandSucceeds {
            // Bounded as a whole, a name at a time by `dig`'s own wait: the
            // daemon gives the command what its `timeout` gives it.
            argv: [
                "timeout",
                "--kill-after=10",
                "120",
                "sh",
                "-c",
                // The table taken away, the resolver read again and what it
                // remembers of the servers it asks forgotten on every way
                // out, ended by `timeout` too: its resolvers are reached
                // again, and none is remembered as out of reach -- a reload
                // keeps Unbound's infrastructure cache (`infra_adjust`), both
                // resolvers in it out of reach for 900 s as its `dump_infra`
                // says, so it is flushed apart. Held only where Unbound
                // started, listed its zones -- a name a line, each one word of
                // the shell's -- and answered every name asked: a count of
                // nothing asked is no claim. How long its start took is said
                // beside the count. Its chain comes before the firewall's own
                // output chain, whose wall would drop what leaves for port 53
                // first and leave nothing here to count
                // (`firewall:resolver_walled`).
                &format!(
                    "{restored}; nft add table inet {COUNTED} && nft add counter inet \
                     {COUNTED} clear && nft add chain inet {COUNTED} out '{{ type filter hook \
                     output priority -1; }}' && nft add rule inet {COUNTED} out oifname != lo \
                     meta l4proto '{{ tcp, udp }}' th dport {PORT} counter name clear \
                     drop && nft add rule inet {COUNTED} out oifname != lo tcp dport \
                     {TLS_PORT} reject with tcp reset && began=$(date +%s%N) && systemctl \
                     restart {RESOLVER_UNIT} && \
                     started=$(( ($(date +%s%N) - began) / 1000000 )) && \
                     zones=$({TESTD} list-auth-zones) && asked=all && for zone in $zones \
                     {REACHED}.; do dig +time=5 +tries=1 \
                     \"{UNHELD}.$zone\" > /dev/null || asked=some; done; said=$(nft list \
                     counter inet {COUNTED} clear); printf 'started again in %s ms; %s\\n' \
                     \"$started\" \"$said\" >&2; [ \"$asked\" = all ] && printf '%s\\n' \
                     \"$said\" | grep -q 'packets 0 bytes'",
                    restored = super::layers::on_every_end(
                        &format!(
                            "nft delete table inet {COUNTED}; systemctl reload {RESOLVER_UNIT}; \
                             {TESTD} flush-infra all"
                        ),
                        "exit 1",
                        "TERM"
                    ),
                ),
            ]
            .map(str::to_owned)
            .into(),
        },
    }
}

/// What a machine that serves networks and has no way out answers (Q-268):
/// its own name, and no other -- refused at once, which a client is told
/// while it still waits, rather than after every resolver it could ask has
/// timed out.
fn alone(config: &Config) -> Vec<Expectation> {
    if !config.resolves_for_a_network()
        || config
            .networks
            .iter()
            .any(|n| n.reaches_internet().is_some())
    {
        return Vec::new();
    }
    let name = config.host_name();
    // Every pattern a line of what dig said, which a failure prints none of.
    let asked = |name: &str, said: &[&str]| Check::CommandSucceeds {
        argv: vec![
            "sh".to_owned(),
            "-c".to_owned(),
            said.iter().fold(
                "said=$(dig +time=1 +tries=1 \"$0\")".to_owned(),
                |line, pattern| {
                    format!("{line} && printf '%s\\n' \"$said\" | grep -qE '{pattern}'")
                },
            ),
            name.to_owned(),
        ],
    };
    vec![
        Expectation {
            // Nobody to answer it.
            breaker: super::stopped(RESOLVER_UNIT, Outcome::Otherwise),
            id: "dns:answers_its_own_name".to_owned(),
            level: Level::Three,
            origin: Origin::placed("name", &config.name),
            check: asked(name, &["status: NOERROR", "ANSWER: [1-9]"]),
        },
        Expectation {
            // The name let out of the refusal for a moment, forwarded to
            // the loopback -- which Unbound asks nothing of
            // (`do-not-query-localhost`), so that the name fails at once,
            // SERVFAIL, rather than waiting on anybody: answered, and not
            // refused.
            breaker: told_the_resolver(&[
                "server:",
                &format!("    local-zone: \"{REACHED}.\" transparent"),
                "forward-zone:",
                &format!("    name: \"{REACHED}.\""),
                "    forward-addr: 127.0.0.1@9",
            ]),
            id: "dns:refuses_the_world_at_once".to_owned(),
            level: Level::Three,
            origin: Origin::defaulted("dns"),
            check: asked(REACHED, &["status: REFUSED"]),
        },
    ]
}

/// What the resolver does with the world, asked of it: a name nobody here
/// serves answered, an address of a private network not passed on where it
/// asks only the internet, and the answers' signatures checked.
fn of_the_world(config: &Config, dns: &crate::schema::dns::Dns, block: Origin) -> Vec<Expectation> {
    let mut out = Vec::new();
    // What it does not pass on: where every resolver is on the internet, an
    // answer naming an address of a private network is refused (the unbound
    // module's page). The world the prober stands for answers
    // `rebinding.example` with one; what comes out is an answer -- the world
    // was asked, which a resolver that reaches nothing could not say -- with
    // nothing of the address in it. The real internet says the name does not
    // exist, which is an answer from the world too. Asked with checking
    // disabled (RFC 4035, 3.2.2): Unbound strips the address before it
    // validates, and a signed answer stripped of its record is bogus, which
    // a validating resolver says as SERVFAIL -- what a resolver that reaches
    // nothing says too. Unchecked, the stripped answer is passed on as it
    // is: NOERROR, and no address. What dig said goes to the error output,
    // where a claim that fails shows it.
    if dns.asks_only_the_internet() {
        out.push(Expectation {
            // The name let through as one the resolver may rebind, read
            // after what atomos wrote.
            breaker: told_the_resolver(&[
                "server:",
                &format!("    private-domain: \"{REBINDING}\""),
            ]),
            id: "dns:refuses_rebinding".to_owned(),
            level: Level::Four,
            origin: block.clone(),
            // Asked once the boot's wait for the clock is over: the
            // resolver forwards over TLS and validates by the clock, as
            // `dns:reaches/` asks.
            check: super::time::after_the_clock(
                config,
                Check::CommandSucceeds {
                    argv: vec![
                        "sh".to_owned(),
                        "-c".to_owned(),
                        format!(
                            "said=$(dig +cd +time=3 +tries=1 {REBINDING}); \
                             printf '%s\\n' \"$said\" >&2; \
                             printf '%s\\n' \"$said\" | grep -qE 'status: (NOERROR|NXDOMAIN)' && \
                             ! printf '%s\\n' \"$said\" | grep -qF '{}'",
                            answered(world::REBINDING)
                        ),
                    ],
                },
            ),
        });
    }

    // And the one that catches the whole thing from the other side: a query
    // for a name nobody here serves is answered, which is only true if the
    // forwarding works end to end -- asked anew, what the resolver kept of
    // the name forgotten first, so that it holds only where the resolver
    // reaches its servers now: asked again after each of `atomos test`'s
    // disturbances of a way out -- its provider hung up, its cables
    // pulled, the world's resolvers gone -- the claim that a way out cut
    // and back leaves it answering (measurement 0440).
    let reload = format!("systemctl reload {RESOLVER_UNIT}");
    out.push(Expectation {
        // Nothing asked beyond the machine reaches anyone, and what the
        // resolver remembers forgotten.
        breaker: dropped_on_the_way_out_and(
            &if dns.proven_name().is_some() {
                format!("oifname != \"lo\" tcp dport {TLS_PORT}")
            } else {
                format!("oifname != \"lo\" udp dport {PORT}")
            },
            Some(&reload),
        ),
        id: "dns:answers_for_the_world".to_owned(),
        level: Level::Four,
        origin: block.clone(),
        check: Check::AnswersAnew {
            name: REACHED.to_owned(),
            answer: answered(world::REACHED),
        },
    });

    out.extend(checked(dns, block));
    out
}

/// What the resolver checks, unless the configuration says otherwise in so
/// many words (Q-151): the claims of the answers' signatures point at the
/// block; where `dns.dnssec: false` says it does not check -- the one word
/// it is written with, `true` being the standard the reader refuses --
/// what is claimed is that it does not, and the build says what that costs
/// (the warning `dns-without-dnssec`).
fn checked(dns: &crate::schema::dns::Dns, block: Origin) -> Vec<Expectation> {
    match &dns.dnssec {
        Some(unchecked) => vec![unchecked_as_written(unchecked)],
        None => validated(block),
    }
}

/// That the resolver passes answers on unchecked, as `dns.dnssec: false`
/// `written` says: the modules it runs, as Unbound reads its configuration,
/// hold no validator. Broken by telling it to run one.
fn unchecked_as_written(written: &atomos_yaml::Spanned<bool>) -> Expectation {
    Expectation {
        breaker: told_the_resolver(&[
            "server:",
            "    module-config: \"respip validator iterator\"",
        ]),
        id: "dns:passes_answers_unchecked".to_owned(),
        level: Level::Two,
        origin: Origin::placed("dns.dnssec", written),
        check: Check::CommandOutputExcludes {
            argv: vec![
                "unbound-checkconf".to_owned(),
                "-o".to_owned(),
                "module-config".to_owned(),
            ],
            needle: "validator".to_owned(),
        },
    }
}

/// What the machine's resolver checks before it passes an answer on (Q-151,
/// Q-234), asked of the world the prober serves: an answer it checked says
/// so -- `dig` prints `ad` among its flags -- and the name the world serves
/// with a broken signature is refused, which only a resolver that checks
/// can do. Broken by taking the resolver's checking away, for a moment: its
/// validator left out of the modules it runs, the others kept -- `respip`
/// before the iterator, which every machine that asks upstream runs for its
/// response policy zones (decision 0089), and without which Unbound refuses
/// its configuration and stops (stage 3 at 28ae9d3e: the breaker could not
/// run, and the resolver did not come back for the claims after it).
///
/// A `SERVFAIL` alone is no refusal of a forgery: a resolver that reaches
/// nothing says it too, and would hold the claim with no world to forge
/// anything (stage 3 at 0ee0371e). So the forged answer is first asked with
/// checking disabled -- the CD bit, which a validating resolver honours by
/// passing the answer on unchecked (RFC 4035, section 3.2.2) -- and must be
/// the world's forged address: the forgery reached the resolver. Asked
/// again without it, the resolver must refuse it: the signature alone made
/// the difference.
///
/// And the client is told why (`dns:explains_refusals`, roadmap M5.199):
/// the refusal carries its reason in the answer itself, Extended DNS Error
/// 6, DNSSEC Bogus (RFC 8914), which only a resolver that validated and
/// says its reasons gives -- one that reached no world says another, or
/// none. Broken by telling the resolver to say no reason, `ede: no`, its
/// validation kept.
fn validated(block: Origin) -> Vec<Expectation> {
    let breaker = without_its_validator;
    let asked = |script: String| Check::CommandSucceeds {
        argv: vec!["sh".to_owned(), "-c".to_owned(), script],
    };
    vec![
        Expectation {
            breaker: breaker(),
            id: "dns:validates".to_owned(),
            level: Level::Four,
            origin: block.clone(),
            check: asked(format!(
                "said=$(dig +dnssec +time=3 +tries=1 {REACHED}) && printf '%s\\n' \"$said\" | \
                 grep -q 'status: NOERROR' && printf '%s\\n' \"$said\" | grep -qE \
                 'flags:[a-z ]* ad[ ;]'"
            )),
        },
        Expectation {
            breaker: breaker(),
            id: "dns:refuses_forgeries".to_owned(),
            level: Level::Four,
            origin: block.clone(),
            check: asked(format!(
                "[ \"$(dig +cd +short +time=3 +tries=1 {FORGED})\" = {} ] && dig +time=3 \
                 +tries=1 {FORGED} | grep -q 'status: SERVFAIL'",
                answered(world::FORGED)
            )),
        },
        Expectation {
            breaker: told_the_resolver(&["server:", "    ede: no"]),
            id: "dns:explains_refusals".to_owned(),
            level: Level::Four,
            origin: block,
            check: Check::CommandOutputContains {
                argv: ["dig", "+time=3", "+tries=1", FORGED]
                    .map(str::to_owned)
                    .to_vec(),
                needle: world::FORGERY_REASON.to_owned(),
            },
        },
    ]
}

/// The file NetworkManager writes where to ask into, which the machine's
/// `/etc/resolv.conf` of a machine that only joins networks links to.
const TOLD: &str = "/run/NetworkManager/resolv.conf";

/// The name server the breaker of `dns:the_machine_asks_nobody` writes: an
/// address of TEST-NET-1 (RFC 5737), which nothing answers.
const UNTOLD: &str = "192.0.2.53";

/// That this machine's own resolver asks each zone of the project's names
/// of the project's resolvers that answer it, and no other, over TLS under
/// each one's name there ([`Config::project_zones`], Q-634): read back from
/// what Unbound is told, at the network it is first asked on.
fn of_the_project(config: &Config) -> Vec<Expectation> {
    config
        .project_zones()
        .into_iter()
        .map(|zone| {
            let written = config
                .networks
                .iter()
                .find(|network| network.name.value == zone.network)
                .map(|network| crate::schema::at(&network.name));
            Expectation {
                breaker: Breaker::OfItsKind,
                id: format!("dns:asks_the_project/{}", zone.zone),
                level: Level::One,
                origin: Origin::written("networks.network", written),
                check: Check::FileContains {
                    path: CONFIGURATION.to_owned(),
                    needle: zone.resolvers.iter().fold(
                        format!(
                            "name: \"{}.\"\n    forward-first: no\n    forward-tls-upstream: \
                             yes\n",
                            zone.zone
                        ),
                        |needle, resolver| {
                            format!("{needle}    forward-addr: {}\n", resolver.forwarded_to())
                        },
                    ),
                },
            }
        })
        .collect()
}

/// Where a machine that names no resolvers asks every name: of the
/// project's resolvers that run the networks it is on, over TLS under each
/// one's name there and nothing else ([`Forwarding::Project`], Q-634) --
/// each written as the root's resolver, and reached over TLS with its
/// certificate checked against the machine's trust store, which holds the
/// project's root alone for them; and nothing in the clear.
fn of_the_project_alone(config: &Config) -> Vec<Expectation> {
    if !matches!(config.resolution(), Resolution::Local(Forwarding::Project)) {
        return Vec::new();
    }
    // The first network a machine of the project runs, which makes it ask
    // so: where its claims point.
    let origin = Origin::written(
        "networks.network",
        config
            .networks
            .iter()
            .find(|network| {
                network
                    .named_by
                    .as_ref()
                    .is_some_and(|runs| runs.resolver.is_some())
            })
            .map(|network| crate::schema::at(&network.name)),
    );
    let mut out = Vec::new();
    for resolver in config.project_resolvers() {
        let address = &resolver.address;
        out.push(Expectation {
            breaker: Breaker::OfItsKind,
            id: format!("dns:upstream/{address}"),
            level: Level::One,
            origin: origin.clone(),
            check: Check::FileContains {
                path: CONFIGURATION.to_owned(),
                needle: format!("forward-addr: {}\n", resolver.forwarded_to()),
            },
        });
        out.push(Expectation {
            breaker: dropped_on_the_way_out(&format!("ip daddr {address} tcp dport {TLS_PORT}")),
            id: format!("dns:reaches/{address}"),
            level: Level::Four,
            origin: origin.clone(),
            // Its own name, which it answers whether or not it has a way
            // out of its own to ask the world's by (Q-268), answered with
            // its address on a line of its own: `dig`'s own words where
            // nothing answers name the address too (`communications error
            // to <address>#853`), which a needle would take for the answer
            // (the machine test `served_over_tls`, 2026-12-28).
            check: Check::CommandSucceeds {
                argv: vec![
                    "sh".to_owned(),
                    "-c".to_owned(),
                    format!(
                        "dig +time=3 +tries=1 +short +tls +tls-ca +tls-hostname=\"$0\" \
                         @'{address}' \"$0\" A | grep -qxF '{address}'"
                    ),
                    resolver.name.clone(),
                ],
            },
        });
    }
    out.extend(resolved_by_the_project(config, origin.clone()));
    out.push(Expectation {
        breaker: Breaker::OfItsKind,
        id: "dns:asks_nowhere_else".to_owned(),
        level: Level::One,
        origin: origin.clone(),
        check: Check::FileContains {
            path: CONFIGURATION.to_owned(),
            needle: "forward-first: no\n".to_owned(),
        },
    });
    out.extend(encrypted(origin));
    out
}

/// That a name asked as every program on the machine asks it -- of its own
/// resolver, which asks the project's over TLS for every name (Q-634) -- is
/// answered: the first project resolver's own name, which it answers
/// whether or not it has a way out (Q-268), with the address of one of the
/// project's resolvers, each of which answers it in its network's view.
/// The whole chain at once, which `dns:reaches/<address>` -- `dig` over TLS
/// straight to the resolver -- passes by. Broken by the machine's resolver
/// stopped.
fn resolved_by_the_project(config: &Config, origin: Origin) -> Option<Expectation> {
    let resolvers = config.project_resolvers();
    let first = resolvers.first()?;
    let addresses = resolvers
        .iter()
        .fold(String::new(), |mut addresses, resolver| {
            let _ = write!(addresses, " -e '{}'", resolver.address);
            addresses
        });
    Some(Expectation {
        breaker: super::stopped(RESOLVER_UNIT, Outcome::Otherwise),
        id: "dns:resolves_by_the_project".to_owned(),
        level: Level::Four,
        origin,
        check: Check::CommandSucceeds {
            argv: vec![
                "sh".to_owned(),
                "-c".to_owned(),
                // Every line of the answer an address, which a failure
                // prints none of; one of them a project resolver's.
                format!("dig +short +time=3 +tries=1 \"$0\" A | grep -qxF{addresses}"),
                first.name.clone(),
            ],
        },
    })
}

/// How **this machine** resolves a name, as its one derived answer says
/// ([`Config::resolution`], [Q-053](../../../../docs/QUESTIONS.md)).
///
/// One that runs its own resolver asks it on the loopback; one that asks
/// what its networks name takes it from `NetworkManager`, which writes it;
/// one nothing names a resolver asks nobody. Each claim is a real lookup on
/// the running machine, or the absence of any, because a file that says
/// where to ask proves nothing about whether anybody answers (§7).
fn itself(config: &Config) -> Vec<Expectation> {
    // Decided by the roles: the first network this machine runs and serves
    // the DNS of, when it serves one (roadmap M3.172), and otherwise the
    // first it is on -- or by the `dns` block, where it runs a resolver it
    // serves no network's DNS with.
    let Some(decided_by) = config
        .first_serving(Served::Dns)
        .or_else(|| config.networks.first())
    else {
        return Vec::new();
    };
    let origin = Origin::placed("networks.role", &decided_by.role);
    let resolution = config.resolution();

    if !matches!(resolution, Resolution::Local(_)) {
        // Told nothing -- a fixed address on networks nobody runs, none its
        // way out, which validate takes -- it asks nobody: no name server is
        // written where the machine looks for one, so that no lookup leaves
        // it for a resolver nothing in the configuration names. Broken by
        // writing one into the file NetworkManager keeps there.
        if matches!(resolution, Resolution::Absent) {
            return vec![Expectation {
                breaker: Breaker::Commands {
                    breaks: format!(
                        "mkdir -p /run/NetworkManager && printf 'nameserver {UNTOLD}\\n' >> \
                         {TOLD}"
                    ),
                    mends: format!("sed -i '/^nameserver {UNTOLD}$/d' {TOLD}"),
                    outcome: Outcome::Otherwise,
                },
                id: "dns:the_machine_asks_nobody".to_owned(),
                level: Level::Three,
                origin,
                check: Check::CommandSucceeds {
                    argv: vec![
                        "sh".to_owned(),
                        "-c".to_owned(),
                        "! grep -qs '^nameserver' /etc/resolv.conf".to_owned(),
                    ],
                },
            }];
        }
        // Told where to ask, by whoever runs the network it joined, in the
        // file NetworkManager writes under /run -- readable by every program,
        // which is why its confinement lifts the baseline's umask (Q-091).
        // That whoever answers there does answer is the clock's to show: its
        // servers are names, looked up there before it can follow one
        // (`time:synchronised`). The instance's own domain is no name to ask
        // for: nothing but `dyndns` publishes it, whose claim asks the
        // provider (`dyndns:kept`).
        return vec![
            Expectation {
                breaker: Breaker::OfItsKind,
                id: "dns:the_machine_is_told_where_to_ask".to_owned(),
                level: Level::Three,
                origin: origin.clone(),
                check: Check::FileContains {
                    path: "/etc/resolv.conf".to_owned(),
                    needle: "nameserver ".to_owned(),
                },
            },
            Expectation {
                breaker: Breaker::OfItsKind,
                id: "dns:everybody_may_read_where_to_ask".to_owned(),
                level: Level::Three,
                origin: origin.clone(),
                check: Check::FileMode {
                    path: "/etc/resolv.conf".to_owned(),
                    bits: 0o644,
                },
            },
        ];
    }

    // A machine that provides no network runs its resolver for its `dns`
    // block, which says so.
    let origin = match resolution {
        Resolution::Local(Forwarding::Upstream(block)) if !config.resolves_for_a_network() => {
            Origin::written(
                "dns.upstream",
                block.value.upstream.first().map(crate::schema::at),
            )
        }
        Resolution::Local(_) | Resolution::Assigned | Resolution::Absent => origin,
    };
    asks_itself(origin)
}

/// What a machine that runs its own resolver claims of it: the resolver file
/// names the loopback, Unbound answers there, and a name asked as every
/// program asks is answered by it.
fn asks_itself(origin: Origin) -> Vec<Expectation> {
    vec![
        Expectation {
            breaker: Breaker::OfItsKind,
            id: "dns:the_machine_asks_itself".to_owned(),
            // The file this module wrote, read back: what makes it true is
            // the claim below.
            level: Level::One,
            origin: origin.clone(),
            check: Check::FileContains {
                path: "/etc/resolv.conf".to_owned(),
                needle: "nameserver 127.0.0.1".to_owned(),
            },
        },
        Expectation {
            breaker: Breaker::OfItsKind,
            id: "dns:answers_on_the_loopback".to_owned(),
            level: Level::One,
            origin: origin.clone(),
            check: Check::FileContains {
                path: CONFIGURATION.to_owned(),
                needle: "interface: 127.0.0.1\n".to_owned(),
            },
        },
        // And the one that settles it: a name asked the way every program on the
        // machine asks, answered by the resolver this machine runs. `localhost`
        // rather than something of its own, because the answer then depends on
        // nothing but the chain being whole -- /etc/resolv.conf, and Unbound
        // listening on the loopback, which answers it itself.
        //
        // The needle is the status line and **not the address**, which is the
        // trap this claim fell into first: `dig` prints
        // `communications error to 127.0.0.1#53` when nothing answers, so
        // looking for `127.0.0.1` passed on a machine where the resolver was not
        // running at all. A needle that appears in the failure is a claim that
        // proves nothing.
        Expectation {
            breaker: super::stopped(RESOLVER_UNIT, Outcome::Otherwise),
            id: "dns:resolves_through_itself".to_owned(),
            level: Level::Three,
            origin,
            check: Check::CommandOutputContains {
                argv: vec![
                    "dig".to_owned(),
                    "+time=3".to_owned(),
                    "+tries=1".to_owned(),
                    "localhost".to_owned(),
                ],
                needle: "status: NOERROR".to_owned(),
            },
        },
    ]
}

/// Where a breaker tells the resolver something for a moment: read after
/// what atomos wrote, from the directory Unbound's configuration reads last.
const BROKEN_RESOLVER: &str = "/etc/unbound/atomos.d/zz-atomos-broken.conf";

/// A breaker that tells the resolver `lines` for a moment -- a fragment of
/// Unbound's configuration, read after what atomos wrote -- and takes them
/// back: read again each time (`systemctl reload`), which forgets what it
/// remembered and what it was told of the leases' names, told it again
/// within seconds by the service that reads Kea's leases. Readable by
/// all, whatever the breaker's mask: Unbound reads its configuration again as
/// its own user, and one it cannot read ends it at the reload (decision
/// 0313, its amendment of 2026-12-26) -- every name unanswered until it is
/// mended, not the one claim the breaker asks of it.
fn told_the_resolver(lines: &[&str]) -> Breaker {
    let words: Vec<String> = lines.iter().map(|line| quoted(line)).collect();
    Breaker::Commands {
        breaks: format!(
            "printf '%s\\n' {} > {BROKEN_RESOLVER} && chmod 0644 {BROKEN_RESOLVER} && systemctl \
             reload {RESOLVER_UNIT}",
            words.join(" ")
        ),
        mends: format!("rm {BROKEN_RESOLVER} && systemctl reload {RESOLVER_UNIT}"),
        outcome: Outcome::Otherwise,
    }
}
