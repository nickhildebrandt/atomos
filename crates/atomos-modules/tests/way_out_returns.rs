// SPDX-License-Identifier: Apache-2.0

//! Unbound, as the build writes it, its way out cut and given back while a
//! client asks it (roadmap M5.248, measurement 0440).

mod common;

use std::time::Duration;

use atomos_modulekit::rootfs::Rootfs;
use atomos_modules::openssl::{CONFIGURATION, DEBIAN_S_LINK};
use atomos_unbound_control::command::{WAY_OUT_BACK, line};

use common::files::text;
use common::oracle::{contained, laid_out, scratch};
use common::sandboxes::Nothing;
use common::units::{confined, unbound_unit};

/// The gateway's project: the private network it runs, and the uplink the
/// internet reaches into.
const PROJECT: &str = "\
domain: office.example.com
networks:
  - name: private
    range: 192.168.10.0/24
    vlan: 10
    subdomain: lan
    dhcp: 192.168.10.100-192.168.10.200
  - name: external
    internet: exposed
";

/// The gateway's own file: it runs `private`, goes out by `external`, and
/// asks two resolvers of the test's own over TLS, proving the name the
/// test's authority certifies.
const GATEWAY: &str = "\
dns:
  upstream: [10.0.0.53, 10.0.0.54]
  tls_name: dns.test.example
networks:
  - network: private
    role: provider
  - network: external
vault:
  unlock: passphrase
";

/// The resolver's configuration, the machine's half of it.
const RESOLVER: &str = "/etc/unbound/unbound.conf";

/// How a case of [`unbound_answers_soon_after_its_way_out_returns`] cuts
/// the way out, and what is done at its return.
struct Outage {
    /// The case's name, which its lines are said under.
    name: &'static str,
    /// What the case writes over what the build wrote: nothing, or
    /// [`DEFAULTS`] or [`CAPPED`].
    changed: &'static str,
    /// The rule of nftables' the world's end of the way out cuts with.
    cut: &'static str,
    /// How long the way out is gone.
    seconds: u64,
    /// What Unbound is told at the way out's return, as the Network
    /// Manager tells it (`atomos_network_manager::resolver::TOLD`, which is
    /// [`WAY_OUT_BACK`]): `true`, those commands, by [`told_at_the_return`];
    /// `false`, nothing.
    told: bool,
}

/// The mend taken out: Unbound's own defaults, no probing and a timeout
/// that doubles to two minutes.
const DEFAULTS: &str = "    infra-keep-probing: no\n    infra-cache-max-rtt: 120000\n";

/// Probing with the timeout held to two seconds, below the least a reload
/// keeps: Unbound 1.26 works the timeout a probe takes over at out anew
/// at each reload from the one it had (`util/config_file.c`,
/// `probe_maxrto`), and below 12000 the first reload sets it to 12000,
/// which a timeout held to 2000 never reaches.
const CAPPED: &str = "    infra-cache-max-rtt: 2000\n";

/// The way out lost as a line dies behind a modem that keeps its carrier:
/// whatever the machine sends there reaches nobody.
const HOLE: &str = "ip saddr 192.168.100.2 drop";

/// Lost as when something on the way refuses every connection at once:
/// the form that teaches Unbound fastest that its resolvers are gone.
const RESET: &str = "tcp dport 853 reject with tcp reset";

/// One of the two resolvers gone alone.
const ONE: &str = "ip saddr 192.168.100.2 ip daddr 10.0.0.53 drop";

/// The cases, run side by side: the build's configuration cut by a hole
/// of 10 and 60 seconds, by one resolver gone alone, by a refusing minute;
/// Unbound's defaults by the refusing minute, told nothing -- the breaker
/// -- and told what the Network Manager tells; and the timeout held to two
/// seconds, which a reload leaves unprobed.
const OUTAGES: [Outage; 7] = [
    Outage {
        name: "hole-10",
        changed: "",
        cut: HOLE,
        seconds: 10,
        told: false,
    },
    Outage {
        name: "hole-60",
        changed: "",
        cut: HOLE,
        seconds: 60,
        told: false,
    },
    Outage {
        name: "one-60",
        changed: "",
        cut: ONE,
        seconds: 60,
        told: false,
    },
    Outage {
        name: "reset-60",
        changed: "",
        cut: RESET,
        seconds: 60,
        told: false,
    },
    Outage {
        name: "broken-60",
        changed: DEFAULTS,
        cut: RESET,
        seconds: 60,
        told: false,
    },
    Outage {
        name: "capped-60",
        changed: CAPPED,
        cut: RESET,
        seconds: 60,
        told: false,
    },
    Outage {
        name: "told-60",
        changed: DEFAULTS,
        cut: RESET,
        seconds: 60,
        told: true,
    },
];

/// Verifies: REQ-UNBOUND-23. Technique: scenario, partition. Oracle: observation.
///
/// Unbound, as this build writes it for a machine that asks two resolvers
/// over TLS, reloaded once after its start as the image's boot reloads it,
/// a client asking it a name it has not asked before five times a second,
/// its way out to a world of the test's own -- a pair of cards, the
/// resolvers behind the world's end -- cut and given back (measurement
/// 0440): the first right answer at most two seconds after the return,
/// where the way was gone 10 or 60 seconds; with one resolver gone alone,
/// at most the [`LOST_TO_ONE_GONE`] answers it costs, and every answer
/// right after the return; where its
/// resolvers refused it all along, within the probe's delay at the cap of
/// 12 seconds. The mend taken out -- Unbound's own defaults -- and the way
/// that refused it for a minute leaves it answering nothing for many
/// seconds after the return: the breaker; so does a cap of two seconds,
/// which the reload leaves unprobed; told what the Network Manager tells
/// it at a way out's return, it answers at once again. And never a
/// question in the clear, nor a flood of connections while the way is
/// gone: at most four a second. Oracle: the answers the client got, timed
/// by the clock of the namespace, and the world's own count of what
/// reached it.
#[test]
#[ignore = "an oracle: needs the pinned unbound, unbound-control, openssl, dig, nft, ip and bwrap, and nsenter and unshare, and the mechanism stage runs it"]
fn unbound_answers_soon_after_its_way_out_returns() {
    let image = common::build_on(PROJECT, GATEWAY, &Nothing);
    let resolver = text(&image, RESOLVER);
    for mend in [
        "\n    infra-keep-probing: yes\n",
        "\n    infra-cache-max-rtt: 12000\n",
    ] {
        assert!(resolver.contains(mend), "{mend:?} in:\n{resolver}");
    }
    let cases: Vec<(String, Asked)> = std::thread::scope(|all| {
        let running: Vec<_> = OUTAGES
            .iter()
            .map(|outage| {
                let image = &image;
                all.spawn(move || outage_run(outage, image))
            })
            .collect();
        running
            .into_iter()
            .map(|case| case.join().expect("a case ran"))
            .collect()
    });
    let mut found = Vec::new();
    for (outage, (said, asked)) in OUTAGES.iter().zip(&cases) {
        assert_eq!(
            asked.clear, 0,
            "{}: asked in the clear: {said}",
            outage.name
        );
        assert!(
            asked.connections <= 4 * u64::from(asked.gone_ms.div_ceil(1000)),
            "{}: {} connections in {} ms gone: {said}",
            outage.name,
            asked.connections,
            asked.gone_ms
        );
        found.push(format!(
            "{} {}",
            outage.name,
            answers_came_to(outage, asked)
        ));
    }
    assert_eq!(
        found,
        [
            "hole-10 within-2-s",
            "hole-60 within-2-s",
            "one-60 at-most-the-answers-one-gone-costs=true wrong-after-the-return=0",
            // Refused all along, the probe's delay: max-rtt 12000 ms, so
            // the next probe at most (12000 + 1999) / 1000 = 13 s after
            // the last (`services/cache/infra.c`, `infra_host`).
            "reset-60 within-the-probe-s-delay",
            // The mend taken out: Unbound doubled both resolvers' timeouts
            // past its probe's threshold with every refusal, and asks them
            // nothing until the probe's delay of that timeout -- 34 s after
            // a refusing minute -- past the twenty seconds the case waits.
            "broken-60 nothing-right",
            // Held to two seconds and reloaded: both resolvers at the cap,
            // under the threshold the reload set, never probed -- asked
            // again only once their entries end, 15 minutes on.
            "capped-60 nothing-right",
            "told-60 within-2-s",
        ]
        .map(str::to_owned),
        "{cases:#?}"
    );
}

/// One case of [`unbound_answers_soon_after_its_way_out_returns`], on
/// what the build wrote in `image`: all it said, and that read.
fn outage_run(outage: &Outage, image: &Rootfs) -> (String, Asked) {
    let temporary = scratch(&format!("atomos-outage-{}-", outage.name));
    let at = temporary.path();
    laid_out(image, &["etc/"], at);
    std::fs::write(
        at.join("etc/unbound/atomos.d/99-contained.conf"),
        format!(
            "server:\n    domain-insecure: \"example.net\"\n    \
             use-syslog: no\n{}",
            outage.changed
        ),
    )
    .expect("written");
    let unbound = confined(image, &unbound_unit(), &at.join("unbound.bpf"));
    let script = outage_script(outage, &at.display().to_string(), &unbound);
    let (ran, said) = contained(&[], &script);
    assert!(ran, "{}: {said}", outage.name);
    let answered = case_read(&said);
    (said, answered)
}

/// The time from the way out's return to the first right answer that the
/// brief asks (REQ-UNBOUND-23).
const RETURN: Duration = Duration::from_secs(2);

/// The time a resolver that refused every connection while the way was gone
/// is given instead: Unbound probes a server counted out of reach after
/// 13 s at the cap of 12000 ms, and the probe's own connection follows. A
/// debt until the Network Manager's telling ships (M21.27), which answers
/// within [`RETURN`] here too.
const PROBE_S_DELAY: Duration = Duration::from_secs(18);

/// Whether `ms`, from the return to the first right answer, is within
/// `bound`; an answer before the return is.
fn answered_within(ms: i64, bound: Duration) -> bool {
    Duration::from_millis(u64::try_from(ms).unwrap_or(0)) <= bound
}

/// The answers one resolver gone alone costs, however long it is gone: two,
/// a second or two apart, in its first seconds -- the questions Unbound
/// still sent it before it stopped choosing it -- in every run of the lab
/// with the way to one resolver dropped, at 60 and at 300 seconds, with
/// and without the mend (measurement 0440: two of 256 and two of 1,309).
/// A count, not a window: when the two come is the client's cadence and
/// the machine's load.
const LOST_TO_ONE_GONE: usize = 2;

/// What a case's answers came to, in a word the test compares.
fn answers_came_to(outage: &Outage, asked: &Asked) -> String {
    match (outage.name, asked.first_right_ms) {
        // With one resolver gone, the other answers: no more answers lost
        // than the gone one costs, however long it is gone, and every
        // answer after the return.
        ("one-60", _) => format!(
            "at-most-the-answers-one-gone-costs={} wrong-after-the-return={}",
            asked.wrong_gone <= LOST_TO_ONE_GONE,
            asked.wrong_after
        ),
        // Refused all along: within the probe's delay at the cap, 13
        // seconds from a probe sent before the return, and the probe's own
        // connection -- 15.9 s measured.
        ("reset-60", Some(ms)) if answered_within(ms, PROBE_S_DELAY) => {
            "within-the-probe-s-delay".to_owned()
        }
        (_, Some(ms)) if answered_within(ms, RETURN) => "within-2-s".to_owned(),
        (_, Some(ms)) => format!("after-{ms}-ms"),
        (_, None) => "nothing-right".to_owned(),
    }
}

/// What a case's client was answered, and what the world counted.
#[derive(Debug, Default)]
struct Asked {
    /// From the return to the first right answer, if any came.
    first_right_ms: Option<i64>,
    /// How long the way was gone.
    gone_ms: u32,
    /// Answers not right while the way was gone.
    wrong_gone: usize,
    /// Answers not right after the return.
    wrong_after: usize,
    /// Connections to port 853 that reached the world's end while the
    /// way was gone, counted before the cut.
    connections: u64,
    /// Packets to port 53 that reached it, the whole case long.
    clear: u64,
}

/// What [`outage_script`] said, read: `asked <ns> <answer>` lines, the
/// moments of the cut and the return, and the world's counts.
fn case_read(said: &str) -> Asked {
    let moment = |key: &str| -> i64 {
        said.lines()
            .find_map(|line| line.strip_prefix(key))
            .and_then(|value| value.trim().parse().ok())
            .unwrap_or_else(|| panic!("{key} in: {said}"))
    };
    let (cut, back) = (moment("cut="), moment("back="));
    let answers: Vec<(i64, bool)> = said
        .lines()
        .filter_map(|line| {
            let mut words = line.strip_prefix("asked ")?.split(' ');
            let at: i64 = words.next()?.parse().ok()?;
            Some((at, words.next() == Some("198.18.0.7")))
        })
        .collect();
    Asked {
        first_right_ms: answers
            .iter()
            .find(|(at, right)| *at >= back && *right)
            .map(|(at, _)| (at - back) / 1_000_000),
        gone_ms: u32::try_from((back - cut) / 1_000_000).expect("a minute or so"),
        wrong_gone: answers
            .iter()
            .filter(|(at, right)| *at >= cut && *at < back && !right)
            .count(),
        wrong_after: answers
            .iter()
            .filter(|(at, right)| *at >= back && !right)
            .count(),
        connections: u64::try_from(moment("connections=")).expect("a count"),
        clear: u64::try_from(moment("clear=")).expect("a count"),
    }
}

/// What a case that tells Unbound runs at the way out's return: each of
/// [`WAY_OUT_BACK`] -- the one list the Network Manager tells -- as
/// Unbound's own client gives it, in its order, each after the one before
/// it was done.
fn told_at_the_return() -> String {
    WAY_OUT_BACK
        .iter()
        .map(|command| format!("unbound-control {} >/dev/null", line(command)))
        .collect::<Vec<_>>()
        .join(" && ")
}

/// Verifies: REQ-UNBOUND-19. Technique: partition. Oracle: specification.
///
/// The told case tells what the Network Manager tells, every command of
/// the one list in its order.
#[test]
fn the_told_case_tells_what_the_network_manager_tells_in_its_order() {
    assert_eq!(
        told_at_the_return(),
        "unbound-control flush_infra all >/dev/null && unbound-control flush_requestlist \
         >/dev/null && unbound-control flush_negative >/dev/null && unbound-control flush_bogus \
         >/dev/null"
    );
}

/// The script of one case of [`unbound_answers_soon_after_its_way_out_returns`]:
/// the machine's Unbound on what the build wrote in `at`, run as its unit
/// runs it (`unbound`, the confinement), under the machine's one OpenSSL
/// configuration, which Debian's libssl reaches by the oracle's own link to
/// it as by the image's (`atomos_modules::openssl`), and the world's end of
/// its way out in a network namespace of its own -- the resolvers, an
/// Unbound of the test's own over TLS, under the same configuration,
/// answering every name below `example.net` with `198.18.0.7`.
fn outage_script(outage: &Outage, at: &str, unbound: &str) -> String {
    let told = if outage.told {
        told_at_the_return()
    } else {
        ":".to_owned()
    };
    let Outage { cut, seconds, .. } = outage;
    format!(
        "mount --bind {at}/etc/unbound /etc/unbound\n\
         mount --bind {at}{CONFIGURATION} {CONFIGURATION}\n\
         [ \"$(readlink -f {DEBIAN_S_LINK})\" = {CONFIGURATION} ] || \
         {{ echo \"libssl reads no {CONFIGURATION}\"; exit 1; }}\n\
         mount -t tmpfs tmpfs /run && mkdir /run/unbound /run/up && cd /run/up\n\
         ip link set lo up\n\
         namespaced world unshare --net sleep 110\n\
         W=\"nsenter -t $world -n\"\n\
         ip link add up0 type veth peer name wan0 && ip link set wan0 netns $world\n\
         ip address add 192.168.100.2/24 dev up0 && ip link set up0 up\n\
         $W ip link set lo up && $W ip address add 192.168.100.1/24 dev wan0 && \
         $W ip link set wan0 up\n\
         $W ip link add world type dummy && $W ip address add 10.0.0.53/24 dev world && \
         $W ip address add 10.0.0.54/24 dev world && $W ip link set world up\n\
         ip route add default via 192.168.100.1\n\
         openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout \
         trusted.key -out trusted.pem -subj /CN=trusted -days 1 -addext \
         basicConstraints=critical,CA:TRUE 2>/dev/null\n\
         openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout right.key \
         -out right.csr -subj /CN=dns.test.example 2>/dev/null\n\
         printf 'subjectAltName=DNS:dns.test.example\\n' > right.ext\n\
         openssl x509 -req -in right.csr -CA trusted.pem -CAkey trusted.key -CAcreateserial \
         -out right.pem -days 1 -extfile right.ext 2>/dev/null\n\
         mount --bind /run/up/trusted.pem /etc/ssl/certs/ca-certificates.crt\n\
         printf 'server:\\n  interface: 10.0.0.53@853\\n  interface: 10.0.0.54@853\\n  \
         tls-port: 853\\n  tls-service-key: /run/up/right.key\\n  tls-service-pem: \
         /run/up/right.pem\\n  access-control: 0.0.0.0/0 allow\\n  username: \"\"\\n  \
         chroot: \"\"\\n  pidfile: \"\"\\n  use-syslog: no\\n  module-config: iterator\\n  \
         local-zone: \"example.net.\" redirect\\n  local-data: \"example.net. 300 IN A \
         198.18.0.7\"\\nremote-control:\\n  control-enable: no\\n' > up.conf\n\
         $W unbound -d -c /run/up/up.conf > up.log 2>&1 &\n\
         $W nft add table inet world && $W nft add counter inet world connections && \
         $W nft add counter inet world clear\n\
         $W nft add chain inet world in '{{ type filter hook input priority 0; }}'\n\
         $W nft add chain inet world cut\n\
         $W nft add rule inet world in tcp dport 853 tcp flags '& (syn | ack) == syn' counter \
         name connections\n\
         $W nft add rule inet world in th dport 53 counter name clear\n\
         $W nft add rule inet world in jump cut\n\
         counted() {{ $W nft list counter inet world $1 | sed -n 's/.*packets \\([0-9]*\\).*/\\1/p'; }}\n\
         {unbound} unbound -d > router.log 2>&1 &\n\
         i=0; until unbound-control status >/dev/null 2>&1; do i=$((i + 1)); [ $i -lt 100 ] || \
         exit 1; sleep 0.1; done\n\
         unbound-control reload >/dev/null\n\
         i=0; until unbound-control status >/dev/null 2>&1; do i=$((i + 1)); [ $i -lt 100 ] || \
         exit 1; sleep 0.1; done\n\
         touch asking\n\
         {{ i=0; while [ -e asking ]; do i=$((i + 1)); answer=$(dig +time=1 +tries=1 +short \
         @127.0.0.1 n$i.example.net | head -n 1); echo \"asked $(date +%s%N) ${{answer:-none}}\"; \
         sleep 0.2; done; }} > asked.log & asker=$!\n\
         sleep 5\n\
         before=$(counted connections)\n\
         echo cut=$(date +%s%N)\n\
         $W nft add rule inet world cut {cut}\n\
         sleep {seconds}\n\
         echo connections=$(( $(counted connections) - before ))\n\
         $W nft flush chain inet world cut\n\
         echo back=$(date +%s%N)\n\
         {told}\n\
         sleep 20\n\
         rm asking && wait $asker\n\
         echo clear=$(counted clear)\n\
         cat asked.log\n\
         unbound-control stop >/dev/null"
    )
}
