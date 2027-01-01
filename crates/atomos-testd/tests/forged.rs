// SPDX-License-Identifier: Apache-2.0

//! Handshakes from forged sources, and honest ones, asked of a machine of
//! the test's own as the prober asks them (docs/boot/testd.md:
//! `synproxied`, `window-scaled`, `unspoofed`, `bogon-refused`): the
//! daemon's `send-syn`, `watch-segments` and `flood-syns`, in network
//! namespaces the test makes, against a kernel's own listener, its SYN
//! proxy behind the firewall's threshold, its reverse-path filter and a
//! rule that drops a bogon -- each before and after, so that what the
//! claims tell apart is shown apart.

use atomos_testd::segment::{self, Segment};
use atomos_testkit::timeout::Timeout;

/// The daemon.
const DAEMON: &str = env!("CARGO_BIN_EXE_atomos-testd");

/// Three namespaces: this one, the prober on the uplink at 198.18.0.1; the
/// machine, at 198.18.0.10 there and 10.20.0.5 on the office, listening on
/// 443 and routing its way out through the prober; and the prober on the
/// office at 10.20.0.9. The machine's ruleset is the firewall's: a SYN to
/// 443 over 68 a second is left untracked and answered by the SYN proxy,
/// which announces a window scale of 7 and, as the firewall writes it, a
/// window of one byte, and one below is tracked and answered by the
/// listener. A listener's scale follows the largest receive
/// buffer it may have: 7 for the kernel's default of 6 MiB, 9 for 16 MiB --
/// `net.core.rmem_max`, the other bound, is no network namespace's, and a
/// user namespace may not write it, so `net.ipv4.tcp_rmem`'s is widened.
/// The flood's connections share one address, 5.1.255.80 (the daemon's
/// `SHARED`), held on the prober's wire for the floods as the prober holds
/// it, which the machine answers by its way out through the prober; the
/// client that speaks first speaks from the prober's own. The handshakes
/// the proxy hands on are counted on the loopback as the firewall counts
/// them (decision 0465): the clock's key exchange's ceiling
/// (`openings::CLOCK_KEYS`), six hundred a minute and 32 at
/// once, past which the address is refused at its next SYN for four
/// seconds, and 256 at once in flight before one is dropped -- and asked
/// again with its breakers, the guard written twice, as a rule for each way
/// wrote it, and the ceiling of one person, five at once and thirty a
/// minute, that dropped.
/// A SYN proxy needs conntrack to leave a connection it saw no SYN of alone
/// (`nf_conntrack_tcp_loose` 0), and is asked first without; and its answer
/// is asked once more with the firewall's write taken out, its breaker.
/// Each step says its name and what the daemon said, a line each,
/// tab-separated.
const SCRIPT: &str = r#"
set -eu
PATH=/usr/sbin:/usr/bin:/sbin:/bin
testd="$1"
uplink=/proc/$$/ns/net
unshare --net sleep 120 & machine=$!
unshare --net sleep 120 & office=$!
apart() { [ "$(readlink /proc/$1/ns/net)" != "$(readlink $uplink)" ]; }
tries=0
until apart $machine && apart $office; do
    tries=$((tries + 1)); [ $tries -lt 200 ] || { echo "no namespaces"; exit 1; }; sleep 0.05
done
m() { nsenter --net=/proc/$machine/ns/net "$@"; }
o() { nsenter --net=/proc/$office/ns/net "$@"; }
ip link set lo up; m ip link set lo up; o ip link set lo up
ip link add wire type veth peer name uplink netns $machine
ip link add office type veth peer name wire netns $office
ip link set office netns $machine
ip address add 198.18.0.1/24 dev wire; ip link set wire up
o ip address add 10.20.0.9/24 dev wire; o ip link set wire up
m ip address add 198.18.0.10/24 dev uplink; m ip link set uplink up
m ip address add 10.20.0.5/24 dev office; m ip link set office up
m ip route add default via 198.18.0.1
m sh -c 'echo 0 > /proc/sys/net/ipv4/conf/all/rp_filter; echo 0 > /proc/sys/net/ipv4/conf/uplink/rp_filter'
m "$testd" listen 0.0.0.0 tcp/443 &
tries=0
until m grep -q ':01BB 00000000:0000 0A' /proc/net/tcp; do
    tries=$((tries + 1)); [ $tries -lt 200 ] || { echo "no listener"; exit 1; }; sleep 0.05
done
ask() { printf '%s\t' "$1"; shift; "$@"; }
told() { o busybox arping -f -c 3 -w 5 -I wire -s 10.20.0.9 10.20.0.5 >/dev/null; }
honest() { ask "$1" "$testd" watch-segments 198.18.0.1 "$2" -- "$testd" send-syn 198.18.0.1 "$2" 198.18.0.10 443; }
threshold() { m nft add rule inet guard raw iifname uplink tcp dport 443 "tcp flags & (fin|syn|rst|ack) == syn" "$@" notrack; }
held() { ip address "$1" 5.1.255.80/32 dev wire; }
proven='iif lo tcp dport 443 ct state new fib saddr type != local update @proven { ip saddr limit rate over 600/minute burst 32 packets } update @refused { ip saddr }'
flight='iif lo tcp dport 443 ct state new fib saddr type != local update @flight { ip saddr limit rate over 600/minute burst 256 packets } drop'
person='iif lo tcp dport 443 ct state new fib saddr type != local update @proven { ip saddr limit rate over 30/minute burst 5 packets } drop'
guard() {
    m nft flush chain inet guard loopback
    for set in proven flight refused; do m nft flush set inet guard $set; done
    for rule in "$@"; do m nft "add rule inet guard loopback $rule"; done
}

m nft -f - <<'RULES'
table inet guard {
    set proven { type ipv4_addr; size 65535; flags dynamic,timeout; timeout 10m; }
    set flight { type ipv4_addr; size 65535; flags dynamic,timeout; timeout 10m; }
    set refused { type ipv4_addr; size 65535; flags dynamic,timeout; timeout 4s; }
    chain raw {
        type filter hook prerouting priority raw; policy accept;
    }
    chain early_output {
        type filter hook output priority raw; policy accept;
        tcp sport 443 tcp flags & (fin|syn|rst|ack) == syn|ack tcp window 0 notrack tcp window set 1
    }
    chain input {
        type filter hook input priority filter; policy accept;
        iifname "uplink" tcp dport 443 tcp flags & (fin|syn|rst|ack) == syn ct state { new, untracked } ip saddr @refused reject with tcp reset
        iifname "uplink" tcp dport 443 ct state invalid,untracked synproxy mss 1460 wscale 7 timestamp sack-perm
        iifname "uplink" ct state invalid drop
        jump loopback
    }
    chain loopback {
    }
}
RULES
threshold limit rate over 68/second
honest unflooded 2000
widest=$(m cat /proc/sys/net/ipv4/tcp_rmem)
m sh -c 'echo "4096 131072 16777216" > /proc/sys/net/ipv4/tcp_rmem'
honest widened 2001
m sh -c "echo '$widest' > /proc/sys/net/ipv4/tcp_rmem"
m nft flush chain inet guard raw
threshold
honest thresholdless 2002
m nft flush chain inet guard raw
threshold limit rate over 68/second
held replace
guard "$proven" "$flight"
ask loose "$testd" flood-syns 198.18.0.1 198.18.0.10 443 20
m sh -c 'echo 0 > /proc/sys/net/netfilter/nf_conntrack_tcp_loose'
guard "$proven" "$flight"
ask flooded "$testd" flood-syns 198.18.0.1 198.18.0.10 443 20
guard "$proven" "$flight" "$proven" "$flight"
ask doubled "$testd" flood-syns 198.18.0.1 198.18.0.10 443 20
guard "$person"
ask person "$testd" flood-syns 198.18.0.1 198.18.0.10 443 20
guard "$proven" "$flight"
m nft flush chain inet guard early_output
m nft add rule inet guard early_output tcp sport 443 "tcp flags & (fin|syn|rst|ack) == syn|ack" tcp window 0 notrack
ask unwritten "$testd" flood-syns 198.18.0.1 198.18.0.10 443 20
held del

told
ask spoofed o "$testd" watch-segments 10.20.0.9 2003 -- nsenter --net=$uplink "$testd" send-syn 10.20.0.9 2003 198.18.0.10 443
m sh -c 'echo 1 > /proc/sys/net/ipv4/conf/all/rp_filter; echo 1 > /proc/sys/net/ipv4/conf/uplink/rp_filter'
told
ask unspoofed o "$testd" watch-segments 10.20.0.9 2004 -- nsenter --net=$uplink "$testd" send-syn 10.20.0.9 2004 198.18.0.10 443

ip address replace 192.0.2.66/32 dev wire
ask bogon "$testd" watch-segments 192.0.2.66 2005 -- "$testd" send-syn 192.0.2.66 2005 198.18.0.10 443
m nft insert rule inet guard raw iifname uplink ip saddr 192.0.2.0/24 drop
ask refused "$testd" watch-segments 192.0.2.66 2006 -- "$testd" send-syn 192.0.2.66 2006 198.18.0.10 443
ip address del 192.0.2.66/32 dev wire
"#;

/// What the daemon said at the step `name`.
fn said<'a>(steps: &'a str, name: &str) -> &'a str {
    steps
        .lines()
        .find_map(|line| line.strip_prefix(name)?.strip_prefix('\t'))
        .unwrap_or_else(|| panic!("no step {name}: {steps}"))
}

/// The segment the daemon saw at the step `name`.
fn seen(steps: &str, name: &str) -> Segment {
    let packet =
        atomos_hexadecimal::decode::<Vec<u8>>(said(steps, name)).expect("a packet in hexadecimal");
    segment::read(&packet).expect("a segment")
}

#[test]
#[ignore = "an oracle: needs unshare, nsenter, ip, nft and busybox, and the mechanism stage runs it"]
fn a_forged_handshake_is_answered_as_the_machine_s_guards_say() {
    let ran = atomos_testkit::run::command("unshare")
        .args([
            "--user",
            "--map-root-user",
            "--mount",
            "--net",
            "--pid",
            "--fork",
            "--kill-child",
            "--mount-proc",
            "timeout",
            &Timeout::Start.duration().as_secs().to_string(),
            "sh",
            "-c",
            SCRIPT,
            "sh",
            DAEMON,
        ])
        .output()
        .expect("unshare runs");
    let steps = String::from_utf8_lossy(&ran.stdout);
    assert!(
        ran.status.success(),
        "{steps}{}",
        String::from_utf8_lossy(&ran.stderr)
    );

    // Under no flood, below the threshold, the listening socket answers
    // with its receive window and the scale of the largest buffer it may
    // have; with no threshold, the SYN proxy answers with the window of one
    // byte the firewall writes, and the scale it is told.
    let scaled = |name: &str, scale: u8| {
        let answer = seen(&steps, name);
        assert!(
            answer.is_syn_ack() && answer.window > 1 && answer.scale == Some(scale),
            "{name}: {answer}"
        );
    };
    scaled("unflooded", 7);
    scaled("widened", 9);
    let proxied = seen(&steps, "thresholdless");
    assert!(
        proxied.is_syn_ack() && proxied.window == 1 && proxied.scale == Some(7),
        "{proxied}"
    );
    // Through five seconds of forged SYNs, the SYN proxy answers above the
    // threshold, with its scale and the window of one byte, and every
    // connection -- twenty from one address at once, and one more from it
    // after them, each writing its first byte -- is made and handed on
    // within 100 ms; a client that speaks first from the prober's own
    // address, whose handshake's last ACK is lost, is handed on by its
    // first byte within 100 ms too -- but where
    // conntrack takes up a connection it saw no SYN of, which it does
    // unless told not to: then the client's ACK never reaches the proxy,
    // and the listener resets it. Not every one: once the SYNs below the
    // threshold have filled the listener's queue of half-open connections,
    // it reads a bare ACK as a SYN cookie of its own, and the proxy's
    // cookies are the kernel's, made with the same secret -- a connection
    // begun before that is reset all the same.
    let counted = |name: &str| -> Vec<String> {
        said(&steps, name)
            .split_whitespace()
            .map(str::to_owned)
            .collect()
    };
    let number = |word: &str| -> u64 { word.parse().expect("a count") };
    let within = |word: &str| word.parse::<u64>().is_ok_and(|micros| micros <= 100_000);
    let flooded = counted("flooded");
    assert!(
        flooded.len() == 9
            && number(&flooded[0]) == 21
            && number(&flooded[1]) > 0
            && number(&flooded[2]) >= 5_000_000
            && number(&flooded[3]) > 0
            && number(&flooded[4]) == 0
            && flooded[6] == "7"
            && within(&flooded[7])
            && within(&flooded[8]),
        "{flooded:?}"
    );
    // Its breakers: the guard written twice, as a rule for each way wrote
    // it, each handshake two tokens -- the address passes the ceiling
    // within the twenty, and what it begins after is refused; and one
    // person's ceiling, which holds all but a few until they send again.
    let doubled = counted("doubled");
    assert!(
        doubled.len() == 9 && number(&doubled[0]) < 21,
        "{doubled:?}"
    );
    let person = counted("person");
    assert!(person.len() == 9 && number(&person[0]) <= 6, "{person:?}");
    // Its breaker: the proxy's answer left at the kernel's window of none,
    // counted as such, and the speaking client can only probe it, at the
    // sequence number the cookie is not checked against -- held.
    let unwritten = counted("unwritten");
    assert!(
        unwritten.len() == 9
            && number(&unwritten[3]) == 0
            && number(&unwritten[4]) > 0
            && unwritten[7] == "held:0",
        "{unwritten:?}"
    );
    let loose = counted("loose");
    assert!(
        number(&loose[0]) < 21 && number(&loose[1]) > 0 && number(&loose[3]) > 0,
        "{loose:?}"
    );
    // Without reverse-path filtering the machine answers the forged source
    // on the other network, where the prober sees it; with it, nothing.
    let spoofed = seen(&steps, "spoofed");
    assert_eq!(spoofed.destination.to_string(), "10.20.0.9:2003");
    assert_eq!(said(&steps, "unspoofed"), "none");
    // A bogon is answered by the machine's way out, until a rule drops it.
    let bogon = seen(&steps, "bogon");
    assert_eq!(bogon.destination.to_string(), "192.0.2.66:2005");
    assert_eq!(said(&steps, "refused"), "none");
}

/// Verifies: REQ-ARG-17. Technique: partition -- every line of the
/// oracle's script that starts the daemon, the one `watch-segments` hands
/// on after `--` among them. Oracle: specification (atomos-testd's tree,
/// `atomos_testd::command_line::COMMAND_LINE`).
#[test]
fn every_start_of_the_daemon_in_the_script_is_read_by_its_tree() {
    let mut reached = std::collections::BTreeSet::new();
    for (at, _) in SCRIPT.match_indices("\"$testd\" ") {
        let rest = &SCRIPT[at + "\"$testd\" ".len()..];
        let line = rest.find([';', '&', '\n']).map_or(rest, |end| &rest[..end]);
        // The shell's words, each variable the value the script gives it.
        let words: Vec<&str> = line
            .split_whitespace()
            .map(|word| match word {
                "\"$2\"" => "2000",
                "\"$testd\"" => DAEMON,
                "--net=$uplink" => "--net=/proc/1/ns/net",
                word => word,
            })
            .collect();
        let invocation = atomos_testkit::command_line::started(
            &atomos_testd::command_line::COMMAND_LINE,
            &words,
        )
        .unwrap_or_else(|why| panic!("{why}"));
        reached.insert(invocation.command().name);
    }
    assert_eq!(
        reached.into_iter().collect::<Vec<_>>(),
        ["flood-syns", "listen", "send-syn", "watch-segments"]
    );
}
