// SPDX-License-Identifier: Apache-2.0

//! A DHCP starvation for made-up hardware addresses, sent as the prober
//! sends it (docs/boot/testd.md: `dhcp-flood-withstood`), in each of its
//! manners: the daemon's `flood-discoveries` in a network namespace the
//! test makes, beside a
//! DHCP server of the daemon's own in another. The flood waits for a
//! client's first discovery to learn the card it is on -- `busybox
//! udhcpc`, as a client asks -- then floods that card, each address asking
//! twice, takes every offer to its own transactions with a request, and
//! counts the offers and the acknowledgements. No program stands in front
//! of this server, so it acknowledges what it can of the flood: far more
//! leases than the gateway's XDP program lets the newcomers take, which is
//! what the claim tells apart. The flood counts what it was answered over
//! the prober's monotonic clock, as on the real clock (decision 0132). This
//! machine's kernel loads no BPF program
//! for an unprivileged user; the program's own verdicts under a flood of
//! 300,000 made-up sources are the booted machine's (`xdp-verdicts`).

use atomos_testkit::timeout::Timeout;

/// The daemon.
const DAEMON: &str = env!("CARGO_BIN_EXE_atomos-testd");

/// Two namespaces: this one, the prober on the wire; the server's, at
/// 10.30.0.1 and handing out 10.30.0.50. The flood, in the manner the
/// second argument says, starts first and waits for the client's
/// discovery, which is sent once the flood's packet socket is this
/// namespace's (`/proc/net/packet`: its header line and the socket) -- a
/// discovery sent before it opened is one the flood never sees; what it
/// said is its last line. The one discovery leaves by `wire`, brought up
/// before `lan`: the end whose queue the kernel's link watch gives, a
/// moment after it says `IFF_RUNNING`, so the script asks the test to wait
/// until it transmits (`atomos_testkit::card::scripted`) before anything
/// is sent out of it. A frame with a priority tag,
/// as the double-tagged manner adds within the card's, is the server's
/// untagged once the kernel strips the tag.
const SCRIPT: &str = r#"
set -eu
PATH=/usr/sbin:/usr/bin:/sbin:/bin
testd="$1"
manner="$2"
here=/proc/$$/ns/net
unshare --net sleep 120 & server=$!
tries=0
until [ "$(readlink /proc/$server/ns/net)" != "$(readlink $here)" ]; do
    tries=$((tries + 1)); [ $tries -lt 200 ] || { echo "no namespace"; exit 1; }; sleep 0.05
done
s() { nsenter --net=/proc/$server/ns/net "$@"; }
ip link set lo up; s ip link set lo up
ip link add wire type veth peer name lan netns $server
ip link set wire up
s ip address add 10.30.0.1/24 dev lan; s ip link set lan up
echo 'transmitting: wire'; read -r _
s ip route add default dev lan
s "$testd" serve-dhcp lan 10.30.0.1 10.30.0.50 24 /dev/null &
tries=0
until s grep -q ':0043 00000000:0000 07' /proc/net/udp; do
    tries=$((tries + 1)); [ $tries -lt 200 ] || { echo "no server"; exit 1; }; sleep 0.05
done
"$testd" flood-discoveries "$manner" > flooded &
flood=$!
tries=0
until [ "$(wc -l < /proc/net/packet)" -gt 1 ]; do
    kill -0 $flood 2>/dev/null || { echo "the flood ended"; exit 1; }
    tries=$((tries + 1)); [ $tries -lt 200 ] || { echo "no flood"; exit 1; }; sleep 0.05
done
busybox udhcpc -i wire -n -q -t 1 -T 1 -s /bin/true >/dev/null 2>&1 || true
wait $flood
cat flooded
"#;

/// Set, to the manner it floods in, where the test runs itself again as root
/// of a user, mount and network namespace of its own.
const INSIDE: &str = "ATOMOS_TESTD_STARVATION_MANNER";

/// The test's name, which it runs itself again by.
const NAME: &str = "a_flood_of_made_up_clients_is_sent_and_its_offers_counted";

#[test]
#[ignore = "an oracle: needs unshare, nsenter, ip, busybox and timeout, and the mechanism stage runs it"]
fn a_flood_of_made_up_clients_is_sent_and_its_offers_counted() {
    if let Ok(manner) = std::env::var(INSIDE) {
        flooded_in(&manner);
        return;
    }
    for manner in ["made-up", "spoofed-source", "double-tagged"] {
        namespaced(manner);
    }
}

/// The test run again as root of a user, mount and network namespace of
/// its own, flooding in `manner`: there the wire the script makes is in
/// the test's own network, which it waits on.
#[expect(
    clippy::print_stdout,
    reason = "a test's own lines, which cargo's test harness holds and shows with the test, are no tool's output (CONTRIBUTING.md §6b)"
)]
fn namespaced(manner: &str) {
    let ran = atomos_testkit::run::command("unshare")
        .args(["--user", "--map-root-user", "--mount", "--net"])
        .arg(std::env::current_exe().expect("the test's own binary"))
        .args([
            "--exact",
            NAME,
            "--ignored",
            "--nocapture",
            "--test-threads=1",
        ])
        .env(INSIDE, manner)
        // A flood and its counts, in a namespace of their own: a scenario's
        // time, not an answer's.
        .timeout(Timeout::Scenario)
        .output()
        .unwrap_or_else(|error| panic!("{manner}: {}", atomos_error::said(&error)));
    let said = format!(
        "{}{}",
        String::from_utf8_lossy(&ran.stdout),
        String::from_utf8_lossy(&ran.stderr)
    );
    assert!(ran.status.success(), "{manner}: {said}");
    assert!(said.contains("1 passed"), "{manner}: {said}");
    println!("{said}");
}

/// The flood sent in `manner`, against a server nothing stands in front
/// of: what it is answered. The script runs as the first process of a PID
/// namespace of its own, whose end ends the servers it leaves running.
fn flooded_in(manner: &str) {
    let scratch = tempfile::tempdir().expect("a directory");
    let ran = atomos_testkit::card::scripted(
        atomos_testkit::run::command("unshare")
            .args([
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
                manner,
            ])
            .current_dir(scratch.path()),
    )
    .unwrap_or_else(|error| panic!("{manner}: {}", atomos_error::said(&error)));
    let said = String::from_utf8_lossy(&ran.stdout);
    assert!(
        ran.status.success(),
        "{manner}: {said}{}",
        String::from_utf8_lossy(&ran.stderr)
    );
    let last = said.lines().last().unwrap_or_default();
    let counted: Vec<u64> = last
        .split(' ')
        .map(|number| number.parse().expect("a count"))
        .collect();
    let [sent, offers, leases, lived] = counted[..] else {
        panic!("{manner}: not four counts: {last:?}");
    };
    // Ten seconds of 2,500 addresses a second, each twice, paced: most of
    // them sent.
    assert!(sent > 40_000, "{manner}: {last}");
    // Counted over the flood's ten seconds and the two after it, by the
    // prober's monotonic clock.
    assert!(lived >= 12_000, "{manner}: {last}");
    // A server nothing stands in front of offers and acknowledges far more
    // than the newcomers' budgets let through, and every answer counted is
    // to one of the flood's own transactions: busybox's beside it, whose
    // transaction bore the flood's mark one run in 256, counted an offer
    // and four leases more than the flood's ("made-up: 50002 50003 50006").
    assert!(leases > 37, "{manner}: {last}");
    assert!(leases <= offers && offers <= sent, "{manner}: {last}");
}
