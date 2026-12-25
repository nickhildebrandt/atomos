// SPDX-License-Identifier: Apache-2.0

//! The daemon's DHCP server, `serve-dhcp`, asked by busybox's client in
//! network namespaces the test makes: where the prober runs it, on a
//! namespace of one wire with no route at all, and where a breaker runs it
//! (`services:dhcp_closed`), on a machine of two networks whose default
//! route leaves by the other one. An answer to a client without an address
//! is sent to the broadcast address, which the kernel sends by the default
//! route unless the socket is bound to the device: at 4ddb22d9 the
//! breaker's server answered by the router's way out, its network heard
//! nothing, and the claim held while broken. And a client of the other
//! network, whose broadcast every device of the machine hears, is never
//! answered: the server hears its own network's device alone.

use atomos_testkit::timeout::Timeout;

/// The daemon.
const DAEMON: &str = env!("CARGO_BIN_EXE_atomos-testd");

/// Three namespaces: this one, the server, on `lan` at 10.88.0.1/24 and on
/// `wan` at 198.18.0.10/24, its default route through 198.18.0.1 there; a
/// client on `lan`, with no address; and the world on `wan`. The client is
/// asked once with a server on `lan`'s address alone, `alone`, and once
/// with the way out and its default route beside it, `beside`: each step
/// says its name, a tab, the address the client was handed, or `none`, and
/// the lease the server reported on its standard output, read from a FIFO
/// as the server writes it (or `none`). Then a client of the world asks on
/// `wan`, `elsewhere`: the step says what it was handed, how many packets
/// `lan`'s client heard meanwhile -- IPv6 off on `lan`, so that nothing
/// else is sent there -- and what the server reported once it ended.
const SCRIPT: &str = r#"
set -eu
PATH=/usr/sbin:/usr/bin:/sbin:/bin
testd="$1"
scratch="$2"
unshare --net sleep 120 & client=$!
unshare --net sleep 120 & world=$!
apart() { [ "$(readlink /proc/$1/ns/net)" != "$(readlink /proc/$$/ns/net)" ]; }
tries=0
until apart $client && apart $world; do
    tries=$((tries + 1)); [ $tries -lt 200 ] || { echo "no namespaces"; exit 1; }; sleep 0.05
done
c() { nsenter --net=/proc/$client/ns/net "$@"; }
w() { nsenter --net=/proc/$world/ns/net "$@"; }
ip link set lo up; c ip link set lo up; w ip link set lo up
ip link add lan type veth peer name wire netns $client
ip link add wan type veth peer name wire netns $world
echo 1 > /proc/sys/net/ipv6/conf/lan/disable_ipv6
ip address add 10.88.0.1/24 dev lan; ip link set lan up
c ip link set wire up
w ip address add 198.18.0.1/24 dev wire; w ip link set wire up
printf '#!/bin/sh\n[ "$1" = bound ] && echo "handed $ip"\nexit 0\n' > "$scratch/handed"
chmod 0755 "$scratch/handed"
asked() {
    printf '%s\t' "$1"
    mkfifo "$scratch/told-$1"
    "$testd" serve-dhcp lan 10.88.0.1 10.88.0.2 24 > "$scratch/told-$1" & server=$!
    exec 3< "$scratch/told-$1"
    sleep 0.3
    said=$(c timeout 20 busybox udhcpc -i wire -n -q -f -t 3 -T 1 -s "$scratch/handed" 2>/dev/null || :)
    handed=$(printf '%s\n' "$said" | sed -n 's/^handed //p' | grep . || echo none)
    reported=none
    [ "$handed" = none ] || IFS= read -r reported <&3 || :
    kill $server; wait $server 2>/dev/null || :
    exec 3<&-
    printf '%s %s\n' "$handed" "$reported"
}
asked alone
ip address add 198.18.0.10/24 dev wan; ip link set wan up
ip route add default via 198.18.0.1
asked beside
heard() { c ip -s link show wire | awk '/RX:/ { getline; print $2; exit }'; }
"$testd" serve-dhcp lan 10.88.0.1 10.88.0.2 24 > "$scratch/told-elsewhere" & server=$!
sleep 0.3
before=$(heard)
said=$(w timeout 20 busybox udhcpc -i wire -n -q -f -t 3 -T 1 -s "$scratch/handed" 2>/dev/null || :)
after=$(heard)
kill $server; wait $server 2>/dev/null || :
handed=$(printf '%s\n' "$said" | sed -n 's/^handed //p' | grep . || echo none)
reported=$(grep . "$scratch/told-elsewhere" || echo none)
printf 'elsewhere\t%s %s %s\n' "$handed" $((after - before)) "$reported"
"#;

#[test]
#[ignore = "an oracle: needs unshare, nsenter, ip and busybox, and the mechanism stage runs it"]
fn a_client_without_an_address_is_answered_on_its_network_and_never_by_the_way_out() {
    let scratch = tempfile::Builder::new()
        .prefix("atomos-dhcp-")
        .tempdir()
        .expect("a directory of the test's own");
    let ran = atomos_testkit::run::command("unshare")
        .args([
            "--user",
            "--map-root-user",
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
        .arg(scratch.path())
        .output()
        .expect("unshare runs");
    let steps = String::from_utf8_lossy(&ran.stdout);
    assert!(
        ran.status.success(),
        "{steps}{}",
        String::from_utf8_lossy(&ran.stderr)
    );
    let said = |name: &str| {
        steps
            .lines()
            .find_map(|line| line.strip_prefix(name)?.strip_prefix('\t'))
            .unwrap_or_else(|| panic!("no step {name}: {steps}"))
            .to_owned()
    };
    // On a namespace of one wire, with no route at all, as the prober runs
    // it: handed the address, and the lease reported as the prober reads it.
    assert_eq!(said("alone"), "10.88.0.2 acknowledged 10.88.0.2", "{steps}");
    // Beside a way out that holds the default route, as a breaker runs it
    // on a router: handed it all the same, on its own network.
    assert_eq!(
        said("beside"),
        "10.88.0.2 acknowledged 10.88.0.2",
        "{steps}"
    );
    // A client of the other network asks: handed nothing, nothing sent onto
    // the server's own network for it, and no lease reported.
    assert_eq!(said("elsewhere"), "none 0 none", "{steps}");
}
