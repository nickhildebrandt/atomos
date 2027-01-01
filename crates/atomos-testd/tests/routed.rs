// SPDX-License-Identifier: Apache-2.0

//! A `routed` claim answered by the daemon itself, in a network namespace
//! of the test's own: the claims `networks:priority/<way out>` as
//! atomos-config derives them for a router of two ways out, written as the
//! file the daemon reads, and asked of a kernel whose tables and rules are
//! laid as NetworkManager lays a way out's -- each way out's routes in a
//! table of its own, asked in the order of the ways out and by the mark of
//! each. The lookup is the claim's own (`atomos_netlink::route::
//! lookup_message`, the table that answered reported by the kernel) and
//! the verdict the daemon's: no other program judges what the kernel said.

use atomos_testkit::timeout::Timeout;

/// The daemon.
const DAEMON: &str = env!("CARGO_BIN_EXE_atomos-testd");

/// A project of a private network and two ways out to the internet.
const PROJECT: &str = "domain: home.arpa\nnetworks:\n  - name: private\n    vlan: 20\n    \
     range: 192.168.10.0/24\n    dhcp: 192.168.10.100-192.168.10.200\n  - name: uplink\n    \
     internet: exposed\n  - name: second\n    internet: exposed\n";

/// Its router: `private` served, `uplink` its first way out at a fixed
/// address and `second` its next.
const ROUTER: &str = "vault:\n  unlock: passphrase\nnetworks:\n  - network: private\n    \
     role: provider\n  - network: uplink\n    address: 5.1.0.20/24\n    gateway: 5.1.0.1\n    \
     priority: 1\n  - network: second\n    address: 5.2.0.20/24\n    gateway: 5.2.0.1\n    \
     priority: 2\ndns:\n  upstream: [9.9.9.9, 149.112.112.112]\nfirewall:\n  routes:\n    \
     - from: private\n      to: uplink\n    - from: private\n      to: second\n";

/// The machine of [`ROUTER`], in the namespace the test runs in: its two
/// ways out, each a link with its address and no route of its own in
/// `main`, each one's subnet and default in its table -- 1001 and 1002 --,
/// and the three rules of each, as NetworkManager writes a profile with a
/// `route-table` of its own. The default of the table `$3` names, where it
/// names one, is then taken away, as NetworkManager takes it from a way out
/// it is told leads nowhere by default; and the daemon is asked the claims
/// of the file `$2` as a test machine's unit asks it (`verify`), its exit
/// the script's.
const SCRIPT: &str = r#"
set -eu
PATH=/usr/sbin:/usr/bin:/sbin:/bin
testd="$1"
claims="$2"
unrouted="$3"
ip link set lo up
for link in uplink second; do
    ip link add "$link" type dummy
    ip link set "$link" up
done
ip address add 5.1.0.20/24 dev uplink noprefixroute
ip address add 5.2.0.20/24 dev second noprefixroute
ip route add 5.1.0.0/24 dev uplink src 5.1.0.20 table 1001
ip route add default via 5.1.0.1 dev uplink metric 100 table 1001
ip route add 5.2.0.0/24 dev second src 5.2.0.20 table 1002
ip route add default via 5.2.0.1 dev second metric 200 table 1002
for place in 1 2; do
    ip rule add priority "3300$place" table "100$place" suppress_prefixlength 0
    ip rule add priority "3400$place" fwmark "100$place" table "100$place"
    ip rule add priority "3500$place" table "100$place"
done
if [ -n "$unrouted" ]; then
    ip route del default table "$unrouted"
fi
exec "$testd" verify "$claims"
"#;

/// What the daemon said of each claim of `ids`, asked in the namespace with
/// the default of the table `unrouted` taken away, or none: the claim's id,
/// whether it held, and the rest of its line -- where it ended as `ended`
/// says: 0 where every claim held, 1 where one failed.
fn asked(ids: &[&str], unrouted: Option<u32>, ended: i32) -> Vec<(String, bool, String)> {
    let config = atomos_config::recommended::on(PROJECT, ROUTER)
        .unwrap_or_else(|error| panic!("the router reads: {}", atomos_error::said(&error)));
    let claims: Vec<_> = atomos_config::expectations::derive(&config)
        .into_iter()
        .filter(|claim| ids.contains(&claim.id.as_str()))
        .collect();
    assert_eq!(claims.len(), ids.len(), "each of {ids:?} is claimed");
    let scratch = tempfile::Builder::new()
        .prefix("atomos-routed-")
        .tempdir()
        .expect("a directory of the test's own");
    let file = scratch.path().join("expectations");
    std::fs::write(&file, atomos_config::expectations::wire::write(&claims))
        .expect("a writable temporary directory");
    let ran = atomos_testkit::run::command("unshare")
        .args([
            "--user",
            "--map-root-user",
            "--net",
            "timeout",
            // A claim that fails is asked again while the daemon gives the
            // machine its minute to settle, as on a machine coming up.
            &Timeout::Boot.duration().as_secs().to_string(),
            "sh",
            "-c",
            SCRIPT,
            "sh",
            DAEMON,
        ])
        .arg(&file)
        .arg(unrouted.map_or_else(String::new, |table| table.to_string()))
        .output()
        .expect("unshare runs");
    let said = format!(
        "{}{}",
        String::from_utf8_lossy(&ran.stdout),
        String::from_utf8_lossy(&ran.stderr)
    );
    assert_eq!(ran.status.code(), Some(ended), "{said}");
    ids.iter()
        .map(|id| {
            said.lines()
                .find_map(|line| {
                    let (verdict, rest) = line.strip_prefix("TESTD ")?.split_once(' ')?;
                    let rest = rest.strip_prefix(id)?;
                    (rest.is_empty() || rest.starts_with([' ', '\t']))
                        .then(|| ((*id).to_owned(), verdict == "ok", rest.trim().to_owned()))
                })
                .unwrap_or_else(|| panic!("the daemon said nothing of {id}:\n{said}"))
        })
        .collect()
}

/// The two claims of the test, the first way out's and the next's.
const PRIORITIES: [&str; 2] = ["networks:priority/uplink", "networks:priority/second"];

#[test]
#[ignore = "an oracle: needs unshare and ip, and the mechanism stage runs it"]
fn a_way_out_s_place_is_held_by_the_route_its_table_answers_with() {
    // Each way out's lookup, marked for its table, is answered by that
    // table's default at its metric, leaving by the way out.
    for (id, held, line) in asked(&PRIORITIES, None, 0) {
        assert!(held, "{id}: {line}");
        assert!(line.contains("table 100"), "{id}: {line}");
    }
}

#[test]
#[ignore = "an oracle: needs unshare and ip, and the mechanism stage runs it"]
fn a_way_out_whose_default_is_gone_fails_its_place_and_the_other_holds() {
    // The second's default taken away, as its breaker has NetworkManager
    // do: what is marked for its table finds nothing there, and the next
    // rule's table -- the first way out's -- answers by `uplink`. The
    // second's claim fails, naming where it was routed; the first's holds.
    let [
        (first, first_held, first_line),
        (second, second_held, second_line),
    ] = <[_; 2]>::try_from(asked(&PRIORITIES, Some(1002), 1)).expect("two claims");
    assert!(first_held, "{first}: {first_line}");
    assert!(!second_held, "{second}: {second_line}");
    assert!(
        second_line.contains("by uplink") && second_line.contains("routed by second"),
        "{second}: {second_line}"
    );
}
