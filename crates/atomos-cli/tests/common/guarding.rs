// SPDX-License-Identifier: Apache-2.0

//! The gateway that refuses what the DNS threat feeds list (decision 0089)
//! and narrows a page to countries (decision 0092), as the acceptance tests
//! change the gateway fixture into it: the name it lets through, the page,
//! its operator's tests of the threat protection, and the pool it keeps its
//! state on (decision 0094) -- what `tests/validate.rs` validates too.

/// The name let through, which the world answers at the address the feed
/// lists, and why.
pub(crate) const ALLOWANCE: &str = "  allowances:
    - name: allowed.example
      because: the test's own name, at the address the feed lists
";

/// A page the internet reaches from the fifteen countries of the largest
/// networks alone (decision 0092), the biggest selection a project
/// realistically narrows to -- 176,827 prefixes in DB-IP's database of
/// December 2026 -- so that every start and reload of the ruleset loads the
/// most a narrowing asks: socat, Debian's, accepting on the port and
/// answering nothing -- the set of its countries filled from the database
/// the image carries, which the world does not serve a version of.
pub(crate) const NARROWED: &str = "
services:
  - name: page
    package: socat
    command: [/usr/bin/socat, \"TCP-LISTEN:8443,fork,reuseaddr\", \"OPEN:/dev/null\"]
    ports: [tcp/8443]
    reachable_from: [uplink]
    countries: [AU, BR, CA, DE, ES, FR, GB, HK, IN, JP, NL, PL, RU, SG, US]
";

/// The set of [`NARROWED`]'s countries.
const NARROWED_SET: &str = "countries.au.br.ca.de.es.fr.gb.hk.in.jp.nl.pl.ru.sg.us";

/// What the fetcher knows of Feodo Tracker's kept version.
const KEPT: &str = "/var/lib/atomos-feeds/feodo.kept";

/// Until the fetcher has kept its first version, a minute at the most.
const FETCHED: &str = "n=0; until [ -s /var/lib/atomos-feeds/feodo.rpz ]; do n=$((n + 1)); \
                       [ $n -lt 60 ] || exit 1; sleep 1; done";

/// The fetcher started, and waited for until its run ended. Its count of
/// starts forgotten first: the tests start it one after another, faster
/// than systemd's start limit of five in ten seconds allows, which a
/// machine's timer never does (as testd forgets it before each break).
const FETCH: &str = "{ systemctl reset-failed atomos-feeds.service; systemctl start --wait \
                     atomos-feeds.service; }";

/// The firewall's sets filled again, its count of starts forgotten first,
/// as [`FETCH`]'s.
const FILL: &str = "{ systemctl reset-failed atomos-feeds-sets.service; systemctl start \
                    atomos-feeds-sets.service; }";

/// What the fetcher knows of Spamhaus DROP's kept version.
const DROP_KEPT: &str = "/var/lib/atomos-feeds/drop.kept";

/// Until the firewall's sets were filled from DROP's first version kept, a
/// minute at the most.
const LOADED: &str = "n=0; until nft get element inet atomos blocked.drop '{ 192.0.2.4 }' \
                      >/dev/null 2>&1; do n=$((n + 1)); [ $n -lt 60 ] || exit 1; sleep 1; done";

/// A command that waits until the journal of `unit` this boot holds a line
/// `grep` finds by `pattern` (`-F` where `fixed`) -- half a minute at the
/// most -- and fails where it never does, saying so: a group, so that it
/// stands in a chain of `&&` as one command. A line a program wrote is in
/// the journal only once journald has read it from the program's stream,
/// which may be after the next command runs: a single read raced it, and
/// the threat tests failed so in the effect stage (2026-12-20, 2026-12-21:
/// the refusal read before unbound's line of it was in).
fn journal_says(unit: &str, pattern: &str, fixed: bool) -> String {
    let flags = if fixed { "-qF" } else { "-q" };
    format!(
        "{{ n=0; until journalctl --boot --unit={unit} --output=cat | grep {flags} '{pattern}'; \
         do n=$((n + 1)); [ $n -lt 30 ] || break; sleep 1; done; [ $n -lt 30 ] || {{ echo \
         \\\"{unit} never said: {pattern}\\\"; false; }}; }}"
    )
}

/// What the threat tests wait to find in the journal, each a
/// [`journal_says`]: the refusal of `address` logged by unbound; Feodo
/// Tracker's version kept when a fetch fails, and refused when it would
/// empty the zone; `address` taken out as a clock's; DROP's version kept.
fn journal_reads(address: std::net::Ipv4Addr) -> [String; 5] {
    let refusal_logged = journal_says(
        "unbound.service",
        &format!("rpz: applied [feodo] {address}/32 rpz-nxdomain"),
        true,
    );
    let kept = journal_says(
        "atomos-feeds.service",
        "feodo: .* is kept, 1 entries",
        false,
    );
    let vanished = journal_says(
        "atomos-feeds.service",
        "feodo: what was fetched is refused: 1 entries where the version kept has 4000: half \
         or more vanished at once",
        true,
    );
    let taken_out = journal_says(
        "atomos-feeds.service",
        &format!(
            "feodo: it lists {address}, an address of ptbtime1.ptb.de, which the machine never \
             refuses, which is never dropped: the rest of the version is kept"
        ),
        true,
    );
    let dropped_kept = journal_says("atomos-feeds.service", "drop: .* is kept, 1 entries", false);
    [refusal_logged, kept, vanished, taken_out, dropped_kept]
}

/// The operator's tests the threat protection is asked by.
pub(crate) fn tests() -> String {
    let (listed, address) = atomos_config::expectations::world::LISTED;
    let address = std::net::Ipv4Addr::from(address);
    let [refusal_logged, kept, vanished, taken_out, dropped_kept] = journal_reads(address);
    format!(
        "  # The world's listed name, answered at an address Feodo Tracker lists:\n\
         \x20 # refused, NXDOMAIN, and the refusal logged under the feed's word.\n\
         \x20 - name: a-listed-answer-is-refused\n\
         \x20   timeout: 120s\n\
         \x20   command: [/usr/bin/sh, -c, \"{FETCHED}; dig +time=3 +tries=1 {listed} | grep -q \
         'status: NXDOMAIN' && {refusal_logged}\"]\n\
         \x20 # The name let through, at the same address: answered.\n\
         \x20 - name: an-allowed-name-is-answered\n\
         \x20   resolves: allowed.example\n\
         \x20   address: {address}\n\
         \x20   from: private\n\
         \x20 # The feed's host made unreachable and the fetcher started: the\n\
         \x20 # version before is kept, and still refuses.\n\
         \x20 - name: a-failed-fetch-keeps-the-version-before\n\
         \x20   timeout: 120s\n\
         \x20   command: [/usr/bin/sh, -c, \"{FETCHED}; a=$(getent ahostsv4 feodotracker.abuse.ch | \
         head -n 1 | cut -d ' ' -f 1) && ip rule add to $a unreachable priority 1 && \
         {FETCH}; ip rule del to $a unreachable priority 1; \
         {kept} && dig +time=3 +tries=1 {listed} | grep -q 'status: NXDOMAIN'\"]\n\
         \x20 # The version kept said to be large, and asked for whole: the world's\n\
         \x20 # one entry is half of it vanished at once, refused, and the version\n\
         \x20 # before still refuses.\n\
         \x20 - name: a-vanished-version-is-refused\n\
         \x20   timeout: 120s\n\
         \x20   command: [/usr/bin/sh, -c, \"{FETCHED}; sed -i -e 's/^entries .*/entries 4000/' -e \
         '/^tag /d' -e '/^modified /d' {KEPT} && {FETCH}; sed -i \
         's/^entries 4000$/entries 1/' {KEPT}; {vanished} && dig +time=3 +tries=1 {listed} | \
         grep -q 'status: NXDOMAIN'\"]\n\
         \x20 # A clock's name, never refused, found at the address the feed lists:\n\
         \x20 # the address taken out of the version, said, and out of the\n\
         \x20 # firewall's set, the clock still answered -- and the version\n\
         \x20 # fetched again once the name is the world's again.\n\
         \x20 - name: a-needed-address-is-taken-out-of-a-version\n\
         \x20   timeout: 180s\n\
         \x20   command: [/usr/bin/sh, -c, \"{FETCHED}; cp /etc/hosts /run/hosts.passed && echo '{address} \
         ptbtime1.ptb.de' >> /run/hosts.passed && mount --bind /run/hosts.passed /etc/hosts && \
         sed -i -e '/^tag /d' -e '/^modified /d' {KEPT} && {FETCH}; umount /etc/hosts; rm -f \
         /run/hosts.passed; {taken_out} && dig +time=3 +tries=1 ptbtime1.ptb.de | grep -q 'status: NOERROR' \
         && n=0 && while nft get element inet atomos blocked.feodo '{{ {address} }}' >/dev/null \
         2>&1; do n=$((n + 1)); [ $n -lt 60 ] || break; sleep 1; done && [ $n -lt 60 ]; r=$?; sed \
         -i -e '/^tag /d' -e '/^modified /d' {KEPT}; {FETCH}; n=0; \
         until nft get element inet atomos blocked.feodo '{{ {address} }}' >/dev/null 2>&1; do \
         n=$((n + 1)); [ $n -lt 60 ] || break; sleep 1; done; exit $r\"]\n\
         \x20 # The world's DROP list, the listed address a network of its: in the\n\
         \x20 # firewall's set, beside the canary, and Feodo Tracker's too.\n\
         \x20 - name: the-drop-list-is-in-the-firewall\n\
         \x20   timeout: 90s\n\
         \x20   command: [/usr/bin/sh, -c, \"{LOADED}; nft get element inet atomos blocked.drop \
         '{{ {address} }}' && nft get element inet atomos blocked.feodo '{{ {address} }}'\"]\n\
         \x20 # Spamhaus made unreachable, and its version said to be past its\n\
         \x20 # interval of a day: the fetch fails, the version before is kept, and the\n\
         \x20 # set filled again holds what it held.\n\
         \x20 - name: a-failed-fetch-keeps-the-firewall-s-set\n\
         \x20   timeout: 120s\n\
         \x20   command: [/usr/bin/sh, -c, \"{LOADED}; a=$(getent ahostsv4 www.spamhaus.org | head -n \
         1 | cut -d ' ' -f 1) && sed -i \\\"s/^fetched .*/fetched $(($(date +%s) - 86500))/\\\" \
         {DROP_KEPT} && ip rule add to $a unreachable priority 1 && {FETCH}; ip rule del to $a \
         unreachable priority 1; {FILL}; {dropped_kept} && nft get element inet atomos \
         blocked.drop '{{ {address} }}'\"]\n\
         \x20 # The ruleset loaded alone, as at a start or a reload of the firewall,\n\
         \x20 # three times in a network namespace of its own: the floor's sets\n\
         \x20 # filled -- an address of the floor's in the narrowed set, none of no\n\
         \x20 # country's -- each load's time said on the console, and within the\n\
         \x20 # 90 s systemd gives the firewall's unit to start.\n\
         \x20 - name: the-ruleset-loads-the-floor-in-time\n\
         \x20   timeout: 120s\n\
         \x20   command: [/usr/bin/sh, -c, \"for n in 1 2 3; do unshare --net sh -c 's=$(date \
         +%s%N); nft -f /etc/nftables.conf || exit 1; e=$(date +%s%N); m=$(((e - s) / 1000000)); \
         echo \\\"atomos-measure: the ruleset with the floor loaded in $m ms\\\" > /dev/kmsg; \
         nft get element inet atomos {NARROWED_SET} \\\"{{ 8.8.8.8 }}\\\" >/dev/null && ! nft get \
         element inet atomos {NARROWED_SET} \\\"{{ 255.255.255.254 }}\\\" 2>/dev/null && [ $m -lt \
         90000 ]' || exit 1; done\"]\n"
    )
}

/// The guarding gateway's pool: its first and only, with no dataset of its
/// own, on which each place its services keep state in is a dataset of
/// its own (decision 0094) -- one virtual disk, which the hypervisor keeps.
pub(crate) const POOL: &str = "pools:\n  - name: state\n    capacity: 1GiB\n    disks: 1\n    \
                    mirrored: false\n";
