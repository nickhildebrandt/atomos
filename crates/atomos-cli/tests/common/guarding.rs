// SPDX-License-Identifier: Apache-2.0

//! The gateway that refuses what the DNS threat feeds list (decision 0089)
//! and narrows a page to countries (decision 0092), as the acceptance tests
//! change the gateway fixture into it: the name it lets through, the page,
//! its organisation's TAXII 2.1 collection (roadmap M5.175), its operator's
//! tests of the threat protection, and the pool it keeps its state on
//! (decision 0094) -- what `tests/validate.rs` validates too.

/// The name let through, which the world answers at the address the feed
/// lists, and why: the project's `allowances`, for every client of the
/// gateway.
pub(crate) const ALLOWANCE: &str = "allowances:
  - name: allowed.example
    because: the test's own name, at the address the feed lists
";

/// A page the internet reaches from the fifteen countries of the largest
/// networks alone (decision 0092), the biggest selection a project
/// realistically narrows to -- 176,827 prefixes in DB-IP's database of
/// December 2026 -- so that every start and reload of the ruleset loads the
/// most a narrowing asks: socat, Debian's, accepting on the port and
/// answering nothing -- the set of its countries filled from the database
/// the image carries, which the world does not serve a version of. It
/// speaks no protocol of atomos's catalogue, and says so, `tcp/8443`:
/// what the internet reaches of it is held until acknowledged
/// ([`NARROWED_ACKNOWLEDGED`]).
pub(crate) const NARROWED: &str = "
services:
  - name: page
    package: socat
    command: [/usr/bin/socat, \"TCP-LISTEN:8443,fork,reuseaddr\", \"OPEN:/dev/null\"]
    speaks: [tcp/8443]
    reachable_from: [uplink]
    countries: [AU, BR, CA, DE, ES, FR, GB, HK, IN, JP, NL, PL, RU, SG, US]
";

/// [`NARROWED`]'s page acknowledged where the internet reaches it: software
/// the catalogue does not describe, judged by nobody (Q-336, Q-479), and
/// what it is said -- and acknowledged untested, a stand-in with no
/// behaviour of its own (decision 0277 §9, `application-without-tests`).
/// The digests of their facts: the framed digest (`digest::framed`, domain
/// "atomos finding facts") of "reached-from-the-internet", "service page",
/// "speaks: tcp/8443", and of "application-without-tests", "page",
/// "services.page: port tcp/8443 uplink; unit page.service", as an
/// independent implementation (Python's hashlib over the length-prefixed
/// fields) computes them.
pub(crate) const NARROWED_ACKNOWLEDGED: &str = "  - warning: reached-from-the-internet
    subject: service page
    digest: cca2a4a036f0729fba4152c390ad0e818307d6f599615399f2578b0d29bc3ac0
    because: a stand-in that accepts and answers nothing, for the narrowing to countries alone
  - warning: application-without-tests
    subject: page
    digest: f21457e91d770cebc390d5ca60733ba288e7a8c06802824b3ca6d07ff0dcbcae
    because: a stand-in that answers nothing has no behaviour to test; the acceptance test asks its narrowing
";

/// The set of [`NARROWED`]'s countries.
const NARROWED_SET: &str = "countries.au.br.ca.de.es.fr.gb.hk.in.jp.nl.pl.ru.sg.us";

/// The organisation's TAXII 2.1 collection the gateway fetches beside the
/// public feeds (roadmap M5.175), at a host the world serves it at.
pub(crate) const COLLECTION_URL: &str =
    "https://cti.example.org/taxii2/api1/collections/91a7b528-80eb-42ed-a74d-c6fbd5a26116/";

/// The vault entry the collection's credentials are in, and the account
/// and password they are, as HTTP Basic sends them -- which the world asks
/// for none of.
pub(crate) const COLLECTION_ENTRY: (&str, &str) = ("cti", "atomos:the test's own password");

/// The collection first among the project's threats, its credentials in
/// [`COLLECTION_ENTRY`]'s vault entry.
pub(crate) fn collection() -> String {
    format!(
        "  - collection: {COLLECTION_URL}  # the organisation's own indicators\n    key: vault:{}\n",
        COLLECTION_ENTRY.0
    )
}

/// What the fetcher knows of Feodo Tracker's kept version.
const KEPT: &str = "/var/lib/atomos-feeds/feodo.kept";

/// What the fetcher knows of the collection's kept version.
const COLLECTION_KEPT: &str = "/var/lib/atomos-feeds/collection.kept";

/// Until the fetcher has kept the collection's first version, a minute at
/// the most.
const COLLECTED_YET: &str = "n=0; until [ -s /var/lib/atomos-feeds/collection.rpz ]; do \
                             n=$((n + 1)); [ $n -lt 60 ] || exit 1; sleep 1; done";

/// Until the fetcher has kept its first version, a minute at the most.
const FETCHED: &str = "n=0; until [ -s /var/lib/atomos-feeds/feodo.rpz ]; do n=$((n + 1)); \
                       [ $n -lt 60 ] || exit 1; sleep 1; done";

/// The fetcher started for a run of its own, begun after what the test
/// changed, and waited for until that run ended (`service-manager run`,
/// [`atomos_config::expectations::fresh_run`]): a run its timer or its
/// retry began is waited out first, never joined -- a start queued as the
/// test before's run ended began one on 2026-12-27, and a start joined it.
/// Its count of starts forgotten first: the tests start it one after
/// another, faster than systemd's start limit of five in ten seconds
/// allows, which a machine's timer never does (as testd forgets it before
/// each break). Within a minute: a run under way and the test's own each
/// end in under a second against the test's world, and a loaded host's
/// minute is what the tests' other waits allow ([`FETCHED`]).
fn fetch() -> String {
    format!(
        "{{ systemctl reset-failed atomos-feeds.service; {}; }}",
        written(&atomos_config::expectations::fresh_run::started(
            "atomos-feeds.service",
            60
        ))
    )
}

/// The firewall's sets filled again by a run of their own, begun after the
/// fetch -- never one the fetch's loader began before -- their count of
/// starts forgotten first, as [`fetch`]'s.
fn fill() -> String {
    format!(
        "{{ systemctl reset-failed atomos-feeds-sets.service; {}; }}",
        written(&atomos_config::expectations::fresh_run::started(
            "atomos-feeds-sets.service",
            60
        ))
    )
}

/// Shell words as a test's command in the configuration writes them: the
/// shell's `${` as `$${`, the configuration's own spelling of those
/// characters, where `${` begins a variable of its (docs/schema/rules.md).
fn written(words: &str) -> String {
    words.replace("${", "$${")
}

/// What the fetcher knows of Spamhaus DROP's kept version.
const DROP_KEPT: &str = "/var/lib/atomos-feeds/drop.kept";

/// Until the firewall's sets were filled from DROP's first version kept, a
/// minute at the most.
const LOADED: &str = "n=0; until nft get element inet atomos blocked.drop '{ 192.0.2.4 }' \
                      >/dev/null 2>&1; do n=$((n + 1)); [ $n -lt 60 ] || exit 1; sleep 1; done";

/// The operator's tests the threat protection is asked by. What a unit
/// logs of it is asked by steps (decision 0277 §3): the command, and then a
/// `journal` step of the unit's lines since the command -- asked once the
/// machine settled after it, every derived claim held again, by when
/// journald has read the unit's line from its stream. A read in the command
/// raced it, and the threat tests failed so in the effect stage (2026-12-20,
/// 2026-12-21: the refusal read before unbound's line of it was in). Where
/// one feed's host alone is made unreachable, the line asked for is that
/// feed's failed fetch -- its own, not the other's -- and that the version
/// before is kept, the command asks of what still refuses: the name still
/// answered NXDOMAIN, the address still in the firewall's set.
///
/// Each test of steps is taken in a world of its own, the gateway booted
/// for it as it first came up: a feed made unreachable in one is never so
/// in another, and the order they are written in does not matter.
pub(crate) fn tests() -> String {
    format!(
        "{}{}{}",
        feodo_tests(),
        collection_tests(),
        firewall_tests()
    )
}

/// The tests of Feodo Tracker's refusals and its kept versions.
fn feodo_tests() -> String {
    let (listed, address) = atomos_config::expectations::world::LISTED;
    let address = std::net::Ipv4Addr::from(address);
    let fetch = fetch();
    format!(
        "  # The world's listed name, answered at an address Feodo Tracker lists:\n\
         \x20 # refused, NXDOMAIN, and the refusal logged under the feed's word.\n\
         \x20 - name: a-listed-answer-is-refused\n\
         \x20   steps:\n\
         \x20     - timeout: 120s\n\
         \x20       command: [/usr/bin/sh, -c, \"{FETCHED}; dig +time=3 +tries=1 {listed} | grep -q \
         'status: NXDOMAIN'\"]\n\
         \x20     - journal: unbound.service\n\
         \x20       contains: \"rpz: applied [feodo] {address}/32 rpz-nxdomain\"\n\
         \x20 # The name let through, at the same address: answered.\n\
         \x20 - name: an-allowed-name-is-answered\n\
         \x20   resolves: allowed.example\n\
         \x20   address: {address}\n\
         \x20   from: private\n\
         \x20 # The feed's host made unreachable and the fetcher started: the\n\
         \x20 # feed's own fetch fails, the version before is kept, and still\n\
         \x20 # refuses.\n\
         \x20 - name: a-failed-fetch-keeps-the-version-before\n\
         \x20   steps:\n\
         \x20     - timeout: 120s\n\
         \x20       command: [/usr/bin/sh, -c, \"{FETCHED}; a=$(getent ahostsv4 feodotracker.abuse.ch | \
         head -n 1 | cut -d ' ' -f 1) && ip rule add to $a unreachable priority 1 && \
         {fetch}; f=$?; ip rule del to $a unreachable priority 1; [ $f = 0 ] && \
         dig +time=3 +tries=1 {listed} | grep -q 'status: NXDOMAIN'\"]\n\
         \x20     - journal: atomos-feeds.service\n\
         \x20       contains: \"feodo: fetching https://feodotracker.abuse.ch/downloads/ipblocklist_recommended.txt: \"\n\
         \x20 # The version kept said to be large, and asked for whole: the world's\n\
         \x20 # one entry is half of it vanished at once, refused, and the version\n\
         \x20 # before still refuses.\n\
         \x20 - name: a-vanished-version-is-refused\n\
         \x20   steps:\n\
         \x20     - timeout: 120s\n\
         \x20       command: [/usr/bin/sh, -c, \"{FETCHED}; sed -i -e 's/^entries .*/entries 4000/' -e \
         '/^tag /d' -e '/^modified /d' {KEPT} && {fetch}; f=$?; sed -i \
         's/^entries 4000$/entries 1/' {KEPT}; [ $f = 0 ] && dig +time=3 +tries=1 {listed} | \
         grep -q 'status: NXDOMAIN'\"]\n\
         \x20     - journal: atomos-feeds.service\n\
         \x20       contains: \"feodo: what was fetched is refused: 1 entries where the version kept has \
         4000: half or more vanished at once\"\n\
         \x20 # A clock's name, never refused, found at the address the feed lists:\n\
         \x20 # the address taken out of the version, said, and out of the\n\
         \x20 # firewall's set, the clock still answered -- and the version\n\
         \x20 # fetched again once the name is the world's again.\n\
         \x20 - name: a-needed-address-is-taken-out-of-a-version\n\
         \x20   steps:\n\
         \x20     - timeout: 180s\n\
         \x20       command: [/usr/bin/sh, -c, \"{FETCHED}; cp /etc/hosts /run/hosts.passed && echo '{address} \
         ptbtime1.ptb.de' >> /run/hosts.passed && mount --bind /run/hosts.passed /etc/hosts && \
         sed -i -e '/^tag /d' -e '/^modified /d' {KEPT} && {fetch}; f=$?; umount /etc/hosts; \
         rm -f /run/hosts.passed; [ $f = 0 ] && dig +time=3 +tries=1 ptbtime1.ptb.de | \
         grep -q 'status: NOERROR' \
         && n=0 && while nft get element inet atomos blocked.feodo '{{ {address} }}' >/dev/null \
         2>&1; do n=$((n + 1)); [ $n -lt 60 ] || break; sleep 1; done && [ $n -lt 60 ]; r=$?; sed \
         -i -e '/^tag /d' -e '/^modified /d' {KEPT}; {fetch} || r=1; n=0; \
         until nft get element inet atomos blocked.feodo '{{ {address} }}' >/dev/null 2>&1; do \
         n=$((n + 1)); [ $n -lt 60 ] || break; sleep 1; done; exit $r\"]\n\
         \x20     - journal: atomos-feeds.service\n\
         \x20       contains: \"feodo: it lists {address}, an address of ptbtime1.ptb.de, which the \
         machine never refuses, which is never dropped: the rest of the version is kept\"\n"
    )
}

/// The tests of the firewall's sets: DROP's list in its set, a failed
/// fetch of DROP keeping it, and the ruleset loading the floor in time.
fn firewall_tests() -> String {
    let address = std::net::Ipv4Addr::from(atomos_config::expectations::world::LISTED.1);
    let (fetch, fill) = (fetch(), fill());
    format!(
        "\x20 # The world's DROP list, the listed address a network of its: in the\n\
         \x20 # firewall's set, beside the canary, and Feodo Tracker's too.\n\
         \x20 - name: the-drop-list-is-in-the-firewall\n\
         \x20   timeout: 90s\n\
         \x20   command: [/usr/bin/sh, -c, \"{LOADED}; nft get element inet atomos blocked.drop \
         '{{ {address} }}' && nft get element inet atomos blocked.feodo '{{ {address} }}'\"]\n\
         \x20 # Spamhaus made unreachable, and its version said to be past its\n\
         \x20 # interval of a day: the fetch fails, the version before is kept, and the\n\
         \x20 # set filled again holds what it held.\n\
         \x20 - name: a-failed-fetch-keeps-the-firewall-s-set\n\
         \x20   steps:\n\
         \x20     - timeout: 120s\n\
         \x20       command: [/usr/bin/sh, -c, \"{LOADED}; a=$(getent ahostsv4 www.spamhaus.org | head -n \
         1 | cut -d ' ' -f 1) && sed -i \\\"s/^fetched .*/fetched $(($(date +%s) - 86500))/\\\" \
         {DROP_KEPT} && ip rule add to $a unreachable priority 1 && {fetch}; f=$?; ip rule del \
         to $a unreachable priority 1; {fill} && [ $f = 0 ] && nft get element inet atomos \
         blocked.drop '{{ {address} }}'\"]\n\
         \x20     - journal: atomos-feeds.service\n\
         \x20       contains: \"drop: fetching https://www.spamhaus.org/drop/drop.txt: \"\n\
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

/// The tests of the organisation's TAXII 2.1 collection (roadmap M5.175):
/// the name it lists refused under its word, and the version before kept
/// where a fetch of it fails and where a version would empty it.
fn collection_tests() -> String {
    let collected = atomos_config::expectations::world::COLLECTED;
    let host = COLLECTION_URL
        .strip_prefix("https://")
        .and_then(|rest| rest.split('/').next())
        .unwrap_or_default();
    let fetch = fetch();
    format!(
        "\x20 # The name the organisation's TAXII 2.1 collection lists: refused,\n\
         \x20 # NXDOMAIN, and the refusal logged under the collection's word.\n\
         \x20 - name: a-collected-name-is-refused\n\
         \x20   steps:\n\
         \x20     - timeout: 120s\n\
         \x20       command: [/usr/bin/sh, -c, \"{COLLECTED_YET}; dig +time=3 +tries=1 {collected} | \
         grep -q 'status: NXDOMAIN'\"]\n\
         \x20     - journal: unbound.service\n\
         \x20       contains: \"rpz: applied [collection] {collected}. rpz-nxdomain\"\n\
         \x20 # The collection's host made unreachable and the fetcher started: its\n\
         \x20 # fetch fails, the version before is kept, and still refuses.\n\
         \x20 - name: a-failed-collection-fetch-keeps-the-version-before\n\
         \x20   steps:\n\
         \x20     - timeout: 120s\n\
         \x20       command: [/usr/bin/sh, -c, \"{COLLECTED_YET}; a=$(getent ahostsv4 {host} | head -n \
         1 | cut -d ' ' -f 1) && ip rule add to $a unreachable priority 1 && {fetch}; f=$?; ip \
         rule del to $a unreachable priority 1; [ $f = 0 ] && dig +time=3 +tries=1 {collected} | \
         grep -q 'status: NXDOMAIN'\"]\n\
         \x20     - journal: atomos-feeds.service\n\
         \x20       contains: \"collection: fetching {COLLECTION_URL}: \"\n\
         \x20 # The collection's kept version said to be large: the world's two\n\
         \x20 # indicators are half of it vanished at once, refused, and the version\n\
         \x20 # before still refuses.\n\
         \x20 - name: a-vanished-collection-is-refused\n\
         \x20   steps:\n\
         \x20     - timeout: 120s\n\
         \x20       command: [/usr/bin/sh, -c, \"{COLLECTED_YET}; sed -i 's/^entries .*/entries 4000/' \
         {COLLECTION_KEPT} && {fetch}; f=$?; sed -i 's/^entries 4000$/entries 2/' \
         {COLLECTION_KEPT}; [ $f = 0 ] && dig +time=3 +tries=1 {collected} | grep -q 'status: \
         NXDOMAIN'\"]\n\
         \x20     - journal: atomos-feeds.service\n\
         \x20       contains: \"collection: what was fetched is refused: 2 entries where the version \
         kept has 4000: half or more vanished at once\"\n"
    )
}

/// The guarding gateway's pool: its first and only, with no dataset of its
/// own, on which each place its services keep state in is a dataset of
/// its own (decision 0094) -- one virtual disk, which the hypervisor keeps,
/// as large as the least the gateway's places, its journal and its
/// headroom are kept in below the room watch's bound
/// (`atomos_config::schema::Config::least_member`) and the next whole
/// gibibyte above it.
pub(crate) const POOL: &str = "pools:\n  - name: state\n    capacity: 2GiB\n    disks: 1\n";
