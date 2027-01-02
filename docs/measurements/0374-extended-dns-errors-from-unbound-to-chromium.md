# 0374 -- Extended DNS Errors from Unbound to Chromium

**Date:** 2026-12-25
**Question:** Can a name the DNS threat feeds refuse (decision 0089) be
explained to the person who asked for it by Extended DNS Errors (RFC
8914), as the owner approved on 2026-12-24 (D-20261224-1434-23, roadmap
M5.199): does Unbound, as an image runs it, put a reason into a refused
answer, and does the browser an image carries ask for one and show it?
And beside it: does a machine's own Unbound, forwarding as every atomos
Unbound does, pass an upstream's reason on to its client, and does it tell
anybody else what was asked (RFC 9567's error reports)?
**Answer:** Not with the programs as their projects release them.
**Unbound 1.26.3 attaches no Extended DNS Error to an answer a response
policy zone decides** -- refused by the name asked or by an address in the
answer, under the action atomos writes (`rpz-action-override: nxdomain`;
the other actions were not measured) -- **nor to an answer of any
`local-zone` type**; with `ede: yes` it
attaches one where it has a reason of its own: 18, Prohibited, to a client
its access control refuses; 6, DNSSEC Bogus, to a forged answer; 10,
RRSIGs Missing, to a signed answer it stripped an address from. **Chromium
156 asks without EDNS** from its own resolver, so no resolver can tell it
anything; with its experiment `UseStructuredDnsErrors` it asks with an
empty EDE option, but **its error page is the same for an answer with
EDE 15, Blocked, with a text, with a structured text, or with no EDE at
all**, over plain DNS and over DNS over HTTPS in secure mode alike. The C
library hands an EDE to no program. **A forwarding Unbound drops an
upstream's EDE**: an upstream's NXDOMAIN with EDE 15 reaches the client as
NXDOMAIN without one. **With `dns-error-reporting: yes` it reports a
refusal it explains to the agent the answer names, through its upstream**
(`_er.1.<name>.<code>._er.<agent>`, TXT); with `no`, nothing.

---

## Input and hardware

- **Hardware:** Azure build VM `atomos-build19`: AMD EPYC 9V45, 64 vCPUs,
  251 GiB of memory, Linux 6.12.122+deb13-cloud-amd64 (Debian 13), shared
  with other lanes' work. Nothing here is timed.
- **Python:** 3.13.5, the build VM's, for the measurement's own resolvers
  (standard library alone).
- **Programs:** Unbound 1.26.3-0+deb13u1 and `dig` (BIND 9.20.30) as
  `ci/oracles/packages.lock` pins them, laid out by `cargo xtask oracles
  lay` (decision 0077); Chromium 156.0.8078.159-1~deb13u1, the build VM's
  own (`ci/tools.tsv`).

## Unbound

**Method.** The threats module's oracle
(`unbound_refuses_what_a_feed_lists_and_lets_through_what_is_allowed`,
`crates/atomos-modules/tests/threats.rs`) runs the club router's Unbound on
what the build writes, the feeds' zones as the fetcher keeps them, in a
namespace of its own, and asks with `dig` from each network. For the
measurement its world's fragment was given `ede: yes` and five local zones,
one of each refusing type, and `access-control: 192.168.20.0/24 refuse`;
each answer's `; EDE:` lines were printed beside its status and flags.

| Asked | Answer | EDE |
| --- | --- | --- |
| A name URLhaus's zone lists | NXDOMAIN, `aa`, no `ra` | none |
| A name whose answer holds an address Feodo Tracker lists | NXDOMAIN, `ra` | none |
| The canary of a feed | NXDOMAIN, `aa`, no `ra` | none |
| `always_refuse`, `refuse` local zones | REFUSED | none |
| `always_nxdomain`, `static` local zones | NXDOMAIN | none |
| `always_null` local zone | NOERROR, `0.0.0.0` | none |
| A client `access-control` refuses | REFUSED | 18 (Prohibited) |
| A name never refused, whose resolver the namespace cannot reach | SERVFAIL | none |

`strings` of the program holds RFC 8914's names of the codes, `Blocked`
and `Filtered` among them, as the table it prints them from; the manual
page names `ede`, `ede-serve-expired` and `dns-error-reporting` and nothing
of a response policy. NLnet Labs' issue 1191 ("When RPZ kicks in, no
related EDE is included", read by archreview-r39 on 2026-12-23) asks for
it. A change of atomos's own to Unbound is ruled out by decision 0300
point 1.

Asked by the validating oracle of `atomos-testd`
(`unbound_validates_the_world_it_forwards_to_and_refuses_it_under_another_key`)
with the module's configuration, `ede: yes` among it: the forged name is
SERVFAIL with 6 (DNSSEC Bogus) under either key; the rebinding name, its
private address stripped, SERVFAIL with 10 (RRSIGs Missing) under the
world's key; every name, under another key, 6.

## Chromium

**Method.** A resolver of the measurement's own on `127.0.0.1:53` (UDP and
TCP) and, for DNS over HTTPS, on `https://127.0.0.1:8443/dns-query` (TLS
with a certificate of its own, HTTP/1.1), in a user, network, mount and
PID namespace with a loopback and a dummy uplink holding a default route,
`/etc/resolv.conf` naming it and `/etc/nsswitch.conf` saying `hosts: files
dns`. It answers `blocked.example` NXDOMAIN with EDE 15 and a text naming
a feed, `sde.example` NXDOMAIN with EDE 15 and a structured text
in the IETF draft's form,
`plain.example` NXDOMAIN without EDE, and every other name with
`127.0.0.1`; it records each question's EDNS options. Each EDE option it
writes is option code 15, its length, the INFO-CODE in two bytes and the
EXTRA-TEXT in UTF-8 (RFC 8914 section 2), in an OPT record of class 1232
and TTL 0:

| Name | RCODE | INFO-CODE | EXTRA-TEXT |
| --- | --- | --- | --- |
| `blocked.example` | 3 (NXDOMAIN) | `00 0f` (15) | `listed by URLhaus: malware download (atomos dns why blocked.example)` |
| `sde.example` | 3 | `00 0f` | `{"c": ["mailto:` + a contact under RFC 2606's `club.example` + `"], "j": "malware", "s": 1, "o": "atomos club router"}` |
| `plain.example` | 3 | none (an OPT without options) | -- |
| any other | 0, one A record `127.0.0.1`, TTL 30 | none | -- |

Chromium is started headless with `--remote-debugging-pipe` for each name
and asked, by the DevTools protocol, for its page's text and HTML 4 and 30
seconds after the start. DNS over HTTPS is set by managed policy, a tmpfs
mounted over `/etc/chromium` holding
`/etc/chromium/policies/managed/probe.json`:

```json
{"DnsOverHttpsMode": "secure", "DnsOverHttpsTemplates": "https://127.0.0.1:8443/dns-query{?dns}"}
```

and the endpoint's certificate made by

```text
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout key.pem
  -out cert.pem -days 2 -subj /CN=resolver.test -addext subjectAltName=IP:127.0.0.1,DNS:resolver.test
```

(`--ignore-certificate-errors` lets Chromium take it). It answers GET
(`?dns=`, base64url) and POST alike, `application/dns-message`, with the
answers above. The probe,
[probe-ede.py](0374-extended-dns-errors-from-unbound-to-chromium/probe-ede.py),
and the forwarding one,
[probe-report.py](0374-extended-dns-errors-from-unbound-to-chromium/probe-report.py),
are the lab's as they ran; the tables here are what it answers.

| Chromium | Its questions | Its page, for all three names |
| --- | --- | --- |
| As released, plain DNS | A and HTTPS records from its own resolver, **no EDNS**; then the C library's | "Check if there is a typo in <name>", `DNS_PROBE_FINISHED_NXDOMAIN` |
| `--enable-features=UseStructuredDnsErrors`, plain DNS | EDNS with an empty EDE option; after NXDOMAIN the C library's, without EDNS | the same |
| As released, DNS over HTTPS, secure | EDNS with padding | "Diagnosing the problem", then `DNS_PROBE_FINISHED_NO_INTERNET` |
| `UseStructuredDnsErrors`, DNS over HTTPS, secure | EDNS with an empty EDE option and padding | the same |

No page's text or HTML holds the code, its name or the resolver's text.
The flag's own description in the program reads: "signals support for
Structured DNS Errors when sending DNS requests, renders Extended DNS Error
codes on the net error page when applicable, and interprets filtering
details provided via draft-nottingham-public-resolver-errors-02"; the
locale's strings hold no text about a resolver that blocks or filters.
When a rendering applies was not found; the program alone does not say.

Beside the question: Chromium asked for `clients2.google.com`,
`update.googleapis.com` and `redirector.gvt1.com` at each start, under
`--disable-background-networking` (roadmap M12.80's subject).

## A forwarding Unbound: an upstream's reason, and reports

**Method.** The pinned Unbound, run from the laid tree by `chroot`
(`/dev` bound into it) in a user, network, mount and PID namespace, with
this configuration -- what every atomos Unbound is in the parts asked
about: every name forwarded, nothing iterated, `ede: yes`:

```text
server:
    interface: 127.0.0.1
    do-ip6: no
    username: ""
    chroot: ""
    pidfile: ""
    use-syslog: no
    logfile: ""
    verbosity: 1
    module-config: "validator iterator"
    trust-anchor: "signed.example. DS 12345 8 2 49FD46E6C4B45C55D4AC69CBD3CD34AC1AFE51DE5A5B2AEEC2F5D3D9F3D7B6A1"
    do-not-query-localhost: no
    qname-minimisation: no
    ede: yes
    dns-error-reporting: <no, then yes>
remote-control:
    control-enable: no
forward-zone:
    name: "."
    forward-addr: 127.0.0.2
```

Its upstream, the measurement's own resolver on `127.0.0.2:53` (UDP),
records every question and answers: `explained.example` NXDOMAIN with EDE
15 and `listed by URLhaus`; `broken.example` REFUSED with a Report-Channel
option (code 18, the name `agent.example` in wire form, RFC 9567 section
6.2); every name under `signed.example`, which the resolver holds a key for,
one unsigned A record `192.0.2.8` with the same Report-Channel option; a
name beginning `_er.` NXDOMAIN; any other one A record `192.0.2.7`. The
host's `dig +time=2 +tries=1 @127.0.0.1 <name>` asks each; the questions
the upstream heard are read three seconds after the last answer.

| Asked by the client | The client is told | The upstream is asked, `no` | The upstream is asked, `yes` |
| --- | --- | --- | --- |
| `explained.example` | NXDOMAIN, **no EDE** | the name | the name |
| `broken.example` | SERVFAIL, no EDE | the name, five times | the name, five times |
| `www.signed.example` | SERVFAIL, EDE 9 (DNSKEY Missing) | the name, the zone's DNSKEY, `_ta-3039.signed.example` | the same, **and `_er.1.www.signed.example.9._er.agent.example` TXT** |
| `fine.example` | NOERROR | the name | the name |

So an upstream's reason does not reach a client of a machine's own Unbound,
and a report goes out only for a refusal Unbound explains itself, with the
name asked in it. The test daemon's oracle
(`unbound_validates_and_reports_a_refusal_to_no_agent_its_answer_names`)
holds the module's own configuration to the second: the world's forged
answer names an agent, and the world is asked for nothing but the names
the client needed; told `dns-error-reporting: yes`, it is asked for
`_er.1.bogus.example.6._er.agent.example`.

## Command lines

On `atomos-build19`, each from the root of a checkout of the block's tree,
with `L=docs/measurements/0374-extended-dns-errors-from-unbound-to-chromium`:

```text
cargo xtask oracles lay
ATOMOS_ORACLES=<the laid directory> cargo test --locked -p atomos-modules --test threats -- --ignored unbound_refuses
ATOMOS_ORACLES=<the laid directory> cargo test --locked -p atomos-testd --bin atomos-testd -- --include-ignored unbound_validates --nocapture
unshare --map-root-user --net --mount --pid --fork --kill-child --mount-proc python3 -I -u $L/probe-ede.py plain-nsswitch
ATOMOS_PROBE_WAIT=4 unshare --map-root-user --net --mount --pid --fork --kill-child --mount-proc python3 -I -u $L/probe-ede.py plain-nsswitch doh
ATOMOS_PROBE_WAIT=30 unshare --map-root-user --net --mount --pid --fork --kill-child --mount-proc python3 -I -u $L/probe-ede.py plain-nsswitch doh
ATOMOS_ORACLES=<the laid directory> unshare --map-root-user --net --mount --pid --fork --kill-child --mount-proc python3 -I -u $L/probe-report.py
```

`<the laid directory>` was `target/oracles/5c215df7627841df` of the
checkout on the VM, the hash `cargo xtask oracles lay` printed for
`ci/oracles/packages.lock` at develop cdf07dda3a.

with Chromium started by the probe as

```text
chromium --headless=new --no-sandbox --user-data-dir=<scratch> --disable-background-networking
  --disable-breakpad --disable-crash-reporter --no-first-run --disable-gpu --remote-debugging-pipe
  [--ignore-certificate-errors] [--enable-features=UseStructuredDnsErrors] http://<name>/
```

Each case ran in one to three runs, alike: what is recorded is what a
program does with a given answer, which does not vary between runs; the
questions' order and count did not differ between the names of one case.

## What it decides

- Every Unbound atomos writes says `ede: yes`, so that the reasons it has
  reach the client that asked, and `dns-error-reporting: no`, so that no
  report tells a zone's agent what was asked (roadmap M5.199), each claimed.
- On a machine whose own Unbound forwards to the project's router, a reason
  the router's Unbound gave would not reach the machine's client: the
  machine's own Unbound must give it, which it can as every machine that
  asks upstream runs the feeds' zones itself (decision 0089).
- A blocked name's reason reaching the person needs Unbound to say it and a
  program on the person's machine to read and show it; neither exists in
  the releases above. How it is to reach the person is the owner's
  question (M5.199).
