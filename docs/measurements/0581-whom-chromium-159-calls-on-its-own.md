# 0581 -- Whom Chromium 159 calls on its own, with nobody at it

**Date:** 2026-12-31 (block chromium1; roadmap M12.3)
**Question:** Q-153 asks that Chromium's connections to Google be
documented and measured with each version. Which connections does atomos's
own build of Chromium 159 attempt by itself -- on a person's first start
with a fresh profile, on its next start, and as the kiosk starts it -- and
to whom; does it fetch an on-device model, and what of it; and which of the
three services measurement 0042 left (Chromium 155 from Debian) are still
there? The list is the first of the release claim browserdesign §4.7 names:
a destination outside it in a later version is a finding the release names.
**Answer:** **Every attempt went to Google, and to nothing else: five
names on a person's start, one in the kiosk.** A fresh profile with no
switch asks, within its first two minutes and then no more in ten:
`clients2.google.com` for the time (over plain HTTP), `update.googleapis.com`
for 22 components, the on-device models' manifest among them (and, when
TLS fails, the same request again over plain HTTP, carrying the machine's
kernel version, processor features and memory), `www.google.com` for the
new tab page's doodle, bar, AI-mode eligibility, empty-query suggestions
and search warm-up (also over QUIC), `redirector.gvt1.com` for the English
spelling dictionary, and `safebrowsing.googleapis.com` for Safe Browsing's
hash lists, after 100-111 s. Its second start asks the same. **The kiosk,
with its unit's switches and its managed policy, asks one thing:**
`www.google.com/async/folae`, the omnibox's AI-mode eligibility, at once,
for which no switch of its unit and no policy of its file stands. **The
on-device models' manifest is asked for at once, on demand:** the browser
asks for it by itself in its first second. Whether a model then comes, and
how large, on a machine with a line is not measured: the lab answers no
request (hermetic), so no download could follow here, whatever the browser
would do with Google's answer. Of the three services
measurement 0042 left in Debian's Chromium 155, none is reached by atomos's
159 in the kiosk -- no account list, no component check (disabled, now
for the check too), no messaging service --, and on a person's start the
account list and the messaging service are absent too; the build carries
no Google API key (its requests send `key=dummytoken`).

---

## Input

- **The program:** the same `chrome` as [measurement 0580](0580-chromium-s-javascript-jit-on-off-and-its-optimisers-off.md)
  (Chromium 159.0.8154.112 in the recipe's configuration, rebuilt in
  chromiumbuild's lab way), laid as the recipe lays it at
  `/usr/lib/chromium/chromium`, with `/etc/chromium/policies/managed/atomos.json`
  (`AuthSchemes`) as every image's browser has it.
- **Three starts, each with a profile of its own:**
  - `desktop-first`: a person's first start, a profile never used, no
    switch of atomos's (the start page Chromium chooses), 600 s;
  - `desktop-again`: the same profile started again, 300 s;
  - `kiosk`: the kiosk as its image starts it -- the unit's switches
    (`crates/atomos-modules/tests/golden/kiosk/example.txt:176`: `--kiosk
    --no-first-run --no-default-browser-check --noerrdialogs
    --disable-background-networking --disable-component-update
    --disable-features=NetworkTimeServiceQuerying --password-store=basic
    --enable-auto-reload`) and the kiosk module's managed policy (the
    same golden, lines 1-44: 42 policies, `ComponentUpdatesEnabled` false
    among them), its allow list pointed at the lab's page -- on a page the
    lab serves, 480 s.
  In every start `--ozone-platform=headless` stands for the compositor's
  Wayland, which the lab has not, and `--password-store=basic` for the
  person's keyring (no Secret Service in the lab); neither asks the network
  anything.

## Hardware

atomos-build16, the machine of
[measurement 0580](0580-chromium-s-javascript-jit-on-off-and-its-optimisers-off.md)
("Hardware"): an Azure `Standard_D64ads_v7` VM, 64 virtual processors,
251 GiB, Linux 6.12.123+deb13-amd64. What a browser attempts does not
depend on the machine, except the facts it reports of it (below).

## Method

**Hermetic, and the driver is the network.** Each start runs in a network
namespace of its own whose one interface is the loopback, with every IPv4
and IPv6 address made local to it (`ip route add local 0.0.0.0/0 dev lo`,
`ip -6 route add local ::/0 dev lo`): nothing can leave the machine, and an
attempt to any address arrives at the driver (`capture.py` of the lab, see
"Reproducing"):

- **DNS:** `/etc/resolv.conf` names `127.0.0.1`, where the driver answers
  every `A` question with an address of its own, one per name from
  `10.200.0.0/16` (so that each later connection names its destination),
  and every other question with no answer; each question is logged.
- **TCP:** listeners on every address at port 443 (the TLS ClientHello read
  and logged -- its server name and ALPN -- then the connection closed:
  nothing is decrypted, no certificate is offered), 80 (the request line,
  headers and body logged, then `503`) and 5228 (the first bytes' length).
  Any other port is refused by the kernel and seen in the frames.
- **Frames:** `tcpdump -i any` over the whole namespace, every frame kept.
- **Chromium's own record** (each start's whole command line is the first
  line of its file under "Raw numbers"): its NetLog
  (`--log-net-log=... --net-log-capture-mode=IncludeSensitive`), every URL a
  request was started for, which names the path of a request the driver
  only saw as a name; and its log at verbosity 1 for the component
  updater, the update client, the optimisation guide, the on-device model,
  variations, GCM and network time (`--vmodule=`).

What is measured is what the browser **attempts**: nothing it asks is
answered as Google would answer, so a second request that only follows a
first answer (a download after an update check) is not reached, unless it
is made without one. That is the release claim's shape (browserdesign
§4.7: every attempt classified), and it keeps the lab from talking to
Google at all.

## Raw numbers

Per start, every name asked, every attempt and every URL: the files
beside this record, [desktop-first.txt](0581-whom-chromium-159-calls-on-its-own/desktop-first.txt),
[desktop-again.txt](0581-whom-chromium-159-calls-on-its-own/desktop-again.txt)
and [kiosk.txt](0581-whom-chromium-159-calls-on-its-own/kiosk.txt) (what
the lab's `classify.py` wrote; the request bodies whole). In short:

```
                          desktop-first (600 s)  desktop-again (300 s)  kiosk (480 s)
DNS names asked           5                      5                      1
  clients2.google.com     0.1 s                  0.1 s                  -
  update.googleapis.com   0.2 s                  0.1 s                  -
  www.google.com          0.2 s                  0.1 s                  0.2 s
  redirector.gvt1.com     0.1 s                  0.1 s                  -
  safebrowsing.googleapis.com 111.2 s            100.1 s                -
TCP SYN, by destination   443: www 10, update 8, the same            www 2
                          redirector 2, safebrowsing 2;
                          80: update 2, clients2 1
UDP (QUIC), www:443       13 frames              13 frames              1 frame
TLS ClientHellos (SNI)    22, ALPN h2,http/1.1   22                     2
HTTP in the clear         3                      3                      0
last attempt              111.2 s                100.1 s                0.2 s
any other destination     none                   none                   none
```

The addresses, each with what the release asks it for (file and line at
the tag 159.0.8154.112):

| Destination | URL | What asks | When |
| --- | --- | --- | --- |
| `clients2.google.com:80` | `GET /time/1/current?cup2key=...` | the network time (`components/network_time/network_time_tracker.cc:158`, `http://` in the source) | at start |
| `update.googleapis.com:443`, then `:80` | `POST /service/update2/json?cup2key=...` | the component updater (`components/component_updater/component_updater_url_constants.cc:18` and its plain fallback `:21`): first the on-device models' manifest alone, on demand; at 60 s all 22 components | at start; 60 s; then every 5 h (its own log) |
| `www.google.com:443` and udp/443 | `/`, `/async/ddljson`, `/async/newtab_ogb`, `/async/folae`, `/complete/s?client=chrome-omni&...&sugkey=dummytoken`, `/search/warmup.html` | the new tab page's doodle (`components/search_provider_logos/google_logo_api.cc:47`) and One Google Bar (`chrome/browser/new_tab_page/one_google_bar/one_google_bar_loader_impl.cc:42`), the AI mode's eligibility (`components/omnibox/browser/aim_eligibility_service.cc:103`), suggestions for an empty query (`components/search_engines/template_url.cc:1619`), the search warm-up (`chrome/browser/chrome_content_browser_client.cc:1573`) | at start |
| `redirector.gvt1.com:443` | `/edgedl/chrome/dict/en-us-10-2.bdic` | the spelling dictionary (`chrome/browser/spellchecker/spellcheck_hunspell_dictionary.cc:281`) | at start |
| `safebrowsing.googleapis.com:443` | `/v5/hashLists:batchGet?...&key=dummytoken` | Safe Browsing's lists (`components/safe_browsing/core/browser/db/v5_update_protocol_manager.cc:191`) | after 100-111 s |

**The 22 components** of the check at 60 s, each by the installer its id
is made from (the SHA-256 of its public key in the release): the
on-device models' manifest `ceofaddefefcbblgcgnibnonglccbfja`
(`chrome/browser/component_updater/optimization_guide_on_device_model_installer.cc:95`),
the subresource filter, optimisation hints, on-device head suggestions,
the actor safety lists, trust-token key commitments, Indigo, the SSL error
assistant, the CRLSet, the PKI metadata, the file-type policies, safety
tips, the dictation connector, origin trials, crowd deny, hyphenation,
zxcvbn's data, MEI preload (the one the build ships, version
1.0.7.1652906823), the amount-extraction regexes, the captcha providers,
the WebAssembly text-to-speech engine and the geolocation permission
predictions model (ids and files in [desktop-first.txt](0581-whom-chromium-159-calls-on-its-own/desktop-first.txt)'s
request body; the names from the installers under
`chrome/browser/component_updater/` and
`components/component_updater/installer_policies/`, and
`components/metrics/component_metrics_provider.cc:177-178` for the last).
The request names the machine as well: `"os":{"platform":"Linux","version":"6.12.123+deb13-amd64","arch":"x86_64"}`,
`"hw":{"physmemory":252,"avx":true,...}`, the product's version and the
language.

**In the kiosk** the component updater says "update checks are disabled"
(`components/component_updater/component_updater_service.cc:183`) and the
on-device model's on-demand update fails at once (error 9); nothing of the
time, the lists, the dictionary or the new tab page is asked. Its one
attempt is the AI mode's eligibility.

## What the numbers say

**Everything goes to Google, and the person's browser asks five things of
it on its own.** None of them is needed to show a page: the time (which the
machine has from its own NTS-checked clock), the component updates (which
atomos's images carry in the build or not at all), the new tab page's
Google parts, the spelling dictionary (which an image can lay), and Safe
Browsing's lists (decided.md: Google's Safe Browsing only through an atomos
relay, browserdesign question 1). The engine host of atomos's own browser
(browserdesign §4.7) has none of them; this list is what its release claim
compares against: a destination outside the table is a finding.

**Two requests go in the clear.** The time is asked over plain HTTP by the
source's own address, and the component check falls back to plain HTTP when
HTTPS fails (here because the lab answers no TLS; on a network that blocks
or intercepts TLS the same). Both are signed by CUP (the `cup2key` and
`cup2hreq` parameters), not encrypted: an observer on the path reads the
machine's kernel version, processor features, memory size, language and
every component it holds.

**The on-device model's manifest is asked for; the model is not measured.**
The manifest of the
on-device models (`ceofaddefefcbblgcgnibnonglccbfja`) is requested on demand
in the first second of every start and again with every component check;
the model itself, which the installer lays in `OptGuideOnDeviceModel`
(`chrome/browser/component_updater/optimization_guide_on_device_model_installer.cc:79`),
could come only with an answer, which a hermetic lab does not give, so its
size is not measured here: that would need Google's answer, which this
measurement deliberately does not ask. The browser's log says the
on-demand update failed (error 5, `desktop-first.txt:87`). In the same
millisecond the on-demand updates of speech recognition's SODA and its
language pack fail too (`soda_component_installer.cc:101`,
`soda_language_pack_component_installer.cc:87`, the same directory), with
no request of their own on the wire. In the kiosk the component updater
is off, and the model's request fails at once (error 9).

**The kiosk keeps one connection.** `--disable-background-networking`,
`--disable-component-update`, `NetworkTimeServiceQuerying` off and the
kiosk's 42 policies leave `https://www.google.com/async/folae`, the
omnibox's AI-mode eligibility (`aim_eligibility_service.cc:103`), made at
start. No switch the unit has and no policy its file writes reaches it; it
is a finding for the kiosk's owner (desktopkiosk, 05-webmodule), not mended
here.

**Against measurement 0042** (Debian's Chromium 155 as a kiosk, after the
cut): `accounts.google.com`, `update.googleapis.com` and Google's messaging
service (`android.clients.google.com`, `mtalk.google.com:5228`) are gone in
atomos's 159 -- the update check by the component updater's own off switch,
which in 155 left the check standing; the account list and the messaging
service also on a person's start. The build has no Google API key (Chromium's
requests carry its placeholder, `dummytoken`), as atomos's recipe sets none;
that those services start only with a key is likely but not proven here. The
AI mode's eligibility check is new against 0042.

## Reproducing

The lab lives outside the repository, as chromiumbuild's did:
`~/tcc/atomos-chromium1-lab` on the coordinator's machine (`build.sh`,
`inner.sh`, `run.sh`, `enter.sh`, `inner-run.sh`, `capture.py`,
`classify.py`, the policies and the kiosk's page). It is archived as it
ran, with the benchmarks' fetcher, at
`~/tcc/measurement-labs/chromium1-lab.tar`, SHA-256 `779d67653c9e351dade24fe6ae661be963155026b7148676def4d70634174232` (a tar of
`atomos-chromium1-lab/` and `atomos-chromium1-bench/`, its members sorted,
owner 0, times 2026-12-31 00:00 UTC). Measuring each new version of
Chromium against this list -- Q-153's "measured with each version", the
release claim of browserdesign §4.7 -- is 02-webengine1's to carry
(roadmap M12.3). From it, on one build VM:

```
VM_HOST=<vm> VM_RUN_TIMEOUT=21000 vm-run.sh ~/tcc/atomos-chromium1-lab -- bash build.sh
VM_HOST=<vm> vm-run.sh ~/tcc/atomos-chromium1-lab -- bash run.sh capture capture
```

`build.sh` checks the release and NSS against their pins, builds in a
throwaway Debian 13 root and keeps the run-time files; `run.sh` makes the
session's root, enters it and runs `capture.py`, which starts each scenario
in `unshare --net` and writes `events.jsonl`, `all.pcap`, `chrome.log` and
`netlog.json` per scenario, then `classify.py` its `summary.txt`. Another
browser -- the engine host of atomos's own -- is measured by the same
scenarios with `BROWSER=<its program>`. Ran 2026-12-31 07:07-07:31 UTC on
atomos-build16 (Linux 6.12.123+deb13-amd64), beside the sessions of
[measurement 0580](0580-chromium-s-javascript-jit-on-off-and-its-optimisers-off.md).
