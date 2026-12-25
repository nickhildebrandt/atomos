# 0376 -- The scheduled renewal's media-flow classifier against recorded calls (R5)

**Date:** 2026-12-25, its WebRTC calls and the rule widened on them the
same day (the review of pppoerenewal1, finding 4; the coordinator's ruling
(a))
**Question:** Research pppoe-experience section 5.2's R5. The scheduled
renewal of a `PPPoE` session (roadmap M21.33) defers a renewal while a call
runs, and finds a call in the connection tracker's counters alone: UDP
answered both ways at a call's packets a second and size a packet, for at
least 10 s (`atomos_network_manager::renewal::activity`). How many calls --
recorded ones, and WebRTC calls made for it, which the brief names -- does
it miss, and what that is no call does it take for one?
**Answer:** **The research's rule -- 16 to 75 packets a second each way,
under 300 bytes a packet -- missed every WebRTC call with a picture**: a
browser bundles its tone and its picture on one transport (RFC 8843), 93
packets a second of 291 bytes for a call held to 250 kbit/s, 133 of 541 for
one of 640 x 480 at 30 frames a second. The first of them carries 216
kbit/s each way, under the megabit a second a sustained transfer is, so a
renewal would have broken it unseen. **Widened on that evidence to 16 to
165 packets a second, under 680 bytes a packet** -- the busiest sample
measured and a quarter of room -- **the rule finds every call made both
ways (3 recorded flows and 3 WebRTC calls of 3) and takes nothing else for
a call (0 of 200 flows)**. The 29 calls it misses are recordings of one
direction alone, and one flow of Skype's of a few dozen packets in four
minutes that the oracle reads as RTP: a call through the machine is
answered, and lasts, so none of them is a call as the tracker sees one.
Calls of a higher resolution are larger still and above the megabit a
second, where the sample is busy by its transfer whatever the rule says;
Teams and Zoom on the real line stay for roadmap M21.26.

## Method

- **The recordings:** Wireshark's public sample captures
  (`https://wiki.wireshark.org/SampleCaptures`, fetched 2026-12-25 onto
  atomos-build8): every SIP/RTP capture in the classic pcap format there
  -- one per codec (`sip-rtp-*`: DVI4, G.711, G.722, G.726, G.729a, GSM,
  iLBC, L16, LPC, Opus, Speex), a whole SIP call with G.711 both ways, a
  T.38 fax call, H.263 video over RTP, RTP normalisation -- and, as traffic
  that is no call, DNS, NTP, Skype's and IRC's traffic, TeamSpeak 2, DTLS
  and SIP signalling. Three captures (`DTMFsipinfo.pcap`, `MicrosoftNTP.cap`,
  `c07-sip-r2.cap`) are pcapng or carry no IPv4 UDP and were read as none.
- **The replay:** the ignored test
  `crates/atomos-network-manager/tests/media_flows.rs`
  (`r5_the_media_flow_classifier_against_recorded_calls`) reads each
  capture's UDP over IPv4 into flows, one per pair of ends and ports both
  ways, as the tracker keeps one entry, counting packets and bytes at the
  IP layer each way as `nf_conntrack_acct` does, its start the first
  packet's as `nf_conntrack_timestamp` stamps it; it samples each flow with
  the product's own `Sampler` every minute from its start and at the
  capture's end, and counts a flow found where any sample counts it a media
  flow.
- **The WebRTC calls:** the ignored test
  `r5_generated_webrtc_calls_between_two_namespaces` of the same file runs
  itself again as root of a user namespace of its own, with a network and
  a mount namespace of its own (where `ip netns` keeps its names under a
  /run of its own), makes a second network namespace beside it, joins the two by a pair of virtual Ethernet
  links (10.47.0.1 and 10.47.0.2), and serves a page
  (`tests/fixtures/webrtc/call.html`) that each end's Chromium 156
  (headless, its fake camera and microphone) loads: the caller in the
  first namespace, the callee in the second, the offer and the answer
  through the test's own server. Three calls, one bundled
  transport each: a tone alone (Opus); a tone and a picture of 640 x 480
  at 30 frames a second; a tone and one of 320 x 240 at 15 held to 250
  kbit/s. tcpdump 4.99.5 captured each on the caller's link for 90 s and
  ended the capture itself (`-G 90 -W 1`), which ends the call; the
  captures are kept on atomos-build10 in
  `/var/tmp/pppoerenewal1-webrtc-final` and named below by their digests.
  A first run, the same calls the same way but its waits by the clock,
  gave the figures the bounds were read from (busiest 132 packets a second
  of 541 bytes); this record's run gave 133 of 543, inside them.
- **The oracle**, read from the packets and not from their rates: a flow is
  a call's media where at least ten packets, and nine tenths of them, are
  RTP's or RTCP's (RFC 3550: version 2; RFC 5761 section 4: RTCP's packet
  types 192 to 223 apart where the two share a transport), at least half of
  them RTP's, from at most four sources each way (a tone, a picture and a
  repair stream of each). The first run's oracle -- one SSRC each way, RTCP
  taken by its types 200 to 204 alone -- read none of the WebRTC calls as a
  call: their transport-wide feedback (RTCP 205, ten a second) and their
  several sources fell outside it. Corrected, it reads the recorded
  captures as before but for the one Skype flow above.
- **Runs:** `ATOMOS_CAPTURES=/var/tmp/pppoerenewal1-r5 cargo test --locked
  -p atomos-network-manager --test media_flows -- --ignored --nocapture
  r5_the_media_flow_classifier_against_recorded_calls` on atomos-build8,
  and `ATOMOS_R5_CALLS=/var/tmp/pppoerenewal1-webrtc-final cargo test --locked -p
  atomos-network-manager --test media_flows -- --ignored --nocapture
  r5_generated_webrtc_calls_between_two_namespaces` on atomos-build10, each
  exit 0 with the widened rule; the same calls with the research's rule:
  1 of 3 found.

## Results

With the widened rule (16 to 165 packets a second, under 680 bytes):

| | Found | Missed |
| --- | --- | --- |
| Calls recorded both ways (`SIP_CALL_RTP_G711` two flows, 20.7 and 33.7 packets a second, 200 and 197 bytes; the T.38 fax call's RTP, 47.2 and 38.6, 199 and 167 bytes) | 3 | 0 |
| WebRTC calls made (busiest sample each way: voice 61 packets a second of 117 bytes; video held to 250 kbit/s 93 of 294; video 640 x 480 133 of 543) | 3 | 0 |
| Calls recorded one way (`sip-rtp-*`, `h263-over-rtp.pcap`: no packet back) | 0 | 28 |
| A flow of `SkypeIRC.cap` the oracle reads as RTP (a few dozen packets in 243 s) | 0 | 1 |
| | **Taken for a call** | **Passed** |
| Flows that are no call (SIP, RTCP, DNS, NTP, Skype, IRC, TeamSpeak 2, DTLS, RTP normalisation's one-way transfer) | 0 | 200 |

With the research's rule (16 to 75 packets a second, under 300 bytes) the
WebRTC calls were 1 found, the voice call, and 2 missed.

Of the 28 one-way recordings, 22 are 8.5 s long, under the 10 s, and all 28
have no packet back, which a call through the machine's translation always
has: the tracker would hold each unanswered. They say nothing of the rule's
misses on a router, and nothing for relaxing it.

## What follows

- **The rule is widened to the evidence**: `MEDIA_PACKETS` from 16 (the
  research's "about 20" less a fifth) to 165 a second (the busiest WebRTC
  sample of the first run, 132, and a quarter), `MEDIA_BYTES` 680 (541
  and a quarter, to the ten above); this record's run, 133 of 543, lies
  inside both; `MEDIA_AGE` stays 10 s. REQ-NET-805 says the new bounds.
- **What the widening risks**: a UDP flow answered steadily both ways at a
  call's rate and size -- a game, a tunnel's keepalive-sized traffic -- is
  taken for a call; none of the 200 flows that are no call was. A bulk
  QUIC transfer fills its packets one way, to 1,200 bytes and more (RFC
  9000 section 14), and its bytes count as a transfer anyway. A flow taken
  wrongly defers a renewal to the latest moment, which is never later than the deadline less 30 minutes.
- **Left for M21.26's real line**: Teams, Zoom and video above 640 x 480,
  whose transfer makes a sample busy by its bytes.

## The captures

| Capture | SHA-256 |
| --- | --- |
| `c07-sip-r2.cap` | `a347df63cbd61e942757062bb24702c89025f5a8361562db1c1bad333c817491` |
| `dns.cap` | `041eeb6f98bb398f1ee8b09651b5b5a84f6a62639f95bf226f9e7b77355d9f28` |
| `DTMFsipinfo.pcap` | `647311bbee1d36368bf169c43fda76f95263065883b28132e5effb668f431477` |
| `FAX-Call-t38-CA-TDM-SIP-FB-1.pcap` | `a14f0315bfb60252cb2b8cd678a3152f4603927c1f7814a33c1240d785be46c3` |
| `h263-over-rtp.pcap` | `d381dc3111b0728d31b12f1e05138f358343593e9bfb35aac7cbfb7b54267f48` |
| `MicrosoftNTP.cap` | `3d7a8994d4a5ac60fd1052cac50d93664aa1f5c9b71d10968785508c58d8f2d4` |
| `NTP_sync.pcap` | `227c60c42b80e646e7f425b46f5fb1cb3d48ba5be6924c3d55fab67adf258684` |
| `rtp-norm-transfer.pcap` | `c74300d83777d19f3ebf68406e144e4c9da8092d0f6ea04872097efbffeaacf7` |
| `sip-rtp-dvi4.pcap` | `cf512d6906b61ebbb82b95d12805dab5108b865580df08544f5fbe1bd24cd8ae` |
| `sip-rtp-g711.pcap` | `6be243f86c57646b8b506d7cc0f2b4e37740c5a7db3f22944078c402db37d8f7` |
| `sip-rtp-g722.pcap` | `838639fe064df7b4076efec319ca80ee124d8d4c9118b1cc929524121c361413` |
| `sip-rtp-g726.pcap` | `89282263e575cf1497342a1b38586e6fcced32cb15e21b798748a49d8dab545f` |
| `sip-rtp-g729a.pcap` | `8573f2f7adf019e743a8c41d9146df256c67afdd66169a64323b61edaa55476a` |
| `sip-rtp-gsm.pcap` | `9c633a28a48b597fbc2cb30ad7fe3d31f3b4cfeacd4491b5f6dccc2152e60663` |
| `sip-rtp-ilbc.pcap` | `65e313ee78429c829b9b5c7d86975812f8c1f9c7ea06dc3888c900efb013f9b8` |
| `sip-rtp-l16.pcap` | `9c797c7d26a9fb0daf11efe71c3a0ea6efc56cd24e597bec93b841fce8f84699` |
| `sip-rtp-lpc.pcap` | `8889e214425ab2d150fc44087333a7f0e63d79ba78dfef2d13524dfd1fe00d87` |
| `sip-rtp-opus.pcap` | `c8920238edcc96188047812a05e9d2ce84a4094529a3434fea1ea3d92b713fde` |
| `sip-rtp-speex.pcap` | `483220c284ba919c4d32d83e4baf422fbbb2cdb75e63817df193a06d08c73528` |
| `SIP_CALL_RTP_G711` | `db50e90595e48c9669de2bb32d400e7193e816146311dfbfd5e7169feda1e98a` |
| `SIP_DTMF2.cap` | `cda1e4673d334eea7c86546076a3e0a4427227493aef9de620d1ed2b635697a9` |
| `SkypeIRC.cap` | `bac79a9c3413637f871193589d848697af895b7f2700d949022224d59aa6830f` |
| `snakeoil-dtls.pcap` | `b16927b487cf527d7f62fdfc935503b542f8d14f9cdbcb7ce999314fbd445252` |
| `TeamSpeak2.pcap` | `35be4d3b977efd0fb9aae1c049091e7b67a7257349e2656877e887c9779d5b1f` |
| `webrtc-voice.pcap` (made, atomos-build10) | `ab157ad902e1ef2d712c87ca71bb808aa174afb7c8262531d48c5f139a34391d` |
| `webrtc-video.pcap` (made, atomos-build10) | `6d8c97755ab52b62b3db7eaf61771ce2333fdf0f328b6f285a5d8a4a5fd5d964` |
| `webrtc-video-low.pcap` (made, atomos-build10) | `644d8fbc4e5aa005b1dd374ee0e335a5b33faa2a753881940648f2589a25f8db` |
