# 0042 — The kiosk's browser: what it puts in front of a passer-by, and whom it tells

**Date:** 2026-10-17
**Question:** Cutting the kiosk to atomos (§12e) against the DISA Google
Chrome STIG and the CIS Google Chrome Benchmark. On a running kiosk, what
happens when its page asks for a device or for Cast, what does somebody at the
screen get past a certificate warning by typing Chromium's words for it, and
what does the browser send, and to whom, on its own — before the cut and
after it?
**Answer:** **Before, a page asking for a USB device, a serial port, a HID
device or a Cast screen put a chooser in front of whoever was at the screen,
and the Cast request sent the machine looking for screens on its network;
typing `thisisunsafe` at a certificate warning took the browser past it to the
page; and Chromium fetched the time from Google and downloaded a component
over plain HTTP, both despite `--disable-background-networking` and
`--disable-component-update`.** After, each request is refused within 1 to 8
ms with nobody asked and nothing sent, the warning is as far as the browser
goes, and neither the time nor the download leaves the machine. What is left
is three of Google's services Chromium 155 reaches with no switch or policy to
stop it: the account list, the component update check, and Google's
messaging service (Q-153). The page loaded within a fifth of a second of when
it did before, and the browser holds the same memory.

---

## Input

Two images of one configuration, `kioskbench`: a kiosk showing
`http://10.0.2.2:8090/kiosk.html`, a page the host serves, allowed to go to a
second origin, `https://10.0.2.2:8443`, whose certificate is the host's own
and signed by nobody; its network is public, its way out to the internet, as
the kiosk example's is; a second network carries SSH for the one account that
reads what the machine holds. For the measurement only, a second managed
policy (`OverrideSecurityRestrictionsOnInsecureOrigin`) counts the page's
origin as secure, as it would be over HTTPS with a certificate the machine
trusts — a page that is not a secure context cannot ask for a device at all,
and the question would never reach the policies being measured.

`before` as the module was; `after` with the cut: twelve policies and one
switch, `--disable-features=NetworkTimeServiceQuerying`. Chromium
155.0.8059.79 (Debian `155.0.8059.79-1~deb13u1`), Weston, Linux
6.12.113+deb13-amd64.

## Hardware

Two virtual processors (`-cpu host`, KVM), 3 GiB, QEMU's standard VGA, two
QEMU user networks, on an AMD Ryzen 7 PRO 8700G host with nothing else
running.

## Method

A script on the host (`measure-kiosk.sh`) serves the page and the second
origin, each logging every request with its time; boots the disk as a
snapshot with QEMU's `filter-dump` recording every frame on the kiosk's
network; and once the page has reported that it loaded:

1. leaves it alone for two minutes, then asks over SSH which cgroup the
   kiosk's processes are in, and what that cgroup holds;
2. presses, through QMP, a key for each question the page then asks:
   `navigator.usb.requestDevice`, `navigator.serial.requestPort`,
   `navigator.hid.requestDevice`, `navigator.bluetooth.requestDevice` and a
   Presentation API request for a Cast screen. Each answer, and anything still
   unanswered after five seconds, is reported back to the host with how long it
   took; after seven seconds the screen is saved and Escape pressed;
3. presses the key that goes to the second origin, saves the warning, types
   `thisisunsafe` and saves the screen again.

The page also tries to play a sound nobody started. Every frame the machine
sent is then counted by destination; a second script names each address by
the DNS answer it came from. Both images were measured twice.

## Raw numbers

```
                                   before                 after
page loaded, after QEMU started    6.74 s, 6.77 s         6.97 s, 6.84 s
the kiosk's processes, memory      684.6 MB               681.3 MB, 678.3 MB
  (session-c1.scope, 113-114 tasks; the unit's own cgroup: 2.7 MB, 0 tasks)

usb requestDevice                  unanswered at 5 s;     NotFoundError, 1-2 ms
                                   a chooser on screen
serial requestPort                 unanswered at 5 s      NotFoundError, 1 ms
hid requestDevice                  unanswered at 5 s      [] , 1-8 ms
bluetooth                          no navigator.bluetooth in this build, either way
Cast (PresentationRequest.start)   unanswered at 5 s;     NotFoundError, 1 ms
                                   3 mDNS, 4 SSDP, 2 IGMP
                                   frames on the network
a sound nobody started             NotAllowedError        NotAllowedError

thisisunsafe at the warning        the page fetched,      the warning stays;
                                   on screen              the page never asked for

sent to, frames (two runs)         before                 after
  clients2.google.com tcp/80         7, 7                 -
  edgedl.me.gvt1.com tcp/80          18, 16               -
  accounts.google.com tcp/443        24, 29               18, 19
  update.googleapis.com tcp/443      26, 16               24, 21
  update.googleapis.com udp/443      19, -                8, 8
  android.clients.google.com tcp/443 25, 36               28, 28
  android.clients.google.com udp/443 30, 53               34, 43
  mtalk.google.com tcp/5228          13, 26               12, 24
```

The two HTTP requests, read off the frames:

```
GET /time/1/current?cup2key=...           Host: clients2.google.com
GET /edgedl/diffgen-puffin/ceofaddefefcbblgcgnibnonglccbfja/dc4d...  Host: edgedl.me.gvt1.com  (14,340 bytes)
```

The DNS questions and NTP frames of chrony, the machine's DHCP, and the page's
own origins are left out above; they are the same either way.

## What the numbers say

**The chooser is the finding, not the milliseconds.** Before the cut, the USB
request put "http://10.0.2.2:8090 wants to connect" on the screen, with
*Cancel* and *Connect*: a question for whoever walks past, about hardware on
the machine. The serial, HID and Cast requests did the same; each was answered
only when the script pressed Escape. After, nothing is shown and the page
learns at once that there is nothing to have.

**The Cast request went looking.** Pressing the key sent multicast DNS and
SSDP onto the kiosk's network and joined their groups — every Cast receiver on
the network asked about itself. After, no such frame.

**The download was the on-device model's manifest**, by its component id,
which the Playwright project's report on headed Chromium 154 and 155 names
too: registered at every start, whatever `--disable-component-update` says.
`ComponentUpdatesEnabled: false` stops the download; the check before it
remains.

**What remains is three of Google's services**: `accounts.google.com`,
which the browser asks for the accounts signed in, `update.googleapis.com`,
the component check, and Google's messaging service —
`android.clients.google.com` and the connection to `mtalk.google.com` held
open on port 5228, which Chromium starts for every profile to hear about
changes to a user's cloud policy. The same report found no switch and no
policy for any of the three in Chromium 155, and fixes proposed upstream.

**The kiosk's processes are not in its unit.** Weston and Chromium run in
`session-c1.scope`, the scope logind makes for the session: `pam_systemd`
moves the process that opens it there, as its manual says. What systemd
enforces through the unit's cgroup does not reach them — of the kiosk unit's,
its device policy: `DeviceAllow=/dev/tty1 rw` and `char-rtc r` on
`atomos-kiosk.service`, nothing on the scope or the account's slice, and
`/dev/dri/card0` carries an access list for the account, as logind gives the
seat's session. What it enforces when it starts a process — the namespaces,
the system call filter, the capabilities, `NoNewPrivileges` — every child
inherits, wherever its cgroup is. That is Q-154.

**A sound nobody started was refused either way.** Chromium's own rule: no
sound until somebody has touched the page. Whether a kiosk, which nobody may
touch for days, should play one is not this cut's question.

## Conclusion

- **No device chooser and no Cast dialog**: `DefaultWebUsbGuardSetting`,
  `DefaultSerialGuardSetting`, `DefaultWebHidGuardSetting` and
  `DefaultWebBluetoothGuardSetting` at 2, `EnableMediaRouter: false`.
- **No way past a certificate warning**: `SSLErrorOverrideAllowed: false`.
- **Less sent to Google**: `--disable-features=NetworkTimeServiceQuerying`,
  `ComponentUpdatesEnabled: false`, and the reporting policies whose effect a
  network cannot show unless Google's services ask for it —
  `UrlKeyedAnonymizedDataCollectionEnabled`, `DomainReliabilityAllowed`,
  `UserFeedbackAllowed`, `WebRtcEventLogCollectionAllowed` and
  `WebRtcTextLogCollectionAllowed`, all off.
- **Recorded, not built**: what Chromium 155 still sends (Q-153), and the
  device policy that does not reach the session (Q-154).
