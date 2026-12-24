# 0064 — A radio of its own

**Date:** 2026-10-23
**Question:** No acceptance test had booted a machine with a radio, so
nothing a WLAN brings had been asked on a running machine: the supplicant
Debian starts was named as running unconfined until one could be proven
confined, and the claims about a radio were exempt from being broken. Can a
test stand for a WLAN's access point -- on the kernel's simulated radios,
inside the machine -- faithfully enough to ask everything a wired network is
asked? And what does confining `wpa_supplicant` cost?
**Answer:** **Yes: a machine that joins a WLAN answers all 150 of its
claims through an access point the test stands for, from inside and from
both its networks, and recovers from every disturbance.** The access point is
a bridge from a simulated radio to a wire the prober stands on, as an access
point is on a network. **`wpa_supplicant` confined scores 2.5 instead of
9.6 and joins its network as fast as before**, 12 to 13 seconds after the
access point appears. And breaking found five things that had never been
asked: a WLAN had to say `tagged` on a radio, which means nothing there; two
WLAN claims and every drivers claim had no breaker; the claim that a WLAN is
on its radio was broken as a card is, which a radio refuses; and a claim
that no traffic crosses between two networks held while broken on a machine
that forwards nothing.

---

## Input

The radio fixture of the acceptance tests: a consumer on an office's wire
(`office`, DHCP, `public`) that joins a shop floor's WLAN too (`shop`, DHCP,
bound to a radio's hardware address, its passphrase in the vault), with
`drivers: [wifi, audio]`, `Europe/Berlin`, and a vault its hypervisor opens.
Before it, by hand: the measurement fixture of 0063 with `drivers: [wifi,
audio]`, and with the same WLAN and vault. Debian 13's kernel 6.12.113 and
`wpasupplicant` 2:2.10-24.

## Hardware

An AMD Ryzen 7 PRO 8700G, 8 cores and 16 threads, 60 GiB, Linux
6.12.107+deb13-amd64; QEMU 10.0.13 under KVM, `-cpu host`, two processors,
2 GiB for the measurement fixture, an HDA sound card (`intel-hda` with
`hda-duplex`, on QEMU's silent audio back end).

## Method

By hand, on the measurement fixture, over `ssh`: `mac80211_hwsim` loaded
with two radios -- `02:00:00:00:00:00` and `02:00:00:00:01:00` -- the second
moved into a network namespace of its own with `iw phy … set netns`, and
`wpa_supplicant` started there as a WPA2 access point; the time from then
until NetworkManager said the machine's radio was connected. Once with the
access point's DHCP server beside it in the namespace; once bridged, with
the radio made an access point (`iw dev … set type __ap`) before it joined
the bridge, to a veth pair whose far end had testd's DHCP server. Once with
Debian's unit as it ships, and once with the drop-in laid over it and the
supplicant restarted; `systemd-analyze security` for each.

Then `atomos test` on the radio fixture as the acceptance test runs it: its
image made for a test, its access point stood for by the daemon as
[`air`](../boot/testd.md#the-tests-own-access-points), the prober on both
networks' wires -- once to answer, once disturbed (`--break` without
`--leave-out`), and again to break and mend each claim.

## Raw numbers

| | |
| --- | --- |
| Joined after the access point appeared, unconfined | 13 s, 13 s |
| Joined again after a restart under the drop-in | 13 s |
| Joined through the bridged access point | 12 s |
| `systemd-analyze security wpa_supplicant.service`, running, as Debian ships it | 9.6 |
| The same, under the drop-in | 2.5 |
| The same, offline, as the oracle reads the unit and the drop-in | 9.4 / 2.5 |
| The radio's regulatory domain (`iw reg get`) | `country DE: DFS-ETSI` |
| `aplay -l` as root | `card 0: Intel [HDA Intel], device 0: Generic Analog` |
| The keyring's journal | `NetworkManager was given the secret of shop, 802-11-wireless-security.psk` |

The access point with a DHCP server of its own in its namespace answered the
machine -- but on a network with no resolver the world's names are not
there, and a resolver named that never answers is a wait on every name. A
bridge to the prober makes the WLAN a network like any other.

`atomos test` on the radio fixture:

| Step | |
| --- | ---: |
| Start the prober on 2 wires | 7.8 s |
| Wait for its answers to what is asked from inside | 17.3 s |
| Wait for the prober's answers from every network | 36.1 s |
| Pull every cable out and plug it back, and ask again | 47.8 s |
| Take DHCP away for longer than a lease, and ask again | 2 min 17 s |
| Take the world's resolvers away a while, and ask again | 1 min 08 s |
| Press its reset button, and ask again | 52.3 s |
| Reboot it, and ask again | 54.3 s |
| Break each claim that held, ask it, mend it, ask it again | 1 min 23 s |

150 claims, all held; 122 broken and mended, none held while broken, after
the fixes below; 26 with a reason why nothing on a running machine breaks
them.

The access point stopped and started again, by hand on the measurement
fixture, joined through the bridged access point -- and, the same, as
`atomos test` disturbs a machine that joins a WLAN (`air`):

| Off the air for | NetworkManager, when it is back | Joined again |
| --- | --- | ---: |
| 10 s | still connected: it had not noticed | at once |
| 60 s | disconnected | 19.5 s later |
| 300 s | disconnected | 12.8 s later |
| 60 s, as `atomos test` does it | | every claim held again, the step 2 min 05 s with its rounds |

It does not give up on a radio, as it does on a wired network's DHCP after
four tries (measurement 0059): a WLAN out of reach fails as `ssid-not-found`,
which uses no try, and its next scan finds it.

## What breaking found

- **A WLAN had to say `tagged: false`**, a word about VLANs, on a radio,
  which carries one network and no tag. A WLAN leaves it out now, and
  `tagged: true` there is refused.
- **`networks:wlan/<network>` and `networks:wlan_secret_not_in_image/<network>`
  were "broken as their kind is"** -- a kind the daemon does not break.
  Another name in the profile, for a moment, and a passphrase written down
  where the profiles are, break them now.
- **`networks:on_port/<network>` was broken as a card's is**, by giving it
  another address while it is up, which a radio refuses -- "Device or
  resource busy". A WLAN's radio is taken down for it now, and brought up and
  joined again when it is mended.
- **Every drivers claim was on a list of claims without breakers**, which
  held only on hardware no test booted. The package dpkg says was removed,
  and another country asked for, break them now; the list is gone.
- **`firewall:closed/office->shop` held while broken**: the breaker let the
  traffic through ahead of atomos's rules, on a machine that forwards
  nothing, where a rule alone lets nothing cross. Forwarding is on for the
  moment now, and as it was again when it is mended.

## What it decides

- **`atomos test` stands for a WLAN's access point** inside the machine, as
  a bridge from a simulated radio to a wire of the prober's
  ([the CLI](../../manual/src/concepts/how-a-machine-is-tested.md#a-wlan)), and the radio fixture is the drivers
  module's scenario.
- **`wpa_supplicant` runs confined** where `wifi` is named, under a ceiling
  of 2.8, and is no longer among the services that run as shipped
  ([drivers](../modules/drivers.md#hardening)).
- **A machine that joins a WLAN is disturbed by its access points going off
  the air** for a minute, the drivers module's fault injection
  ([disturbing it](../../manual/src/concepts/how-a-machine-is-tested.md#disturbing-the-machine)); a WLAN's profile keeps
  NetworkManager's own tries, which do not run out.

## What is not measured here

A real radio, and the time a real access point takes; 5 GHz and WPA3; and
a WLAN bound by its radio's slot, which a simulated radio cannot stand for.
