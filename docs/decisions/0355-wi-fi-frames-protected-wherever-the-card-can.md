# 0355 -- Wi-Fi's frames protected wherever the card can: beacon protection, operating channel validation and SAE-PK

**Date:** 2026-12-24 · **Status:** proposed 2026-12-24 by the
wifiprotection block (roadmap M4.194), on the owner's approval of the
proposal X39-1 (Nick, chat, 2026-12-24 14:34, D-20261224-1434-23: "the
other improvements as recommended"), for the coordinator's review ·
**Paragraphs:** §3, §5, §7 · **Amends:**
[0243](0243-wi-fi-personal-over-wpa-supplicant.md) (point 4: the block's
fields) · roadmap M4.28,
M21.12, M21.30, M21.2, M24.19 · architecture review r39, proposal X39-1 ·
**Amended by:** [0433](0433-the-wired-802-1x-authenticator-is-atomos-s-own.md)
(2026-12-28: no Wi-Fi access point in 1.0, the hotspot dropped)

> **Amended 2026-12-28** ([0433](0433-the-wired-802-1x-authenticator-is-atomos-s-own.md);
> the owner, chat 2026-12-27 ~10:55, D-20261227-1045-2: "Wi-Fi access
> points are expressly not planned for 1.0"). Point 2's hotspot (M21.30)
> and point 3's refused station said by it are not in 1.0: no image of 1.0
> carries hostapd or offers an access point, and the access points of a
> later release take points 2 and 3 with them. Point 4's recipe builds
> hostapd for the test world alone -- the access point the tests stand
> for -- never for an image; its `wpa_supplicant` side stands. Point 1,
> the client's protections, stands whole.

## Context

Protected management frames (IEEE 802.11w, required by atomos since M4.28)
protect the unicast management frames and the broadcast ones that carry a
management message integrity element, but not the beacons, and they do not
bind the handshake to the channel it runs on. The Wi-Fi Alliance's WPA3
update of December 2020 added three protections that close what is left,
each optional for certification; hostap leaves the first two off unless a
configuration asks them:

- **Beacon protection** (IEEE 802.11-2020, the beacon integrity group key,
  BIGTK): beacons are signed with a group key handed in the four-way
  handshake, so a forged beacon -- a channel switch, a quiet period, a
  traffic indication that keeps a sleeping station awake, changed
  operating parameters -- is dropped by the station's kernel and said.
- **Operating channel validation** (OCV, IEEE 802.11-2020): each side puts
  the channel it operates on into the handshake's frames and checks the
  other's against its own, so a machine in the middle that relays the
  frames on another channel -- the multi-channel position that key
  reinstallation attacks start from -- breaks the handshake.
- **SAE-PK** (WPA3 SAE public key): the password itself carries the
  fingerprint of the access point's public key, and the access point proves
  possession of the private key during SAE, so someone who knows the
  password -- a hotspot's, shown to every guest -- still cannot stand up a
  twin of the network.

  *Dated 2026-12-30 (the coordinator, D-20261230-1716):* this holds for
  the first join until 47-wifiengine item 4 (roadmap M21.12): the client
  keeps no proven level per network yet, so a twin that does not announce
  SAE-PK is joined later by plain SAE.

Read in the source of Debian trixie's `wpa` (`2:2.10-24+deb13u2`, the
`wpa_supplicant` atomos runs, decision 0243) on 2026-12-24:

- `wpa_supplicant` takes a network block's `beacon_prot` only where the
  card's driver names nl80211's `BEACON_PROTECTION` or
  `BEACON_PROTECTION_CLIENT` extended feature (`wpas_glue.c`,
  `wpa_supplicant_rsn_supp_set_config`), and its `ocv` only where its own
  SME runs -- every mac80211 card -- or the driver names
  `OPERATING_CHANNEL_VALIDATION` (`wpa_supplicant.c`,
  `wpa_supplicant_set_suites`). hostapd clears `beacon_prot` where the
  driver lacks `BEACON_PROTECTION`, and `ocv` where neither the access
  point's SME is the host's nor the driver validates
  (`src/ap/wpa_auth_glue.c`). Each protection holds only where both ends
  offer it; with an end that does not offer it, the join is as before.
- The field `ocv` exists only in a `wpa_supplicant` built with
  `CONFIG_OCV` (`config.c`); without it `AddNetwork` refuses the whole
  block (`dbus_new_handlers.c`, `set_network_properties`). Debian's build
  has it.
- `wpa_supplicant` 2.10's access-point mode can give neither: it never
  carries `beacon_prot` (`ap.c`), and it copies `ocv` into an access point
  whose driver flags of the second word it never copies (`ap.c` copies
  `drv_flags` alone into the interface `hostapd_alloc_iface` zeroes), so
  `wpa_auth_glue.c` always clears it again.
- Debian builds neither `wpa_supplicant` nor hostapd with `CONFIG_SAE_PK`
  (`debian/config/*/linux`); Debian's 2.11 (`2:2.11-10`) does. Without it
  the client reads `sae_pk` but does nothing with it, and hostapd reads no
  `|pk=` in a password.
- A station whose OCV check fails on the handshake's third message drops
  it silently (`src/rsn_supp/wpa.c`, `OCV-FAILURE ... frame=eapol-key-m3`
  at `info`); the access point then gives up with reason 15, the
  four-way handshake's timeout; the same silent drop guards fast
  transition's reassociation and the SA query. hostapd refuses a station
  whose channel information is missing or wrong in the handshake's second
  message, and says `OCV-FAILURE` with the station's address and the frame
  (`src/ap/wpa_auth.c`); a station that claims OCV without protected
  frames it refuses at association, at debug level alone
  (`src/ap/wpa_auth_ie.c`) -- under required protection such a station is
  refused earlier for that. Its `ocv=2` exists for "legacy STAs which are
  wrongly copying reserved bits of RSN capabilities from the AP's RSNE"
  (`hostapd.conf`).
- NetworkManager 1.52.1 never writes `ocv` or `beacon_prot` into a block
  (`src/core/supplicant/nm-supplicant-config.c`), and its setting has
  neither.

## Decision

1. **On by default, derived from what the card says, with no setting.**
   Every Wi-Fi network block the atomos Network Manager hands
   `wpa_supplicant` that protects management frames (`ieee80211w` 1 or 2)
   asks `ocv=1` and `beacon_prot=1` beside it, by construction:
   `supplicant::network::Block` writes all three from its one `Protection`,
   so no block has the one without the others; an open network's block
   asks none, since both rest on protected frames. Which of them a join
   gets is decided by the card's driver, as `wpa_supplicant` reads it from
   nl80211, and by the access point; atomos does not derive it a second
   time, so the two can never disagree. No person or project may switch
   them off: GNOME offers no such setting, and the owner's rule (a setting
   only for a person's need) names none.
2. **atomos's access points offer all three.** The hotspot (M21.30,
   hostapd) runs `beacon_prot=1` and `ocv=1` -- full validation, not the
   workaround mode `ocv=2` -- and SAE-PK, its password made from a key of
   the machine's own, as soon as hostapd is built with it (point 4).
   hostapd drops each where the radio cannot (`wpa_auth_glue.c`); OCV and
   beacon protection need no build of atomos's own, trixie's hostapd has
   both. The access point the tests stand for (`atomos-testd`'s `air`) is
   `wpa_supplicant`'s access-point mode, which can give neither (Context);
   it gets both when it moves to hostapd, which the `wpa` recipe's
   switches ask anyway (M24.19, `CONFIG_AP` off).
3. **An old client that cannot join is named, never let in by lowering the
   access point.** Beacon protection and SAE-PK are invisible to a station
   without them: it joins as before (an SAE-PK password is an ordinary SAE
   password to it). OCV refuses a station that claims OCV and then sends
   missing or wrong channel information in the handshake -- the legacy
   fault `ocv=2` exists for, or a broken implementation; hostapd names it
   in the journal with its address and the frame it failed on
   (`OCV-FAILURE`). A station that claims OCV without protected frames is
   refused already by required protection (M4.28). The legacy fault comes
   from copying a bit that was reserved until OCV gave it a meaning, so by
   inference from software older than WPA3's revision of 2020, which is
   also older than hash-to-element, which atomos's access points require
   (M4.28); that inference is not proven by a measured station. Either way
   the station is refused and named, not admitted by a weaker mode. The
   hotspot says a refused station to the person (M21.30).
4. **SAE-PK needs the build, and the recipe carries it.** Trixie's
   packages lack it, so it is not on before atomos builds `wpa` itself:
   the recipe of `wpa_supplicant` and hostapd 2.12.2 (M24.19, the
   systembase block) is built with `CONFIG_SAE_PK=y` in both, and with
   `CONFIG_OCV=y` in both: in hostapd for the access points, in
   `wpa_supplicant` because every protected block names `ocv`, so a build
   without it joins no protected network. On the client it then needs nothing
   written: `wpa_supplicant`'s default `sae_pk=0` uses SAE-PK wherever an
   access point offers it and the password has its form, over
   hash-to-element, which the client takes wherever offered (decision 0243
   point 3) and alone on declared networks.
5. **What holds is said.** `wpa_supplicant`'s D-Bus interface says neither
   which of the protections the card gives nor which a join holds. The
   card's extended features are read from nl80211 by the Network Manager's
   nl80211 subset (M21.2's remainder, the netlinkfamilies block), and the
   card's engine (M21.12's remainder, the wifiengine block) says per card
   which protections it gives and per join which held, and tells an OCV
   failure apart from a wrong passphrase: until it does, a join refused by
   OCV ends as a handshake timeout, which decision 0243's station counts
   toward a wrong passphrase, while `wpa_supplicant` writes the
   `OCV-FAILURE` line to the journal. **The switch to the atomos Network
   Manager (M21.27) therefore needs M21.12's remainder: a join refused by
   OCV is told apart from a wrong passphrase** -- no image runs the client
   before it, so the interim is never shipped. The change can end a join
   that worked before it in three ways, each for the card's engine to say
   and for its hwsim claims to break: an access point that offers OCV and
   sends wrong channel information (a broken one, or a relay on another
   channel, which is what OCV is for); a card whose driver cannot report
   the channel it operates on, where `wpa_supplicant` abandons the
   handshake ("Failed to get channel info" for the second message's channel
   information and for the check of the third, and for the group key's
   handshake; `src/rsn_supp/wpa.c`), at `warning` in the journal; and,
   with beacon protection in effect, an access point that mishandles its
   beacon integrity key (at a group rekey, say), whose beacons the
   station's kernel then drops until the connection is lost to beacon
   loss.

## Alternatives

- **`ocv=2` on access points**: lets the misbehaving legacy stations in
  and weakens OCV for every station; by the inference of point 3 those
  stations cannot do hash-to-element, which atomos's access points
  require, so it would buy few stations or none.
- **atomos deciding per card, from its own reading of nl80211, which fields
  to write**: a second derivation of what `wpa_supplicant` and hostapd
  already derive from the same facts, which could disagree with theirs;
  the reading is kept for saying what holds (point 5), not for choosing.
- **Debian's 2.11 or a patched trixie package for SAE-PK**: atomos leaves
  Debian's packages for its own recipes (M24.19); a second build of `wpa`
  beside the recipe would be one more way to the same program.
- **A setting to switch the protections off**: no person's need asks for
  it; an access point that mishandles them is named (point 3, point 5),
  never worked around.

## Consequences

- The atomos Network Manager's blocks ask OCV and beacon protection
  wherever frames are protected: unit and combinatorial tests of the block,
  and the client's tests against the tests' own `wpa_supplicant` on a
  private bus (a stand-in, not the program), assert the fields and their
  values; the real `wpa_supplicant` taking them is shown first by the
  wifiengine block's hwsim claims.
- An access point that offers OCV and sends wrong channel information is
  no longer joined, and is said as a wrong passphrase until the wifiengine
  block tells the two apart (point 5), which the switch (M21.27) waits
  for; a card that cannot report its channel abandons the handshake with
  such an access point; an access point that mishandles its beacon
  integrity key is lost by beacon loss (point 5).
- **Left:** the proof on a radio that each protection holds, with a breaker
  (a forged beacon dropped, a relayed handshake refused), is the wifiengine
  block's hwsim claims (M21.12's remainder); the card's features read and
  said, the netlinkfamilies block's; the hotspot's three, the
  laptophotspot block's (M21.30); SAE-PK in the build, and `CONFIG_OCV`
  kept in it, the systembase block's recipe (M24.19), which also moves the
  test access point to hostapd. Images whose Wi-Fi is still
  NetworkManager's (until M21.27) get none of the three on the client:
  NetworkManager 1.52 has no setting for `ocv` or `beacon_prot`, and
  nothing is built for it on its way out.
