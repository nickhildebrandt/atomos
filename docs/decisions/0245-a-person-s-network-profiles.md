# 0245 — A person's network profiles, typed and kept by the reconciler

**Date:** 2026-12-21 · **Status:** proposed (lane wifi, roadmap M21.31's
first part) · **Paragraphs:** §3, §5, §7 · roadmap M21.31, M21.5, M12.4 ·
decisions [0094](0094-one-state-model.md),
[0243](0243-wi-fi-personal-over-wpa-supplicant.md) · research
atomos-network-manager §4.6 (layer U), §4.8, §4.9 (T0); A-10 (2026-12-18) ·
**Amended by:** [0316](0316-a-person-s-credentials.md)

> **Amended 2026-12-24** by [decision 0316](0316-a-person-s-credentials.md)
> (proposed; the design of the study personalsecrets, following the
> owner's order D-20261224-0120-3 of 01:20), points 1 and 3: point 2's
> place of a person's secret is the person's store, and point 1's
> "keyring" reads "the person's store". A Wi-Fi passphrase or 802.1X
> credential is a synchronised `network` item of the store's keys
> collection with its profile's fields; a `WireGuard` key is a bound
> `network key` item, one peer per key; open networks are bound. Each is
> owned by the Network Manager: given to it alone, shown to the person
> only on the protected dialog's own screen, never exported or shared.
> Each machine's Network Manager derives the person's profile from a
> synchronised item after that machine confirms it once (roadmap M21.49).
> A profile for everyone stays the administrator's, its secret in its own
> file as point 2 says.

## Context

On a machine with a desktop session, the person in front of it joins
networks the plan does not declare: a wireless network, a wired socket no
declared network uses, a `WireGuard` client (research §4.8). These are
layer U of the model, kept in the reconciler's state directory
`/var/lib/atomos-network-manager/profiles/` (decision 0094) and read by one
fuzzed reader, `read_profile`. The research wrote them in NetworkManager's
normalised settings form, for its compatibility facade; owner decision A-10
put that facade on hold and gave the desktop atomos's own Varlink
interface, so nothing asks for NetworkManager's form any more.

## Decision

1. **A profile is typed** (`atomos_network_manager::profile`): a name of 1
   to 64 bytes without a control character, an owner -- one person by uid,
   or everyone --, whether it joins by itself, and one of three kinds:
   a wireless network (its SSID in lowercase hexadecimal, since an SSID is
   bytes; whether it is hidden; whether it was joined by SAE, which keeps
   it SAE alone after, decision 0243; and whether its network asks for a
   secret, so that while a person's secret is locked in their keyring an
   open or OWE twin of the name is never joined in its place), a wired
   client (the card), or a
   `WireGuard` client (its link, 1 to 64 addresses, its server as the
   plan's `Peer` with a key of 32 bytes in base64 and an endpoint
   `<host>:<port>`). Its file is JSON with every field named and none
   unknown, written by one function and read by one, fuzzed as
   `read_profile`, which writes back what it read.
2. **A secret's place follows its owner.** A person's own profile holds no
   secret: their passphrase or key is kept by their Secret Service (M12.4)
   and handed to the station when the network is joined; a profile that
   holds one is refused. A profile for everyone is the administrator's and
   holds its secret in its own file, mode 0600 in the reconciler's state
   directory on the encrypted pool. A person's secret written there would
   be readable by whoever administers the machine. **In memory a secret is
   held in the one secret type** (decision 0156, amended 2026-12-22 after
   the coordinator's review): a passphrase as `Passphrase`, a `WireGuard`
   key as `PrivateKey`, each a `SecretString` of `atomos-secret` -- wiped
   when it goes, never printed, and compared by its own type in constant
   time through `atomos_cryptography::secret::equal`, as the leaf crate
   links no cryptography and gives its box no comparison -- from the
   file's reading to
   the one call that hands it on (the block's write to `wpa_supplicant`);
   the file's bytes read and written in a box that is wiped when it goes,
   with room for the longest file so that it never grows and leaves a copy;
   and a file that is no profile's JSON said by its line and column alone,
   never by what serde found there, which could be a secret in the wrong
   field. A property test holds that no secret of any script is rendered
   by a profile, a station's profile or block, or any refusal.
3. **What the plan declares is left to nobody** (T0, research §4.9): no
   profile of a wireless network the plan joins, and no wired or `WireGuard`
   profile on a link the plan declares. A refusal names what the plan
   declares.
4. **The directory**: each profile in its own file named by its owner and
   its name in hexadecimal -- no name a person gives reaches the file
   system as a path --; written whole beside its file and renamed over it,
   then the directory synced, so that a crash leaves the old profile or the
   new one; listed in the order of the files' names, a file that cannot be
   read said rather than skipped, dot files and other files passed over;
   256 profiles at most, a file read up to 64 KiB.

## Alternatives

- **NetworkManager's settings form**: the facade it served is on hold
  (A-10); its 608 keys would be a second model of the network to normalise.
- **A person's secrets in the profile, encrypted to them**: the reconciler
  would need their key, or the desktop would decrypt and send them back on
  every join -- the Secret Service already does this, and holds them under
  the person's login.
- **One file for every profile**: one write would rewrite every person's
  profiles, and one broken byte would lose them all.

## Consequences

- Built: the type, its reader and writer, T0's admission against the plan,
  the directory, and the station's profile made from a wireless one --
  with golden files of each kind, the fuzz target, and tests of every
  bound, every misplaced secret, every refusal of the plan, the directory's
  atomicity, mode, order, bounds and failures.
- **Left** (roadmap M21.31): the desktop's Varlink interface -- scans,
  access points, activation, airplane mode, the hotspot, connectivity --
  and its authorisation per call (polkit, or atomos-peer's judgment of the
  calling unit, [decision 0216](0216-a-peer-s-identity-by-its-pidfd.md)); the secret-prompt protocol for the
  desktop's network agent against the person's Secret Service, tested
  against a stand-in provider behind the same interface until M12.4 lands;
  the profiles taken into the model as layer U and their checkpoints
  (M21.5); the wired socket's automatic profile on a desktop; tailored
  acceptance tests of the interface (A-3).
