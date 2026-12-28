# 0245 — A person's network profiles, typed and kept by the reconciler

**Date:** 2026-12-21 · **Status:** amended; accepted 2026-12-25 (the coordinator, on the
review of M0.129: built, a detail of the implementation); before: proposed (lane wifi, roadmap M21.31's
first part) · **Amended by:**
[0433](0433-the-wired-802-1x-authenticator-is-atomos-s-own.md) (2026-12-28:
the hotspot not in 1.0) · **Paragraphs:** §3, §5, §7 · roadmap M21.31, M21.5, M12.4 ·
decisions [0094](0094-one-state-model.md),
[0243](0243-wi-fi-personal-over-wpa-supplicant.md) · research
atomos-network-manager §4.6 (layer U), §4.8, §4.9 (T0); A-10 (2026-12-18) ·
**Amended by:** [0316](0316-a-person-s-credentials.md)

> **Amended 2026-12-24** by [decision 0316](0316-a-person-s-credentials.md)
> (accepted; the design of the study personalsecrets, following the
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

**Amended 2026-12-24 (lane netvarlink1, roadmap M21.31's second part and
M21.5's checkpoints):** the profiles are layer U of the model
(`atomos_network_manager::profile::layer`).

- **Only where persons sit** (research §4.8, Q-465). The layer is taken
  where the machine has a desktop session; elsewhere every change of it is
  refused at T0 and it stays empty. The plan does not say yet whether a
  machine has one: until it does (the desktop's interface, netvarlink2),
  the service is told by the place of the profiles' directory it is given
  (`program::Places::profiles`), and `Places::machine()` gives none.
- **The intended state a pure function of P, U and F** (point 3 kept by
  construction): the plan's links, addresses, routes and rules are the same
  whatever the layer holds; the layer adds, where persons sit, every card
  the plan does not declare, up -- so that its carrier is seen, as
  NetworkManager brings up each device it manages; with IPv6 off on every
  machine and no address of its own a card up sends nothing -- of the kind
  the kernel says it is, never the kind of what is joined on it: a card a
  wireless driver made (`DEVTYPE=wlan` in its uevent under
  `/sys/class/net`, which route netlink does not say) is wireless, and a
  plan's wireless link is held to such a card alone.
- **Joins**: a profile is joined on one link and a link holds one profile;
  a wired profile on its own card alone; none on a link the plan declares;
  a `WireGuard` client never by a join -- its link, keys and up are the
  writer's of M21.10, as the plan's `WireGuard` kind names its key by a
  vault entry, which a person's key is not -- and never kept with an
  address in a network the plan declares an address of or a route to (T0,
  `DeclaredPrefix`).
- **The automatic profile** (research §4.8): a wired card the plan does not
  declare, with a carrier (`IFF_LOWER_UP`, decision 0217 as amended
  2026-12-25) and nothing joined on it, is
  joined by the first kept wired profile of that card that joins by itself,
  or else by a profile made for it -- everyone's, named after the card,
  joining by itself, kept in no file, gone with its card. A wireless card's
  carrier is its station's association, which outlasts the wireless
  profile that asked for it leaving: no wired profile is ever joined on
  one. Its network is no network of the plan's
  and so never declared the project's own: `atomos_dhcp::privacy::Proof::of`
  makes it so by an 802.1X certificate alone (decision 0137; the
  firewall-profiles rule).
- **Checkpoints** (research §4.10; NetworkManager's `CheckpointCreate`,
  `CheckpointDestroy`, `CheckpointRollback`): a call's changes may be taken
  under a checkpoint of 1 s to 1 h, counted from the transaction that
  carries it, which a checkpoint with no change carries too; one is open
  at a time, and everything not yet made as it is taken is made under it.
  It records the uid that took it (the coordinator's ruling, 2026-12-24):
  while it is open only that uid changes the profiles, under it, and is
  told its number; anyone else's change, and a second checkpoint, is
  refused (`Checkpointed`, naming no person); only the taker or root
  confirms or rolls it back (`NotTaken`) -- a number is no secret and
  gives no right; and one taken by anyone but root lasts 10 minutes at
  most, whatever it asks, so that nobody holds the network from the others
  for long. Nothing made under it is written to the
  profiles' directory until it is confirmed; not confirmed in time, rolled
  back on request, or open across a restart, the layer returns to what it
  held as the checkpoint was taken -- what the directory holds -- and the
  kernel is driven there by a pass that compares with what it reads back
  (RFC 6241 §8.4 asks a restart within a confirmation's time to restore the
  confirmed state; NetworkManager's checkpoints are lost with its process).
  Checkpoints are numbered within a lineage, the count kept with the model.
- **What a restart keeps** of the layer beside the model in the
  file-descriptor store: the links joined, the open checkpoint (its number
  and the joins it rolls back to), and how many checkpoints were taken --
  never a profile, and so never a secret. A restart joins again what the
  directory still holds, and rolls an open checkpoint back: the joins
  return to those before it, and the profiles are what the directory holds
  -- the ones before it, or, where the service stopped between a
  confirmation's writes and keeping its model, the confirmed ones. A
  profile the plan has declared the network or card of since it was kept
  is not taken (T0, said at Warning).
- **What a profile learnt** (decision 0243): the frequencies a wireless
  profile was last joined on, four at most, are a field of its file beside
  `proven`, scanned first; what a join proved is raised and never lowered,
  by a later join and by a caller's change of the profile of the same
  network alike, which keeps the frequencies learnt; a frequency the
  station did not hear (nought) is no frequency.
  It is a fact: written to the directory at once, as the directory holds
  the profile, whatever checkpoint is open, and no rollback takes it back.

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
  access points, activation, airplane mode, connectivity (the hotspot is
  not in 1.0, decision 0433) --
  and its authorisation per call (polkit, or atomos-peer's judgment of the
  calling unit, [decision 0216](0216-a-peer-s-identity-by-its-pidfd.md)); the secret-prompt protocol for the
  desktop's network agent against the person's Secret Service, tested
  against a stand-in provider behind the same interface until M12.4 lands;
  the profiles taken into the model as layer U and their checkpoints
  (M21.5); the wired socket's automatic profile on a desktop; tailored
  acceptance tests of the interface (A-3).
