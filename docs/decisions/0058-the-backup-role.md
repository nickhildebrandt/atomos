# 0058 -- Backup is a role: hubs per site, copies across sites

**Date:** 2026-12-12 · **Status:** accepted 2026-12-12, by voice (Q-351,
Q-360, Q-361); not built (M10.8-M10.19) · **Paragraphs:** §11d, §12,
§13 · **Replaces:** Q-299's pruning by the backing-up machine

## Context

Backups went to a target a configuration named, a machine pruned its own
repository (Q-299), and an external copy was planned through rclone. The
first plan of 2026-12-12 put one backup server in the cluster in their place
-- one place, one failure domain, and an external copy as the only answer to
losing the site. The owner asked for a role instead: designated servers and
pools per site as hubs, hubs replicating across sites and able to replace an
external target, a highly available role, a cloud target optional, all
simple to configure and explained by hints and warnings.

restic writes every object once and names it by its content's hash. Two
copies of a repository can therefore never contradict each other: what one
lacks, it fetches. That makes replication a union, not a consensus.

## Decision

**Backup is a role.** Every site with servers has a **backup hub**; atomos
chooses the servers and pools that carry it, and the plan says why. A pool
may be named for it, never must be.

- **Each device backs up to its site's hub**, its home copy; a hub
  server's own data never goes to itself, which would be no second failure
  domain.
- **Within a site, synchronously**: with three servers the hub has three
  members, and a backup is acknowledged once two of them hold it. A member
  that fails changes nothing; it is filled again from the others when it
  returns.
- **Across sites, asynchronously and pulled**: each backup lies at two
  sites by default, the second hub chosen stably by rendezvous hashing
  weighted by free space, so that a hub added moves little. Each copy
  checks the hashes of what it pulls and decides itself what it accepts.
  `zfs send` serves filling a new member, moving a hub and a fast copy of
  large datasets, never replication between sites.
- **Hubs hold ciphertext alone.** The Management Server decrypts online
  (Q-351): its maintenance forgets, prunes and checks, and deletes only by
  markers it signs into the ledger. Every copy verifies the markers itself,
  keeps what they delete in quarantine for a grace period of its own, holds
  a floor, and brakes when too much would go at once. CloudNativePG's
  archives are encrypted before they reach a hub.
- **One history for every copy** (Q-360): the copies differ only in how
  long they keep what was deleted -- two weeks at home, a month at the
  remote site, the Object Lock's period in a cloud.
- **Hubs replace an external copy against losing a site, not against an
  attacker with administrative rights on every hub.** Only storage with
  Object Lock at another provider holds against that; without one the risk
  analysis warns for business data, and asks an acknowledgement where a
  retention duty applies. An S3 target can be added at any time.
- **Laptops back up through their VPN profile**; no hub is reachable from
  the internet, and a laptop without a profile waits, the risk analysis
  saying where that breaks the recovery point.
- **Integrity**: the Management Server reads the home copy in full, the
  other copies prove by hash that they hold the same bytes, and restore
  drills go round every copy.
- **A hub on ZFS** ([0054](0054-zfs-the-one-filesystem.md)): a dataset per
  repository, encrypted with the hub's key, host snapshots as one more way
  back.

**Replication beyond backup** (Q-361) follows the same rule: what atomos
runs, atomos distributes as far as the hardware allows, without switches;
for the user's own workloads the configuration names what a service must
survive (`survives:`), the loss of data allowed, the time to recover and
where data must stay, never the mechanism. A k3s cluster never spans sites.

## Alternatives

| | Why not |
| --- | --- |
| One backup server in the cluster | One failure domain; losing the site needs the external copy |
| Hubs replicating by `zfs send` between sites | A receiving copy cannot judge what it accepts; a compromised sender writes into every copy |
| Separate retention rules per copy | restic shares blocks between snapshots; copies would drift and their union would no longer be a repository |
| A hub reachable from the internet for laptops | A larger surface on the one place every device reaches |
| A cluster stretched over sites | etcd over a WAN is slow and without quorum when the sites part; with two sites a parting cannot be told from a loss |

## Consequences

- A hub lost, a member lost or a site lost leaves a complete copy, and a
  device restores from any copy without a cluster.
- Backups need the Management Server for maintenance; without it they keep
  being written and nothing is deleted.
- The configuration shrinks to `backup` in the project (`copies`, `keep`,
  `external`) and `holds` on a pool; the old fields are translated or
  refused with a clear message (Q-331).
- New code: an object manifest, a write quorum, anti-entropy, pulled
  copies, signed deletion markers and the encryption layer for database
  archives; restic stays the client.
