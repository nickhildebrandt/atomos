# Schema fields without a derived expectation

Every field in the configuration schema must produce at least one derived
expectation about the finished system (CONTRIBUTING.md §7, master prompt
section 23). This file is the only exception, and it is reviewed: a field listed
here is one we have decided cannot be asserted, with the reason written down.

The `contract` stage fails the build when a schema field appears neither in the
derivation nor in this table. That is the point of the file — not to collect
exemptions, but to make each one a visible, argued diff rather than a silent
gap.

## What does not count as a reason

- "It is hard to test." That is an argument for effort, not for exemption.
- "It is obviously correct." Silent regressions are precisely the ones nobody
  expected.
- "It is only metadata." If it changes the image, it can be observed in the
  image.

A field belongs here when observing it is **impossible**, not when it is
inconvenient. In practice that is three cases:

- it affects only build-time behaviour and leaves no trace in the artefact;
- it is documentation for a human reader;
- it is a **container** whose children carry every claim, so asserting the
  container would only assert that its children exist.

Each field is written as the path a configuration writes it under:
`variables.file`, not `file`. The check compares whole paths, so a field is
never excused by another one that happens to share its last name.

## The list

| Field | Reason it cannot be asserted |
| --- | --- |
| `users` | A container, not a setting. The list itself carries no value; every claim comes from the accounts in it, each of which is asserted to exist, to have the right shell and groups, to hold the declared keys, and — the one that matters — to have no usable password. |
| `bonds` | A container, not a setting. Each bond is claimed through the network on it: its mode and its sockets up (`networks:bonded`, from `bonds.mode`), and in LACP the switch's aggregator (`networks:aggregated`, from `bonds.sockets`). |
| `networks` | A container, not a setting. The list carries no value; every claim comes from the networks in it, each of which is asserted to be configured, to hold the declared address, and — for a consumer — to serve nothing. |
| `vault` | A container, not a setting: `unlock` is its one field. |
| `acknowledge` | A container, not a setting: its entries carry what is said. |
| `dns.allowances` | A container, not a setting: every claim comes from its entries -- each name let through in its zone (`dns:threats/allows/<name>`, from `dns.allowances.name`), why (from `dns.allowances.because`) and for whom (from `dns.allowances.networks` or `dns.allowances.client_groups`). |
| `acknowledge.warning` | Build-time alone: which warning a command says as acknowledged rather than as a warning, and the build's record keeps as such. Nothing on the machine changes with it; the configuration's coherence tests and the catalogue's hold it (decision 0042). |
| `acknowledge.because` | Build-time alone: the reason the command says beside the acknowledged warning, and the record keeps. Documentation for whoever reads the configuration next, refused unless it is a sentence (Q-225). |
| `files` | A container, not a setting. Every claim comes from the copies in it: each is asserted to exist, to hold what its source holds, and to carry the declared mode, owner and group. |
| `dns` | A container, not a setting. It holds only `upstream`, and every claim comes from the resolvers in it — each written down, each reached, and that the machine asks nowhere else. |
| `firewall` | A container, not a setting. Every claim comes from the rules in it — and from the pairs no rule mentions, since everything not written is denied and that is checked too. |
| `firewall.client_groups` | A container, not a setting. Every claim comes from the groups in it — that each one's set exists, holds its clients and nothing else, and is held to its rate. |
| `firewall.client_groups.connections` | A container, not a setting. Every claim comes from the ceilings in it — `concurrent` and `new`, each its group's own rule. |
| `firewall.client_groups.clients` | A container, not a setting. Every claim comes from the clients in it — each address, and each hardware address where one is given. |
| `networks.pppoe` | A container, not a setting. Its fields carry the claims: the user name the connection logs in with, that the password is asked of the keyring rather than stored, and the authentication it insists on. |
| `networks.wifi` | A container, not a setting. Its two fields carry the claims: the SSID the connection joins, and — the one that matters — that the passphrase never became a literal anywhere in the image. |
| `pools` | A container, not a setting: the list carries no value of its own, and every claim comes from the pools in it and their datasets. |
| `pools.datasets` | A container, as above. |
| `kiosk.allow` | Where a page may go is the browser's policy, and a machine cannot ask its own browser where it was refused to go without driving it. The acceptance test drives it: the kiosk goes to an allowed origin, and an origin not allowed is never even asked for. And Chromium itself is asked, on the build machine under the policy the build wrote, about every kind of entry: it goes where the list allows and nowhere else (`chromium_goes_where_the_kiosk_s_list_says_and_nowhere_else`). |
| `kiosk.deny` | As `kiosk.allow`: the browser's policy, which Chromium itself is asked about on the build machine under the policy the build wrote — it refuses what the list denies, through a redirect too, and a tie between an allowing and a denying entry among it. |
| `services` | A container, not a setting. Every claim comes from the services in it: each enabled, running its `command`, confined under its ceiling, its `package` installed, what it `reads` among what its unit reads, and each of its `ports` answering from the networks `reachable_from` names and from no other. |
| `mounts` | A container, not a setting. Every claim comes from the mounts in it: that something is mounted at the path, that it is the filesystem the UUID or label names, the subvolume where one is named, and that it carries no device nodes and no set-user-ID. |
| `tests` | A container, not a setting: every claim comes from the tests in it, each its own, `tests:<name>`. |
| `postgres.connections` | A settings block, not a setting: its one field, `postgres.connections.concurrent`, is claimed as the server's `max_connections` (`postgres:connections`), and the block written empty is refused. |
| `postgres.databases` | The list itself: each entry is claimed by its name, `postgres.databases.name` -- the database there, its owner's and open to nobody else. |
| `postgres.clients` | The list itself: each entry is claimed by its name, `postgres.clients.name` -- the server on TLS 1.3 alone for it -- and by its networks, `postgres.clients.reachable_from`, where the server is audited and a stranger refused (Q-264). |
| `postgres.clients.databases` | The list itself: each entry is claimed by the database it names, `postgres.clients.databases.database` -- a stranger refused who asks for it as the client -- and its access, what the client's role is given there (Q-264). |
| `tests.name` | Names the claim its test derives -- `tests:<name>` -- which carries it as its id in every report. |
| `tests.by` | A project's test only, and refused in a machine's file: it says which machine of the project asks the test of another, which then carries it as its own claim -- `tests:<name>` of the machine that asks, from the kind beside it. |
| `tests.on` | A project's test only, and refused in a machine's file: it says which machine of the project the test is of, which then carries it as its own -- its claim is that machine's `tests:<name>`, said of the project file's lines (round 15) -- or, asked from a machine, the machine whose port the asking machine's `tests:<name>` asks. |
| `tests.contains`, `tests.value`, `tests.holds`, `tests.timeout`, `tests.from`, `tests.network`, `tests.address`, `tests.authenticated`, `tests.status`, `tests.database`, `tests.version`, `tests.to`, `tests.free`, `tests.within` | Part of the claim of the kind beside them, which is asked with them: what a file or a page holds, what a setting holds, the kind turned round, a command's or a page's time limit, the network a kind is asked from and the one whose address it is asked at, the address a name resolves to and whether its answer is authenticated, the status a page is answered with, the version a package begins with, where a link points, how much a filesystem has free, how long a connection may take (`tests.file`, `tests.sysctl`, `tests.command`, `tests.port`, `tests.resolves`, `tests.http`, `tests.package`, `tests.link`, `tests.disk`, `tests.latency` and each other kind). |
| `machine` | Not a field anybody writes: the configuration describes a system, and the machine it is built for comes from that machine's settings, given with `--settings` (Q-052). What it carries is claimed where it lands — every network bound by it is asserted to be configured, to hold its address and VLAN id, and the public one to carry the default route — so a claim about it would only say that those claims exist. |
| `wireguard.peers.made` | Not a field anybody writes: the public half of a pair the build made for a peer whose key is `generate` (Q-158), kept beside the `generate` the file says so that the profiles and the claims name the peer by its key. What it carries is claimed where it lands -- the machine's tunnel holds the peer by it (`wireguard:peer`), and the prober joins as the device with the file it was handed (`wireguard:joined`) -- so a claim about the field would only say that those claims exist. |
| `variables` | Resolved before anything is built and gone by the time there is an image (§14b). What a variable *did* is asserted where it was used: it filled a field, and that field carries its own claim — a variable in `description` is checked as the `PRETTY_NAME` in `os-release`. A claim about the block itself could only repeat the value the build already substituted, which is asserting our own arithmetic. |
| `variables.value` | The literal half of a variable, and unassertable for the same reason: the trace it leaves is whatever field it filled. |
| `variables.file` | Where a variable's value is read from **on the build machine**. That file is not in the image and does not exist on the target, so nothing in the finished system could be observed to differ; what the value became is asserted wherever it was used. |
| `variables.command` | The command a variable's value is read from, run **on the build machine** before anything is built. It is not in the image and does not run on the target; what its output became is claimed wherever it was used. |
| `variables.working_directory` | Where a variable's command runs on the build machine. Build-time behaviour with no trace in the artefact: two directories that produce the same value produce the same image, and the value itself is claimed where it was used. It is in the build log because that is where a person traces it. |
| `variables.timeout` | How long a variable's command may run on the build machine. Build-time behaviour with no trace in the artefact: a command that finished in time produced the value that is claimed where it was used, and one that did not stopped the build. |
| `variables.parse` | How a variable's output is read on the build machine. Like the rest of a variable it is gone by the time there is an image; what the value became is claimed wherever it was used. |
| `wireguard` | A container, not a setting. Every claim comes from the accesses in it, each asserted to answer on its port, to hold a key, to let each peer in from its own address and to filter loosely. |
| `wireguard.peers` | A container, not a setting: every claim comes from the peers in it, each asserted by its key and its address. |
| `wireguard.peers.name` | A name for the files the build writes and for the claims' ids: `WireGuard` has no name for a peer, so the machine holds none to ask about. Each peer is asserted by its key and its address (`wireguard:peer/<network>/<name>`). |
| `backup` | A container, not a setting: every claim comes from its fields -- each pool's timer from `every`, the settings from the address, `backups.url`, and `known_hosts` from the `host_key` of the project's target `to` names, the unit's credentials from `key` and `repository`. |
| `backups` | A container, not a setting: every claim comes from the targets in it, as each machine that names one has it -- its address in the backup's settings (`backup:target`, from `backups.url`) and its host key among the hosts the client knows (`backup:host_key`, from `backups.host_key`), each said of its line in the project file. |
| `backups.name` | A reference, not a setting: the name a machine's `backup.to` says. No file of the image holds it -- the backup's settings hold the target's address -- so the target it leads to is claimed by what the target writes, its address (`backups.url`) and its host key (`backups.host_key`). |
| `links` | A container, not a setting: every claim comes from the links in it, each claimed on both of its ends -- the port its tunnel answers on (`links:listens`, from `links.port`), the other end let in and routed to (`links:peer`, `links:routed`, from where `links.between` names it), and the tunnel keyed, loose and carrying the other site (from `links.name`). |
| `machines` | A container, not a setting: every claim comes from the entries in it -- each machine's host name and its image's id from `machines.name`, a class's devices each named apart from `machines.instances`. |
| `machines.file` | Where a machine's file is read from, beside the project file **on the build machine**. Build-time behaviour with no trace in the artefact: the image holds what the file says, never where it was, and its claims name the project file by its name rather than by the path it was read at -- two paths holding one file make one image. |
| `machines.site` | A reference, not a setting: the site a machine is at, by its name. What it chooses is claimed where the site writes it -- the machine's clock (`system:timezone/link`, `system:timezone/live`, from `sites.timezone`) and its regulatory domain (`hardware:wifi/country`, from `sites.country`) -- as `vm.pools.pool` names a partition whose claim its size carries. |
| `sites` | A container, not a setting: every claim comes from the sites in it, as each machine at one has it -- its clock from the site's `timezone`, its regulatory domain from its `country`, each said of its line in the project file. |
| `sites.name` | A name for a machine's `site` to say, and nothing else: no file of the image holds it, as nothing of a site reaches its machines but its fields -- their clock, claimed from `sites.timezone`, and their country, from `sites.country`. |
| `networks.wireguard.peers` | A container, as `wireguard.peers`, which the provider's assembled access carries it as: every claim comes from the peers in it, each by its key, its address and, where it sends everything through the tunnel, `tunnel` -- each said of its line in the project file. |
| `networks.wireguard.peers.name` | As `wireguard.peers.name`, which the provider's assembled access carries it as: a name for the files the build writes and for the claims' ids, `WireGuard` holding none for a peer. Each peer is asserted by its key and its address, of their lines in the project file. |
| `dyndns` | A container, not a setting: every claim comes from its fields, each asked of what the program says it read as it starts, and the secret asked of the unit's credential directory. That the record is kept is the prober's (Q-169, Q-170). |
| `administrators` | A container, not a setting, and no machine's: the project's administrators (decision 0057) are who signs and whose keys the project's vault is encrypted to, on the build machine; nothing of the list reaches an image. What it decides is checked where it acts -- the vault opens with an administrator's key or not, a commit's signature is an administrator's or not (`atomos_vault::administrator`), each tested there. |
| `administrators.name`, `administrators.key`, `administrators.created`, `administrators.expires` | An administrator's entry, read on the build machine by what opens the vault and checks a signature: the key it is encrypted to, the days it signs on. No file of the image holds it -- a device's chain of trust that will (M18.27) claims it there. Refused at its field where it is wrong: a key twice, a key that is no Ed25519 key, a day the calendar does not have, a key good for longer than a year or made on a day to come, a key past the month after its day. |
| `administrators.admitted`, `administrators.admitted.by`, `administrators.admitted.signature` | Who admitted an administrator and their signature over the entry: checked as the project file is read, against the admitter's key -- refused at the field where it is not theirs, over another entry, or leads back to no first administrator. Build-time, and no trace in an image. |
| `administrators.renewed`, `administrators.renewed.key`, `administrators.renewed.created`, `administrators.renewed.expires`, `administrators.renewed.signature` | The keys an administrator held before, each with its signature renewing it to the next (Q-389): checked as the project file is read, link by link from the admission to the key held now -- refused at the field where a signature is not the key before's, over another entry, made past the month after its day or before the key before, good for longer than a year, made on a day to come, or a key is held twice -- a fork or a chain written anew. Build-time, and no trace in an image. |
| `recovery`, `recovery.key`, `recovery.created`, `recovery.made`, `recovery.made.by`, `recovery.made.signature` | The project's one recovery key (Q-384) and the administrator who vouched for it: read on the build machine by what opens the vault and checks an admission, never by an image -- a device's chain of trust that will (M18.27) claims it there. Checked as the project file is read: refused at its field where the key is no Ed25519 key or an administrator's, a day is none or to come, or the vouching is not an admitted administrator's signature over it. |
| `recovery.used`, `recovery.used.on`, `recovery.used.admitted`, `recovery.used.fingerprint`, `recovery.used.admission`, `recovery.used.signature`, `recovery.used.acknowledged`, `recovery.used.acknowledged.by`, `recovery.used.acknowledged.because`, `recovery.used.acknowledged.signature` | The record of each use of the recovery key, signed by it and naming its admission by digest, and another administrator's signed acknowledgement: checked as the project file is read -- refused at its field where the signature is no recovery key's of the block over this record, is a replaced key's past what its replacement covers, the day is before the key was made, or an acknowledgement is not an admitted administrator's independent of the use -- whose admission leads back neither through the one it admitted nor through another use nobody independent acknowledged -- over the use and a reason on one line -- and said by `validate`, `build` and `test` until acknowledged (`recovery-key-used`). Build-time, and no trace in an image. |
| `recovery.rotated`, `recovery.rotated.key`, `recovery.rotated.created`, `recovery.rotated.replaced`, `recovery.rotated.uses`, `recovery.rotated.by`, `recovery.rotated.signature` | The recovery keys the current one replaced, each linked to the next by an administrator's signature over both and the uses it covers: checked as the project file is read -- refused where a link is not an admitted administrator's signature, a day is none or other than the next key's, the uses covered are fewer than before or more than there are, or a key is in the block twice. Build-time, and no trace in an image. |
| `cache`, `cache.size` | Build-time alone: how much of the build machine's disk the project's builds may keep in atomos's cache (the owner, 2026-12-15). It decides what a collection takes from the cache, never a byte of an image: an image built from a cache under any cap is the image built from an empty one. Held by the collection's own tests, and checked as the project is read -- refused below a gibibyte. |
| `update` | A container, not a setting: every claim comes from its one field, `update.from` -- the updater's fetcher and writer each held to their confinement, and the writer to what it reaches (`updates:fetcher`, `updates:writer`, `updates:writer_unreached`, `updates:writer_alone`, `updates:writer_dev_read_only`), and every unit of the updater's and what each needs there (`updates:units`), which only a machine whose project names an address carries. |

## Asserted, but named by another field

A claim names one field as its origin, and the check looks for that name. A
claim about two fields at once names only one of them, so the other is listed
here — not because it cannot be asserted, but so the claim that asserts it is
written down where the check can see it.

| Field | The claim that asserts it |
| --- | --- |
| `firewall.routes.to` | `firewall:routes/<from>-><to>`, which tests that traffic from one network reaches the other. It is a claim about the pair, and it names `firewall.routes.from` — the first line of the entry — as its origin. The narrowing claims on the same entry (`ports`, `groups`, `rate`) approach the service on the `to` side, so a wrong destination fails those too. |
