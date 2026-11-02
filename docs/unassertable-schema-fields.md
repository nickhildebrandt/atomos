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
| `bonds` | A container, not a setting. Each bond is claimed through the network on it: its mode and its sockets up (`networks:bonded`, from `bonds.mode`), and in LACP the switch's aggregator (`networks:aggregated`, from `bonds.ports`). |
| `networks` | A container, not a setting. The list carries no value; every claim comes from the networks in it, each of which is asserted to be configured, to hold the declared address, and — for a consumer — to serve nothing. |
| `vault` | A container, not a setting: `unlock` is its one field. |
| `acknowledge` | A container, not a setting: its entries carry what is said. |
| `acknowledge.warning` | Build-time alone: which warning a command says as acknowledged rather than as a warning, and the build's record keeps as such. Nothing on the machine changes with it; the configuration's coherence tests and the catalogue's hold it (decision 0042). |
| `acknowledge.because` | Build-time alone: the reason the command says beside the acknowledged warning, and the record keeps. Documentation for whoever reads the configuration next, refused unless it is a sentence (Q-225). |
| `files` | A container, not a setting. Every claim comes from the copies in it: each is asserted to exist, to hold what its source holds, and to carry the declared mode, owner and group. |
| `dns` | A container, not a setting. It holds only `upstream`, and every claim comes from the resolvers in it — each written down, each reached, and that the machine asks nowhere else. |
| `firewall` | A container, not a setting. Every claim comes from the rules in it — and from the pairs no rule mentions, since everything not written is denied and that is checked too. |
| `firewall.groups` | A container, not a setting. Every claim comes from the groups in it — that each one's set exists, holds its clients and nothing else, and is held to its rate. |
| `firewall.groups.connections` | A container, not a setting. Every claim comes from the ceilings in it — `concurrent` and `new`, each its group's own rule. |
| `firewall.groups.clients` | A container, not a setting. Every claim comes from the clients in it — each address, and each hardware address where one is given. |
| `networks.pppoe` | A container, not a setting. Its fields carry the claims: the user name the connection logs in with, that the password is asked of the keyring rather than stored, and the authentication it insists on. |
| `networks.wlan` | A container, not a setting. Its two fields carry the claims: the SSID the connection joins, and — the one that matters — that the passphrase never became a literal anywhere in the image. |
| `storage` | A container, not a setting. It holds only `pools`, and every claim comes from the pools and their subvolumes. |
| `storage.pools` | A container, as above: the list carries no value of its own. |
| `storage.pools.subvolumes` | A container, as above. |
| `vm.pools` | A container, not a setting: every claim comes from the partitions in it. |
| `vm.pools.pool` | A reference, not a setting: the pool a partition is for, by its name. The partition's claim, from `vm.pools.size`, is named by it (`target:vm/partition/<pool>`). |
| `kiosk.allow` | Where a page may go is the browser's policy, and a machine cannot ask its own browser where it was refused to go without driving it. The acceptance test drives it: the kiosk goes to an allowed origin, and an origin not allowed is never even asked for. And Chromium itself is asked, on the build machine under the policy the build wrote, about every kind of entry: it goes where the list allows and nowhere else (`chromium_goes_where_the_kiosk_s_list_says_and_nowhere_else`). |
| `kiosk.deny` | As `kiosk.allow`: the browser's policy, which Chromium itself is asked about on the build machine under the policy the build wrote — it refuses what the list denies, through a redirect too, and a tie between an allowing and a denying entry among it. |
| `mounts` | A container, not a setting. Every claim comes from the mounts in it: that something is mounted at the path, that it is the filesystem the UUID or label names, the subvolume where one is named, and that it carries no device nodes and no set-user-ID. |
| `vm` | A container, not a setting. It holds only `pools`, and every claim comes from the partitions in it — each at the size written, as the running kernel sees it on its disk. |
| `system` | A container, not a setting. It carries no value of its own; every claim comes from the five fields inside it: four asserted twice — once against the file and once against the running system — and `country` as the regulatory domain the running kernel reports, where a wireless driver is there to use it. Asserting the block itself would mean asserting that its children exist, which is what they already do. |
| `apps` | A container, not a setting. The list carries no value; every claim comes from the services in it — that the unit exists and carries the command that was written, that the service is running, that it keeps state where it said it would, and that it is reachable from exactly the networks it named and from no others. |
| `tests` | A container, not a setting: every claim comes from the tests in it, each its own, `tests:<name>`. |
| `containers` | A list, not a setting. Every claim comes from the containers in it -- that each runs from the image the build baked and from nothing fetched, in ids of its own, at its address with the machine as its resolver, and is reachable from exactly the networks it named. |
| `pods` | A list, not a setting. Every claim comes from the pods in it -- that each runs with the containers that name it, in ids of its own, at its address, and is reachable from exactly the networks it named. |
| `apps.databases` | The list itself: each entry is claimed by its name, `apps.databases.name` -- the app's account reaching the database, and what it is given there. |
| `containers.databases` | The list itself: each entry is claimed by its name, `containers.databases.name` -- the container's account reaching the database through the socket mounted into it, and what it is given there. |
| `postgres.databases` | The list itself: each entry is claimed by its name, `postgres.databases.name` -- the database there, its owner's and open to nobody else. |
| `postgres.clients` | The list itself: each entry is claimed by its name, `postgres.clients.name` -- the server on TLS 1.3 alone for it -- and by its networks, `postgres.clients.reachable_from`, where the server is audited and a stranger refused (Q-264). |
| `postgres.clients.databases` | The list itself: each entry is claimed by its name, `postgres.clients.databases.name` -- a stranger refused who asks for it as the client -- and its access, what the client's role is given there (Q-264). |
| `tests.name` | Names the claim its test derives -- `tests:<name>` -- which carries it as its id in every report. |
| `tests.on` | A project's test only, and refused in a machine's file: it says which machine of the project the test is of, which then carries it as its own -- its claim is that machine's `tests:<name>`, said of the project file's lines (round 15) -- or, asked from a machine, the machine whose port the asking machine's `tests:<name>` asks. |
| `tests.contains`, `tests.value`, `tests.not`, `tests.timeout`, `tests.from`, `tests.network`, `tests.address`, `tests.dnssec`, `tests.status`, `tests.database`, `tests.version`, `tests.target`, `tests.free`, `tests.within` | Part of the claim of the kind beside them, which is asked with them: what a file or a page holds, what a setting holds, the kind turned round, a command's or a page's time limit, the network a kind is asked from and the one whose address it is asked at, the address a name resolves to and whether its answer is authenticated, the status a page is answered with, the version a package begins with, where a link points, how much a filesystem has free, how long a connection may take (`tests.file`, `tests.sysctl`, `tests.command`, `tests.port`, `tests.resolves`, `tests.http`, `tests.package`, `tests.link`, `tests.disk`, `tests.latency` and each other kind). |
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
| `backup` | A container, not a setting: every claim comes from its fields -- each pool's timer from `every`, the settings from `to` and `host_key`, the unit's credentials from `key` and `repository`. |
| `dyndns` | A container, not a setting: every claim comes from its fields, each asked of what the program says it read as it starts, and the secret asked of the unit's credential directory. That the record is kept is the prober's (Q-169, Q-170). |
| `exposure` | A container, not a setting. It holds only `apps`, `containers` and `pods`, and every claim comes from the names in them: each service reached from the public network on its port, or on 443 for a site, asked by the prober from there. |

## Asserted, but named by another field

A claim names one field as its origin, and the check looks for that name. A
claim about two fields at once names only one of them, so the other is listed
here — not because it cannot be asserted, but so the claim that asserts it is
written down where the check can see it.

| Field | The claim that asserts it |
| --- | --- |
| `firewall.routes.to` | `firewall:routes/<from>-><to>`, which tests that traffic from one network reaches the other. It is a claim about the pair, and it names `firewall.routes.from` — the first line of the entry — as its origin. The narrowing claims on the same entry (`ports`, `only`, `rate`) approach the service on the `to` side, so a wrong destination fails those too. |
| `apps.source` | A container, not a setting: `path` is its one field. |
| `apps.test` | Build-time alone, and only where the build is tested: an app's own test command, run in its build environment after the build (Q-253). A test that failed is a build that failed, so no image of it exists to be asked; one that passed left nothing on the machine. |
| `apps.source.path` | Build-time alone: where an app's build reads its source from, beside the configuration. What came of it is in the image and claimed there -- the artifact the build left (`apps:built`, `apps:artifact`, `apps:starts`); a source that changed is a step that runs again, as its contents are in the step's key. |
