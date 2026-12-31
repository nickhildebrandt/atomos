// SPDX-License-Identifier: Apache-2.0

//! The entries of the catalogue of findings about reliability: the machine or
//! its data survives less than it could -- each with the text of its page: what
//! a finding of it says, why it matters and what to do ([`super`]).

entries! {
    RELIABILITY;

    /// A pool of one disk where the risk analysis requires a pool's
    /// redundancy -- a machine others depend on, a database on it (Q-337,
    /// the owner's rule of 2026-12-20; zfs-tuning §10.4): a checksum error
    /// found and not repaired, and the machine down with its one disk.
    POOL_WITHOUT_INTEGRITY = "pool-without-integrity", Reliability, Held(High), Configuration, Some("pool"),
        "A pool finds its checksum errors and does not repair them",
        says: "A pool is one disk, which survives none by the table (Q-509). ZFS checks every \
               block it reads against its checksum, and a pool with one copy of each finds a block \
               that rotted on its disk and cannot repair it. It is said once for each such pool, \
               naming it, and its text ends `-- and the risk analysis requires it to be redundant: \
               <reasons>`, naming why: what others depend on it for, the site's backups it holds, \
               or a dataset of it that holds a database.\n\n### Where it is raised\n\nOnly where \
               the risk analysis requires the pool's redundancy: on a machine others depend on \
               ([the risk analysis](../schema/rules.md)). That is a machine that\n\n- is reached \
               from the internet at a service of it -- WireGuard alone does not count;\n- serves a \
               network, and so carries others' traffic;\n- hosts services; or\n- holds its site's \
               backups: a pool of it `holds: [backups]`;\n\nand on any machine, a pool one of \
               whose datasets `holds: database` (zfs-tuning \u{a7}10.4). On any other machine a \
               pool of one disk raises nothing: a machine nobody else depends on needs no mirror \
               (Q-337), and one with a single disk could not have one; what it keeps is answered \
               by a backup, which [`data-without-backup`](data-without-backup.md) asks for.",
        matters: "Integrity is detection and repair together (\u{a7}12). A pool of one disk \
                  detects a block that changed under it and answers the read with an error: what \
                  the block held is gone, unless a backup has it. With two disks ZFS keeps a \
                  second good copy and mends the bad one from it, at the moment it is read and at \
                  every scrub; and the machine keeps running when one of them fails. So a pool of \
                  one disk on a machine others depend on says so in so many words, and is \
                  acknowledged with a reason before anything is built. A pool of more disks \
                  written to survive none is \
                  [`pool-redundancy-lowered`](pool-redundancy-lowered.md)'s, one finding for its \
                  one cause.\n\nA virtual machine's pool is the common case: one partition on one \
                  virtual disk, whose redundancy is the hypervisor's storage to give.",
        remedy: "Give the pool a second disk. Where the pool is one disk on purpose -- a virtual \
                 machine on redundant storage, a machine whose data is all in a backup -- \
                 acknowledge the warning with that reason, naming the \
                 pool:\n\n```yaml\nacknowledge:\n  - warning: pool-without-integrity\n    subject: \
                 data\n    digest: <the digest its refusal says>\n    because: the hypervisor \
                 keeps the virtual disk on mirrored storage\n```";

    /// A pool written to survive fewer of its disks than the table says
    /// (Q-509, decision 0100): every such `survives` held, weighed by why the
    /// risk analysis would require it redundant.
    POOL_REDUNDANCY_LOWERED = "pool-redundancy-lowered", Reliability, Held(High), Configuration, Some("pool"),
        "A pool survives fewer failed disks than the standard",
        says: "A pool writes `survives` below the number the decision table gives its count of \
               disks ([the schema](../schema/README.md#storage-says-how-many-disks-never-which)): \
               how many of its disks it may lose and keep its data. It is said once for each such \
               pool, naming the layout it gets -- a stripe, a mirror, a RAIDZ of that parity -- \
               and the table's number, for each medium its disks may be where the medium decides: \
               four disks are RAIDZ2 on rotational disks and two mirrors on solid-state ones. \
               Where the risk analysis would require the pool to be redundant -- what others \
               depend on the machine for, its site's backups, a dataset of it that holds a \
               database once `holds` is built (M19.20) -- its text ends with those reasons.\n\n### \
               Where it is raised\n\nOn every pool that writes `survives` below the table, on \
               every machine: a weakening of atomos's standard is held until it is acknowledged, \
               whatever the machine does (Q-509, the storage design's C4, Q-479). A pool of one \
               disk survives nothing by the table itself and raises \
               [`pool-without-integrity`](pool-without-integrity.md) instead, where the risk \
               analysis requires it redundant.",
        matters: "The table is the owner's (Q-509): a three-way mirror at three disks, RAIDZ2 from \
                  four rotational disks, as TrueNAS, Klara, Oracle and OpenZFS advise. A resilver \
                  of a large rotational disk takes a day or more, and a second disk failing in \
                  that time -- likelier then, as the rebuild reads every other disk whole -- loses \
                  every dataset of a pool that survives one. A pool written to survive fewer is a \
                  decision someone makes for room or for speed, and says why.",
        remedy: "Take `survives` out, for the standard, which atomos keeps current as it learns. \
                 Where the pool is lowered on purpose -- mirrors for a database's speed, once the \
                 installation's plan lays them out (M19.18; `validate` refuses a layout of several \
                 top-level devices until then), room on a small machine whose data a backup holds \
                 -- acknowledge it with that reason, naming the pool:\n\n```yaml\npools:\n  - \
                 name: data\n    disks: 5\n    survives: 1\nacknowledge:\n  - warning: \
                 pool-redundancy-lowered\n    subject: data\n    because: a second pool and the \
                 site's hub keep its copies; room for the archive\n```";

    /// `boot.disks: 1` (Q-508, decision 0100): one disk carries the boot
    /// region, and the machine does not start once it is lost, whatever its
    /// pools survive -- held on every machine, low where nothing requires
    /// it redundant and weighed medium where the risk analysis does.
    BOOT_WITHOUT_REDUNDANCY = "boot-without-redundancy", Reliability, Held(Low), Configuration, None,
        "One disk carries the boot region, and the machine does not start without it",
        says: "The image writes `boot.disks: 1` ([the boot set](../schema/fields.md)): one disk \
               of the machine carries the boot region -- the ESP and both slots with their verity \
               -- where the standard is two, mirrored boot (Q-508; decisions 0003 and 0061 as \
               amended 2026-12-20). Where the risk analysis would require the machine redundant \
               -- what others depend on it for, its site's backups -- its text ends with those \
               reasons, and its impact is medium; where nothing requires it -- a machine that \
               provides nothing -- low (the storage design's \u{a7}3.1).\n\n### Where it is \
               raised\n\nOn every machine that writes `boot.disks: 1` and whose pools do not fit \
               that one disk: a second pool, or a pool of several disks, which then are data-only \
               disks without a boot region. A machine whose pools fit the one disk -- none, or \
               one pool of one disk -- raises [`single-disk-machine`](single-disk-machine.md) \
               instead, once for both.",
        matters: "The machine starts from a disk of its boot set alone. With one, a failed boot \
                  disk leaves the machine down however many disks its pools survive, until a boot \
                  disk is put back with atomos Setup; and a data-only disk never takes the boot \
                  region later without moving its data (the storage design's \u{a7}3.2). A \
                  weakening of atomos's standard is always said (Q-479), and held until someone \
                  says why it is right.",
        remedy: "Take `boot` out, for two boot disks, which the settings then name. Where one is \
                 right -- a spare boot disk kept on site, a machine whose pools a second machine \
                 keeps -- acknowledge it with that reason:\n\n```yaml\nboot:\n  disks: \
                 1\nacknowledge:\n  - warning: boot-without-redundancy\n    digest: \
                 0fc616e9c2d89e08e401fc99a12fbd0e692175b59f742b106e4816b405336b60\n    because: a \
                 spare boot SSD is kept on site; Setup puts it back in minutes\n```";

    /// `boot.disks: 1` on a machine whose pools fit that one disk too -- no
    /// pool, or one pool of one disk (the storage design's §3.1): the boot
    /// set's weakening and the pool's are one fact, said and acknowledged
    /// once: low where nothing requires the machine redundant, and weighed
    /// high, as a pool without integrity is, where the risk analysis does.
    SINGLE_DISK_MACHINE = "single-disk-machine", Reliability, Held(Low), Configuration, None,
        "The machine may be one disk: losing it loses the machine and what it keeps",
        says: "The image writes `boot.disks: 1`, and its pools fit that one disk: none, or one \
               pool of one disk. Its boot set's weakening and its pool's are then one fact (the \
               storage design's \u{a7}3.1): the one disk failing takes the machine down and what \
               it keeps with it, and a block that rots on it is read as an error and not \
               repaired. Where the risk analysis would require the machine redundant -- or its \
               pool, a database on it among the reasons -- its text ends with those reasons, and \
               its impact is high, as the pool's own finding's is; where nothing requires it -- a \
               machine that provides nothing -- low (the storage design's \u{a7}3.1). Its facts \
               name the pool on the disk, or that there is none: an acknowledgement of a machine \
               of no pool answers nothing once a pool is put on its disk, and the digest in the \
               example below is that of the pool `data`.\n\n### Where it is raised\n\nOn every \
               machine that writes `boot.disks: 1` and whose pools fit one disk. It is said once, \
               in the place of [`boot-without-redundancy`](boot-without-redundancy.md) and of its \
               pool's [`pool-without-integrity`](pool-without-integrity.md): one acknowledgement \
               for the one disk.",
        matters: "A machine of one disk keeps nothing twice: neither the system that starts it \
                  nor the data it holds. Where that is right -- a laptop with one slot for a \
                  disk, whose data its site's hub backs up -- someone says so, once.",
        remedy: "Give the machine a second disk and take `boot` out, for mirrored boot and a \
                 mirrored pool. Where one disk is right, acknowledge it with that \
                 reason:\n\n```yaml\nboot:\n  disks: 1\npools:\n  - name: data\n    disks: \
                 1\nacknowledge:\n  - warning: single-disk-machine\n    digest: \
                 3cde5c7336e674cac79d6e668357cf272a1a7f1659e48024d3dba95a40fe973f\n    because: \
                 the laptop has one M.2 slot; its data is backed up to the site's hub\n```";

    /// A pool written to keep less of itself free than the standard
    /// (Q-509): every written `headroom` held.
    POOL_HEADROOM_LOWERED = "pool-headroom-lowered", Reliability, Held(Medium), Configuration, Some("pool"),
        "A pool keeps a written share of itself free, not its medium's",
        says: "A pool writes `headroom`: the share of itself it keeps free of every dataset, in \
               place of the one atomos reads of its medium -- a tenth of a pool of rotational \
               disks and a twentieth of one of flash \
               ([storage](../modules/storage.md#the-headroom)). Below a tenth it keeps less than a \
               rotational disk's standard; on flash, a share above a twentieth keeps more than its \
               standard, and one below it less. It is said once for each such pool, naming the \
               share written and both of the media's.\n\n### Where it is raised\n\nOn every pool \
               that writes `headroom`, on every machine: a weakening of atomos's standard is held \
               until it is acknowledged, whatever the machine does \
               ([Q-509](../QUESTIONS.md#settled), the storage design's C4). A share of a tenth or \
               more is turned away instead: a machine's file knows its disks' count and not their \
               medium, so the standard written is the most a medium keeps, and more would freeze a \
               share while the standard moves on.",
        matters: "The headroom is the owner's (Q-509), as OpenZFS, TrueNAS and Oracle advise: \
                  OpenZFS asks for more than a tenth of a pool free, and its allocator turns to a \
                  slow best fit once a metaslab is down to about four per cent, so a pool fuller \
                  than that writes slower; and copy-on-write needs room even to delete, so a pool \
                  its datasets filled and its snapshots hold is let out by the room its headroom \
                  keeps, which the room watch names last, after the snapshots its backup sent and \
                  more disks, with the command that gives it back. A pool written to keep a share \
                  of its own is a decision someone makes for room, and says why.",
        remedy: "Take `headroom` out, for the standard, which atomos keeps current as it learns. \
                 Where the pool keeps less on purpose -- a large pool of flash whose twentieth is \
                 more than its data will ever need free, a machine whose data a backup holds -- \
                 acknowledge it with that reason, naming the pool:\n\n```yaml\npools:\n  - name: \
                 data\n    disks: 3\n    headroom: 2%\nacknowledge:\n  - warning: \
                 pool-headroom-lowered\n    subject: data\n    because: 40 TB of archive written \
                 once; 800 GB kept free is room enough\n```";

    /// A dataset's `zfs` block that keeps only some of its metadata twice
    /// (zfs-tuning §10.3).
    DATASET_METADATA_LESS_REDUNDANT = "dataset-metadata-less-redundant", Reliability, Held(Low), Configuration, Some("dataset, as ZFS names it -- `data/odd`"),
        "A dataset keeps only some of its metadata twice",
        says: "A dataset's `zfs` block writes `redundant_metadata: most` or `some` ([the \
               allow-list](../schema/README.md#storage-says-how-many-disks-never-which)) -- ZFS \
               keeps an extra copy of part of its metadata, not of all of it, beyond what the \
               pool's own redundancy keeps.",
        matters: "A block of metadata kept once and found bad loses every block of data it \
                  describes: with `most`, the indirect blocks of a file lose that part of the \
                  file. OpenZFS gains a few per cent of write operations by it (zfs-tuning \
                  \u{a7}5.1), which atomos does not take on a machine nobody watches; \
                  `redundant_metadata: none` is refused outright.",
        remedy: "Take the line out, for ZFS's `all`. Where the writes it saves matter more than \
                 the data under one bad block -- a scratch dataset that holds nothing kept -- \
                 acknowledge it with that reason:\n\n```yaml\nacknowledge:\n  - warning: \
                 dataset-metadata-less-redundant\n    subject: data/scratch\n    because: build \
                 output, made again from the sources at any time\n```";

    /// A machine that keeps data on a pool, and no hub of its site backs it
    /// up (Q-454): what a lost disk, a theft or a mistake takes is gone.
    DATA_WITHOUT_BACKUP = "data-without-backup", Reliability, Held(High), Configuration, None,
        "The machine keeps data, and nothing backs it up",
        says: "The machine keeps data on a pool, and no hub of its site pulls it. A site's hub is \
               the machine with a pool that `holds: [backups]`: it pulls every single machine of \
               its site that has a pool ([`backup`](../modules/backup.md), [decision \
               0058](../decisions/0058-the-backup-role.md), Q-454). It is raised where no other \
               machine of the machine's site has such a pool, and the machine is not the hub \
               itself -- and on every class (`instances: many`) with a pool, hub or none: a hub \
               pulls a machine at its static address, and a class's machines have none, so no hub \
               ever pulls them. Nothing else copies a device's pools either, and the class's \
               finding says what that means: a device lost takes what they hold, a person's home \
               too where a pool holds one, each such home named by its path.",
        matters: "A lost disk, a theft, a deletion by mistake or ransomware take what the pool \
                  keeps for good. Redundancy is no backup: a mirror copies a deletion or an \
                  encryption to its second disk in the same instant, and goes with the machine \
                  when the machine goes. Only a copy elsewhere, taken at moments and kept apart \
                  from the machine, brings the data back -- \
                  [`pool-without-integrity`](pool-without-integrity.md) is about the one missing \
                  copy, this finding about the other, each with its own remedy.",
        example: {
            shows: "The office example's gateway, which keeps data and has no hub that pulls it: its file acknowledges it, so it is said grey, with its reason.",
            listing: "examples/office/gw01.atomos.yaml",
            said: "Validate examples/office/gw01.atomos.yaml \u{b7} 6 steps
...
warning[data-without-backup] acknowledged: the office has no machine that holds backups yet; /srv is mirrored on two disks
...
note: what each means and what to do: https://atomos.ts13.de/manual/reference/warnings/<id>.html, for no-vault-to-check-against, clients-isolated-on-a-wire, control-plane-at-the-switch, data-without-backup, unlock-key-without-escrow, instance-root-not-made, unbuilt-network-sockets, unbuilt-tpm-staging, unbuilt-journal-sealing
",
        },
        remedy: "Give the site a hub: a machine of the site with a pool that `holds: backups`, \
                 which then pulls this one -- every pool of a machine it pulls \
                 encrypted:\n\n```yaml\n# the hub: a machine of the same site\npools:\n  - name: \
                 backups\n    disks: 2\n    holds: [backups]\n```\n\nA class's machines are never \
                 pulled, and nothing holds a copy of their pools: what a device's pool keeps \
                 lives on that device alone.\n\nWhere what the pool keeps is kept elsewhere as \
                 well, or is made again, acknowledge the warning in its file with that \
                 reason:\n\n```yaml\nacknowledge:\n  - warning: data-without-backup\n    digest: \
                 <the digest its refusal says>\n    because: the pool holds the build cache \
                 alone, which every build makes again\n```";

    /// A pool that holds its site's backups, the one copy of them (Q-454):
    /// a second, at another site, is not built yet (3-2-1).
    BACKUPS_HELD_ONCE = "backups-held-once", Reliability, Held(Medium), Configuration, None,
        "The site's backups are held in one copy, here",
        says: "The machine is its site's hub: a pool of it `holds: [backups]`, and it pulls every \
               single machine of its site that has a pool ([`backup`](../modules/backup.md), \
               [decision 0058](../decisions/0058-the-backup-role.md), Q-454). The backups it holds \
               are the only copy of them: a second copy, at another site, is not built yet. It is \
               raised on the hub, once.",
        matters: "A backup answers for what takes a machine's data: a lost disk, a theft, a \
                  mistake, ransomware. What takes a whole site -- a fire, a flood, a break-in -- \
                  takes the machines and their backups together, where both are kept there. The \
                  rule of 3-2-1 asks for three copies of the data, on two kinds of media, one of \
                  them at another site; the site's backups held once, at the site, are short of \
                  the last.",
        remedy: "Acknowledge the warning in the hub's file with the reason, while the second copy \
                 at another site is not built:\n\n```yaml\nacknowledge:\n  - warning: \
                 backups-held-once\n    digest: <the digest its refusal says>\n    because: a \
                 studio of four whose hub mirrors its disks; the copy at a second site follows \
                 once atomos builds it\n```";

    /// A workload that keeps its state on a local volume and runs once
    /// (the owner's runtime-data rule, 2026-12-18; F2, 2026-12-20): no copy
    /// of it carries on while its machine is down or maintained.
    LOCAL_STATE = "local-state", Reliability, Held(Medium), Configuration, Some("workload"),
        "A workload keeps its state on a local volume and runs once",
        says: "A workload of the project mounts a volume (`workloads.mounts`), and runs once: a \
               volume is held on one machine's pool, so the workload runs on that machine and \
               nowhere else, and its copies are one -- a consequence, never written ([the \
               workloads](../schema/README.md#a-workload-keeps-its-data-in-entries-of-their-own)). \
               It is raised at the mount's line, once per workload, about the workload, which the \
               acknowledgement names as its `subject`.\n\nIt is raised only where it is provable \
               (the owner, 2026-12-20, F2): a single copy with a local volume is down while its \
               machine is, whoever declares the workload -- the project or a module of atomos. It \
               is raised for every workload that mounts a volume, as every such workload runs \
               once. Copies each with a volume of their own, which F2 raises nothing for, cannot \
               be written yet: a volume with more than one machine waits for replconfig (roadmap \
               M5.116), and a reviewed module's self-replicating app with a volume per replica for \
               the runtime-data rule (M5.117); the finding's cases for them come with them.",
        matters: "While its machine is down -- maintained, updated, broken -- the workload is \
                  down, and nothing takes its place: there is no second copy, and its data is on \
                  that machine's disks alone. What it holds is as safe as that pool and the \
                  backup; a restore brings it back to the last backup, not to the moment the \
                  machine went.",
        remedy: "Keep the state in an entry that survives a machine -- a database cluster on two \
                 machines, a bucket -- and give the workload copies; or acknowledge it in the \
                 project's file with the reason:\n\n```yaml\nacknowledge:\n  - warning: \
                 local-state\n    subject: search\n    digest: <the digest its refusal \
                 says>\n    because: the search index is rebuilt from the shop's database in \
                 minutes; an hour's outage of search is tolerable\n```";

    /// A key-value store, a bucket or a volume written out of the backup
    /// (`backed_up: false`): what it holds is gone with its disks.
    NOT_BACKED_UP = "not-backed-up", Reliability, Held(High), Configuration, Some("entry"),
        "An entry that keeps data is written out of the backup",
        says: "A key-value store that does not evict, a bucket or a volume writes `backed_up: \
               false`. What keeps data is backed up as the standard, and `backed_up: true` is \
               never written (rules.md, D6); `false` departs from it. It is raised at that line, \
               about the entry, which the acknowledgement names as its `subject`. A store that \
               evicts keeps nothing, is never backed up, and raises nothing.",
        matters: "What the entry holds is gone with its disks: a lost pool, a mistake, a restore \
                  of its workload brings it back empty. That is right only for content its \
                  workload fetches or rebuilds -- a cache on disk, an index, a mirror -- and the \
                  reason says so.",
        remedy: "Take `backed_up: false` out, or acknowledge it in the project's file with the \
                 reason:\n\n```yaml\nacknowledge:\n  - warning: not-backed-up\n    subject: \
                 search-index\n    digest: <the digest its refusal says>\n    because: the index \
                 is rebuilt from the shop's database whenever it is missing\n```";

    /// A workload's scrape keeps more series than the standard 20,000
    /// (decision 0278 section 5): the room is the plane's.
    METRICS_SERIES_LIMIT_RAISED = "metrics-series-limit-raised", Reliability, Held(Low), Configuration, Some("workload"),
        "A workload may keep more series than the standard",
        says: "A workload writes `metrics.series_limit` past the standard 20,000 series a scrape \
               keeps ([decision \
               0278](../decisions/0278-every-workload-observed-by-declaration.md), section 5). It \
               is raised at `metrics.series_limit`, once per workload, about the workload, which \
               the acknowledgement names as its `subject`.",
        matters: "Every series takes room in the plane's stores, its memory and its disks, for as \
                  long as the stores keep it; the room is the plane's, shared by every workload. A \
                  limit keeps one workload's labels -- an identifier per request, a timestamp in a \
                  name -- from filling what all the others need. A higher limit is a choice about \
                  that room, said where it is made.",
        remedy: "Find what serves so many series -- a label with a value per request or per user \
                 is almost always the cause -- and take it out of the app's metrics; or \
                 acknowledge the limit with why the workload needs \
                 it:\n\n```yaml\nacknowledge:\n  - warning: \
                 metrics-series-limit-raised\n    subject: home\n    digest: <the digest its \
                 refusal says>\n    because: a household of 900 sensors, each a series of three \
                 families\n```";

    /// A service of the project's own that no test of the project's asks
    /// anything of beyond what atomos derives, on a machine the risk
    /// analysis rates elevated or above (decision 0277 §9, the owner's F5
    /// (a), roadmap M3.162): what it answers is shown by nothing -- once
    /// for each service.
    APPLICATION_WITHOUT_TESTS = "application-without-tests", Reliability, Held(Medium), Configuration, Some("service"),
        "An app of the project's own has no test of its behaviour",
        says: "A service the machine's file declares -- software the project brings itself, not \
               atomos's -- of which no test of the machine's asks anything, on a machine the risk \
               analysis rates elevated -- said `medium` -- high or critical: the internet reaches \
               it, it carries other machines' traffic, or it keeps data ([decision \
               0277](../decisions/0277-the-project-s-own-tests-and-one-result-record.md) \u{a7}9, \
               the owner's answer F5 (a); roadmap M3.162). It is raised once for each such \
               service, at its `name`, and lists the parts of its surface -- its ports by every \
               network its `reachable_from` names, its unit, the paths it `reads` and the datasets \
               that hold them -- and the tests [`atomos coverage \
               show`](../../manual/src/guides/testing/write-tests-of-your-own.md#see-what-your-tests-reach) \
               proposes for it, or why it proposes \
               none:\n\n```text\nwarning[application-without-tests]: no test of the machine's asks \
               anything of the service readings -- tcp/8080 from plant, the unit readings.service, \
               the path /srv/readings, the dataset tank/measurements at /srv/readings -- beyond \
               what atomos derives, which shows that it runs, is confined and is reached where it \
               is declared and nowhere else, never what it answers; this machine's risk is medium: \
               it keeps the pool tank, and on such a machine an application of the project's own \
               is held to a test of its behaviour (decision 0277 \u{a7}9): `atomos coverage show \
               -m sensor` proposes the tests to copy into its `tests` -- readings-plant-tcp-8080, \
               its <page> the page that shows readings answers as it should on tcp/8080 from \
               plant, where it serves HTTP; readings-reads, its <file> a file readings reads under \
               /srv/readings\n```\n\nA part counts as asked by the same reading `atomos coverage \
               show` makes: a port by a test that asks it from its network, a page by its URL's \
               port, a unit or a path by a test that names it among its words, a path at or below \
               the declared one. A test that asks exactly what a claim atomos derives asks counts \
               for nothing ([`test-repeats-a-claim`](test-repeats-a-claim.md)); a `unit` test that \
               the service runs is one. One test that asks any part of the service is enough: the \
               finding is about an app nobody tests at all, never a share to reach.\n\nThe \
               machine's tests are its own `tests:` and the project's tests `on` it that the \
               prober or the machine itself asks. A test the project has another machine ask of it \
               (`by:`) is that machine's, and `atomos coverage show` does not count it for this \
               machine's surface yet (roadmap M3.277): where such a test is the one that asks what \
               the service does, acknowledge the finding naming it.\n\nOn a machine of low risk -- \
               the internet reaches nothing of it, it serves no network, it keeps no pool -- \
               nothing is said, not even a note.",
        matters: "What atomos ships is tested by atomos; the risk is what people bring themselves \
                  (the owner, 2026-12-22). For a service it declares, atomos derives and asks that \
                  it runs, is confined, and is reached where it is declared and from nowhere else \
                  -- never what it answers, which only its author knows. An app with no test of \
                  its behaviour is updated, rebuilt and moved with nothing that would notice it \
                  stopped doing its job. Where others depend on the machine, or it keeps data, \
                  that is a matter of reliability and correctness, and every such finding is held \
                  until the configuration acknowledges it ([decision \
                  0154](../decisions/0154-one-taxonomy-of-findings.md)). The share of the surface \
                  the tests reach gates nothing; only an app no test asks at all is a finding.",
        remedy: "Copy the test `atomos coverage show` proposes into the machine's `tests:`, and \
                 write the one part only you know -- the page that shows the service works, the \
                 name it answers, the file it reads:\n\n```yaml\ntests:\n  - name: \
                 readings-plant-tcp-8080\n    http: \
                 http://sensor.example.org:8080/latest\n    from: plant\n    contains: \
                 \"temperature\"\n```\n\n[Write tests of your \
                 own](../../manual/src/guides/testing/write-tests-of-your-own.md) shows every \
                 kind. Where the service's behaviour is tested elsewhere -- its own repository's \
                 tests, a monitoring check that pages somebody -- acknowledge the finding in the \
                 machine's file with that reason, naming the \
                 service:\n\n```yaml\nacknowledge:\n  - warning: \
                 application-without-tests\n    subject: readings\n    digest: <the digest its \
                 refusal says>\n    because: the readings service's own repository tests every \
                 endpoint before each release\n```\n\nThe digest binds the service's surface as it \
                 was acknowledged: a part declared since -- a port, a network that reaches it, a \
                 path it reads -- raises the finding again, for a reason given anew.";

    /// A person's own file of `tmpfiles.d`, or a service of theirs, that
    /// sets the state of a place that outlives a start again at every start
    /// (D-20261226-1659, D-20261226-1701): atomos refuses it of everything
    /// but a person's own (`atomos_engine::audit`), and says it of theirs,
    /// once for each file or unit.
    STATE_SET_AGAIN_AT_START = "state-set-again-at-start", Reliability, Held(Low), Tree, Some("file"),
        "A person's own file or service sets a persistent place's state at every start",
        says: "A file the configuration copies into a directory the system's or a person's \
               `systemd-tmpfiles` reads (`files:`), or a service it declares (`services:`), sets \
               the state of a place that outlives a start -- a dataset, a filesystem of `mounts`, \
               the ESP -- again at every start: a line of `tmpfiles.d(5)` that reaches it, or a \
               command whose program is `chown`, `chmod`, `chgrp`, `setfacl`, `rm`, `install`, \
               `mkdir`, `systemd-tmpfiles` or a subcommand of `zfs` or `zpool` that changes a \
               dataset or a pool. It is said once for each file or unit, naming it, the line and \
               the place. Only the image's tree shows it, so the build raises it, before anything \
               is packed.\n\n### Where it is raised\n\nWherever such a file or service reaches a \
               persistent place of the machine. A place in the image's layer in memory -- `/run`, \
               `/tmp`, `/etc`, `/var` where no dataset or mount is -- is made anew at every start, \
               and a line there is how it comes to be: it is not raised for one.",
        matters: "A state on a place that outlives a start is set once, by what makes the place, \
                  and a departure from it is said, never put right (the owner, D-20261226-1659, \
                  D-20261226-1701, D-20261223-0423-2). A line applied at every start puts back an \
                  owner or a mode somebody changed, and makes a place again that was deleted or \
                  lost with its dataset -- empty, and without a word, so the loss is masked. The \
                  image's audit refuses it of every `tmpfiles.d` line atomos or a package lays, and \
                  of every unit a package ships, whatever starts it; a person's own is theirs to \
                  decide, so it is held until they say why.",
        remedy: "Give the place its state once -- where it is made, by the service's own first \
                 start, or by `atomos` acting on the dataset -- and take the line or the command \
                 out, or acknowledge the warning with the reason it is fine, naming the file or the \
                 unit as its subject:\n\n```yaml\nacknowledge:\n  - warning: \
                 state-set-again-at-start\n    subject: /etc/tmpfiles.d/releases.conf\n    digest: \
                 <the digest its refusal says>\n    because: the directory is the release cache, \
                 made again on purpose when it is lost\n```";

    /// A machine whose TPM opens its vault, in a project with no recovery
    /// key (decision 0258 as amended 2026-12-24, the coordinator's ruling
    /// Q3; roadmap M8.48): the unlock key atomos Setup makes for it is
    /// escrowed to nobody, and a new mainboard or a cleared TPM takes every
    /// key derived from it -- its encrypted pools' among them -- for good.
    UNLOCK_KEY_WITHOUT_ESCROW = "unlock-key-without-escrow", Reliability, Held(High), Configuration, None,
        "The machine's unlock key is escrowed nowhere: its TPM alone holds it",
        says: "The machine's TPM opens its vault (`vault: { unlock: tpm }`), and its project has \
               no recovery key -- no `recovery` block in its project file (Q-384). It is raised on \
               every such machine, at the machine's entry in the project's `machines`, and says \
               what the machine loses with its TPM: what each of its encrypted pools holds, or -- \
               with none -- its vault, until the machine is installed anew.",
        matters: "atomos Setup makes each such machine's own unlock key, K, as it installs it, \
                  from the kernel's and the TPM's random bytes, and seals it to the TPM; the \
                  device vault's key and each encrypted pool's key are derived from K, and so is \
                  the early key ([decision \
                  0258](../decisions/0258-the-vault-sealed-to-the-tpm-at-installation.md) as \
                  amended 2026-12-24). Nothing an image carries gives K back: that is what keeps \
                  two installations of one image apart. So Setup escrows K beside the seal, on \
                  every ESP, wrapped to the project's recovery key, whose private half is on paper \
                  -- the one way to K without the TPM. Where the project has no recovery key, the \
                  escrow reaches nobody: a new mainboard, a TPM cleared by its firmware's menu or \
                  a firmware update that resets it, and every pool's key goes with it, for good, \
                  and with them the backups of those pools, which are sends under the same keys \
                  (the manual's backups page, *Which key opens a backup*). Setup installs the machine all the same and says at \
                  the warning level that the key is escrowed nowhere (`REQ-VAULT-285`); this \
                  finding says it before anything is built. It is the coordinator's ruling on \
                  devicekey's question Q3 (2026-12-24, roadmap M8.48).\n\nThe digest names the \
                  project's facts alone -- a TPM opens the vault, the project has no recovery key, \
                  and the project's name -- so one acknowledgement in the project's file answers \
                  every such machine of it, and one copied with an example's project file into \
                  another project answers nothing there; a machine's own file may acknowledge it \
                  for itself.",
        remedy: "Make the project's recovery key. `atomos init` makes it with the project's first \
                 administrator. In a project without administrators, `atomos admin init` admits \
                 you as its first, who holds `full`; then you, or any administrator who holds \
                 `full`, run\n\n```\natomos key create recovery\n```\n\nwhich makes one, vouched \
                 for by whoever runs it, and prints its private half once, to be kept on paper. \
                 Every image of the project then carries its public half at \
                 `/etc/atomos/recovery`, and Setup escrows each machine's unlock key to \
                 it.\n\nWhere the project's file acknowledged this finding -- as an example's \
                 does, which has no recovery key -- take the acknowledgement out once the \
                 recovery key is made: nothing raises the finding then, and an acknowledgement \
                 nothing raises is refused \
                 ([`acknowledged-but-not-raised`](acknowledged-but-not-raised.md)). Where it was \
                 the only entry of the `acknowledge` block, the whole block goes, as a block \
                 written with nothing in it is refused too.\n\nWhere the project gives that \
                 protection up -- the \
                 machines keep nothing that is not kept elsewhere, or it has no administrators yet \
                 -- acknowledge it once in the project's file with that \
                 reason:\n\n```yaml\nacknowledge:\n  - warning: \
                 unlock-key-without-escrow\n    digest: <the digest its refusal \
                 says>\n    because: the gateway keeps nothing a new installation does not make \
                 again\n```";

    /// A place -- a room, or a site's machines that name no room -- whose
    /// machines others depend on draw from one power feed, stated or
    /// assumed (Q-613, roadmap M4.95): one finding for the place, naming
    /// each, where the risk analysis finds it in proportion
    /// ([`crate::single_points`]).
    SINGLE_POWER_FEED = "single-power-feed", Reliability, Held(Medium), Configuration,
        Some("place -- a site, `site berlin`, or a room of one, `room berlin/server-room`"),
        "Machines others depend on draw from one power feed",
        says: "A place -- a room of a site, or a site's machines that name no room -- is supplied \
               by one power feed, or a machine there draws through one supply of its own, and \
               machines others depend on are among them: a feed lost takes down every machine it \
               supplies, and a supply lost its machine, whatever else of theirs is redundant. It is \
               said once for the place, never once for each machine (Q-617: one finding per root \
               cause), naming every such machine and why others depend on it. Three servers in the \
               server room of an office of 300 people \
               ([docs/listings/refused/one-feed](../listings/refused/one-feed/atomos.project.yaml)), \
               the room's feeds, the servers' supplies and their switches not written, each hold \
               the build by the room's one feed and its switching, the same two findings on \
               each:\n\n```console\n$ atomos validate docs/listings/refused/one-feed/web.atomos.yaml\n? \
               failed\nValidate docs/listings/refused/one-feed/web.atomos.yaml \u{b7} 6 steps\n \
               \u{2713} [1/6] Read configuration and resolve variables                                              \
               [..] s\n   [2/6] Check schema and coherence                                               \
               failed after [..] s\nerror[finding-not-acknowledged]: \
               docs/listings/refused/one-feed/web.atomos.yaml: warning[single-power-feed] holds the \
               build until it is acknowledged\n --> the project's file, line 12, sites.rooms\n  = \
               the machines of room berlin/server-room that others depend on draw from one power \
               feed: files (it hosts services): on one supply, as its entry's `power_supplies` is \
               not written and one is assumed, and on one feed, as its room's `power_feeds` is not \
               written and one is assumed; mail (it hosts services): on one supply, as its entry's \
               `power_supplies` is not written and one is assumed, and on one feed, as its room's \
               `power_feeds` is not written and one is assumed; web (it hosts services): on one \
               supply, as its entry's `power_supplies` is not written and one is assumed, and on \
               one feed, as its room's `power_feeds` is not written and one is assumed -- a feed \
               lost takes down every machine it supplies, together. A second, independent feed, \
               each machine drawing from both through a supply of its own, ends it: stated as \
               `power_feeds: 2` on the room, and `power_supplies: 2` on each machine's entry\n  = \
               severity: high -- what is at stake on the machine, against its project's scale\n  = \
               mend it, or acknowledge it in the \
               project's file, with why it is right anyway:\n      acknowledge:\n        - warning: \
               single-power-feed\n          subject: room berlin/server-room\n          digest: \
               8934fc426c02ca2113cd9ae55814a378f319785deb24e3d8417129799bb06a65\n          because: \
               <why it is right anyway>\nerror[finding-not-acknowledged]: \
               docs/listings/refused/one-feed/web.atomos.yaml: warning[single-switch] holds the \
               build until it is acknowledged\n --> the project's file, line 12, sites.rooms\n  = \
               the machines of room berlin/server-room that others depend on reach their networks \
               through one switch each: files (it hosts services): lan on the socket \
               pci-0000:03:00.0, which reaches one switch; mail (it hosts services): lan on the \
               socket pci-0000:03:00.0, which reaches one switch; web (it hosts services): lan on \
               the socket pci-0000:03:00.0, which reaches one switch -- a switch lost takes each it \
               carries down. A bond whose sockets reach two independent switches, stated as \
               `switches: 2` on the bond, ends it for its machine; where the configuration has no \
               such bond, the machine's line says what does\n  = severity: high -- what is at stake \
               on the machine, against its project's scale\n  = mend it, or \
               acknowledge it in the project's file, \
               with why it is right anyway:\n      acknowledge:\n        - warning: single-switch\n          \
               subject: room berlin/server-room\n          digest: \
               7a9b37a57ae1ae06bc1049f21660478cc2bae3638cef8129a2d78501795c9e21\n          because: \
               <why it is right anyway>\nerror: refused: 2 refusals above, each of them to \
               mend\nnote: what each means and what to do: \
               https://atomos.ts13.de/manual/reference/warnings/<id>.html, for \
               finding-not-acknowledged, single-power-feed, single-switch\n```\n\nHow many independent feeds supply a machine is two facts atomos cannot \
               know ([the classes](../schema/rules.md#defaults-and-absence)), each with one home \
               ([decision \
               0282](../decisions/0282-the-configuration-language-general-words-closed-shapes-rules-held-by-checks.md)): \
               a fact of the building, the room's `power_feeds`, or the site's for its machines \
               that name no room; and a fact of the machine, its entry's `power_supplies` in the \
               project's file -- how many supplies of its own it draws through, each on another \
               feed. The two are read together: a machine of one supply draws from one feed \
               whatever its place has, and one of two supplies in a place of one feed draws from \
               that one -- a storage server with two supplies beside a web server with one, in a \
               room fed twice, names the web server alone. Where a fact is not written, one is \
               assumed -- the assumption that makes the analysis stricter (D5). The finding says \
               for each machine which facts it read. Most single feeds are found only in operation \
               (Q-613, the owner, 2026-12-20); the configuration is where they are known \
               first.\n\n### Where it is raised\n\nOnly where it matters (Q-617, roadmap M4.83), as \
               the risk analysis weighs it:\n\n- **The machines it names are those others depend \
               on**, as [`pool-without-integrity`](pool-without-integrity.md) counts them: one the \
               internet reaches at a service of it, one that serves a network, one that hosts \
               services, or its site's backup hub. A machine nobody depends on is never named, \
               whatever its hardware -- a desk at the office does not stop the office, nor does a \
               desk the backup hub pulls from, as a feed lost stops it and loses no data -- and a \
               place none of whose machines others depend on raises nothing. Known facts alone \
               decide, never a role a machine is said to have (the owner's decision of 2026-12-23, \
               08:28).\n- **It is raised where its severity is high or more**: its own impact, \
               medium -- what a feed lost costs is the time the machines are down, not their data \
               -- raised a step where the most exposed of the machines it names is exposed high, \
               against the project's scale ([the severity](README.md#severity)). A household or a \
               small enterprise -- fewer than 50 people and machines -- is never told of its one \
               feed; a medium-sized one where a machine it names is exposed high, as the risk \
               analysis weighs its exposure; a large one, 250 people or machines or more, wherever \
               a machine others depend on draws from one.\n- **A router pair's two members** stand \
               in one place, as the project enters them together: one feed takes both down, and \
               both are named.\n\nEvery machine it names raises it alike -- one subject, one \
               digest, one severity -- at the place's line of the project's file, so that `atomos \
               validate` says it once and the project's file acknowledges it once. Its facts, which \
               an acknowledgement's digest binds, are the place and the machines it names: a \
               machine that comes to depend on the feed lapses the acknowledgement, which was given \
               without it; the words, and whether the fact is written or assumed, do not.",
        matters: "A feed is the one thing every machine of a place shares: a breaker that trips, a \
                  supply cut for works, a fault on the floor's distribution takes every machine on \
                  it down at once. A mirror, a pair, a second network: none survives the machines \
                  it protects going dark together. ZFS keeps what was written whole through a loss \
                  of power, so it is the time down and not the data that is at stake -- the own \
                  impact medium -- but every client of the machines waits for the power to come \
                  back, and what has no second feed is only known for certain the day it fails.",
        remedy: "Bring a second, independent feed to the place -- a data centre's A and B feeds -- \
                 and state it on the room or the site, and give each machine others depend on a \
                 power supply of its own on each, stated on its entry:\n\n```yaml\n# \
                 atomos.project.yaml\nsites:\n  - name: berlin\n    timezone: Europe/Berlin\n    \
                 people: 300\n    rooms:\n      - name: server-room\n        power_feeds: \
                 2\nmachines:\n  - name: storage\n    room: server-room\n    instances: one\n    \
                 power_supplies: 2\n```\n\nA machine of one supply in a place fed twice is named \
                 alone, by its own `power_supplies` -- written `1`, or not written. A virtual \
                 machine's supplies are its host's: state them on its entry as the host's.\n\nWhere \
                 one feed is right -- a site whose outage the people there wait out, a building \
                 that has one -- acknowledge it in the project's file, naming the place, with the \
                 digest its refusal says:\n\n```yaml\nacknowledge:\n  - warning: \
                 single-power-feed\n    subject: room berlin/server-room\n    digest: <the digest \
                 its refusal says>\n    because: the building has one supply, and the office stops \
                 with it anyway\n```\n\nA battery that rides through a short cut, an \
                 uninterruptible power supply, is not a second feed: it lasts minutes, and a \
                 supply's own fault still takes its machines down.";

    /// A place whose machines others depend on reach their networks through
    /// one switch each -- a socket that is no bond, or a bond that states
    /// no second switch (Q-613, roadmap M4.95): one finding for the place,
    /// naming each machine and why, where the risk analysis finds it in
    /// proportion ([`crate::single_points`]).
    SINGLE_SWITCH = "single-switch", Reliability, Held(Medium), Configuration,
        Some("place -- a site, `site berlin`, or a room of one, `room berlin/server-room`"),
        "Machines others depend on reach their networks through one switch",
        says: "Machines others depend on, at one place -- a room of a site, or a site's machines \
               that name no room -- each reach a network through one switch: the switch lost takes \
               down what the machine serves on it, however redundant the rest of it is. It is said \
               once for the place, never once for each machine (Q-617: one finding per root cause), \
               naming every such machine, why others depend on it, and each network it reaches \
               through one switch, and why one:\n\n```text\nwarning[single-switch]: the machines of \
               room berlin/server-room that others depend on reach their networks through one \
               switch each: files (it hosts services): lan on the socket pci-0000:03:00.0, which \
               reaches one switch; ... -- a switch lost takes each it carries down. \
               ...\n```\n\n([the three servers](single-power-feed.md#what-it-says), as `atomos \
               validate` says it.)\n\nWhat a machine's networks reach the switches through is the \
               wiring, which atomos derives where it can, otherwise asks ([the \
               classes](../schema/rules.md#defaults-and-absence)), and judges only where it is \
               known:\n\n- **A network on a socket that is no bond** reaches one switch: a socket \
               is plugged into one. Derived, never asked (D8).\n- **A network on a bond** reaches \
               the switches the bond's `switches` states. Where it states none, one is assumed -- \
               the assumption that makes the analysis stricter (D5) -- and the finding says so.\n- \
               **A network whose socket the machine's settings bind** -- the installer's, as a \
               configuration that binds its networks at installation leaves them (Q-119) -- reaches \
               switches that cannot be known until its socket is bound at installation. No build \
               claims a single switch of it, and none is held for it: like [the hardware's \
               findings](../findings.md#the-categories), it is judged only where the wiring is known, \
               never by a build. Every build says the socket, and with it the switches, are not \
               known yet, in [`unbuilt-network-sockets`](unbuilt-network-sockets.md); nothing is \
               acknowledged.\n- **A virtual machine's network** reaches its host's switch, whatever \
               its own cards are: derived (D8), and the finding says it is mended on the \
               host.\n\nCounted are the networks a switch carries: not a wireless network a machine \
               joins, a WireGuard network it ends, a PPPoE session it dials, nor a network the \
               internet is exposed on, a site's uplink -- a site's own single points (roadmap \
               M5.24). A network that reaches the internet outbound only, through another router of \
               the building, is counted: a switch carries it to that router. A switch is a device \
               atomos does not build, and it is described by no entry of its own (Q-487): its \
               number is a fact of the bond whose sockets reach it.\n\nA virtual machine's network \
               cards and power are its host's: its single switch is its host's switch, which \
               nothing in its own file ends. Its power is its host's supplies, which its entry in \
               the project's file states as the host's (`power_supplies: 2` where the host draws \
               through two; see [`single-power-feed`](single-power-feed.md#what-to-do)).\n\n### \
               Where it is raised\n\nOnly where it matters (Q-617, roadmap M4.83), exactly as for a \
               [single power feed](single-power-feed.md#where-it-is-raised): the machines it names \
               are those others depend on -- reached from the internet at a service, serving a \
               network, hosting services, or holding the site's backups -- and it is raised where \
               its severity is high or more: its own impact, medium, raised a step where the most \
               exposed of them is exposed high, against the project's scale. A household or a small \
               enterprise is never told of its one switch; a large one is wherever a machine others \
               depend on reaches a network through one. A router pair's two members stand in one \
               place, and both are named.\n\nEvery machine it names raises it alike, at the place's \
               line of the project's file, so that `atomos validate` says it once and the project's \
               file acknowledges it once. Its facts, which an acknowledgement's digest binds, are \
               the place and the machines it names.",
        matters: "A switch carries every machine plugged into it: a firmware fault, a power supply, \
                  a loop on one of its ports or an update that restarts it takes them all off their \
                  networks at once. A mirror on the machine, or a pair of machines on the one \
                  switch, does not outlast it. Most of it is found only in operation (Q-613); the \
                  configuration is where it is known first.",
        remedy: "Bond two sockets of the machine, each plugged into another switch, and state it on \
                 the bond in the machine's file:\n\n```yaml\nbonds:\n  - name: trunk\n    mode: \
                 active-backup\n    sockets: [pci-0000:03:00.0, pci-0000:03:00.1]\n    switches: \
                 2\nnetworks:\n  - network: lan\n    socket: trunk\n```\n\n`active-backup` needs \
                 nothing of the switches; `lacp` across two needs switches that share one \
                 aggregation between them, which their maker calls a stack or multi-chassis link \
                 aggregation.\n\nWhere the configuration has no such bond, the finding says for the \
                 machine what ends it:\n\n- **A virtual machine**: its switch is its host's; mend \
                 it on the host -- the host's own `single-switch`, where the host is a machine of \
                 the project -- or acknowledge it here, with that reason.\n\nA network whose socket \
                 the installer binds is named by no finding here (above): nothing is to be done for \
                 it in the configuration, which binds it where each machine of the image has the \
                 same sockets -- `socket:` beneath the network, and a bond with `switches: 2` -- \
                 and leaves it to the installer otherwise.\n\nWhere one switch is right -- a \
                 cabinet with one, whose loss the people there wait out -- acknowledge it in the \
                 project's file, naming the place, with the digest its refusal \
                 says:\n\n```yaml\nacknowledge:\n  - warning: single-switch\n    subject: room \
                 berlin/server-room\n    digest: <the digest its refusal says>\n    because: one \
                 switch in the cabinet, and a spare on the shelf\n```";

    /// A service of a package the project alone adds sends its output or
    /// its errors where no journal reads them: the person's own choice,
    /// told and not refused, as a unit of atomos's or of a package a module
    /// brings is (CONTRIBUTING section 12d, STD-DIAG-04).
    STREAM_PAST_THE_JOURNAL = "stream-past-the-journal", Reliability, Operational, Tree, None,
        "A service of a package the project adds logs past the journal",
        says: "A service unit of a package that only the project's `packages` brings -- the \
               package itself, or one it depends on that no module of atomos and no part of \
               Debian's base brings as well -- sends its standard output or its standard error \
               where no journal reads it: nowhere (`null`), to a file of its own, or to a terminal \
               or a connection its standard input is not. The warning names the unit's file, the \
               stream, where it leads, the lines that lead it there -- each `key=value in file`, \
               the unit's own, a drop-in's or the manager's `DefaultStandardOutput=` -- what is \
               lost, and the drop-in that sends the stream to the journal.\n\nIt is never \
               acknowledged: the package is the person's own choice, and the build says what it \
               found rather than refusing it.",
        matters: "Everything an atomos machine runs logs to the journal ([CONTRIBUTING, Everything \
                  logs to the journal](../../CONTRIBUTING.md), STD-DIAG-04): a service whose \
                  errors go nowhere fails without a word in the machine's logs, its monitoring or \
                  `journalctl -u <unit>`. A unit of atomos's own, or of a package a module of \
                  atomos's installs, is refused, and the module that installs the package mends it \
                  with a drop-in of its own. A package the person adds is the person's choice: the \
                  build tells it, every build, and repairs nothing behind their back. A package \
                  both the project and a module bring is atomos's, and refused.",
        remedy: "Send the stream to the journal with a drop-in over the unit -- for a unit of the \
                 machine's manager, `/etc/systemd/system/<unit>.d/journal.conf`, for a person's \
                 `/etc/systemd/user/<unit>.d/journal.conf` -- whose `[Service]` section holds \
                 `StandardError=journal`, or `StandardOutput=journal` where the output is the \
                 stream named. The project's `files` writes no file in a directory systemd reads \
                 units from (a unit is written by atomos's unit builder alone), so today the way \
                 through the configuration is to run the program as a service the project declares \
                 (`services`), whose unit atomos writes and sends to the journal; or to leave the \
                 package out where its service is not needed.";
}
