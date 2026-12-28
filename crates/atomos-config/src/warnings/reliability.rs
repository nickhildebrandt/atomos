// SPDX-License-Identifier: Apache-2.0

//! The entries of the catalogue of findings about reliability: the machine or
//! its data survives less than it could -- each with the text of its page: what
//! a finding of it says, why it matters and what to do ([`super`]).

entries! {
    RELIABILITY;

    /// `mirrored: false` where the risk analysis requires a pool's
    /// redundancy -- a machine others depend on (Q-337, the owner's rule of
    /// 2026-12-20): a checksum error found and not repaired, and the
    /// machine down with its one disk.
    POOL_WITHOUT_INTEGRITY = "pool-without-integrity", Reliability, Held(High), Configuration, Some("pool"),
        "A pool finds its checksum errors and does not repair them",
        says: "A pool says `mirrored: false`. ZFS checks every block it reads against its checksum, \
               and a pool with one copy of each finds a block that rotted on its disk and cannot \
               repair it. It is said once for each such pool, naming it, and its text ends `-- \
               and the risk analysis requires it to be redundant: <reasons>`, naming why: what \
               others depend on it for, or the site's backups it holds.\n\n### Where it is \
               raised\n\nOnly where the risk analysis requires the pool's redundancy: on a \
               machine others depend on ([the risk analysis](../schema/rules.md)). That is a \
               machine that\n\n- is reached from the internet at a service of it -- WireGuard \
               alone does not count;\n- serves a network, and so carries others' traffic;\n- \
               hosts services; or\n- holds its site's backups: a pool of it `holds: \
               [backups]`.\n\nOn any other machine `mirrored: false` raises nothing: a machine \
               nobody else depends on needs no mirror (Q-337), and one with a single disk could \
               not have one; what it keeps is answered by a backup, which \
               [`data-without-backup`](data-without-backup.md) asks for.",
        matters: "Integrity is detection and repair together (\u{a7}12). A pool of one disk detects \
                  a block that changed under it and answers the read with an error: what the \
                  block held is gone, unless a backup has it. With two disks ZFS keeps a second \
                  good copy and mends the bad one from it, at the moment it is read and at every \
                  scrub; and the machine keeps running when one of them fails. So the default is \
                  `true`, and a pool that cannot hold to it on a machine others depend on says so \
                  in so many words, and is acknowledged with a reason before anything is \
                  built.\n\nA virtual machine's pool is the common case: one partition on one \
                  virtual disk, whose redundancy is the hypervisor's storage to give.",
        remedy: "Give the pool a second disk and drop `mirrored: false`. Where the pool is one disk \
                 on purpose -- a virtual machine on redundant storage, a machine whose data is \
                 all in a backup -- acknowledge the warning with that reason, naming the \
                 pool:\n\n```yaml\nacknowledge:\n  - warning: \
                 pool-without-integrity\n    subject: data\n    digest: <the digest its refusal \
                 says>\n    because: the hypervisor keeps the virtual disk on mirrored \
                 storage\n```";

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
               pulls a machine at its fixed address, and a class's devices have none, so no hub \
               ever pulls them. The class's finding says so, with the remedy below that fits it.",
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
warning[data-without-backup] acknowledged: the office example has no hub; the studio's shows a site whose hub pulls its machines
...
note: what each means and what to do: https://atomos.ts13.de/manual/reference/warnings/<id>.html, for no-vault-to-check-against, clients-isolated-on-a-wire, data-without-backup, instance-root-not-made, unbuilt-network-sockets, unbuilt-tpm-staging, unbuilt-journal-sealing
",
        },
        remedy: "Give the site a hub: a machine of the site with a pool that `holds: backups`, \
                 which then pulls this one -- every pool of a machine it pulls \
                 encrypted:\n\n```yaml\n# the hub: a machine of the same site\npools:\n  - name: \
                 backups\n    disks: 2\n    holds: [backups]\n```\n\nA class's devices are never \
                 pulled: keep what matters on a single machine of the site that its hub pulls -- \
                 a file server the devices use -- and on a device's pool only what is made again, \
                 a cache or a copy.\n\nWhere the machine's data is kept elsewhere as well, \
                 acknowledge the warning in its file with that \
                 reason:\n\n```yaml\nacknowledge:\n  - warning: data-without-backup\n    digest: \
                 <the digest its refusal says>\n    because: the laptop's person keeps their work \
                 in the office's file service as well\n```";

    /// A pool that holds its site's backups, the one copy of them (Q-454):
    /// a second, at another site, is not built yet (3-2-1).
    BACKUPS_HELD_ONCE = "backups-held-once", Reliability, Held(Medium), Configuration, None,
        "The site's backups are held in one copy, here",
        says: "The machine is its site's hub: a pool of it `holds: [backups]`, and it pulls every \
               single machine of its site that has a pool ([`backup`](../modules/backup.md), \
               [decision 0058](../decisions/0058-the-backup-role.md), Q-454). The backups it \
               holds are the only copy of them: a second copy, at another site, is not built yet. \
               It is raised on the hub, once.",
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
               M5.116), and a reviewed module's self-replicating app with a volume per \
               replica for the runtime-data rule (M5.117); the finding's cases for them come with \
               them.",
        matters: "While its machine is down -- maintained, updated, broken -- the workload is down, \
                  and nothing takes its place: there is no second copy, and its data is on that \
                  machine's disks alone. What it holds is as safe as that pool and the backup; a \
                  restore brings it back to the last backup, not to the moment the machine went.",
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
        matters: "What the entry holds is gone with its disks: a lost pool, a mistake, a restore of \
                  its workload brings it back empty. That is right only for content its workload \
                  fetches or rebuilds -- a cache on disk, an index, a mirror -- and the reason \
                  says so.",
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
                  long as the stores keep it; the room is the plane's, shared by every workload. \
                  A limit keeps one workload's labels -- an identifier per request, a timestamp \
                  in a name -- from filling what all the others need. A higher limit is a choice \
                  about that room, said where it is made.",
        remedy: "Find what serves so many series -- a label with a value per request or per user is \
                 almost always the cause -- and take it out of the app's metrics; or \
                 acknowledge the limit with why the workload needs \
                 it:\n\n```yaml\nacknowledge:\n  - warning: \
                 metrics-series-limit-raised\n    subject: home\n    digest: <the digest its \
                 refusal says>\n    because: a household of 900 sensors, each a series of three \
                 families\n```";
}
