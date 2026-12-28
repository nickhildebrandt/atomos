// SPDX-License-Identifier: Apache-2.0

//! The entries of the catalogue of findings about what the configuration says
//! and nothing builds yet -- each with the text of its page: what a finding of
//! it says, why it matters and what to do ([`super`]).

entries! {
    UNBUILT;

    /// A network without `socket:`, whose socket only the installer knows:
    /// about the build run, which was given no machine's settings to bind
    /// it -- the installer's settings, or `--settings`, end it -- never
    /// about what the configuration describes.
    UNBUILT_NETWORK_SOCKETS = "unbuilt-network-sockets", Unbuilt, Operational, Configuration, None,
        "A network without a socket does not come up",
        says: "A network has no `socket:`, and the build was given no machine's settings that name \
               its socket.\n\nIt is \
               never acknowledged: it is about one build, which was given no machine's settings, not about the configuration.",
        matters: "Which socket a network is on is the machine's settings': the installer writes \
                  them for the machine it installs, and `--settings` gives them to a build. A \
                  build given neither binds the network to nothing, and in the image it builds \
                  the network does not come up. The configuration is right to leave the socket \
                  out -- it is the machine's hardware, not its described state -- so the finding \
                  is about the build run alone, and the record keeps it.",
        example: {
            shows: "The office example's gateway, whose networks name no socket: which socket each is on is the machine's settings', which the installer writes.",
            listing: "examples/office/gw01.atomos.yaml",
            said: "Validate examples/office/gw01.atomos.yaml \u{b7} 6 steps
...
warning[unbuilt-network-sockets]: networks is not built yet: a network without `socket:` does not come up: which socket it is on is the machine's settings', written by the installer, which is not built -- `--settings` builds the image for one machine whose wiring is known
...
note: what each means and what to do: https://atomos.ts13.de/manual/reference/warnings/<id>.html, for no-vault-to-check-against, clients-isolated-on-a-wire, data-without-backup, instance-root-not-made, unbuilt-network-sockets, unbuilt-tpm-staging, unbuilt-journal-sealing
",
        },
        remedy: "Build with `--settings` for one machine whose wiring is known, or install the \
                 machine with the installer, whose settings name the socket. Nothing is \
                 acknowledged: either ends it.";

    /// A vault its TPM opens, which only atomos Setup seals to the TPM as
    /// it installs the machine (decision 0258), and Setup is not built
    /// (M8.24): `atomos install` and `atomos installer write` refuse the
    /// machine until it is.
    UNBUILT_TPM_STAGING = "unbuilt-tpm-staging", Unbuilt, Held(High), Configuration, None,
        "Nothing seals the vault to the TPM but atomos Setup, not built yet",
        says: "The configuration's vault is opened by the machine's TPM (`vault: { unlock: tpm }`).",
        matters: "The TPM opens only what was sealed to it, and the one thing that seals the \
                  vault's passphrase to a machine's TPM is atomos Setup, as it installs the \
                  machine: it stages the seal on the ESP, and the machine seals it again in full \
                  at its first start ([decision \
                  0258](../decisions/0258-the-vault-sealed-to-the-tpm-at-installation.md)). Setup \
                  is not built yet (roadmap M8.24). A machine installed any other way finds no \
                  seal at its first start: its vault stays shut, as one the TPM opens is never \
                  asked for on the machine (Q-484), and it stops at every start.\n\nSo, until \
                  Setup is built, `atomos install`, `atomos install --beside` and `atomos \
                  installer write` of a medium refuse such a machine before anything is built or \
                  written. A virtual machine's disk is held by this warning alone: the acceptance \
                  tests write each with `atomos installer write` and boot it with the test's \
                  stand-in for Setup. `atomos test` stands in for Setup, so that the machine is \
                  tested as Setup is to install it.",
        example: {
            shows: "The office example's gateway, whose vault is to be sealed to its TPM: its file acknowledges that nothing builds it yet.",
            listing: "examples/office/gw01.atomos.yaml",
            said: "Validate examples/office/gw01.atomos.yaml \u{b7} 6 steps
...
warning[unbuilt-tpm-staging] acknowledged: atomos Setup seals the vault to the TPM once it is built (M8.24); until then the image is built and tested
...
note: what each means and what to do: https://atomos.ts13.de/manual/reference/warnings/<id>.html, for no-vault-to-check-against, clients-isolated-on-a-wire, data-without-backup, instance-root-not-made, unbuilt-network-sockets, unbuilt-tpm-staging, unbuilt-journal-sealing
",
        },
        remedy: "Acknowledge it while Setup is not built: the image is built and tested, and \
                 installed once Setup is there. The warning and the refusal go together when it \
                 is.";

    /// A machine an administrator pushes versions to with no vault to give
    /// its receiver the key its project made for it, or a class, whose
    /// devices would share that key (decision 0098).
    UNBUILT_RECEIVER = "unbuilt-receiver", Unbuilt, Held(High), Configuration, None,
        "Versions an administrator pushes do not reach the machine yet",
        says: "The project admits administrators, who push versions to its machines with `atomos \
               publish` -- and this machine has no vault, or is a class (`instances: many`), \
               whose devices share one image and one name.",
        matters: "`atomos publish` reaches a machine through its receiver, over mutual TLS \
                  ([decision \
                  0098](../decisions/0098-versions-pushed-without-a-management-server.md)). The \
                  receiver answers with the key the project made for the machine, which the \
                  administrator's command holds it to: that key is the machine's identity, and it \
                  is the vault's, given to the receiver by the keyring at boot. A key written \
                  into the image itself would be anyone's who holds a copy of the image.\n\n- A \
                  machine with no vault has nothing to give it -- nor has one whose vault fails \
                  to open -- so no receiver runs, and a version reaches it by stick alone.\n- A \
                  class's devices would answer with the one key the project made for the class: a \
                  pin taken from one device would stand for all of them, and one device stolen \
                  would let the thief answer as every other. A class runs no receiver; its \
                  devices take their versions by their installer stick, or from a Management \
                  Server once there is one (M9.2).\n\nWhat ends both is the device key: a key \
                  each machine's TPM makes for itself, which no vault holds and no other device \
                  shares, certified by the project's one certificate authority (M18.32, with the \
                  key model and M8.4).",
        remedy: "Give a single machine a vault that opens at boot -- `vault: { unlock: passphrase \
                 }`, or `unlock: hypervisor` on a virtual machine -- and the build makes the \
                 receiver's key in the project's vault. Or say `updates.reachable_from: []`, \
                 which says that versions reach the machine by stick alone, and acknowledge \
                 [`updates-by-stick-alone`](updates-by-stick-alone.md); or acknowledge this \
                 warning while the device key is not built -- for a class, the only way until \
                 then.";

    /// A journal kept on a pool, which nothing seals until atomos's own
    /// sealer is built (Q-439 as amended 2026-12-22, roadmap M4.123).
    UNBUILT_JOURNAL_SEALING = "unbuilt-journal-sealing", Unbuilt, Operational, Configuration, None,
        "The journal is not tamper-evident",
        says: "The machine keeps its journal on a pool, and nothing seals it: journald seals \
               nothing (`Seal=no`, [the \
               journal](../modules/journal.md#not-sealed-not-tamper-evident)), and atomos's own \
               sealer is not built (roadmap M4.123). Until it is, whoever becomes root on the \
               machine can change or remove an entry without a trace. Where the machine ships its \
               journal to the project's receiver \
               ([`atomos-node`](../decisions/0122-the-journal-shipped-by-atomos-node.md), roadmap \
               M7.5), the warning adds that what it shipped before stays as it was there; where \
               it does not, that no copy of the journal is kept anywhere else.\n\nA machine \
               without a pool keeps its journal in memory and loses it at every boot; it says \
               nothing of a seal.\n\nIt is \
               never acknowledged: there is nothing to choose, so nothing to acknowledge.",
        matters: "A journal is evidence only where a change to it is seen. journald's own Forward \
                  Secure Sealing was built and switched off on 2026-12-22 by the owner \
                  ([Q-439](../QUESTIONS.md), as amended): a file it had sealed failed its own \
                  verification after journald restarted, and a sealed file proves nothing of the \
                  entries written last within the epoch they arrived in. Rather than present a \
                  seal that does not hold, every command says plainly that the journal is not \
                  tamper-evident, and `atomos journal verify` gives no verdict either way (it \
                  exits 3, holding no verdict, as [decision \
                  0075](../decisions/0075-the-vulnerability-scan.md) fixes for a check that \
                  cannot judge).",
        example: {
            shows: "The office example's gateway, which keeps its journal on a pool that nothing seals yet.",
            listing: "examples/office/gw01.atomos.yaml",
            said: "Validate examples/office/gw01.atomos.yaml \u{b7} 6 steps
...
warning[unbuilt-journal-sealing]: the journal's seal is not built yet: journald seals nothing, and atomos's own sealer is not built (M4.123) -- until then a journal kept on a pool is not tamper-evident: whoever becomes root on the machine can change or remove an entry without a trace, and no copy of it is kept anywhere else
...
note: what each means and what to do: https://atomos.ts13.de/manual/reference/warnings/<id>.html, for no-vault-to-check-against, clients-isolated-on-a-wire, data-without-backup, instance-root-not-made, unbuilt-network-sockets, unbuilt-tpm-staging, unbuilt-journal-sealing
",
        },
        remedy: "Nothing in the configuration ends it, and nothing acknowledges it: atomos's own \
                 sealer (M4.123) does, on every machine at once. Until then, read the receiver's \
                 copy first where a machine's own journal is in doubt: what reached the receiver \
                 before a break-in is out of the reach of whoever became root on the machine.";

    /// A machine of a project that names a telemetry receiver, which does
    /// not ship its journal to it: no vault opened at boot to give the
    /// shipper its certificate, or a class's device (roadmap M7.5).
    UNBUILT_TELEMETRY = "unbuilt-telemetry", Unbuilt, Held(Low), Configuration, None,
        "The machine does not ship its journal to the project's receiver",
        says: "The project names a receiver of its telemetry (`telemetry.to`), and this machine \
               ships nothing to it: it has no vault, its vault is not opened at boot, or it is a \
               device of a class.",
        matters: "A machine proves who it is to the receiver with its own certificate from the \
                  internal CA, which the keyring gives the shipper from the vault it opens at \
                  boot ([`telemetry`](../modules/telemetry.md)); a machine with no vault has \
                  nowhere to keep it. A class's devices would share one certificate between them, \
                  and one device stolen would give it away for every other; what ends that is the \
                  device key each machine's TPM makes for itself (roadmap M18.10). Until then the \
                  machine keeps its journal for the project's `retention.security_evidence` and \
                  ships none of it, and a receiver that hears from every machine but this one is \
                  a decision made silently unless it is said.",
        remedy: "Acknowledge it, and read the machine's journal on the machine meanwhile -- or give \
                 the machine a vault opened at boot by its passphrase or its hypervisor, which \
                 gives the shipper its certificate.";

    /// A project's password policy, which no image holds yet: nothing lays
    /// the login daemon or a way to set a person's password (decision
    /// 0270, roadmap M6.29).
    UNBUILT_PASSWORD_POLICY = "unbuilt-password-policy", Unbuilt, Held(Medium), Configuration, None,
        "The project's password policy is not held on the machine yet",
        says: "The project writes a `passwords` block -- a minimum length of its own -- and nothing \
               on this machine holds it: the field changes nothing there yet.",
        matters: "The password policy is held where a person's password is set or judged ([decision \
                  0270](../decisions/0270-one-password-policy-enforced-through-the-login-daemon.md)): \
                  by the login daemon, for the greeter, a lock screen, the console and polkit \
                  alike, and by every program that sets a password. No image lays the login \
                  daemon yet, nor any way to set a person's password -- every account's password \
                  is locked -- until the login's wiring (roadmap M22.16, with the policy's own \
                  stacks and claims in M6.29). A minimum written and then not held is a decision \
                  made silently unless it is said.",
        remedy: "Acknowledge it in the project's file, once, for every machine: nobody logs in with \
                 a password on an atomos machine until the login's wiring is built, and the \
                 minimum written is held from then on. Or take the `passwords` block out, for the \
                 standard's fifteen characters.\n\n```yaml\n# \
                 atomos.project.yaml\nacknowledge:\n  - warning: \
                 unbuilt-password-policy\n    digest: <the digest its refusal says>\n    because: \
                 the minimum is held once the login daemon is in the images (M6.29)\n```";

    /// A project's workloads and the entries that keep their data, given to
    /// its cluster as objects while what runs them is not all built: the
    /// images' delivery (roadmap M5.35), each kind of entry's provider, a
    /// cluster where no site writes one.
    UNBUILT_WORKLOADS = "unbuilt-workloads", Unbuilt, Held(Medium), Configuration, None,
        "What runs the project's workloads and their entries is not all there yet",
        says: "The project writes `workloads`, `database_clusters`, `key_value_stores`, `buckets` \
               or `volumes`. `atomos validate` reads them, holds them to the rules -- their \
               names, their references, where their data lives, every choice where it applies -- \
               and prints what follows from them with the line it follows from ([the \
               workloads](../schema/README.md#a-workload-keeps-its-data-in-entries-of-their-own)); \
               the build derives each workload's objects and lays them in the site's cluster \
               ([workloads](../../manual/src/concepts/workloads.md)). What runs them is not all \
               built yet, and the finding names each part that is not, for this project:\n\n- **a \
               cluster**, where no site writes one (`sites.cluster`, decision 0148);\n- **the \
               images** on the cluster's machines: nothing is pulled from a registry (decision \
               0148), and the delivery of a workload's image by its digest is roadmap M5.35;\n- \
               **each kind of entry's provider**: a database cluster's is CloudNativePG (M5.9), a \
               key-value store's Valkey (M5.101), a bucket's atomos's own object storage (M23), a \
               volume's a claim on the storage class decision 0127 names, from atomos's CSI \
               driver (M19.29). Until then no object of an entry is derived, and none is given \
               another way.\n\nIt is raised once, at the project file's first line of them; its \
               facts are the parts it names, so that each part built changes them and asks for \
               the acknowledgement again.",
        matters: "A line accepted and not acted on is a decision made silently: the project would \
                  say it runs a shop with its database, and nothing would. The parts are rows of \
                  the roadmap, each said where it is built.",
        example: {
            shows: "The studio example, whose wiki is a workload: its lines are checked, its file acknowledges that nothing runs it yet.",
            listing: "examples/studio",
            said: "Validate examples/studio/router.atomos.yaml \u{b7} 6 steps
...
warning[unbuilt-workloads] acknowledged: the wiki's lines are checked now and run once its images and providers are (M5.35, M5.9, M23)
...
note: what each means and what to do: https://atomos.ts13.de/manual/reference/warnings/<id>.html, for no-vault-to-check-against, clients-isolated-on-a-wire, instance-root-not-made, unbuilt-network-sockets, unbuilt-tpm-staging, unbuilt-journal-sealing, backups-held-once, unbuilt-workloads
",
        },
        remedy: "Acknowledge it in the project's file: the lines are checked now, and run from the \
                 release that builds what the finding names.\n\n```yaml\n# \
                 atomos.project.yaml\nacknowledge:\n  - warning: unbuilt-workloads\n    digest: \
                 <the digest its refusal says>\n    because: the wiki's lines are checked now and \
                 run once its images and database are (M5.35, M5.9)\n```";

    /// A native service's `metrics` or `dashboards`, read, checked and
    /// derived into its observation plan, which nothing scrapes or
    /// provisions yet: the plane's stores and Grafana run it (roadmap
    /// M5.168).
    UNBUILT_OBSERVATION = "unbuilt-observation", Unbuilt, Held(Low), Configuration, None,
        "A service's metrics and dashboards are not observed yet",
        says: "A native service writes `metrics` or `dashboards`, and nothing scrapes the endpoint \
               or provisions the dashboards yet. `atomos validate` reads them, holds them to the \
               rules -- each dashboard file read as hostile and checked -- and prints the \
               observation plan they derive, with the line each part follows from ([Observing a \
               workload](../../manual/src/guides/services/observe-a-workload.md)), but no image \
               lays the plane's stores and Grafana that run it. It is raised once per machine, at \
               the first of the service's lines.",
        matters: "A line accepted and not acted on is a decision made silently: the file would say \
                  a service's metrics are read and its people's dashboards shown, and nothing \
                  would. Scraping, the stores' routes and Grafana's provisioning are roadmap \
                  M5.168, with the plane's stores (M7.6).",
        remedy: "Acknowledge it in the machine's file: the lines and the dashboard files are \
                 checked now, and observed from the release that builds the plane's stores.";

    /// The project's roles, which nothing holds yet: no Identity assigns
    /// one, and no kind of thing a role permits is built (Q-356, roadmap
    /// M3.34, M6.10, M7.6, M12.2).
    UNBUILT_ROLES = "unbuilt-roles", Unbuilt, Held(Low), Configuration, None,
        "The project's roles give nobody anything yet",
        says: "The project writes `roles` -- what its people may use -- and nothing holds a role \
               yet: no person has one, and none of them gives anybody anything.",
        matters: "Permissions arise only in configuration (Q-356): a role is declared in the \
                  project's file, and a person is to hold it because atomos Identity assigns it \
                  to a group the person is in, at run time and never in the YAML. Neither half is built -- Identity's assignments (roadmap M6.10), and every kind of thing a role \
                  permits -- dashboards and an app's data, metrics and logs (M7.6), \
                  printing (M12.2). A role written and then held by nothing is a decision made \
                  silently unless it is said ([the \
                  rules](../schema/rules.md#roles-and-groups)).\n\nNothing is opened in the \
                  meantime: a role written gives no person anything they would not have without \
                  it, and the administrators' rights are the administrator list's alone, never a \
                  role's (Q-482).",
        remedy: "Acknowledge it in the project's file, once, for every machine: the catalogue is \
                 checked as it is written -- each role named once, by the grammar of names and by \
                 no word of the administrators' rights -- and it is held once Identity assigns \
                 roles and a kind of thing a role permits is built. Or take the `roles` block out \
                 until then.\n\n```yaml\n# atomos.project.yaml\nacknowledge:\n  - warning: \
                 unbuilt-roles\n    digest: <the digest its refusal says>\n    because: \
                 Identity's assignments and what a role permits are not built yet\n```";

    /// A person's home a dataset of an encrypted pool holds, which stays
    /// root's: the dataset is mounted once the pool has its key, after the
    /// start's rules gave each home to its person, and nothing gives it to
    /// them after (roadmap M6.39) -- their Secret Service fails.
    UNBUILT_ENCRYPTED_HOME = "unbuilt-encrypted-home", Unbuilt, Held(Medium), Configuration, None,
        "A person's home on an encrypted pool stays root's",
        says: "A dataset of an encrypted pool holds a person's home: it is mounted at the home, or at a directory that holds it, as one at `/home` holds every home. The finding is said \
               at the first such dataset's `path`.",
        matters: "Every home a filesystem other than the image's holds is given to its person, \
                  `0700`, at every start: the storage module's rules, \
                  `/etc/tmpfiles.d/atomos-homes.conf`, which `systemd-tmpfiles-setup.service` \
                  applies once the local filesystems are mounted, before any session \
                  ([`storage`](../modules/storage.md)). A dataset of an encrypted pool is mounted \
                  later, once the vault gives the pool its key, so the rules find the image's own \
                  home there, not the dataset's. The dataset's top stays as ZFS made it, \
                  `root:root 0755`. The person cannot write in their own home, and their Secret \
                  Service, which keeps its store under `~/.local/share`, fails as their session \
                  starts. Their applications then keep no secret. The home's claim, \
                  `storage:home<home>`, says so on the booted machine.\n\nGiving the home to its \
                  person after the pool's key is roadmap M6.39's open item. Until it is built, a \
                  home there works for nobody, which is a decision made silently unless it is \
                  said.",
        remedy: "Acknowledge it in the machine's file, at the dataset's line, where nobody logs in \
                 on the machine until M6.39 is built, or where the person keeps no secret on it. \
                 Or put the home on a pool that is not encrypted, where the home's data is then kept in the clear on its disks.\n\n```yaml\n# \
                 <machine>.atomos.yaml\nacknowledge:\n  - warning: \
                 unbuilt-encrypted-home\n    digest: <the digest its refusal says>\n    because: \
                 nobody logs in here until a home on an encrypted pool is given to its person \
                 (M6.39)\n```";
}
