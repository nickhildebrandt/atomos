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
               its socket.\n\nIt is never acknowledged: it is about one build, which was given no \
               machine's settings, not about the configuration.",
        matters: "Which socket a network is on is the machine's settings': `--settings` gives them \
                  to a build, which binds the network in the image it builds. A build given none \
                  binds the network to nothing, and in the image it builds the network does not \
                  come up. `atomos install --settings` builds the image with the settings it \
                  installs, so its network comes up. The project's medium is another matter: \
                  `atomos installer write` puts each machine's built image and its settings on the \
                  medium, and atomos Setup writes the settings onto the machine's ESP, but the \
                  machine's start does not read a network from them yet -- the network's plan \
                  rendered from the settings on the ESP at the start is roadmap M8.2, not built. \
                  So a machine installed from the medium has its network only where its build was \
                  given the same settings. The configuration is right to leave the socket out -- \
                  it is the machine's hardware, not its described state -- so the finding is about \
                  the build run alone, and the record keeps it.\n\n`atomos installer write` says \
                  it again before it writes anything, for each machine the medium carries whose \
                  build's record keeps it and whose settings bind a network its build left without \
                  a socket: it names the machine, each such network with the socket the settings \
                  name, and the build that binds them -- or, where a build given those settings \
                  refuses them, what it refuses (the coordinator's ruling on realuse-r3-1, \
                  2026-12-29). Which networks the build left is judged by the configuration as it \
                  stands: the record keeps no digest of the configuration it was built from, so a \
                  configuration changed since the build is judged as it is now. Installed from \
                  that medium, the machine comes up without those networks. The medium is still \
                  written: the finding is operational, and the build is the one to mend.",
        example: {
            shows: "The office example's gateway, whose networks name no socket: which socket each is on is the machine's settings', which the installer writes.",
            listing: "examples/office/gw01.atomos.yaml",
            said: "Validate examples/office/gw01.atomos.yaml \u{b7} 6 steps
...
warning[unbuilt-network-sockets]: networks is not built yet: a network without `socket:` does not come up: which socket it is on is the machine's settings', which a build given them binds -- `--settings`, as `atomos install --settings` builds -- while the settings a medium carries for atomos Setup are not read for it until roadmap M8.2
...
note: what each means and what to do: https://atomos.ts13.de/manual/reference/warnings/<id>.html, for no-vault-to-check-against, clients-isolated-on-a-wire, control-plane-at-the-switch, data-without-backup, unlock-key-without-escrow, instance-root-not-made, unbuilt-network-sockets, unbuilt-tpm-staging, unbuilt-journal-sealing
",
        },
        remedy: "Install with `atomos install --settings`, which builds with them; for the medium, \
                 build each machine with `--settings` for its wiring and give `atomos installer \
                 write --settings <machine>=<file>` the same file. Nothing is acknowledged: a \
                 build given the settings ends it.";

    /// A vault that opens at boot -- by the TPM, a passphrase or the
    /// hypervisor -- opens with the device's own key, which only atomos
    /// Setup makes as it installs the machine (decision 0258,
    /// D-20261224-0120), and Setup does not make it yet (06-setupseals,
    /// M8.30): every installer refuses the machine until it does. Held where
    /// the TPM opens it, which installed any other way would stop at every
    /// start; said alone where a passphrase or the hypervisor opens it
    /// ([`Warning::said_alone`](super::Warning::said_alone)), which no installer
    /// takes either.
    /// 06-setupseals ends both.
    UNBUILT_TPM_STAGING = "unbuilt-tpm-staging", Unbuilt, Held(High), Configuration, None,
        "Nothing makes the device's own vault key but atomos Setup, which does not make it yet",
        says: "The configuration's vault opens at boot -- by the machine's TPM (`vault: { unlock: \
               tpm }`), by a passphrase typed at its console (`unlock: passphrase`), or by the \
               passphrase its hypervisor hands it (`unlock: hypervisor`) -- and on every one of \
               these ways it opens with the device's own key, which nothing makes yet. What does \
               not work yet, way by way:\n\n- **`tpm`:** atomos Setup alone makes the device's key \
               and seals it to the machine's TPM as it installs it, and does not yet. A machine \
               installed any other way finds no seal at its first start and stops at every \
               start.\n- **`passphrase`:** atomos Setup alone makes the device's key and wraps it \
               under the key the passphrase gives, and does not yet. No installer takes the \
               machine.\n- **`hypervisor`:** the same for a virtual machine, under the key the \
               hypervisor's passphrase gives. No installer takes the machine, the disk `atomos \
               installer write` lays for it included.\n\n`atomos test` stands in for Setup on all \
               three ways, so such a machine is built and tested now.\n\nIt is acknowledged in the \
               configuration where the TPM opens the vault; where a passphrase or the hypervisor \
               opens it, it is said, and holds nothing.",
        matters: "The TPM opens only what was sealed to it, and the one thing that seals the \
                  device's key to a machine's TPM is atomos Setup, as it installs the machine: it \
                  seals it once, in its final form, on every ESP of the boot set, and the machine \
                  seals nothing itself -- its keyring opens the seal at every start ([decision \
                  0258](../decisions/0258-the-vault-sealed-to-the-tpm-at-installation.md) as \
                  amended 2026-12-23). A machine installed now would find no seal at its first \
                  start: its vault stays shut, as one the TPM opens is never asked for on the \
                  machine (Q-484), and it stops at every start. So the build holds until the \
                  configuration acknowledges it.\n\nOn the passphrase's and the hypervisor's ways \
                  the vault opens with the device's own key too, which the installation makes and \
                  keeps on the ESP wrapped under the image's unlock key ([decision \
                  0258](../decisions/0258-the-vault-sealed-to-the-tpm-at-installation.md) as \
                  amended 2026-12-27, D-20261224-0120), and Setup does not make it yet either: the \
                  image's key reaches Setup only in the installation bundle (05-setupbundle, \
                  roadmap M8.14), and Setup seals or wraps the device's key only once \
                  06-setupseals builds it (roadmap M8.30). The image's key, which every device of \
                  the image shares, is put on no device in its place (the coordinator's ruling of \
                  2026-12-27). There the build says the warning and goes on: no installer takes \
                  such a machine, so nothing stops at a start, and every configuration \
                  acknowledging it would only take its acknowledgement back when 06-setupseals \
                  ends the gap (the coordinator's ruling of 2026-12-28). One part, one name, two \
                  severities: held where an installed machine would stop, said where none can be \
                  installed.\n\nThe warning's name is older than the amendment of 2026-12-23: \
                  until then Setup was to stage a seal that the machine sealed again at its first \
                  start. There is no staging now; the identifier stays as the build names \
                  it.\n\nEvery installer refuses all three ways before anything is built or \
                  written, in one check that names this warning: `atomos install`, `atomos install \
                  --beside`, `atomos installer write` of a medium and of a virtual machine's disk, \
                  without exception (`REQ-VAULT-347`), and Setup before it reads the system it \
                  started. The acceptance tests hold `atomos installer write` to this refusal and \
                  lay such a virtual machine's disk around its test image themselves, as `atomos \
                  test` lays every disk, by the installer's own layout, and boot it with the \
                  test's stand-in for Setup. `atomos test` stands in for Setup with a program of \
                  the test's layer, `atomos-test-setup`, never laid in an image that ships: at a \
                  test machine's first start it makes the device's own key once through the same \
                  installation Setup uses -- sealed, and the machine started again; or, where a \
                  passphrase opens the vault, wrapped under the image's key, with no start again \
                  -- so that the machine is tested as Setup is to install it.",
        example: {
            shows: "The office example's gateway, whose vault is to be sealed to its TPM: its file acknowledges that nothing builds it yet.",
            listing: "examples/office/gw01.atomos.yaml",
            said: "Validate examples/office/gw01.atomos.yaml \u{b7} 6 steps
...
warning[unbuilt-tpm-staging] acknowledged: atomos Setup seals the vault to the TPM once it is built; until then the image is built and tested
...
note: what each means and what to do: https://atomos.ts13.de/manual/reference/warnings/<id>.html, for no-vault-to-check-against, clients-isolated-on-a-wire, control-plane-at-the-switch, data-without-backup, unlock-key-without-escrow, instance-root-not-made, unbuilt-network-sockets, unbuilt-tpm-staging, unbuilt-journal-sealing
",
        },
        remedy: "Where the TPM opens the vault, acknowledge it while Setup does not seal: the \
                 image is built and tested, and installed once Setup seals. Where a passphrase or \
                 the hypervisor opens it, nothing is to be done: the build goes on, and the image \
                 is built and tested. On every way 06-setupseals ends the warning and the refusals \
                 together.";

    /// A machine an administrator pushes versions to with no vault to give
    /// its receiver the key its project made for it, or a class, whose
    /// devices would share that key (decision 0098).
    UNBUILT_RECEIVER = "unbuilt-receiver", Unbuilt, Held(High), Configuration, None,
        "Versions an administrator pushes do not reach the machine yet",
        says: "The project admits administrators, who push versions to its machines with `atomos \
               publish` -- and this machine has no vault, or is a class (`instances: many`), whose \
               machines share one image and one name.",
        matters: "`atomos publish` reaches a machine through its receiver, over mutual TLS \
                  ([decision \
                  0098](../decisions/0098-versions-pushed-without-a-management-server.md)). The \
                  receiver answers with the key the project made for the machine, which the \
                  administrator's command holds it to: that key is the machine's identity, and it \
                  is the vault's, given to the receiver by the keyring at boot. A key written into \
                  the image itself would be anyone's who holds a copy of the image.\n\n- A machine \
                  with no vault has nothing to give it -- nor has one whose vault fails to open -- \
                  so no receiver runs, and a version reaches it by stick alone.\n- A class's \
                  machines would answer with the one key the project made for the class: a pin \
                  taken from one machine would stand for all of them, and one machine stolen would \
                  let the thief answer as every other. A class runs no receiver; its machines take \
                  their versions by their installation medium, or from a Management Server once there \
                  is one (M9.2).\n\nWhat ends both is the device key: a key each machine's TPM \
                  makes for itself, which no vault holds and no other device shares, certified by \
                  the project's one certificate authority (M18.32, with the key model and M8.4).",
        remedy: "Give a single machine a vault that opens at boot -- `vault: { unlock: passphrase \
                 }`, or `unlock: hypervisor` on a virtual machine -- and the build makes the \
                 receiver's key in the project's vault. Or say `updates.reachable_from: []`, which \
                 says that versions reach the machine by stick alone, and acknowledge \
                 [`updates-by-stick-alone`](updates-by-stick-alone.md); or acknowledge this \
                 warning while the device key is not built -- for a class, the only way until then.";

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
               M7.5), the warning adds that what it shipped before stays as it was there; where it \
               does not, that no copy of the journal is kept anywhere else.\n\nA machine without a \
               pool keeps its journal in memory and loses it at every boot; it says nothing of a \
               seal.\n\nIt is never acknowledged: there is nothing to choose, so nothing to \
               acknowledge.",
        matters: "A journal is evidence only where a change to it is seen. journald's own Forward \
                  Secure Sealing was built and switched off on 2026-12-22 by the owner \
                  ([Q-439](../QUESTIONS.md), as amended): a file it had sealed failed its own \
                  verification after journald restarted, and a sealed file proves nothing of the \
                  entries written last within the epoch they arrived in. Rather than present a \
                  seal that does not hold, every command says plainly that the journal is not \
                  tamper-evident, and `atomos journal verify` gives no verdict either way (it \
                  exits 3, holding no verdict, as [decision \
                  0075](../decisions/0075-the-vulnerability-scan.md) fixes for a check that cannot \
                  judge).",
        example: {
            shows: "The office example's gateway, which keeps its journal on a pool that nothing seals yet.",
            listing: "examples/office/gw01.atomos.yaml",
            said: "Validate examples/office/gw01.atomos.yaml \u{b7} 6 steps
...
warning[unbuilt-journal-sealing]: the journal's seal is not built yet: journald seals nothing, and atomos's own sealer is not built (M4.123) -- until then a journal kept on a pool is not tamper-evident: whoever becomes root on the machine can change or remove an entry without a trace, and no copy of it is kept anywhere else
...
note: what each means and what to do: https://atomos.ts13.de/manual/reference/warnings/<id>.html, for no-vault-to-check-against, clients-isolated-on-a-wire, control-plane-at-the-switch, data-without-backup, unlock-key-without-escrow, instance-root-not-made, unbuilt-network-sockets, unbuilt-tpm-staging, unbuilt-journal-sealing
",
        },
        remedy: "Nothing in the configuration ends it, and nothing acknowledges it: atomos's own \
                 sealer (M4.123) does, on every machine at once. Until then, read the receiver's \
                 copy first where a machine's own journal is in doubt: what reached the receiver \
                 before a break-in is out of the reach of whoever became root on the machine.";

    /// A machine whose image raises the detail of its components (decision
    /// 0352): their programs say what whoever looks for a fault needs, more
    /// of what the machine's people do among it, until the day it expires.
    DIAGNOSTIC_DETAIL_RAISED = "diagnostic-detail-raised", Security, Operational, Configuration, None,
        "The machine says its components' detail at debug",
        says: "The machine's image file raises the detail of the components its `diagnostics` block \
               names ([decision \
               0352](../decisions/0352-one-switch-for-a-machine-s-diagnostic-detail.md), [the \
               schema](../schema/README.md#detail-for-a-search)): their programs say their debug \
               entries, into the diagnostic record, journald's namespace `atomos-record`, until the \
               day the block expires. Every command that reads the configuration says it, with the \
               components and the day. That the machine says it once a boot, and its status holds \
               it as an open finding, is still to be built (decision 0352, \"Open\": the node \
               status and the seat's findings carry it).",
        matters: "Debug detail is personal detail. It records more of what the machine's people do \
                  -- the decisions a program takes and what it took them on -- and it costs the \
                  machine processor time and room for every entry. It helps whoever looks for a \
                  fault on purpose, and nobody else, so it is said wherever the machine's state is \
                  read, never raised in silence.",
        remedy: "Nothing, while somebody looks for a fault on purpose. Once it is found, or by the \
                 day the block expires, roll out the image without the block: on that day atomos's \
                 programs say their normal detail by themselves, but the service manager and the \
                 foreign daemons stay raised until the image changes, and nothing changes it while \
                 the machine runs (D-20261224-1421).";

    /// A machine whose image's raised detail has expired (decision 0352):
    /// the machine says its programs' detail at normal again by itself,
    /// and a build of the file is refused until the block goes or moves on.
    DIAGNOSTIC_DETAIL_PAST_ITS_DATE = "diagnostic-detail-past-its-date", Security, Operational, Configuration, None,
        "The image's raised detail is past the day it expires",
        says: "The machine's image file raises the detail of the components its `diagnostics` block \
               names ([decision \
               0352](../decisions/0352-one-switch-for-a-machine-s-diagnostic-detail.md), [the \
               schema](../schema/README.md#detail-for-a-search)), and the day its `expires` writes \
               has come. Every command that reads the configuration says it, at `expires`' line, \
               with the components and the day.",
        matters: "The build judged the day against its own (D-20261224-1426): after it, and at most \
                  90 days on. A command that only reads the file later is never refused for it -- \
                  nobody edited the file, and a check that failed by the calendar alone would stop \
                  every command, a test's and a rebuild's among them, on the day. So the day is \
                  said instead. On the machine the detail has ended by itself all the same: from \
                  that day on every raised program starts at normal detail again, and says why \
                  once.",
        remedy: "Take the `diagnostics` block away, or write a later day where the search goes on, \
                 and roll out the image: a build of the file as it is is refused, because its day \
                 is not after the build's.";

    /// A machine whose image raises `system`'s detail, whose main journal's
    /// largest room no longer holds the security evidence's days beside
    /// the service manager's and the kernel's debug (decision 0352,
    /// measurement 0351 §4).
    DIAGNOSTIC_DETAIL_CROWDS_THE_JOURNAL = "diagnostic-detail-crowds-the-journal", Security, Operational, Configuration, None,
        "Raised detail leaves the journal fewer days than the security evidence's",
        says: "The machine's image raises the detail of `system` -- written, or within `everything` \
               ([decision \
               0352](../decisions/0352-one-switch-for-a-machine-s-diagnostic-detail.md)). What the \
               service manager, the kernel and systemd's own daemons then say at debug goes to the \
               main journal, not to the diagnostic record: journald's namespaces take none of their \
               lines. At the rate measured on a machine once it is up (measurement 0351 \u{a7}4: \
               about 30 MB a minute, nine entries in ten the service manager's), the journal's \
               largest room, 4 GiB, holds about two hours of it, far fewer than the days \
               `retention.security_evidence` keeps. Every command that reads the configuration says \
               it at `debug`'s line, with the hours the room holds.",
        matters: "The journal holds the security evidence. journald removes its oldest files once \
                  its room is full, whatever their days: while the detail is raised, the evidence \
                  of the earliest days goes first, sooner than its period says. On a pool smaller \
                  than 40 GiB the journal's room is a tenth of the pool, and holds fewer days \
                  still.",
        remedy: "Raise the components the fault is looked for in rather than `system` or \
                 `everything`, where that is enough: their programs' debug goes to the record, \
                 which has room of its own. Where the service manager's own detail is what is \
                 needed, raise it for as few days as the search takes, and roll out the image \
                 without the block once it is found.";

    /// A machine of a project that names a telemetry receiver, which does
    /// not ship its journal to it: no vault opened at boot to give the
    /// shipper its certificate, or a class's machine (roadmap M7.5), until
    /// the key a machine's TPM makes for itself (M18.10).
    UNBUILT_TELEMETRY = "unbuilt-telemetry", Unbuilt, Held(Low), Configuration, None,
        "The machine does not ship its journal to the project's receiver",
        says: "The project names a receiver of its telemetry (`telemetry.to`), and this machine \
               ships nothing to it: it has no vault, its vault is not opened at boot, or it is a \
               machine of a class.",
        matters: "A machine proves who it is to the receiver with its own certificate from the \
                  internal CA, which the keyring gives the shipper from the vault it opens at boot \
                  ([`telemetry`](../modules/telemetry.md)); a machine with no vault has nowhere to \
                  keep it. A class's machines would share one certificate between them, and one \
                  device stolen would give it away for every other; what ends that is the device \
                  key each machine's TPM makes for itself (roadmap M18.10). Until then the machine \
                  keeps its journal for the project's `retention.security_evidence` and ships none \
                  of it, and a receiver that hears from every machine but this one is a decision \
                  made silently unless it is said.",
        remedy: "Acknowledge it, and read the machine's journal on the machine meanwhile -- or \
                 give the machine a vault opened at boot by its passphrase or its hypervisor, \
                 which gives the shipper its certificate.";

    /// A project's password policy, which no image holds yet: nothing lays
    /// the login daemon or a way to set a person's password (decision
    /// 0270, roadmap M6.29).
    UNBUILT_PASSWORD_POLICY = "unbuilt-password-policy", Unbuilt, Held(Medium), Configuration, None,
        "The project's password policy is not held on the machine yet",
        says: "The project writes a `passwords` block -- a minimum length of its own -- and \
               nothing on this machine holds it: the field changes nothing there yet.",
        matters: "The password policy is held where a person's password is set or judged \
                  ([decision \
                  0270](../decisions/0270-one-password-policy-enforced-through-the-login-daemon.md)): \
                  by the login daemon, for the greeter, a lock screen, the console and polkit \
                  alike, and by every program that sets a password. No image lays the login daemon \
                  yet, nor any way to set a person's password -- every account's password is \
                  locked -- until the login's wiring (roadmap M22.16, with the policy's own stacks \
                  and claims in M6.29). A minimum written and then not held is a decision made \
                  silently unless it is said.",
        remedy: "Acknowledge it in the project's file, once, for every machine: nobody logs in \
                 with a password on an atomos machine until the login's wiring is built, and the \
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
               or `volumes`. `atomos validate` reads them, holds them to the rules -- their names, \
               their references, where their data lives, every choice where it applies -- and \
               prints what follows from them with the line it follows from ([the \
               workloads](../schema/README.md#a-workload-keeps-its-data-in-entries-of-their-own)); \
               the build derives each workload's objects and lays them in the site's cluster \
               ([workloads](../../manual/src/concepts/workloads.md)). What runs them is not all \
               built yet, and the finding names each part that is not, for this project:\n\n- **a \
               cluster**, where no site writes one (`sites.cluster`, decision 0148);\n- **the \
               images** on the cluster's machines: nothing is pulled from a registry (decision \
               0148), and the delivery of a workload's image by its digest is roadmap M5.35;\n- \
               **each kind of entry's provider**: a database cluster's is CloudNativePG (M5.9), a \
               key-value store's Valkey (M5.101), a bucket's atomos's own object storage (M23), a \
               volume's a claim on the storage class decision 0127 names, from atomos's CSI driver \
               (M19.29). Until then no object of an entry is derived, and none is given another \
               way.\n\nIt is raised once, at the project file's first line of them; its facts are \
               the parts it names, so that each part built changes them and asks for the \
               acknowledgement again.",
        matters: "A line accepted and not acted on is a decision made silently: the project would \
                  say it runs a shop with its database, and nothing would. The parts are rows of \
                  the roadmap, each said where it is built.",
        example: {
            shows: "The studio example, whose wiki is a workload: its lines are checked, its file acknowledges that nothing runs it yet.",
            listing: "examples/studio",
            said: "Validate examples/studio/router.atomos.yaml \u{b7} 6 steps
...
warning[unbuilt-workloads] acknowledged: the wiki's lines are checked now, and run once atomos runs its images and providers
...
note: what each means and what to do: https://atomos.ts13.de/manual/reference/warnings/<id>.html, for no-vault-to-check-against, clients-isolated-on-a-wire, control-plane-at-the-switch, unlock-key-without-escrow, instance-root-not-made, zfs-device-open, unbuilt-network-sockets, unbuilt-tpm-staging, unbuilt-journal-sealing, backups-held-once, unbuilt-workloads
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
                  project's file, and a person is to hold it because atomos Identity assigns it to \
                  a group the person is in, at run time and never in the YAML. Neither half is \
                  built -- Identity's assignments (roadmap M6.10), and every kind of thing a role \
                  permits -- dashboards and an app's data, metrics and logs (M7.6), printing \
                  (M12.2). A role written and then held by nothing is a decision made silently \
                  unless it is said ([the rules](../schema/rules.md#roles-and-groups)).\n\nNothing \
                  is opened in the meantime: a role written gives no person anything they would \
                  not have without it, and the administrators' rights are the administrator list's \
                  alone, never a role's (Q-482).",
        remedy: "Acknowledge it in the project's file, once, for every machine: the catalogue is \
                 checked as it is written -- each role named once, by the grammar of names and by \
                 no word of the administrators' rights -- and it is held once Identity assigns \
                 roles and a kind of thing a role permits is built. Or take the `roles` block out \
                 until then.\n\n```yaml\n# atomos.project.yaml\nacknowledge:\n  - warning: \
                 unbuilt-roles\n    digest: <the digest its refusal says>\n    because: Identity's \
                 assignments and what a role permits are not built yet\n```";

    /// A person's home a dataset of an encrypted pool holds, which stays
    /// root's: the dataset is mounted once the pool has its key, after the
    /// start's rules gave each home to its person, and nothing gives it to
    /// them after (roadmap M6.39) -- their Secret Service fails.
    UNBUILT_ENCRYPTED_HOME = "unbuilt-encrypted-home", Unbuilt, Held(Medium), Configuration, None,
        "A person's home on an encrypted pool stays root's",
        says: "A dataset of an encrypted pool holds a person's home: it is mounted at the home, or \
               at a directory that holds it, as one at `/home` holds every home. The finding is \
               said at the first such dataset's `path`.",
        matters: "Every home a filesystem other than the image's holds is given to its person, \
                  `0700`, at every start: the storage module's rules, \
                  `/etc/tmpfiles.d/atomos-homes.conf`, which `systemd-tmpfiles-setup.service` \
                  applies once the local filesystems are mounted, before any session \
                  ([`storage`](../modules/storage.md)). A dataset of an encrypted pool is mounted \
                  later, once the vault gives the pool its key, so the rules find the image's own \
                  home there, not the dataset's. The dataset's top stays as ZFS made it, \
                  `root:root 0755`. The person cannot write in their own home, and their Secret \
                  Service, which keeps its store under `~/.local/share`, fails as their session \
                  starts. Their applications then keep no secret. The home's claims, \
                  `storage:owner<home>`, `storage:group<home>` and `storage:mode<home>`, say so on \
                  the booted machine.\n\nGiving the home to its person after the pool's key is \
                  roadmap M6.39's open item. Until it is built, a home there works for nobody, \
                  which is a decision made silently unless it is said.",
        remedy: "Acknowledge it in the machine's file, at the dataset's line, where nobody logs in \
                 on the machine until M6.39 is built, or where the person keeps no secret on it. \
                 Or put the home on a pool that is not encrypted, where the home's data is then \
                 kept in the clear on its disks.\n\n```yaml\n# \
                 <machine>.atomos.yaml\nacknowledge:\n  - warning: \
                 unbuilt-encrypted-home\n    digest: <the digest its refusal says>\n    because: \
                 nobody logs in here until a home on an encrypted pool is given to its person \
                 (M6.39)\n```";
}
