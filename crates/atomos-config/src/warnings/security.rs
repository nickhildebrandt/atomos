// SPDX-License-Identifier: Apache-2.0

//! The entries of the catalogue of findings about security: the machine is less
//! safe than it could be, or than it looks -- each with the text of its page:
//! what a finding of it says, why it matters and what to do ([`super`]).

entries! {
    SECURITY;

    /// `isolation: none` on a network a machine provides: its clients reach
    /// each other unfiltered, where atomos's standard keeps them apart
    /// (Q-492, Q-518).
    CLIENTS_NOT_ISOLATED = "clients-not-isolated", Security, Held(Medium), Configuration, Some("network"),
        "A network's clients reach each other unfiltered",
        says: "A network this machine provides says `isolation: none`: its clients -- every device \
               it hands an address to, its WireGuard peers, the machines of the project on it -- \
               reach each other through it, and on a wire past it. It is said at the network's \
               `isolation`, naming the network and what it carries, once for the network.",
        matters: "atomos keeps every network's clients apart by default \
                  ([Q-492](../QUESTIONS.md#settled)): no device needs to talk to another \
                  directly, and one reaches another only through the network's provider, on what \
                  a machine of the project there opens to the network (its `reachable_from`), \
                  where the firewall counts every other attempt and the provider's inspection \
                  sees the flow -- on a wire, where the switch keeps its ports apart \
                  ([`clients-isolated-on-a-wire`](clients-isolated-on-a-wire.md)). A network that \
                  lets its clients reach each other gives that up: a device taken over there -- a \
                  laptop, a printer, a camera, a guest's telephone -- reaches every other one on \
                  it, on every port, which is how an intrusion moves from its first device to the \
                  next (NIST SP 800-207's east-west traffic). `none` is written, and so it is a \
                  weakening the file chose ([decision \
                  0100](../decisions/0100-no-implicit-choices.md), Q-518), held until the \
                  configuration says why.",
        remedy: "Take `isolation: none` out, and let what clients must reach be reached as a \
                 service: a machine of the project that answers there names the network in its \
                 `reachable_from`, and its provider lets the network's clients through to that \
                 machine's address on those ports, and to nothing else. A foreign device that \
                 others must reach -- a printer, a NAS -- goes on a network of its own, reached \
                 by a route narrowed to its ports.\n\nWhere the devices of the network truly talk \
                 to each other by nature, acknowledge it in the project's file, where `isolation` \
                 is written, naming the network, with the reason:\n\n```yaml\nacknowledge:\n  - \
                 warning: clients-not-isolated\n    subject: voice\n    digest: \
                 b7b009efb2cd3992738e6d0d41552190eceff284aeaeab8abdf7b26021098d78\n    because: \
                 the desk phones send their calls to each other directly\n```\n\nOn a wire, \
                 isolation holds only where the switch between two clients keeps them apart as \
                 well -- protected ports or an isolated private VLAN, the router's port \
                 promiscuous: a frame a switch carries from one client straight to another never \
                 reaches the provider. That is a fact of the wiring, which no configuration \
                 states; until atomos detects it at run time (M5.74), each machine that provides \
                 wired networks kept apart says so once, an operational finding \
                 ([`clients-isolated-on-a-wire`](clients-isolated-on-a-wire.md)).";

    /// A machine that keeps the clients of wired networks apart (Q-492):
    /// on a wire, they are apart only where the switch keeps its ports
    /// apart, which nothing detects until the wiring is known at run time
    /// (M5.74) -- once per machine, naming every such network (Q-338).
    CLIENTS_ISOLATED_ON_A_WIRE = "clients-isolated-on-a-wire", Security, Operational, Configuration, None,
        "Clients kept apart on a wire depend on the switch",
        says: "This machine provides one or more wired networks -- Ethernet or a VLAN, rather than \
               a WireGuard network of its own -- whose clients it keeps apart, the standard \
               ([Q-492](../QUESTIONS.md#settled)). It is said once for the machine, naming every \
               such network.",
        matters: "The machine keeps a network's clients apart where what one sends another passes \
                  it: it forwards from one client to another only what a machine of the project \
                  there opens, and drops and counts the rest. On a wire, a frame from one client \
                  to another passes it only where the switch keeps its ports apart -- protected \
                  ports, an isolated private VLAN, the router's port the promiscuous one. On any \
                  other switch the two reach each other directly, past the machine, and nothing \
                  the configuration says changes that: the wiring is a fact the configuration \
                  cannot describe, found only at run time.\n\nUntil the wiring is detected \
                  (roadmap M5.74, or atomos manages the switch itself, M5.71), the machine does \
                  not answer on those wires for its clients' addresses (`proxy_arp_pvlan`, RFC \
                  3069): behind a switch that does not keep its ports apart, such answers would \
                  send a Windows or macOS client's traffic to a peer one way through the machine \
                  while the answer came back past it -- a connection the machine's tracking then \
                  drops as invalid, so that reaching a file server hangs -- and keep nobody apart \
                  besides. Behind a switch that does keep its ports apart, a client meanwhile \
                  reaches no peer at all, what a machine opens there included, as nobody answers \
                  it for the peer's address. Once the wiring is known to keep the ports apart, \
                  atomos enforces isolation there, and lets through what is opened.\n\nIt is \
                  operational, not held: it is about the wiring, which no line of the \
                  configuration states, and there is nothing to acknowledge.",
        example: {
            shows: "The office example's gateway, which keeps the clients of its wired networks apart: on a wire that holds only where the switch keeps its ports apart.",
            listing: "examples/office/gw01.atomos.yaml",
            said: "Validate examples/office/gw01.atomos.yaml \u{b7} 6 steps
...
warning[clients-isolated-on-a-wire]: the clients of \"private\", \"admin\" are kept apart where what one sends another passes this machine, and on a wire it passes only where the switch keeps its ports apart -- protected ports, an isolated private VLAN: on any other switch they reach each other directly. Isolation there depends on the switch, and atomos enforces it once the wiring is detected (M5.74)
...
note: what each means and what to do: https://atomos.ts13.de/manual/reference/warnings/<id>.html, for no-vault-to-check-against, clients-isolated-on-a-wire, data-without-backup, unlock-key-without-escrow, instance-root-not-made, unbuilt-network-sockets, unbuilt-tpm-staging, unbuilt-journal-sealing
",
        },
        remedy: "Keep the clients apart on the switch -- protected ports or an isolated private \
                 VLAN, with the router's port the one that reaches every other -- and the \
                 network's clients reach each other only through the machine once atomos detects \
                 it. Until then, a machine they must reach on such a switch -- a file server, a \
                 printer -- is reached from a network of its own, by a route narrowed to its \
                 ports. Or put the clients that must be kept apart on a WireGuard network, where \
                 every packet passes the machine. A network whose clients truly talk to each \
                 other says `isolation: none` \
                 ([`clients-not-isolated`](clients-not-isolated.md)), and is not named here.";

    /// The machines of a project are to trust the internal CA's root, and
    /// there is none to give them yet (round 15): made by the build of a
    /// machine of the project.
    INSTANCE_ROOT_NOT_MADE = "instance-root-not-made", Security, Operational, Configuration, None,
        "The project's machines are to trust a root that is not made yet",
        says: "A machine of the project serves its clock over NTS with a certificate of the \
               internal CA ([`time`](../modules/time.md)), so every machine of the project is to \
               trust the CA's root -- derived, nobody writes it \
               ([projects](../planning/projects.md#derivation)). The root is read from the \
               project's keys, `atomos.project.keys/ca-root.crt` beside the project file, or from \
               the directory `--keys` names, and it is not there. Said by `validate` before a \
               machine of the project has made it, and by the build of a machine that does not \
               make it itself -- one with no vault of its own, or of a project with no vault yet \
               -- naming the clocks the root is for.",
        matters: "An image built now does not trust the root: a machine of the project that asks \
                  one of its clocks over NTS refuses the certificate as it would a stranger's. \
                  The warning never concerns a machine's journal shipper: the build of a machine \
                  that ships its journal makes the root itself, since its vault opens at boot \
                  ([`telemetry`](../modules/telemetry.md)). Nothing is wrong with the \
                  configuration; something is missing beside it, and the image is built without \
                  it rather than not at all, so that a project can be built before its CA is made.",
        example: {
            shows: "The office example's gateway, whose clock is served with a certificate of the project's internal CA before the CA's root is made.",
            listing: "examples/office/gw01.atomos.yaml",
            said: "Validate examples/office/gw01.atomos.yaml \u{b7} 6 steps
...
warning[instance-root-not-made]: every machine of the project is to trust the internal CA's root, as the clock of gw01 is served with a certificate of the internal CA, and every machine of the project may ask it -- and the root is not made: this image trusts it not, until a build of a machine of the project makes it in the project's vault and the image is built again
...
note: what each means and what to do: https://atomos.ts13.de/manual/reference/warnings/<id>.html, for no-vault-to-check-against, clients-isolated-on-a-wire, data-without-backup, unlock-key-without-escrow, instance-root-not-made, unbuilt-network-sockets, unbuilt-tpm-staging, unbuilt-journal-sealing
",
        },
        remedy: "Build the machine whose clock is certified by the root: its build makes the root \
                 where the project's vault lacks it ([the command \
                 line](../../manual/src/concepts/what-a-build-delivers.md)), into the vault and \
                 its certificate into `atomos.project.keys/`, and the image it builds trusts it. \
                 A project without a vault makes one first, `atomos vault init`. Then build the \
                 others again: every machine's image trusts it.\n\nIt goes when the root is made.";

    /// An entry of a project's vault no machine of the project refers to
    /// (round 15): the vault's contents, not the configuration.
    VAULT_ENTRY_UNUSED = "vault-entry-unused", Security, Operational, Configuration, None,
        "The project's vault holds an entry no machine refers to",
        says: "An entry of the project's vault, `atomos.project.vault`, is named by no `vault:` \
               reference of any machine of the project, and by nothing the project derives a \
               reason for -- the internal CA's root for a machine that serves a site of it, a \
               WireGuard server's key for the machine that runs the access. What atomos keeps of \
               its own in the vault's compartments -- a machine's vault and its passphrase in \
               `machines/<machine>` (Q-489) -- is no entry, and is not counted. Read without a \
               passphrase, as the names are in the clear; said by every command that reads a \
               machine of the project, naming the entries.",
        matters: "Every entry of the vault has a reason \
                  ([projects](../planning/projects.md#vaults)), and an entry without one is a \
                  secret kept for nothing: one more to lose, and one more a stolen copy of the \
                  vault holds. And it is a trap: the next field to refer to an entry by that name \
                  gets whatever is in it, which nobody checked was meant for it.",
        remedy: "Take it out, `atomos vault delete <project> <entry>`, or refer to it from the \
                 machine it is for.\n\nIt goes when the entry goes, or a machine refers to it.";

    /// An administrator of the project is none of its organisation's staff
    /// (decision 0096): a contractor or a service provider, whose leaving
    /// nothing of the organisation's own records.
    EXTERNAL_ADMINISTRATOR = "external-administrator", Security, Held(High), Configuration, Some("administrator"),
        "An administrator is none of the organisation's staff",
        says: "An entry of the project's administrator list says `external: true`: the person it \
               names works for another organisation -- a contractor, a service provider's \
               helpdesk, a consultant -- and was admitted to rights of this one ([decision \
               0096](../decisions/0096-the-administrators-rights.md)). Said once for each such \
               administrator, at their `external` line, naming them; the administrator's name is \
               the finding's subject.",
        matters: "Whatever rights an administrator holds, the organisation answers for what is done \
                  with them, and it reaches its own staff by its own means: their contracts, \
                  their training, the day they leave and their keys go with them. A person of \
                  another organisation is reached only through that organisation: when they leave \
                  it, nobody here may be told; their key lives on machines this organisation does \
                  not run; and what they did is asked of a firm, not of a colleague. ISO/IEC \
                  27001:2022 Annex A 5.19 to 5.22 and BSI IT-Grundschutz OPS.2.3 treat access by \
                  suppliers as a risk of its own for these reasons, which no right narrow enough \
                  takes away -- it only makes it smaller.\n\nThe flag is written by the owner who \
                  admits the person, and is part of what the admission signs: no administrator \
                  can say of themselves that they are staff, and taking the flag off is an \
                  admission anew.",
        remedy: "Give the person only the rights their contract needs, in the scope it covers: \
                 `diagnostics` to look, `lock` where they keep watch -- never `full`, which would \
                 put the project's signing and its vault in another organisation's hands. Write \
                 the contract's end into the key's expiry, so the key stops by itself where \
                 nobody remembers to remove it. Then acknowledge the warning with who the person \
                 works for and why, naming them:\n\n```yaml\nacknowledge:\n  - warning: \
                 external-administrator\n    subject: dora\n    digest: <the digest its refusal \
                 says>\n    because: dora's firm runs the night helpdesk under contract, with \
                 diagnostics and lock alone\n```\n\nIt is acknowledged in the project's file.";

    /// A limit of the velocity brake raised above atomos's default
    /// (decision 0097): a stolen key does that much more before any
    /// machine stops it.
    BRAKE_RAISED = "brake-raised", Security, Held(Medium), Configuration, Some("limit, by its field and window -- `brake.deletions per hour`"),
        "A limit of the velocity brake is raised past atomos's default",
        says: "The project's `brake` block writes a rate higher than atomos's default for its class: how \
               many acts of one class one administrator may make in an hour or a day before the \
               next is blocked ([decision 0097](../decisions/0097-the-velocity-brake.md)). Said \
               at the rate's line, naming the class, the window, the rate written and the \
               default, by every command that reads a machine of the project -- once for each \
               limit raised, whose subject is its field and its window, `brake.device_admissions \
               per hour` say: a field writes a rate for each window, each a limit of its own, and \
               a reason for the hour's never answers the day's.",
        matters: "The brake is what stops a stolen administrator key, or a script gone wrong, \
                  before it adds fifty administrators or deletes every backup: the limits are how \
                  much damage is done before anything stops it. A limit raised lets that much \
                  more through, on every machine that counts the class. Lowering a limit is never \
                  warned of.",
        remedy: "Leave the default where the project's ordinary work stays under it: the brake \
                 stops a burst past it, and nothing else. A raised limit takes effect on a \
                 machine only once the version raising it was admitted under the old limits. \
                 Where the project's ordinary work \
                 really is past the default, acknowledge the warning in the project's \
                 `acknowledge` with the reason, naming the limit's field and window; it is said \
                 with it, as acknowledged, at every build:\n\n```yaml\nacknowledge:\n  - warning: \
                 brake-raised\n    subject: brake.device_admissions per day\n    digest: <the \
                 digest its refusal says>\n    because: the help desk admits a class of forty \
                 laptops on the first day of each term\n```\n\nIt is acknowledged in the \
                 project's file.";

    /// A minimum length of a person's password below the standard's 15
    /// (decision 0270): right only where every login also asks a second
    /// factor.
    PASSWORDS_BELOW_STANDARD = "passwords-below-standard", Security, Held(Medium), Configuration, None,
        "A person's password may be shorter than the standard's fifteen characters",
        says: "The project's `passwords` block writes a `minimum_length` below 15 ([decision \
               0270](../decisions/0270-one-password-policy-enforced-through-the-login-daemon.md)). \
               Said at the field's line, naming the minimum written, by every command that reads \
               a machine of the project.",
        matters: "NIST Special Publication 800-63 part B, revision 4, asks fifteen characters of a password that is the only factor \
                  of a login, and allows eight only where every login also asks a second factor. \
                  Every other rule of the policy -- the list of compromised passwords, the \
                  growing wait after failed attempts -- stays as it is; a shorter password is \
                  still found sooner by a guesser who has the list and the time.",
        remedy: "Leave the field out: fifteen characters are a few words, easier to remember than a \
                 short password with symbols. Where every login of the project's persons does ask \
                 a second factor, acknowledge the warning in the project's `acknowledge` with \
                 that reason; it is said with it, as acknowledged, at every \
                 build:\n\n```yaml\nacknowledge:\n  - warning: \
                 passwords-below-standard\n    digest: <the digest its refusal \
                 says>\n    because: every person signs in with a security key as the second \
                 factor\n```\n\nIt is acknowledged in the project's file.";

    /// The project's Management Plane on a machine the internet reaches or
    /// that serves networks to others, where another single machine of the
    /// project is neither (the perimeter known by facts, never by kinds of
    /// machine: D-20261223-0828; Q-622 lets such a machine carry it,
    /// acknowledged).
    PLANE_ON_THE_PERIMETER = "plane-on-the-perimeter", Security, Held(High), Configuration, None,
        "The Management Plane runs on the perimeter, where another machine could carry it",
        says: "The project's `plane` names a machine on the perimeter -- a network the internet \
               reaches into is one of its own, or it serves networks to other machines -- and \
               another single machine of the project stands off it: neither does the internet \
               reach it, nor does it serve a network. The finding names what puts the plane's \
               machine on the perimeter, and the machine the placement model would put the plane \
               on instead ([where the plane \
               runs](../../manual/src/concepts/the-management-plane.md#where-it-runs)). Said at \
               the project's `plane`, on the plane's machine.\n\nThe perimeter is a fact of the \
               files, never a kind of machine (Q-623: no special cases by role; the owner, \
               2026-12-23 08:28: atomos cannot know a server from a desktop and builds nothing on \
               it): a machine is on it by what the internet reaches of it and what it serves, \
               whatever it is called.",
        matters: "The plane holds the project's management key, its directory of persons and \
                  devices, its CA and its telemetry: what reaches the plane's machine reaches all \
                  of them at once. The perimeter is where an attack arrives first -- every packet \
                  from the internet, every client a network serves, passes it -- so a plane there \
                  shares the exposure of the most attacked machine of the project, where a \
                  machine behind it would not. (**Corrected 2026-12-25:** this once named Q-345's \
                  rule for the CA, never an internet-facing router where a server exists, as its \
                  precedent; the owner reversed that rule, D-20261225-0427 and -0429, and the \
                  finding rests on the exposure alone.)",
        remedy: "Write the machine the finding names as `plane`, and the plane moves there with the \
                 next build. Where the perimeter is the right place -- a home or a small office \
                 whose router is the only machine that never sleeps, which Q-622 allows, k3s and \
                 the plane in their own slice below routing, the router held to the plane's floor \
                 -- acknowledge the finding in the project's `acknowledge` with the reason and \
                 the digest its refusal names: the digest is of the plane's machine and what puts \
                 it on the perimeter, so a network it comes to serve, or another the internet \
                 reaches, asks again ([acknowledging a \
                 finding](README.md#acknowledging-a-finding)):\n\n```yaml\nacknowledge:\n  - \
                 warning: plane-on-the-perimeter\n    digest: \
                 5ea70d35b729e182707fe0a19ee9bba541ef9946406f707d220dcc939d9229f4\n    because: \
                 the router is the one machine of the office that never sleeps\n```\n\nIt is \
                 acknowledged in the project's file.";

    /// One owner of a large project -- 250 people or machines or more --
    /// judged by proportion (decision 0097 as amended 2026-12-23): the
    /// administration's continuity and notice rest on one person (the owner,
    /// 2026-12-27 19:12).
    SOLE_OWNER_AT_ORGANISATION_SCALE = "sole-owner-at-organisation-scale", Security, Held(High), Configuration, None,
        "One owner administers a large project",
        says: "The project admits one administrator who holds `full` -- one owner ([decision \
               0096](../decisions/0096-the-administrators-rights.md)) -- and the project is \
               large. Administrators of narrower rights do not count.\n\nOne owner is judged by proportion (the \
               owner, voice, 2026-12-23 02:48; [decision \
               0097](../decisions/0097-the-velocity-brake.md) as amended that day, [roadmap \
               M4.83](../planning/roadmap.md), Q-617). For one person, a household, a handful of \
               people or machines, or an enterprise short of large, one owner is appropriate, and \
               nothing is said:\n\n- **The scale** is the people of all the project's sites \
               together -- each site's `people` -- and its machines: a pair's two members count \
               two, and a class's devices count as the people who use them, not as machines. The \
               greater of the two is put in a tier of the European Commission's Recommendation \
               2003/361/EC: micro (fewer than 10), small (fewer than 50), medium-sized (fewer \
               than 250), large (250 or more).\n- **It is raised from the large tier**, 250 \
               people or machines and more: the owner's words, \"only where the infrastructure is large,\" as the Recommendation draws that line (the coordinator's ruling of \
               2026-12-23 on the review of roadmap M4.83).\n- **The impact** of one owner is \
               high: the whole administration rests on one person and one key. Against a large \
               project's tier it is critical, in the risk matrix after NIST SP 800-30 Rev. 1 \
               ([the severity](README.md#severity)).\n\nWhat one machine keeps or how the \
               internet reaches it never raises it nor its severity: it is about the project, \
               said at the project's `administrators` line -- once in a run of `atomos validate` \
               of the whole project, however many machines raise it -- naming the owner, the \
               project's people and machines and its \
               tier:\n\n```text\nwarning[sole-owner-at-organisation-scale]: ada is the one \
               administrator who holds `full` of a project of 300 people at its sites and 60 \
               machines -- large by the European Commission's measure: ...\n```\n\nIts facts, \
               which an acknowledgement's digest binds, are the owner and the tier, never the \
               counts: a machine added lapses nothing, another owner or a project grown out of \
               the large tier does.",
        matters: "With one owner, the whole administration rests on one person and one key. \
                  Continuity: when that person is away or gone, or their key is lost, nobody else \
                  can carry on -- the recovery key aside, nobody else can admit can new \
                  administrator. Notice: nobody else who administers sees what the one does, and \
                  no count of the velocity brake stops them: a burst of theirs is executed and \
                  alerted, and only the recovery key's holder can close the alert. No act waits \
                  for a second administrator's approval, with one owner or with several: every \
                  act goes by its actor's own permission (the owner, 2026-12-27 19:12). For a \
                  household one owner is a fair trade; for a large organisation, whose work stops \
                  with its machines, it is a single point of failure.",
        remedy: "A second person makes their key, `atomos admin init <name> --mail <address>`, and \
                 the owner admits it as a second owner, `atomos admin add <name> --right full`, \
                 with the recovery key's signature: from then on a second person can carry on the \
                 administration and sees what is done. A second administrator makes an \
                 image project a managed one, which writes its Management Plane (`plane`), unless \
                 the team shares one identity ([the shared project \
                 key](../../manual/src/concepts/the-management-plane.md#the-shared-project-key)). \
                 Where the project has one person who can administer it, acknowledge the warning \
                 once, in the project's `acknowledge`, with the \
                 reason:\n\n```yaml\nacknowledge:\n  - warning: \
                 sole-owner-at-organisation-scale\n    digest: \
                 7c3dd07a74e048e7f45e77a4df0053400e4c1e4a20ab9b0d8f0d43dd87bac652\n    because: \
                 one person administers; a second owner is hired in the spring\n    expires: \
                 2027-06-30\n```\n\nIt is acknowledged in the project's file.";

    /// An administrator's key expires within a month (Q-389).
    ADMINISTRATOR_KEY_EXPIRING = "administrator-key-expiring", Security, Operational, Configuration, None,
        "An administrator's key expires within a month",
        says: "An administrator the project admits -- named, with the day -- holds a key that \
               expires within thirty days ([Q-389](../QUESTIONS.md)). Said by every command that \
               reads a machine of the project, `validate`, `build` and `test`, at the end of what \
               it says, at the entry's `expires`. Read without a passphrase, from the project's \
               file alone. The person at the keyboard is told of their own key by \
               [`own-administrator-key-expiring`](own-administrator-key-expiring.md) instead.",
        matters: "A key past its day signs nothing new: a commit, an admission or a publish signed \
                  with it is refused ([the \
                  administrators](../planning/administrators.md#renewing-a-key)). An \
                  administrator who misses the day can renew it for a month more, and after that \
                  only another administrator, or the recovery key, admits a new key for them -- \
                  so the month before is the time to renew, and their colleagues are told as well \
                  as they.",
        remedy: "The administrator named runs `atomos key rotate administrator` in the project, and \
                 the change is committed. One who has left is removed instead, `atomos admin \
                 remove <name>`.\n\nIt goes when the key is renewed, and no configuration decides \
                 the day.";

    /// An administrator's key has expired, and renews itself still (Q-389).
    ADMINISTRATOR_KEY_EXPIRED = "administrator-key-expired", Security, Operational, Configuration, None,
        "An administrator's key has expired and signs nothing new",
        says: "An administrator the project admits -- named, with the day it expired -- holds a key \
               past its day, which still renews itself until the day named: the thirty days after \
               it expired ([`GRACE`](../planning/administrators.md#renewing-a-key), Q-389). Said \
               by every command that reads a machine of the project, at the entry's `expires`. \
               The person at the keyboard is told of their own key by \
               [`own-administrator-key-expiring`](own-administrator-key-expiring.md) instead.",
        matters: "The key signs nothing but its own renewal: no commit, admission or publish of its \
                  holder's is accepted until they renew it. And the vault is still encrypted to \
                  it. Once the month is over the key renews nothing either, and `validate`, \
                  `build` and `test` refuse the project at this entry until another administrator \
                  acts: a key nobody can renew any more is a key the vault should no longer open.",
        remedy: "The administrator named runs `atomos key rotate administrator` before the day \
                 named. Where they cannot -- they have left, or lost the key -- another \
                 administrator removes them, `atomos admin remove <name>`, and admits the new key \
                 they ask with, `atomos admin add <name>`.\n\nIt goes when the key is renewed, or \
                 its holder removed.";

    /// The key of the person at the keyboard expires within a month, or has
    /// expired (Q-389): the stronger notice, to the one who renews it.
    OWN_ADMINISTRATOR_KEY_EXPIRING = "own-administrator-key-expiring", Security, Operational, Configuration, None,
        "Your own administrator key expires within a month, or has expired",
        says: "The key of the person at the keyboard -- the one beside `ATOMOS_ADMIN_KEY`, or \
               `~/.ssh/id_atomos`, as its `.pub` says it -- is an administrator's of the project, \
               and expires within thirty days, or has expired and renews itself for a month more \
               ([Q-389](../QUESTIONS.md)). It is the stronger form of \
               [`administrator-key-expiring`](administrator-key-expiring.md) and \
               [`administrator-key-expired`](administrator-key-expired.md): written in capitals, \
               to the one who can act on it, with the day and the command.",
        matters: "Nobody but the holder renews a key: once its month after the day is over, another \
                  administrator has to admit a new one for you, or the recovery key does, and \
                  until then every command that reads the project refuses it.",
        remedy: "Run `atomos key rotate administrator` in the project, then in every other project \
                 you administer, and commit each.\n\nIt goes when you renew the key.";

    /// The project's recovery key was used, and no administrator admitted
    /// independently of the use has confirmed it yet (Q-384): an operational
    /// event, said for each use until another administrator confirms it in
    /// the use's own record -- with one administrator, said and blocking
    /// nothing.
    RECOVERY_KEY_USED = "recovery-key-used", Security, Operational, Configuration, None,
        "The recovery key was used, and no other administrator has confirmed it",
        says: "The project's recovery key admitted an administrator -- named, with their key's \
               fingerprint and the day -- and the use, recorded and signed by the key under \
               [`recovery.used`](../schema/README.md#the-projects-recovery-key), is not confirmed \
               yet: it has no `confirmed`. Said by every command that reads a machine of the \
               project, `validate`, `build` and `test`, at the use's `on`, once for each use \
               nobody confirmed ([the recovery \
               key](../planning/administrators.md#the-recovery-key), Q-384). It stops no command \
               by itself.\n\nIt is \
               never acknowledged: each use is confirmed in its own record, by another administrator admitted independently of it.",
        matters: "The recovery key stands in for every administrator: whoever holds the paper \
                  admits whom they like, and opens the vault. A use is right where every \
                  administrator was gone, and it is the one thing a stolen paper would be used \
                  for. So no use passes unseen: it is said to everybody who builds the project \
                  until another administrator has looked at it and written down why it was \
                  right.\n\nIt is an event of the project's operation, not a state its \
                  configuration describes, so `acknowledge` never answers it -- an \
                  acknowledgement by the finding's identifier would silence the next use as well, \
                  unread. Each use is confirmed in its own record instead, where the confirmation \
                  names the one use it answers and is signed by the administrator who gives it.",
        remedy: "An administrator who knows the use was right, and was admitted independently of it \
                 -- not the one it admitted, nor by way of them, nor of another use nobody \
                 confirmed -- confirms it, naming whom the use admitted and why the recovery key \
                 was used; for `bert`, admitted after ada's laptop was wiped:\n\n```\n$ atomos \
                 admin confirm bert --because \"ada's laptop was wiped, and nobody else \
                 administered it\"\n```\n\nwhich writes the confirmation under that use -- \
                 `confirmed`, with their name, the reason and their signature over both -- and \
                 commits it, signed. One written by hand is refused, as the project is \
                 read.\n\nWhere the project has one administrator, or every administrator came by \
                 the recovery key -- those from before are gone -- nobody can confirm it, and the \
                 warning says so. Nothing blocks: the use stays said, in every command that reads \
                 the project, until an administrator admitted independently of it signs a \
                 confirmation.\n\nWhere nobody knows the use -- the paper was taken -- the \
                 administrator admitted by it is removed (`atomos admin remove`), the key is \
                 replaced (`atomos key rotate recovery`), and the vault's entries are changed as \
                 `remove` lists them: the recovery key could open every one.";

    /// A machine's SSH host certificate ends within
    /// `atomos_vault::ssh::RENEWED_DAYS`, or has ended -- or a build no
    /// owner's key opens the vault for ships none (Q-485, decision 0268):
    /// no build an owner's key opens the vault for has issued it again, and
    /// the day it ends, every client that trusts the project's authority
    /// refuses the machine.
    SSH_HOST_CERTIFICATE_ENDING = "ssh-host-certificate-ending", Security, Operational, Configuration, None,
        "A machine's SSH host certificate ends within two months, or it ships none",
        says: "The machine -- named, with the day its certificate ends and the days left -- shows \
               an SSH host certificate ([decision \
               0268](../decisions/0268-ssh-host-certificates-from-the-project-s-vault.md)) that \
               ends within sixty days, or has ended; or its build could not open the vault and \
               has no certificate of its key to ship. Said by `atomos validate` of the machine, \
               from the certificate kept beside the project's keys and without a passphrase, and \
               by `atomos build` of it where the build issues no new one: once for each machine \
               that lags, as each machine's validation and build is the risk analysis of that \
               machine (Q-485: the command line warns well before expiry, the risk analysis when devices lag).",
        matters: "The project's SSH host authority signs only where an owner's key opens the vault \
                  -- never on a machine, never on a build host that updates machines by itself. A \
                  build an owner runs issues a machine's certificate again within its last sixty \
                  days; an automatic security update, built without the vault, ships the \
                  certificate the machine had, and says how long it holds. A machine updated only \
                  so keeps its certificate until its end, and on that day every client that \
                  trusts the project's authority -- the project's other machines, and every \
                  administrator's computer `atomos ssh trust` wrote -- refuses it, as it refuses \
                  a machine the project never certified.",
        remedy: "An owner builds the machine named -- `atomos build <machine>`, with their key, \
                 which opens the vault -- and the image is installed or pushed as every version \
                 is. The build issues the certificate for another year.\n\nIt goes when a build \
                 an owner's key opens the vault for issues the certificate again, and no \
                 configuration decides the day.";

    /// A running machine's vault, or its early key, did not open at this
    /// start (Q-499, roadmap M7.34): nothing sealed, a seal refused,
    /// another TPM or Secure Boot state, a credential that does not open
    /// it. Said by the keyring on the machine's console and in its journal
    /// at every start until it opens; the machine runs without the secrets,
    /// and what needs one does not start.
    VAULT_NOT_OPENED = "vault-not-opened", Security, Operational, Operation, None,
        "The machine's vault did not open: it runs without its secrets",
        says: "`atomos-keyring` could not open the vault the image carries at this start, and says \
               why, at the critical priority, on the machine's console and in its journal -- \
               `warning[vault-not-opened]: ...` -- with the cause:\n\n- **another Secure Boot \
               state**: the seal is this image's, made for this machine under another PCR 7 -- a \
               firmware update, a certificate enrolled in `db` or `dbx`, Secure Boot turned off \
               -- told apart by the PCR 7 the seal records, its policy the proof; the line names \
               both values;\n- **the TPM opened nothing** for any other cause, said as it stands: \
               no ESP keeps a seal that reads, a seal refused as not this moment's (another \
               image's key, another TPM, one planted on the ESP), the image's PCR key or \
               signature unfit, a TPM that did not answer, or a secret that is no unlock key;\n- \
               **the device's own key not whole on its ESP**, where a passphrase opens the vault: \
               the passphrase is the image's, and no key wrap the boot set keeps opens with it to \
               the device's key its master wrap opens with (D-20261224-0120) -- an installation \
               cut short, or its files changed;\n- **no key wrap opens with the image's key**, \
               where a passphrase opens the vault: the passphrase is the image's, and none of the \
               key wraps on the device's ESPs opens with it. Two causes look alike here, and the \
               line names both, each with its way back: the vault was made anew since the device \
               was installed -- the version before opens it, and a version on trial falls back to \
               it -- or the key wraps on its ESPs were changed (the review of 2026-12-28, \
               decision 0258);\n- **a credential that does not open it**, a hypervisor's \
               credential missing, nobody to ask, or a vault the image carries damaged.\n\nThe \
               early unit, on a machine whose first pool is encrypted, says the same of the early \
               key that opens the device vault's and the journal's datasets (Q-399): then the \
               device vault is kept in memory and the journal in `/run`, so the line is on the \
               console and in the volatile journal of this start.\n\nIt is said at every start \
               until the vault opens again. It stays on the machine: the shipper of the journal \
               is given its certificate by the keyring, so it does not start while the vault is \
               shut, and the line is read on the console or in the journal there.\n\nIt is said \
               on the machine and recorded in its journal, never acknowledged: it is what the \
               machine met at this start, not a state its configuration describes.",
        matters: "Q-499 (the owner, 2026-12-16): failure is local -- a vault or a TPM that does \
                  not open never takes the whole machine down. The verified image keeps running \
                  **without secrets**: the LAN, DHCP, DNS, routing and the firewall serve as \
                  ever; whatever takes a secret from the keyring -- WireGuard, a credentialed \
                  PPPoE, an encrypted pool's datasets, the updater's receiver, the services given \
                  a certificate of the internal CA -- does not start. Exactly those units require \
                  `atomos-vault-opened.service` and start only where the keyring's socket that \
                  gives secrets is there; nothing else does. So does the SSH host key's agent, \
                  and with it SSH: **only the console reaches the machine** while it runs so. The \
                  updater's receiver does not start either, so no update is pushed to it and no \
                  report read from it, and the journal's shipper sends nothing (the preceding section): each \
                  proves the machine to others with a key the vault holds, and none is served \
                  without it (the coordinator's ruling of 2026-12-24 on Q-499). The time service \
                  keeps the clock: its NTS servers' time is asked as ever. **The NTS key exchange \
                  it serves the networks is closed** -- the keyring issues its certificate -- so \
                  it serves them plain NTP alone, and the time they are given is **not \
                  authenticated**; the alarm says so. A client that asks it for NTS is refused \
                  the key exchange, and a request with a cookie is answered with the negative \
                  acknowledgement alone (RFC 8915 section 5.7), which carries no time a client \
                  may take: nothing it sends makes a client of NTS fall back to plain. A router \
                  pair member's Kea, which wants its failover certificates and does not require \
                  them, serves alone where it is the pair's primary and not at all where it is \
                  the standby (decision 0128).\n\nThe machine is less safe than it looks while it \
                  runs so: a seal that no longer opens may be a firmware update, or somebody who \
                  changed what the machine boots. It is never worked around on the machine -- \
                  where the TPM opens the vault, its passphrase is never asked for there (Q-484); \
                  where a person types it, the console asks again at the next start.\n\nOn a \
                  version on trial (decision 0067) the cause decides. Another Secure Boot state \
                  is the machine's, never the version's doing: the gate ends with 69, which its \
                  unit declares its success, what needs the vault is skipped by its condition, no \
                  unit fails, and the version is marked good where everything else holds -- \
                  atomos Setup, which recovers the vault, is reached from it (decisions 0067, \
                  0283). Every other cause may be the version's, or not shared by the version \
                  before: the gate fails, which `systemd-boot-check-no-failures` counts, and the \
                  version before is started again -- it may well open the vault, and while the \
                  vault is shut only the console reaches the machine (the coordinator's ruling of \
                  2026-12-24 05:35). Not told apart yet: a version signed under another `db` \
                  certificate than the one the seal was made under moves PCR 7 too, and passes as \
                  the machine's change (roadmap M7.34, open).\n\n`atomos-vault-opened.service` \
                  gives its verdict once a boot: a keyring started again by hand that opens the \
                  vault starts nothing that waits for it until `systemctl reset-failed \
                  atomos-vault-opened.service` and a new start of it -- or the next boot.",
        remedy: "Find the cause in the line, and in `journalctl -b -u atomos-keyring.service -u \
                 atomos-vault-opened.service`; the line ends with the way back its cause has. \
                 Where the passphrase was missing or wrong -- a hypervisor's credential, or one \
                 typed -- start the machine again with the right one. Where the device's own key \
                 is not whole on its ESP, install the machine again with atomos Setup, or recover \
                 its key from the escrow beside it. Where no key wrap opens with the image's key, \
                 start the version before where the vault was made anew -- this version's vault \
                 reaches the device by installing it again with atomos Setup (D-20261224-0123) -- \
                 and otherwise, its key wraps changed, install it again or recover its key from \
                 the escrow. Where it was a firmware or Secure Boot change you made, recover the \
                 vault through atomos Setup's `atomos machine recover-vault`, from the escrow \
                 ([roadmap M8.24](../planning/roadmap.md)), which seals it again to the machine \
                 as it boots now. Where nobody changed the machine, treat it as tampering: take \
                 it off the network and look at what it boots before you recover it.";

    /// `ssh.users` names root, which logs in by a generated key (Q-178).
    ROOT_OVER_SSH = "root-over-ssh", Security, Held(High), Configuration, None,
        "Root may log in over SSH, by key",
        says: "The `ssh` block names `root` among its users, which lets root in by its keys (Q-178, \
               Q-250): the one the build makes it -- `keys: [generate]`, the private half kept in \
               the keys directory beside the configuration, never in the image -- or a public key \
               of the operator's own, written there as anybody's is, or both. Said once, naming \
               the line and which of them it is, and held on every machine whose file writes it, \
               however SSH is reached.",
        matters: "Root may log in, and by key alone: `PermitRootLogin prohibit-password`, with \
                  `AuthenticationMethods publickey` for every account. That is the owner's rule \
                  (Q-178), and CIS 5.1.20 has root's login off all the same, for two reasons that \
                  hold for a key as for a password. Whoever holds the key holds the whole machine \
                  at once, with nothing between it and everything the machine does. And what was \
                  done is done as root: the journal names no person's account, so on a machine \
                  several people administer nobody can tell afterwards who it was.",
        remedy: "Give each person an account of their own, in `users` and under `ssh.users`: they \
                 log in as themselves, and what they do is said as theirs. Only the project's \
                 administrators who hold `full` on the machine act as root, through `run0` and \
                 under their own names (Q-364 as changed on 2026-12-23): an atomos machine has no \
                 `sudo`, and no group grants root. atomos's authority behind `run0` is not built \
                 yet (roadmap M4.125); until it is, no person's account reaches root. Where root \
                 itself has to log in -- a tool that knows no other account, a machine one person \
                 keeps alone -- keep its private key where nobody else can read it, and \
                 acknowledge the warning with what it is for.";

    /// No network reaches the receiver -- `updates.reachable_from: []`, or
    /// none named and none derived: no version reaches the machine but by
    /// somebody at it, a fix of a flaw among them (decision 0098).
    UPDATES_BY_STICK_ALONE = "updates-by-stick-alone", Security, Held(High), Configuration, None,
        "Versions reach the machine by an installer stick alone",
        says: "No network reaches the machine's receiver, so a new version reaches it only by an \
               installer stick. Every single machine of a project that admits an administrator \
               takes the versions an administrator pushes with `atomos publish` by default: it \
               runs a receiver of its own, which admits over mutual TLS a certificate an \
               administrator issues for this machine alone, and opens the receiver's port on the \
               networks `updates.reachable_from` names -- left out, the networks the project runs \
               that the machine is on, but one the internet reaches into or one for guests. It is \
               said in two cases:\n\n- the machine's file writes `updates.reachable_from: []`: no \
               receiver, no account, no opening;\n- its file names no network and none is \
               derived: the machine is on networks somebody else runs alone -- a provider's, a \
               customer's, a cafe's -- or on the project's guest networks and the internet's.",
        matters: "A version is how a fix reaches a machine: the next Debian security update, a key \
                  rotated, a rule made stricter. Pushed, it is there within the hour the \
                  administrator publishes it. By stick, it is there when somebody walks to the \
                  machine with one -- for a machine at a branch office, a cupboard or a \
                  customer's site, weeks later, or never. The machine runs what it was installed \
                  with in the meantime, its known flaws among it. That holds whatever the machine \
                  carries and however it is reached, so the finding is held on every machine it \
                  is raised on: a risk accepted, not a level of one ([decision \
                  0098](../decisions/0098-versions-pushed-without-a-management-server.md)).",
        remedy: "Where the machine can be reached from a network an administrator pushes from, name \
                 it: `updates.reachable_from: [<network>]` -- on a network the internet is \
                 behind, the receiver is reached from that network's own subnet alone, and its \
                 receiver admits a certificate for this machine alone, for fifteen minutes at \
                 most.\n\natomos recommends no network whose DHCP pool hands an address to any \
                 device that asks: it takes such a network for one of guests, whose clients it \
                 cannot tell from its administrators', until `for: guests` says which networks \
                 are guests' (roadmap M5.125). A machine on such networks alone -- an office's \
                 router whose one inside network has a pool -- is recommended none. What mends it is a network of the administrators' own that the machine is on: no pool, each \
                 device at the address its administrator gave it, so that nobody is on it whom \
                 nobody named. The office example does this -- [its \
                 project](../../examples/office/atomos.project.yaml) runs `admin` beside \
                 `private`, and [its router](../../examples/office/gw01.atomos.yaml) is reached \
                 from there, for SSH as for versions -- and its admission recommends \
                 `updates.reachable_from: [admin]`. Where only the project's own devices take an \
                 address from a pool, name that network yourself instead.\n\nWhere it must not be \
                 reachable at all -- a machine on an isolated network, one whose owner forbids \
                 any server on it -- acknowledge the warning with that reason, and update it by \
                 stick.";

    /// A machine pushed to whose clock nothing it reaches can set (decision
    /// 0207): no authenticated time ever says an entry of the velocity
    /// brake's ledger is past the security evidence's period, so the ESP
    /// keeps every entry without end (decisions 0097 and 0160).
    BRAKE_EVIDENCE_WITHOUT_END = "brake-evidence-without-end", Security, Held(Low), Configuration, None,
        "The velocity brake's evidence is kept without end, as nothing sets the clock",
        says: "The machine takes the versions an administrator pushes, so its velocity brake keeps \
               a ledger of what each version did on the ESP ([decision \
               0097](../decisions/0097-the-velocity-brake.md)), and its keeper takes away every \
               hour what is past the security evidence's period (`retention.security_evidence`, \
               [decision 0160](../decisions/0160-three-retention-classes.md)). It takes an entry \
               away only where authenticated time says it is past the period: the wall clock set \
               by the time service from a source that proved itself, then and now ([decision \
               0207](../decisions/0207-the-time-service.md)). Nothing this machine reaches can \
               set its clock -- no time server it reaches, and no hypervisor's clock -- so no \
               such time ever comes, and the ESP keeps every entry of the ledger without end.",
        matters: "A wall clock nobody authenticated can be set ahead by whoever reaches the \
                  firmware or root, and a keeper that believed it would take away the evidence an \
                  attacker most wants gone. So the keeper keeps it, and says so at every round \
                  without failing its unit. The cost is room on the ESP: about 68 KiB for each \
                  tile of 256 entries, an entry for each act a version does and each epoch, \
                  against an ESP of 1 GiB. And the ledger names the administrators who acted for \
                  as long as it is kept, beyond the period the project set for its security evidence.",
        remedy: "Let the machine reach a time server -- one of the project's machines that serves \
                 time on a network it is on, or the world's over its uplink -- or run it as a \
                 virtual machine whose hypervisor's clock it reads. Where it must stay without \
                 one, acknowledge the warning with that reason: its ledger then stays until \
                 somebody empties the ESP.";

    /// Something the internet reaches that has no business there: SSH, a
    /// database, a resolver, a clock, DHCP, administration (Q-336).
    REACHED_FROM_THE_INTERNET = "reached-from-the-internet", Security, Held(Critical), Configuration, Some("thing the internet reaches -- `ssh`, `updates`, or a service, `service web`"),
        "The internet reaches something that has no business there",
        says: "The network marked `internet: exposed` is named in a `reachable_from` like any other \
               network (Q-336), and what it opens is one of the things a public network has no \
               business reaching. It is said once for each thing reached, naming the line, and \
               each is a finding of its own, whose subject is what is reached:\n\n- SSH, by \
               `ssh.reachable_from` -- the subject `ssh`;\n- the receiver of the versions an \
               administrator pushes, by `updates.reachable_from` -- never derived onto such a \
               network ([decision \
               0098](../decisions/0098-versions-pushed-without-a-management-server.md)) -- the \
               subject `updates`;\n- a service that speaks what has no business there by [its \
               protocol's judgement](../schema/protocols.md) -- DNS, DHCP, a clock, a database or \
               a cache, an administration interface such as SSH or a remote desktop, Windows's \
               sharing, SNMP, Telnet -- or what nobody has judged, software the catalogue does \
               not describe (`tcp/7777`) -- the subject `service` and the service's name, \
               `service web` say, never taken for `ssh` or `updates` whatever the service is \
               called.\n\nA service is one finding, however many such protocols it speaks: one \
               root cause, one finding (Q-617). The finding lists every such protocol, each with \
               its ports, its line and why it has no business there, and is said at the \
               first:\n\n```text\nwarning[reached-from-the-internet]: the service \"web\" speaks \
               to the internet what has no business there (services.speaks) -- redis on tcp/6379 \
               (line 12): a database, against which the internet's scanners try every password \
               and every flaw anybody has found; memcache on tcp/11211 and udp/11211 (line 12): a \
               cache, which the internet uses to amplify floods at others with forged \
               questions\n```\n\nIts facts are the protocols it is judged by, each once and in \
               order of their names, never a port number: `speaks: postgresql, redis` say, \
               whether PostgreSQL listens on 5432 or on 15432; software the catalogue does not \
               describe by its transport and port, `speaks: udp/27015`. A protocol added that has \
               no business there adds no finding; it changes the one finding's facts, and so its \
               [digest](README.md#acknowledging-a-finding): an acknowledgement that names the \
               digest lapses, and the finding holds again until it is acknowledged for what the \
               service speaks now (Q-479). A second service that speaks such a protocol is a \
               finding of its own.\n\nThe judgement is the protocol's, wherever it listens: a \
               database moved to port 443 is a database, and HTTPS on 5432 is HTTPS. A public \
               service that belongs on the internet -- HTTPS, mail -- is said nowhere: it is an \
               ordinary setting.",
        matters: "Each of these is what the internet's scanners ask for first, or what it uses \
                  against somebody else: an open resolver, clock or cache answers a forged \
                  question with a far larger answer, at whoever the question claimed to come \
                  from. An administration port or a database invites every password and every \
                  flaw anybody has found in it, and a clock or DHCP that answers strangers lets \
                  them set what the machine's own network believes. What nobody has judged is \
                  held for the doubt (Q-479): atomos cannot know whether a protocol it does not \
                  know belongs there. Every opening is still counted per sender (\u{a7}12), and \
                  from the internet a sender is counted by the /64 it is in.\n\nSSH costs one \
                  thing more there. No list the machine fills itself -- a threat feed's, a \
                  country's -- may close the administrators' way in, so that no feed that lists \
                  an administrator's address can lock them out (the owner's A-8 (a); [decision \
                  0309](../decisions/0309-the-ruleset-proved-from-its-text.md)). Where SSH is \
                  reached from the internet, an address on a feed's drop list therefore reaches \
                  sshd as any other does, held by keys alone -- password logins are off -- and by \
                  the per-client limit of new connections.",
        example: {
            shows: "A web server whose pages the internet reaches, an ordinary public service said nowhere, and whose console on 9090, an administration interface, holds the build until it is acknowledged.",
            listing: "docs/listings/refused/public/web.atomos.yaml",
            said: "? failed
Validate docs/listings/refused/public/web.atomos.yaml \u{b7} 6 steps
 \u{2713} [1/6] Read configuration and resolve variables                                             [..] s
   [2/6] Check schema and coherence                                               failed after [..] s
error[finding-not-acknowledged]: docs/listings/refused/public/web.atomos.yaml: warning[reached-from-the-internet] holds the build until it is acknowledged
                                   --> docs/listings/refused/public/web.atomos.yaml, line 20, services.speaks
                                    = the service \"console\" speaks to the internet what has no business there (services.speaks) -- administration/9090 on tcp/9090 (line 20): an administration interface, the first thing every scanner tries -- a WireGuard access keeps it off the internet altogether
                                    = severity: high -- what is at stake on the machine, against its project's scale
                                    = mend it, or acknowledge it in the machine's file, with why it is right anyway:
                                        acknowledge:
                                          - warning: reached-from-the-internet
                                            subject: service console
                                            digest: 359151ade0142cf68cb33729245e29753610f0297aba0bf6357a2f58499758aa
                                            because: <why it is right anyway>
...
error: refused: 3 refusals above, each of them to mend
note: what each means and what to do: https://atomos.ts13.de/manual/reference/warnings/<id>.html, for finding-not-acknowledged, reached-from-the-internet, application-without-tests
",
        },
        remedy: "Reach it through a WireGuard access instead: the device elsewhere joins the \
                 network the service answers on, and the internet reaches nothing but the access. \
                 Where it has to be public -- a resolver one runs for others, a machine \
                 administered from wherever its owner is, a game server -- acknowledge the \
                 warning with what it is for, naming what is reached; one acknowledgement answers \
                 that one thing alone -- a service as `service <name>`, for every protocol it is \
                 judged by. Software the catalogue does not describe, but whose protocol it does, \
                 says that protocol instead, and is judged by it:\n\n```yaml\nacknowledge:\n  - \
                 warning: reached-from-the-internet\n    subject: ssh\n    digest: <the digest \
                 its refusal says>\n    because: the machine is administered from wherever its \
                 owner is, by key alone\n  - warning: reached-from-the-internet\n    subject: \
                 service game\n    digest: <the digest its refusal says>\n    because: a game \
                 server, public by design; its protocol has no row in the catalogue\n```\n\nThe \
                 `digest` is the one the refusal says to copy, of the finding's facts -- for a \
                 service, the protocols it speaks to the internet that have no business there: \
                 the acknowledgement accepts them as they are and no others, wherever they \
                 listen, and lapses the day such a protocol is added to the service or taken from \
                 it.";

    /// `external: true`: a pool whose members may be on a disk anybody can
    /// take out, carry away, or put a copy in place of (Q-370).
    POOL_ON_EXTERNAL_DISKS = "pool-on-external-disks", Security, Held(Medium), Configuration, Some("pool"),
        "A pool's disks may be ones anybody can take out",
        says: "A pool says `external: true`: the machine takes a member of it on a disk anybody can \
               put in or take out -- USB, an MMC or SD card, Thunderbolt, FireWire, a disk the \
               kernel calls removable -- where the list of members on its ESP names it. It is \
               said once for each such pool, naming it, and held on every machine that writes it, \
               encrypted or not.",
        matters: "Without the field the machine refuses such a member, whatever the list says \
                  (Q-370): the list is on the ESP, which nothing signs, and the pool's field is \
                  in the image, which the UKI's signature covers. With it two things are open to \
                  whoever stands at the machine:\n\n- **A member carried away.** A disk on USB is \
                  taken out in a second, and with it everything the pool keeps -- readable \
                  anywhere, unless the pool is encrypted, whose key the vault derives and no disk \
                  holds.\n- **A copy put in its place.** Whoever can write the ESP as well can \
                  list a stick of their own as the member, and the machine creates or imports the \
                  pool on it. On an encrypted pool what they put in lacks the key, and opens \
                  nothing; on a plain one the machine writes its data to their \
                  stick.\n\nEncryption closes what is read and what is written, and leaves the \
                  disk as easy to take: what the pool kept goes with it.\n\nThe common case is a \
                  machine whose only disk is a stick or a card. Whether nobody can take that disk \
                  out of it is for the acknowledgement to say.",
        remedy: "Put the pool on a disk fixed in the machine and drop `external`. Where it is on a \
                 disk that can be taken out on purpose, encrypt it -- its key in the vault, which \
                 a TPM opens on an installation where nothing says otherwise -- and acknowledge \
                 the warning with the reason, naming the pool:\n\n```yaml\npools:\n  - name: \
                 data\n    disks: 1\n    external: true\n    encrypted: true\nacknowledge:\n  - \
                 warning: pool-on-external-disks\n    subject: data\n    digest: <the digest its \
                 refusal says>\n    because: the mini PC has one disk, an SD card, and stands in \
                 a locked rack\n```";

    /// `dns.dnssec: false`: answers passed on unchecked (Q-151, Q-220).
    DNS_WITHOUT_DNSSEC = "dns-without-dnssec", Security, Held(Low), Configuration, None,
        "Names are passed on without their signatures checked",
        says: "The machine runs the resolver for the networks it serves, and the configuration \
               turns its checking off: `dns.dnssec: false`. A weakening the file writes, it is \
               held on every machine that writes it.",
        matters: "Without the check, the resolver passes on whatever answer reaches it first. \
                  Anybody who can answer in the upstream resolver's place -- a network on the \
                  way, a resolver that lies, a poisoned cache -- hands this machine and every \
                  client it serves a forged address for a name, as if it were the true one: a \
                  bank's, an update server's, the vault's provider's. With the check, an answer \
                  for a signed name that does not carry its zone's signature is refused before \
                  anybody sees it ([Q-151](../QUESTIONS.md#settled), the [owner's \
                  line](../../CONTRIBUTING.md#forbidden-or-warned)).\n\nA client that checks for \
                  itself is not protected by this machine either way; most do not.",
        remedy: "Find what the checking broke -- a resolver upstream that strips the signatures, a \
                 name whose zone is signed wrongly -- and fix it there, then drop `dnssec: \
                 false`. Where that cannot be had, acknowledge the warning with that reason in \
                 the configuration.";

    /// `dns.tls_name: none`: the resolvers upstream asked in the clear, on
    /// port 53, where anybody on the way reads and changes every question
    /// and answer (M3.55, Q-518).
    DNS_IN_THE_CLEAR = "dns-in-the-clear", Security, Held(Medium), Configuration, None,
        "The resolvers upstream are asked in the clear",
        says: "The machine's file writes `dns.tls_name: none`: every question its resolver forwards \
               goes to the resolvers in `dns.upstream` on port 53, unencrypted (RFC 1035), rather \
               than over TLS on port 853 (RFC 7858).\n\nNothing else asks in the clear. Over TLS \
               is atomos's standard: where every resolver `dns.upstream` names is one atomos \
               knows -- Quad9's, Cloudflare's, DNS4EU's, Google's -- the name their certificates \
               prove follows from their addresses; for any other resolver the file writes that \
               name, or `validate` refuses it ([M3.55](../planning/roadmap.md), decision 0100). A \
               file that writes `tls_name: none` weakens the machine on purpose, and is held on \
               every machine that writes it, as [`dns-without-dnssec`](dns-without-dnssec.md) is.",
        matters: "A question in the clear is read by everybody on the way: the network it leaves \
                  by, the access provider, every router between. Together the questions say which \
                  sites every client of the machine visits, and when. And an answer in the clear \
                  can be changed on the way: whoever answers first, in the resolvers' place, is \
                  believed for every name whose zone is not signed -- DNSSEC protects the signed \
                  ones alone, and most are not.\n\nOver TLS the resolver proves the name it is \
                  asked under, and nobody between reads or changes a question or its answer.",
        remedy: "Ask resolvers that answer over TLS, and drop `tls_name: none`: name the ones \
                 atomos knows, or write the name your own resolvers prove. Where only a resolver \
                 in the clear can be had -- a provider's network that forwards nothing else, a \
                 resolver inside a network you trust as a whole -- acknowledge the warning with \
                 that reason:\n\n```yaml\ndns:\n  upstream: [192.0.2.53, 192.0.2.54]\n  tls_name: \
                 none\nacknowledge:\n  - warning: dns-in-the-clear\n    digest: <the digest its \
                 refusal says>\n    because: the plant's network lets no question out but to its \
                 own resolvers, on port 53\n```";

    /// `networks.pppoe.authentication: pap`: PAP admitted beside CHAP, so
    /// that the session sends its password in the clear to whoever answers
    /// the line's discovery first, where the concentrator insists on PAP
    /// (A-7, Q-547's answer) -- once for the network.
    PPPOE_PASSWORD_IN_THE_CLEAR = atomos_network_plan::PAP_ACKNOWLEDGEMENT, Security, Held(Medium), Configuration, Some("network"),
        "A PPPoE session may send its password in the clear",
        says: "A network's `pppoe` block writes `authentication: pap`: its session admits PAP (RFC \
               1334) beside CHAP with MD5 (RFC 1994), so that wherever the provider's access \
               concentrator insists on PAP, the session sends the account's password over the \
               line in the clear. It is said at the session's `authentication`, naming the \
               network, once for the network.\n\nLeft out, a session proves itself by CHAP alone, \
               atomos's standard (A-7, the owner's decision of 2026-12-18), and `authentication: \
               chap` is refused as the standard written. MS-CHAPv1 and EAP are never admitted \
               (M4.29, the cryptography standard of 2026-12-13), and MS-CHAPv2 is not either \
               until a provider that needs it is named ([Q-547](../QUESTIONS.md#settled)'s \
               answer): each is refused at its line.",
        matters: "PPPoE's discovery is not authenticated (RFC 2516): whoever answers the line's \
                  PADI first is the session's concentrator. On a line others share -- a \
                  building's network, a provider's access network a device on it reaches, a cable \
                  to a modem anybody can unplug -- that may be a device that only asks for PAP \
                  and keeps what it is sent. With PAP the password itself crosses the line, and \
                  whoever reads it logs in as this machine's account wherever the provider takes \
                  it. With CHAP only an answer to a random challenge does, and the password stays \
                  with the machine. The provider's own PAP leaves the password readable to \
                  everything between the line and its concentrator.\n\n`pap` is written, and so \
                  it is a weakening the file chose ([decision \
                  0100](../decisions/0100-no-implicit-choices.md)), held until the configuration \
                  says why.",
        remedy: "Leave `authentication` out: nearly every provider's concentrator takes CHAP. Where \
                 the provider's takes PAP alone -- its documentation says so, or the session \
                 never comes up and its provider confirms PAP is all it takes -- acknowledge the \
                 warning in the configuration, naming the network, with the \
                 reason:\n\n```yaml\nacknowledge:\n  - warning: \
                 pppoe-password-in-the-clear\n    subject: fibre\n    digest: \
                 1064f2d310109cb70d50fd4d5c1e729bbe59464b56b2eca61a27a45b5b59a049\n    because: \
                 the fibre provider's concentrator takes PAP alone, and its line is its \
                 own\n```\n\nWith PAP admitted, NetworkManager's pppd, which dials every session \
                 today, agrees to PAP as soon as the concentrator asks for it, even one that \
                 would take CHAP; atomos's own client, once it replaces pppd, declines PAP once \
                 and suggests CHAP, so that a concentrator that takes either gets CHAP. The \
                 [internet uplinks](../../manual/src/foundations/networking/internet-uplinks.md) \
                 page compares the two.";

    /// A free feed of the catalogue the project's `threats` leaves out where
    /// a machine of it would take it -- or `threats: []` -- so that the
    /// resolver refuses, or the firewall drops, less than it could (Q-496,
    /// Q-518, decision 0100).
    THREAT_FEED_LEFT_OUT = "threat-feed-left-out", Security, Held(Low), Configuration, None,
        "A free threat feed is left out of the project's threats",
        says: "The project's `threats` lists the threat feeds its machines take ([decisions \
               0089](../decisions/0089-dns-threat-feeds.md) and \
               [0092](../decisions/0092-ip-reputation-and-country-narrowing.md), decision 0100): \
               a resolver that asks upstream refuses the names the feeds of names list, and a \
               machine a route crosses drops the addresses and networks the feeds of addresses \
               list. The list leaves out a feed free for any use that such a machine of the \
               project would take -- or is written empty, `threats: []`, and leaves out every \
               one.\n\nThe feeds abuse.ch publishes under a key -- URLhaus and ThreatFox -- are \
               not free for every use: a project takes them where its terms allow, by naming them \
               with the vault entry of the key, and leaving them out is no weakening.\n\nLeaving \
               a free feed out is a risk accepted, as a MAC authentication bypass is ([decision \
               0085](../decisions/0085-atomos-as-a-switch.md)): every machine of the project that \
               would take the feed raises it until the project's `acknowledge` names it with the \
               reason.",
        matters: "The feeds are the one place where a connection to a known botnet controller, a \
                  phishing site or a malware download is refused for every device of a network at \
                  once -- the printer and the camera as much as the laptop. Without them each \
                  device is on its own.\n\nThe protection is narrow by design: security lists, \
                  which atomos recommends -- any other category is to be opt-in and never \
                  recommended (Q-569) --; every version held to bounds before it replaces the \
                  last, a version withdrawn rather than kept past belief, and the names atomos \
                  needs never refused. A name it refuses wrongly is let through by an allowance, \
                  for the clients that need it, with the reason -- the project's `allowances`, \
                  the one place a name is let through. `atomos dns why <name>` says which feed \
                  refuses a name and the lines that let it through.",
        remedy: "Let through what a feed refuses wrongly, and add the feed to `threats`. Where a \
                 feed has to stay out -- a network whose resolver is somebody else's filter \
                 already, an emergency while a feed is wrong -- acknowledge the warning in the \
                 project's file with that reason, and take the acknowledgement out once the \
                 reason is gone:\n\n```yaml\nthreats:\n  - feed: feodo  # abuse.ch Feodo Tracker, \
                 CC0: the addresses of botnets' command-and-control servers\nacknowledge:\n  - \
                 warning: threat-feed-left-out\n    digest: <the digest its refusal \
                 says>\n    because: the plant's network filters names upstream already, at its \
                 own resolver\n```";

    /// `proprietary: false`: the project takes nothing proprietary, so a
    /// machine of it goes without its processor's microcode, the firmware
    /// its hardware needs and hardware video decoding (Q-521), raised where
    /// the machine would take any of it.
    PROPRIETARY_LEFT_OUT = "proprietary-left-out", Security, Held(Medium), Configuration, None,
        "The project takes no microcode, non-free firmware or patent-pool codecs",
        says: "Every project states one consent for everything proprietary ([decision \
               0118](../decisions/0118-one-consent-for-everything-proprietary.md), Q-521): \
               `proprietary: true` or `proprietary: false`, in its project file. The project \
               writes `false`, and the warning names what each machine goes without, as the \
               machine's configuration has it:\n\n- **processor microcode**, on a real machine -- \
               Intel's and AMD's updates, which atomos would load early from the machine's UKI. \
               Nearly every update fixes a published flaw of the processor -- Spectre's and \
               Downfall's kin -- and without it the processor runs whatever revision its own \
               firmware brought, however old;\n- **the general firmware under a vendor's own \
               terms**, on a real machine: a network card or storage controller whose firmware is \
               not free stays dark. The files under a free licence are laid whatever the project \
               writes ([roadmap M24.15](../planning/roadmap.md)): each file is proprietary by its \
               own licence, as linux-firmware's `WHENCE` states it;\n- **the firmware of each \
               hardware category** the machine names, under a vendor's own terms, on a real \
               machine (a `vm` target carries no firmware, Q-466): most wireless cards, the \
               acceleration of current AMD and Intel graphics -- an Intel GPU without its GuC is \
               declared wedged -- and Intel's audio processors do not start without it. NVIDIA's \
               firmware is taken under neither consent (D-20261227-1051);\n- **hardware video \
               decoding through VA-API**, where the machine names a graphics category: Debian \
               builds Mesa's and Intel's drivers for it with H.264, HEVC and VC-1 in them, so \
               none is installed, and the graphics card decodes no video through it, AV1 and VP9 \
               included -- while Mesa's Vulkan drivers, which the category needs, still decode \
               H.264 and H.265 through Vulkan Video, which Debian builds into them, and Mesa's \
               shared library, which OpenGL needs, carries the same decoders, which no interface \
               reaches without the VA-API and VDPAU drivers. That last clause is the warning's \
               own, word for word: what `false` cannot take out is said where it is \
               acknowledged;\n- **the desktop session's codecs under patent pools**, where the \
               machine has a desktop session -- GStreamer's bad, ugly and libav sets are not \
               installed, so its apps play no H.264, HEVC or AAC and decode nothing through the \
               graphics card -- nor VP8, VP9 or AV1, whose decoders are FFmpeg's and the bad \
               set's, libvpx's never played through; Vorbis, Opus, FLAC and Theora play \
               ([decision 0220](../decisions/0220-the-media-stack-is-a-module-of-its-own.md)). \
               libvpx's decoders, which Debian's good set carries, are ranked so that no player \
               autoplugs them (R22.18); AV1 without the consent, through dav1d's GStreamer \
               element and an atomos-built `va` plugin, is roadmap M22.146.\n\nGoing without the \
               processor's security fixes and the firmware the hardware needs is a risk the \
               project accepts: every machine of the project that would take any of it raises the \
               warning until the project's `acknowledge` names it with the reason. A machine that \
               would take nothing proprietary anyway -- a virtual machine without a graphics \
               category or a desktop session, whose processor runs the microcode its host loads \
               -- raises nothing.\n\nThe build holds every image of the project to it, whatever \
               asks for a package -- a module, or the machine's `packages` -- and refuses, naming \
               each package, why, and what asks for it:\n\n- **no package of Debian's `non-free` \
               or `non-free-firmware`**, by the component of the index that named it;\n- **no \
               codec under a patent pool**, which Debian ships in `main`: no package built from \
               FFmpeg, x264, x265, OpenH264, libde265, Kvazaar, FAAD2, VisualOn's AAC encoder, \
               GStreamer's libav and \"ugly\" plugin sets, Intel's two VA-API drivers, Intel's \
               oneVPL runtime or Chromium -- which Debian builds with `proprietary_codecs`, H.264 \
               and AAC in its own FFmpeg -- and none of Mesa's VA-API and VDPAU drivers, by their \
               own names (`atomos_config::proprietary`, the one list of them);\n- **nothing of a \
               provenance it cannot tell**: a package no index the build read names, which atomos \
               did not build either.\n\nIt refuses before any step runs, of what the steps would \
               install as the resolver chooses it, and once more of what the finished image \
               holds. A kiosk's page is refused by `validate` already: it is shown in Chromium, \
               whose codecs are under patent pools. A kiosk of an app is not, on a graphical \
               display or on the console: the atomos compositor, which draws the graphical one, \
               links no codec.",
        matters: "The microcode is a security fix like any other: a machine without it keeps every \
                  processor flaw its vendor has fixed since its firmware was made. The firmware \
                  is what makes current hardware work at all. Neither costs anything on a machine \
                  that does not need it, which is why atomos takes them only where the hardware \
                  is real and the project consents.\n\nWhat is left out is somebody else's \
                  licence or patent: non-free firmware under its vendor's terms, codecs under the \
                  patent pools' (whose licences for commercial use are the project's to hold, \
                  under `true` as much). A project may have a reason to accept none of it -- a \
                  licence policy that admits free software alone, a patent position -- and that \
                  is a decision for the project, said once and acknowledged.\n\nWhat `false` does \
                  not change -- Mesa's Vulkan drivers, which a graphics category installs, are \
                  built by Debian with Vulkan Video's H.264 and H.265 decoding in them, and \
                  Mesa's shared library carries the same decoders -- a residue only a build of \
                  Mesa of atomos's own would remove (roadmap M3.77); and the free decoders of \
                  royalty-free formats are nobody's consent, though under `false` none of VP8, \
                  VP9 and AV1 has one that plays yet: libvpx is never played through (R22.18), \
                  and dav1d's GStreamer element is M22.146's. A list of sources is as complete as \
                  its last reading of the archive: a new package that carries such a codec is \
                  refused once the list names it.",
        remedy: "Where the project can consent, write `proprietary: true`. Where it cannot, \
                 acknowledge the warning in the project's file with the reason, and take the \
                 acknowledgement out if the reason goes:\n\n```yaml\nproprietary: \
                 false\nacknowledge:\n  - warning: proprietary-left-out\n    digest: <the digest \
                 its refusal says>\n    because: the foundation's licence policy admits free \
                 software alone\n```";

    /// The project's security receiver (`telemetry.security`), which keeps
    /// the security events it is sent by its own rules: the project's
    /// `retention` does not reach it, and what it keeps may outlive the
    /// period of their class (decisions 0160 and 0356).
    RECEIVER_OUTSIDE_RETENTION = "receiver-outside-retention", Security, Held(Low), Configuration, None,
        "The security receiver keeps what it is sent beyond the project's retention",
        says: "The project names a security receiver, `telemetry.security`, and every machine that \
               ships its journal sends it its security events: the entries atomos classes as the \
               Open Cybersecurity Schema Framework does -- a person logged on, a session ended, \
               an authentication that failed -- each with its OCSF class \
               ([`telemetry`](../modules/telemetry.md#the-security-receiver); [decision \
               0356](../decisions/0356-security-events-classed-by-ocsf-over-otlp.md), the owner's \
               answer Q6 (a)). Such a receiver is a system of its own -- a security information \
               and event management system (SIEM) -- which keeps what it is sent by its own \
               rules.\n\nThose events are **security evidence**, one of the project's three \
               classes of data ([decision 0160](../decisions/0160-three-retention-classes.md)), \
               which the project keeps for its `retention.security_evidence`. atomos sets that \
               period where it keeps the data -- a machine's journal, and the project's own \
               stores, which the journal's receiver is (decision 0122) -- and cannot set it where \
               another system keeps it: the receiver may keep the events longer, a person's \
               account names and logons among them. The warning names the receiver and the period.",
        matters: "Decision 0160's rule is that nothing keeps data longer than its class's period, \
                  because the period is what the project agreed -- with its works council, under \
                  data protection's storage limitation (GDPR Art. 5(1)(e)). A consumer atomos \
                  builds that would outlive its class is refused (`retention-outlived`); a \
                  receiver outside the project's control is neither refused nor silent: the \
                  project says, once, that it knows, and why the receiver's own retention is \
                  right.\n\nThe finding is raised for the receiver and the period together: an \
                  acknowledgement answers those, and lapses when either changes.",
        remedy: "Set the receiver's own retention to the period the warning names -- or the one \
                 the project's agreement allows the SIEM -- and acknowledge the warning with that \
                 reason:\n\n```yaml\nacknowledge:\n  - warning: \
                 receiver-outside-retention\n    digest: <the digest validate says>\n    because: \
                 the SIEM keeps security events for 90 days, as our works agreement \
                 sets\n```\n\nWhere the project needs no system beside its own stores, take \
                 `telemetry.security` out: the journal's receiver is sent every security event \
                 already, with its OCSF class.";

    /// What the machine's services keep that protects somebody -- Kea's
    /// leases, the DNS threat feeds' zones -- in memory, on a machine with
    /// no pool, and lost at every start (decision 0094).
    STATE_IN_MEMORY = "state-in-memory", Security, Held(Low), Configuration, None,
        "What the machine's services keep is in memory, and lost at every reboot",
        says: "The machine has no pool, so every place its services keep state in is in the \
               writable layer, in memory, and is gone at the next start ([decision \
               0094](../decisions/0094-one-state-model.md)). The build says so as a decision too. \
               The warning is raised where a place's loss leaves somebody unprotected, and names \
               each place the machine has, with what is lost:\n\n- **Kea's leases**, where the \
               machine hands addresses out: after a reboot Kea knows no lease it handed out, and \
               may hand an address a client still holds to another. RFC 2131 has a DHCP server \
               keep \"a database of allocated addresses and leases in local permanent storage\" \
               (section 4, its opening) and commit each binding \"to persistent storage\" before \
               it acknowledges it (section 3.1, step 4) for exactly this reason. How long the \
               harm lasts follows from how atomos configures Kea, and is read from that \
               configuration, not measured -- Kea probes no address before it offers it (RFC 2131 \
               has a server probe a reused address, section 2.2 and section 3.1, step 2; Kea does \
               so only through a hook atomos does not load), so a client that asks may be handed \
               a held address at once. Both may then use it until its holder next renews, at half \
               its lease: up to six hours after the reboot, the lease being twelve hours. \
               Renewing, the holder is refused the address, now another's, and asks for a new \
               one. A client that probes an address before it uses it, as RFC 5227 has a host do, \
               finds the holder, declines the address and asks again some ten seconds later; one \
               that does not takes it, and the two clients' connections break wherever the \
               network's devices follow whichever of them spoke last.\n- **The threat feeds' \
               zones and lists**, where the machine runs threat protection ([decision \
               0089](../decisions/0089-dns-threat-feeds.md), [decision \
               0092](../decisions/0092-ip-reputation-and-country-narrowing.md)): after a reboot \
               the resolver refuses nothing a feed lists, and the firewall drops nothing a list \
               names, until the first fetch succeeds -- and nothing at all while a feed's server \
               is unreachable or limits its rate, although a version was believed for days \
               before.\n- **BlueZ's bonds**, where the machine has Bluetooth: after a reboot \
               every headset, keyboard and mouse is a stranger, and must be paired again -- in \
               whatever place its person is, where anybody near may be the one that answers -- \
               and a device that still holds the old keys is refused.\n- **The keys of the \
               scanners a person confirmed**, where the machine runs the scan service ([decision \
               0224](../decisions/0224-the-scan-service-escl-over-tls-to-a-confirmed-key.md)) -- \
               a desktop, once the Desktop root takes it, which it does not until the service's \
               reach is held to the scanners a browse found (roadmap M22.130): after a reboot a \
               scanner whose key changed since it was confirmed is no longer refused as changed, \
               but shown as one nobody confirmed, and its person is asked to confirm every \
               scanner again at every start -- and learns to confirm whatever key is shown.\n- \
               **The timers' records**, on every machine (roadmap M24.61): systemd keeps when \
               each persistent calendar timer last fired in `/var/lib/systemd/timers`, and with \
               no record a timer waits for its next moment -- a run missed while the machine was \
               off or restarting is not made up. Its loss leaves nobody unprotected, only the \
               machine's upkeep behind -- on a machine without a pool, the memory controllers' \
               daily check -- so it is named here where another place raises the warning, and \
               said as the build's decision on every machine without a pool, but it never raises \
               the warning alone.\n\nWhat a service makes again at its next start is no place, on \
               any machine. Nor is a place whose loss leaves nobody unprotected one this warning \
               names: **the last time the clock was known synchronised**, which the time service \
               keeps in `/var/lib/systemd/timesync` and raises the clock to as it starts \
               ([`time`](../modules/time.md#the-clock-at-start)), is a place of the model that \
               nothing waits for (decision 0094, amended 2026-12-22). In memory, a machine whose \
               real-time clock lost the time starts at its image's date rather than at the time \
               it last knew, until a time server answers -- and the time service sets the clock \
               from servers that prove who they are either way. The build says it among its \
               decisions, and does not warn of it. Said once, naming every place.",
        matters: "The loss is silent. A router reboots after a power cut, and nothing says that its \
                  clients may now be handed one another's addresses, or that the threat \
                  protection its users rely on is off until the network comes back.\n\nIt is a \
                  security finding, and so it stops `validate` and `build` until it is fixed or \
                  acknowledged (the owner's rule of 2026-12-16), wherever it is raised: it is \
                  raised only for places a pool is declared for (`state::Loss::Holding`), never \
                  for the timers' records alone.\n\n### What an acknowledgement answers\n\nThe \
                  warning's facts -- what its [digest](README.md#acknowledging-a-finding) is \
                  taken over -- are the places a pool is declared for that the machine has, by \
                  name and nothing else: `in memory: Kea's leases` on a router that hands \
                  addresses out and runs no threat protection. A place of upkeep -- the timers' \
                  records today, and any place of upkeep the model gains later -- is named in the \
                  warning's text but is none of its facts, so the model gaining one leaves every \
                  acknowledgement standing. The machine gaining a place a pool is declared for -- \
                  threat protection switched on where only leases were acknowledged -- changes \
                  the facts, and the acknowledgement answers them no more: `validate` names the \
                  digest to write for the new facts.",
        remedy: "Give the machine a pool: each place is then kept on the first one, in a dataset of \
                 its own -- `<pool>/atomos-kea` at `/var/lib/kea`, `<pool>/atomos-feeds` at \
                 `/var/lib/atomos-feeds`, `<pool>/atomos-scand` at `/var/lib/atomos-scand`, \
                 `<pool>/atomos-timers` at `/var/lib/systemd/timers` -- and outlives every \
                 reboot, which a claim of its own holds (`state:outlived<path>`): of Kea's, that \
                 every lease still to run before the reboot is there after it, the same address \
                 held by the same card, read from Kea's files as Kea reads them back. Where the \
                 machine is meant to begin every start afresh -- a test bench whose clients go \
                 with it, a router whose clients hold static addresses, a desk whose person \
                 confirms a scanner again after a start -- acknowledge the warning with why.";

    /// The archive could not be asked, and the packages are as of its last
    /// answer (decision 0034).
    ARCHIVE_NOT_ASKED = "archive-not-asked", Security, Operational, Operation, None,
        "The archive could not be asked: security updates since may be missing",
        says: "The build could not reach Debian's archive, and took the steps that install packages \
               from the cache, as of the archive's last answer on this machine.\n\nIt is \
               never acknowledged: it is about one build, not about the configuration.",
        matters: "Packages are installed as the archive's signed indexes named them on that day \
                  ([decision 0034](../decisions/0034-apt-reaches-no-network.md)). Security \
                  updates Debian published since are not in this image.",
        remedy: "Build again once the archive can be reached -- the warning says why it could not \
                 -- or with `--fresh` to install today's packages. It is never acknowledged: an \
                 acknowledgement answers what the configuration describes, and this is about one \
                 build; the build's record keeps it.";

    /// The archive could not be asked and never was on this machine.
    ARCHIVE_NEVER_ANSWERED = "archive-never-answered", Security, Operational, Operation, None,
        "The archive has never answered on this machine",
        says: "The build could not reach Debian's archive, and the archive has never answered on \
               this machine.\n\nIt is \
               never acknowledged: it is about one build, not about the configuration.",
        matters: "There is no verified index to install packages from, so no step that installs \
                  packages can run, nor come from the cache.",
        remedy: "Make the archive reachable from the build machine -- the warning says why it was \
                 not -- and build again.";

    /// A cached step installed packages, and nothing said where from.
    PACKAGES_NOT_CHECKED = "packages-not-checked", Security, Operational, Operation, None,
        "Packages from the cache were not checked against the archive",
        says: "A step that installs packages was taken from the cache, and no module said what it \
               installs from, so whether the archive changed since was not asked.\n\nIt is \
               never acknowledged: it is about one build, not about the configuration.",
        matters: "The packages are as of the build that kept the step; Debian may have published \
                  updates since.",
        remedy: "Build with `--fresh` to install today's packages.";

    /// Installed packages the archive's indexes do not name.
    PACKAGES_WITHOUT_CHECKSUM = "packages-without-checksum", Security, Operational, Operation, None,
        "Installed packages are recorded without a checksum",
        says: "Packages are installed that the archive's current indexes do not name, and the \
               record has no checksum for them. Every package from the archive, the root's among \
               them, is installed from the indexes the build verified, and a package atomos built \
               itself -- `atomos-openzfs` -- is recorded by the SHA-256 of its file and the \
               source it was built from, so what is left is one the archive no longer has at all.\n\nIt is \
               never acknowledged: it is about one build, not about the configuration.",
        matters: "The bill of materials says what is in the image by name and checksum ([decision \
                  0025](../decisions/0025-each-package-checksummed-and-an-sbom.md)); for these it \
                  has the name alone, and nothing that ties them to a file the archive signed.",
        remedy: "Read which packages it names. One the archive has dropped is one Debian no longer \
                 maintains in this release: install its successor in the configuration if the \
                 image needs what it did.";

    /// The project's lock list names a state of the archive the archive has
    /// moved on from (Q-372): its security updates since are not in the
    /// image.
    LOCK_BEHIND_ARCHIVE = "lock-behind-archive", Security, Operational, Operation, None,
        "The lock list is behind the archive: updates published since are not in the image",
        says: "The build took the project's lock list, `atomos.project.lock`, as every build does \
               ([the \
               packages](../build/packages.md#2-which-packages-resolved-once-into-a-lock-list)), \
               and Debian's archive answered with a state that is not the one the lock list \
               names: one of its suites -- the warning names which -- has moved on since the lock \
               list was resolved. The image is built as the lock list names it, its release \
               files, indexes and packages from `snapshot.debian.org` where the archive no longer \
               has them.\n\nIt is \
               never acknowledged: it is about the lock list one build took, not about the configuration.",
        matters: "A lock list is what makes a build reproducible from the project's repository \
                  alone, and that is also what keeps a security update out of the image until the \
                  lock list is raised ([Q-372](../QUESTIONS.md)). Where the suite that moved is \
                  `trixie-security`, the warning says so: Debian has published a fix this image \
                  does not carry.",
        remedy: "Raise the lock list -- `atomos lock update` resolves every image of the project \
                 against the archive as it is now and writes it again ([the \
                 command](../../manual/src/concepts/debian-underneath.md#raising-the-lock-list)) \
                 -- review its diff, and build again. A daily job does both, and builds only when \
                 the lock list changed. It is never acknowledged: it is about one lock list and \
                 the archive on one day, which no configuration decides.";

    /// A mirror of Debian's archive the build machine names, whose newest
    /// release file is older than a week: one that stopped following holds
    /// back what is not a security update past the owner's bound of a week
    /// (D-20261221-0750, decision 0357).
    MIRROR_BEHIND = "mirror-behind", Security, Operational, Operation, None,
        "The mirror of Debian's archive the build machine names is more than a week behind",
        says: "The build machine names its own mirror of Debian's archive in `ATOMOS_MIRROR` ([the \
               mirror](../decisions/0357-the-archive-mirror-is-the-build-machine-s.md)), and the \
               newest of that archive's release files this build verified from it -- trixie's, \
               and trixie-updates' where a module asks it -- was signed by Debian more than a \
               week before the build. The warning names the mirror and that date.\n\nIt is never \
               acknowledged: it is about one mirror on one day, not about the configuration.",
        matters: "A mirror that stopped following Debian still serves files Debian signed, so \
                  every check of a signature passes, and the build takes what it serves: an older \
                  system than the one Debian publishes. The owner bounds how long a stuck mirror \
                  may hold back an update that is not a security update to a week \
                  (D-20261221-0750). A raced mirror is held to Debian's own network and cannot \
                  win behind it; a named one stands alone -- a builder behind a firewall may \
                  reach nothing else -- so this warning is what says it fell behind. Security \
                  updates never wait on it: the security archive is always taken from Debian itself.",
        remedy: "Tell whoever runs the mirror, or name another: a mirror that follows again ends \
                 the warning at the next build. Debian signs trixie-updates' release file at \
                 least every week; trixie's own changes only at a point release, so a build whose \
                 modules ask trixie alone may warn of an honest mirror between point releases -- \
                 the date it names says which.";

    /// The raced mirror of Debian's archive gave a release file the build
    /// did not take -- another suite's, one older than this machine or the
    /// lock list hold it to -- or none, and Debian's network was asked in
    /// its place (decision 0357).
    MIRROR_PASSED_OVER = "mirror-passed-over", Security, Operational, Operation, None,
        "A mirror of Debian's archive gave an answer the build did not take",
        says: "The build machine reaches Debian's archive through the mirror a race chose for it \
               ([the mirror](../decisions/0357-the-archive-mirror-is-the-build-machine-s.md)), \
               and that mirror gave an answer for a release file, an index or a package the build \
               did not take, or none at all. The warning names each place and why: a release file \
               of another suite than its path names, one older than the newest this build machine \
               verified or than the lock list names, one that is not signed by Debian's keys or \
               past its own `Valid-Until`; an index or a package other than the hash that names \
               it; or no file. Debian's own network, `deb.debian.org`, was asked in its place, and \
               every byte the build took is held to what Debian signed, as always.\n\nIt is never \
               acknowledged: it is about one mirror on one day, not about the configuration.",
        matters: "A mirror that serves an older release file than Debian publishes **withholds** \
                  what came after it -- a point release, an update -- and one that stopped \
                  following the archive has **frozen**: both look like a working mirror to \
                  anything that only checks signatures, since every file it serves was signed by \
                  Debian once. A mirror that serves another suite's file in a suite's place is \
                  worse: Debian's keys sign every suite. None of them can put a byte into an \
                  image that Debian did not sign for that place, but a build that quietly took \
                  their word would build an older system than the one it was asked for. The \
                  warning says which mirror did it, so that its operator, or the person who named \
                  it, can be told.",
        remedy: "Nothing: the build already took the file from Debian's network, and the next \
                 build races again rather than ask that mirror first. A mirror the build machine \
                 names in `ATOMOS_MIRROR` stands alone -- a builder that may reach nothing else \
                 -- so its refused answer is no warning of this kind: the build has no other \
                 place to ask, and says so with [`archive-not-asked`](archive-not-asked.md) or \
                 [`archive-never-answered`](archive-never-answered.md), naming the file and why; \
                 the build's summary names the mirror it was asked of. One that fell behind is [`mirror-behind`](mirror-behind.md).";

    /// A file beside a configuration under a name the editor writes that
    /// it did not write for the running user -- its seal does not open
    /// under their journal key, or it is no regular file of theirs -- left
    /// as it is and never honoured: a project's directory comes from a
    /// repository (decision 0101).
    WRITE_FOREIGN = "write-foreign", Security, Operational, Configuration, None,
        "A file under a name atomos writes was not written by atomos for this user",
        says: "Beside a file it read -- the project's file, a machine's, an administrator's key -- \
               the command found a file under a name only atomos's writer gives, \
               `.atomos-edit.<id>.journal`, `.atomos-edit.<id>.staged.<name>` and the like, that \
               atomos did not write there for the user who runs it. It left the file as it was, \
               read nothing of it, and went on reading:\n\n```text\nwarning[write-foreign]: \
               /srv/office/.atomos-edit.1-1-9f2c...journal: not written by atomos for this user; \
               ignored, remove it if it is not yours\n```\n\nIt is \
               never acknowledged: it is about a file beside the configuration, which no configuration decides.",
        matters: "A write of several files leaves a journal beside its first file, so that the next \
                  command can finish it after a crash ([decision \
                  0101](../decisions/0101-the-configuration-editor.md), \"Written whole\"). A \
                  project's directory comes from a repository, so a journal there could be \
                  anyone's: one committed with digests that fit the files would rewrite the vault \
                  or the project's file on the next read, past every review of the commit. So \
                  everything atomos's writer puts beside a file is sealed under a key of the \
                  user's own, `$XDG_STATE_HOME/atomos/journal.key` (or \
                  `~/.local/state/atomos/journal.key`): every name it writes carries a seal of \
                  its write, and every journal ends with a seal of its directory, its write and \
                  its text. What does not open under the user's key -- or is another user's file, \
                  a link, a directory -- is never honoured, never taken away and never in the way \
                  of a write.\n\nIt is a security finding because a file under such a name that \
                  nobody wrote on this machine is either left over from another user or another \
                  machine, or put there on purpose. Either way it changes nothing; it is said so \
                  that a person looks at it.",
        remedy: "Look at the file. Where it is yours -- left by a command run as another user \
                 (`sudo` with another home), on another machine, or by an atomos whose key was \
                 removed since -- and you know the write it records finished or is not wanted, \
                 remove it. Where it is not yours, remove it, and find out how it came into the \
                 directory: a commit that adds such a file is not one atomos made, since atomos's \
                 writer never leaves one behind but after a crash. Where it is a journal of yours \
                 from before the key changed and its write was cut short, put every file it names \
                 back as the repository has it, then remove it.";

    /// A workload that migrates its database itself when it starts
    /// (DAS-1401, DAS-1404): its pods act as the database's owner, and the
    /// separation of the migrator from the runtime is given up for it.
    DATABASE_MIGRATES_AT_START = "database-migrates-at-start", Security, Held(Medium), Configuration, Some("workload"),
        "A workload migrates its database itself, as the database's owner",
        says: "A workload writes `migrations: { at_start: true }`: its app changes its \
               database's schema itself when it starts, rather than a command atomos runs as the \
               migrator before each new version rolls out (DAS-1401, [database \
               access](../database/access.md)). It is raised at that line, about the workload, \
               which the acknowledgement names as its `subject`.",
        matters: "atomos keeps three roles per app: the owner, the migrator that changes \
                  the schema, and the runtime that reads and writes rows. An app that migrates when it starts needs the right to change the schema in every copy, all \
                  the time: its pods act as the owner, a flaw in it reaches the schema rather \
                  than the rows, and every change of version is exclusive -- one copy at a time, \
                  with a snapshot first -- so that two versions never migrate against each other \
                  (DAS-1404).",
        remedy: "Where the image has a migration command -- most frameworks do, `rails db:migrate`, \
                 `manage.py migrate`, `flask db upgrade` -- write it:\n\n```yaml\nworkloads:\n  - \
                 name: shop\n    migrations: { command: [bin/rails, db:migrate] }\n```\n\nWhere \
                 it migrates only at its start, acknowledge it in the project's file with the \
                 reason:\n\n```yaml\nacknowledge:\n  - warning: \
                 database-migrates-at-start\n    subject: search\n    digest: <the digest its \
                 refusal says>\n    because: the image migrates only at its start, and its maker \
                 offers no command\n```";

    /// A database an outside system reaches with a password, SCRAM inside
    /// TLS, rather than a certificate (DAS-206).
    DATABASE_PASSWORD = "database-password", Security, Held(Medium), Configuration, Some("database"),
        "A database takes a password from an outside system",
        says: "A database writes `password_authentication: scram-sha-256`: an outside system -- one \
               that is no workload of the project -- reaches it with a password, SCRAM-SHA-256 \
               inside TLS, from the networks its `reachable_from` names (DAS-206, [database \
               access](../database/access.md)). It is raised at that line, about the database, \
               which the acknowledgement names as its `subject`. A workload of the project never \
               takes this way: it reaches its database by its certificate, and a database a \
               workload refers to refuses a password.",
        matters: "A certificate proves who connects with a key that never leaves its machine, and \
                  is renewed and revoked by the project's authority. A password is a secret the \
                  outside system keeps somewhere, which may be copied, phished or leaked from \
                  that system's configuration, and is valid wherever it is presented until it is \
                  changed.",
        remedy: "Give the outside system a client certificate where it can present one; or \
                 acknowledge it in the project's file with the \
                 reason:\n\n```yaml\nacknowledge:\n  - warning: database-password\n    subject: \
                 reports\n    digest: <the digest its refusal says>\n    because: the accounting \
                 suite connects with a password alone; its vendor offers no client \
                 certificate\n```";

    /// A workload's metrics read on the port people reach it on past its
    /// login (`forward_auth`): the collector reaches the whole application
    /// there, past the login that guards it (decision 0278 section 1).
    METRICS_BYPASSES_LOGIN = "metrics-bypasses-login", Security, Held(High), Configuration, Some("workload"),
        "A workload's metrics are read past its login",
        says: "A workload's `metrics.port` is the port people reach it on through its login \
               (`forward_auth`, roadmap M5.95). The collector reads its metrics there, and on \
               that port it reaches the whole app, past the login that guards it for \
               everybody else ([decision \
               0278](../decisions/0278-every-workload-observed-by-declaration.md), section 1). It \
               is raised at `metrics.port`, once per workload, about the workload, which the \
               acknowledgement names as its `subject`.\n\nNo block of the configuration says a \
               workload's login yet: the finding is raised once it does.",
        matters: "The collector is one of atomos's own, and reaches the port from the plane; but \
                  whoever controls a component the collector's path crosses reaches the app as the collector does, with no login asked. A login that guards \
                  everything but one port guards less than it says.",
        remedy: "Serve the metrics on a port of their own, which the login does not guard and \
                 nothing else answers on, and write that port. Where the app serves its \
                 metrics on its one port alone -- Home Assistant does -- acknowledge it with that \
                 reason:\n\n```yaml\nacknowledge:\n  - warning: \
                 metrics-bypasses-login\n    subject: home\n    digest: <the digest its refusal \
                 says>\n    because: Home Assistant serves its metrics on its one port; its \
                 endpoint asks for a token of a user that is no administrator\n```";

    /// A workload whose metrics' endpoint asks for a bearer token (RFC
    /// 6750): a credential the collector presents across the network,
    /// where the rulebook asks for a certificate (Q-264).
    METRICS_BEARER_TOKEN = "metrics-bearer-token", Security, Held(Medium), Configuration, Some("workload"),
        "A workload's metrics are read with a bearer token",
        says: "A workload's `metrics.bearer_token` names a vault entry the collector presents to \
               the workload's endpoint, as RFC 6750's bearer token ([decision \
               0278](../decisions/0278-every-workload-observed-by-declaration.md), section 1). It \
               is raised at `metrics.bearer_token`, once per workload, about the workload, which \
               the acknowledgement names as its `subject`.",
        matters: "A bearer token is a credential the collector presents across the network: whoever \
                  holds it is let in, with whatever rights the account it belongs to has. The \
                  rulebook asks for a certificate across the network, never a password (Q-264); a \
                  token is a password by another name.",
        remedy: "Give the token to an account of its own with the least rights the app offers -- for Home Assistant, a user that is no administrator, whose long-lived \
                 token reads and changes nothing else -- keep it in the vault, and acknowledge it \
                 with that reason:\n\n```yaml\nacknowledge:\n  - warning: \
                 metrics-bearer-token\n    subject: home\n    digest: <the digest its refusal \
                 says>\n    because: the token is a long-lived token of a Home Assistant user \
                 that is no administrator, made for the collector alone\n```";

    /// The image's systemd is older than 263, under which a unit confined
    /// by `ProtectSystem=strict` can still write `/run` -- the host's,
    /// where it shares it -- and `/sys` where it has no `PrivateNetwork=`:
    /// one finding for the one cause, said until the image takes the
    /// line's systemd (roadmap M24.78; the coordinator's ruling of
    /// 2026-12-25 on systemdrecipe's review, decision 1).
    SYSTEMD_WALLS_OPEN = "systemd-walls-open", Security, Operational, Tree, None,
        "The image's systemd leaves /run writable to the services it confines",
        says: "The image's systemd is older than 263 -- Debian's 257 on every image built from \
               Debian's packages -- and the build says which. Until 263, a unit confined by \
               `ProtectSystem=strict` is left a writable `/run` wherever it also mounts the \
               kernel's file systems of its own (`MountAPIVFS=`, which `ProtectKernelTunables=`, \
               `ProtectControlGroups=` and `ProtectProc=` imply, as atomos's unit baseline sets \
               them): the host's `/run` itself where the unit shares it (systemd's v263 release \
               notes: \"/run/ is now correctly read-only under ProtectSystem=strict\" -- a bug \
               since v248); and `/sys` is writable to a unit that has no `PrivateNetwork=`. Said \
               once for the image, for the one cause.\n\nIt is \
               never acknowledged: it is about the systemd the image is built with, not about the configuration.",
        matters: "Who could use it: whoever takes over a service of the image -- a flaw in a daemon \
                  the network reaches, a file it parses. What it would gain them: what the \
                  service's account may write below the host's `/run` outlives the service and \
                  reaches others -- another service's socket or lock file put in place of its \
                  own, a runtime file another program trusts. A service of root's that is taken \
                  over gains most: a unit written to `/run/systemd/system` is loaded by the \
                  service manager at its next reload and runs outside every confinement, until \
                  the machine restarts. Each service still writes only as its own account, and no \
                  service of atomos's is known to be open to anybody today; the wall its unit \
                  says it has is not there, and nothing else tells.",
        remedy: "Nothing in the configuration: atomos's units declare what they write below `/run` \
                 (`RuntimeDirectory=`, `ReadWritePaths=`), so the wall closes once the image runs \
                 systemd 263, which atomos builds from its own recipe ([the \
                 recipes](../build/recipes.md), \"systemd\"; roadmap M24.78). Until then, keep \
                 services the network reaches to the ones the machine needs.";

    /// An urgent vulnerability of a component the finished image holds --
    /// by the owner's one definition, a warning on every machine (decision
    /// 0162, Q-479) -- once for each such vulnerability of each package,
    /// its facts the version held, what mends it and its urgency. Its own
    /// impact is critical, as an urgent finding weighs (the owner's fleet
    /// part 4: "KEV-with-fix first").
    KNOWN_VULNERABILITY = "known-vulnerability", Security, Held(Critical), Image, Some("vulnerability, by its identifier, package and version held -- `CVE-2024-6387 openssh 1:9.2p1-2`"),
        "The image holds an urgent known vulnerability",
        says: "The software-advisory step held the finished image's bill of materials to the \
               advisory feeds and found an **urgent** vulnerability of one of its packages ([the \
               step](../build/scan.md#the-software-advisory-step), [decision \
               0162](../decisions/0162-one-software-advisory-step.md)): listed in CISA's \
               catalogue of known exploited vulnerabilities, or of a CVSS score of 9.0 or more -- \
               unless its distribution holds it unimportant for its build -- the owner's one \
               definition of a severe vulnerability. It is a warning on every machine, said once \
               for each urgent vulnerability of each package, with the version the image holds, \
               the rating its sources give it, what mends it, and whether CISA knows it \
               exploited:\n\n```text\nwarning[known-vulnerability]: gw: CVE-2024-6387 of openssh \
               1:9.2p1-2, rated high by its sources: 1:9.7p1-7 mends it; known exploited, in \
               CISA's catalogue since 2026-11-02\n```",
        matters: "An urgent vulnerability is the one finding that stands alone, never gathered \
                  with its package's others: \"KEV-with-fix first\" (the owner's fleet part 4). \
                  Its severity, said beside it, is its entry's own impact, critical, raised by \
                  the machine's exposure and held against its project's scale -- the highest a \
                  machine can weigh it. The package's other vulnerabilities the step holds back \
                  are one finding, [`vulnerable-package`](vulnerable-package.md); those of little \
                  weight are a hint, said once for the image \
                  ([`vulnerabilities-of-little-weight`](vulnerabilities-of-little-weight.md)); \
                  malicious code is an error ([`malicious-component`](malicious-component.md)).",
        remedy: "Mend it: build the image again where a released version mends it, so that it \
                 holds that version; take the package out where nothing needs it. Or acknowledge \
                 it in the machine's file, with why the machine is not exposed to it -- the stop \
                 prints the item to copy, its digest among it:\n\n```yaml\nacknowledge:\n  - \
                 warning: known-vulnerability\n    subject: CVE-2024-6387 openssh \
                 1:9.2p1-2\n    digest: \
                 f9181bbd9ff5ca2382fcf6320ea14644cd3ff728997aeb1040f975b98e8af117\n    because: \
                 the SSH server of this machine is reached from the console network \
                 alone\n```\n\nThe acknowledgement changes nothing of the image: `atomos scan \
                 --machine <name> --bill-of-materials <image>.cdx.json` runs the step again, and \
                 nothing else. It answers the facts it was given for -- the version held, what \
                 mends it, its urgency -- and lapses the day they change: a version that mends \
                 what had none, another version held. One that answers no finding any more is \
                 refused, where the step assessed every image against today's feeds \
                 ([`acknowledged-but-not-raised`](acknowledged-but-not-raised.md)).\n\nIt is \
                 acknowledged in the machine's file.";

    /// A package of the finished image at the version it holds, of which
    /// the software-advisory step levels known vulnerabilities, none urgent,
    /// a warning (decision 0162, Q-479): mended by a released version the
    /// image does not hold, or of high weight on this machine by the risk
    /// analysis (Q-338) -- once for the package, one root cause (Q-617), its
    /// facts each vulnerability's. The step weighs it as its most severe
    /// vulnerability's rating on the machine, a producer's weight
    /// [`crate::risk::judged`] keeps; its own impact, high, weighs it where
    /// nothing did.
    VULNERABLE_PACKAGE = "vulnerable-package", Security, Held(High), Image, Some("package, by its name and the version held -- `openssh 1:9.2p1-2`"),
        "A package of the image holds known vulnerabilities",
        says: "The software-advisory step held the finished image's bill of materials to the \
               advisory feeds and found vulnerabilities of one of its packages, none urgent, that \
               it levels a warning ([the step](../build/scan.md#the-software-advisory-step), \
               [decision 0162](../decisions/0162-one-software-advisory-step.md)). They are one \
               finding for the package at the version the image holds -- one root cause, the \
               package not mended, one finding (Q-617) -- and the report lists every one. One \
               vulnerability is said as it is; several, by how many, how many a released version \
               mends, and the most severe:\n\n```text\nwarning[vulnerable-package]: gw: \
               CVE-2026-6 of zfs-linux (OpenZFS 2.4.5), rated medium by its sources: 2.4.6 mends it\n```",
        matters: "A vulnerability that is not urgent is a warning -- held until acknowledged -- \
                  where one of these holds, in this order (Q-479):\n\n- a **released version \
                  mends it**, which the image does not hold: a build against the archive of today \
                  takes it -- the image is weaker than the standard;\n- the **risk analysis \
                  weighs it high or critical on this machine**: its rating's severity, raised by \
                  how exposed the machine is and held against how many depend on its project \
                  (Q-338) -- the same unfixed flaw is a hint on a household's laptop and a \
                  warning on a large organisation's gateway.\n\nThe finding's severity is its \
                  most severe vulnerability's on the machine, and orders what to mend first. An \
                  urgent vulnerability is a finding of its own \
                  ([`known-vulnerability`](known-vulnerability.md)); every other is a hint, said \
                  once for the image ([`vulnerabilities-of-little-weight`](vulnerabilities-of-little-weight.md)).",
        remedy: "Mend it: build the image again where released versions mend them, so that it \
                 holds them; take the package out where nothing needs it. Or acknowledge it in \
                 the machine's file, with why the machine is not exposed to them -- the stop \
                 prints the item to copy, its digest among it:\n\n```yaml\nacknowledge:\n  - \
                 warning: vulnerable-package\n    subject: zfs-linux 2.4.5\n    digest: \
                 4e5759a9600e002f75b70393f670e166ebd54b2c68afbc4e5216c9473e9a7cba\n    because: \
                 the pools of this machine hold nothing anybody else can write\n```\n\nThe \
                 acknowledgement changes nothing of the image: `atomos scan --machine <name> \
                 --bill-of-materials <image>.cdx.json` runs the step again, and nothing else. It \
                 answers the facts of every vulnerability it was given for -- the version held, \
                 what mends each, its urgency -- and lapses the day they change: a version that \
                 mends what had none, another version held, a vulnerability more weighed a \
                 warning. One that answers no finding any more is refused, where the step \
                 assessed every image against today's feeds \
                 ([`acknowledged-but-not-raised`](acknowledged-but-not-raised.md)).\n\nIt is \
                 acknowledged in the machine's file.";

    /// A package of the hand list "against atomos's principles", versioned
    /// with atomos (decision 0162): once for each such package the finished
    /// image holds.
    SOFTWARE_AGAINST_PRINCIPLES = "software-against-principles", Security, Held(Medium), Image, Some("package"),
        "The image holds software that runs against atomos's principles",
        says: "The finished image holds a package of atomos's hand list \"against atomos's \
               principles,\" versioned with atomos and reviewed with every release ([decision \
               0162](../decisions/0162-one-software-advisory-step.md), [the \
               step](../build/scan.md#the-hand-lists)). It names the package, the version the \
               image holds, why atomos advises against it and the decision that says \
               so:\n\n```text\nwarning[software-against-principles]: gw: python3 3.13.5-1 is \
               against atomos's principles: no compilers or languages are in an image: foreign \
               programs, and the languages they are written in, run in the dev environments \
               (decision 0300, point 12)\n```\n\nA row names its package exactly: a library of a \
               language (`libpython3.13`) is none of them, nor a package of another name.",
        matters: "No compilers or languages are in an image: foreign programs, and the languages \
                  they are written in, run in the dev environments, where a person uses apt and \
                  no automation of atomos's runs ([decision \
                  0300](../decisions/0300-the-exit-from-debian.md), point 12). An image that \
                  carries one carries what any script of anybody's runs on. Its severity is its \
                  entry's impact, medium, raised by the machine's exposure and held against its \
                  project's scale, as every held finding's.\n\nPoint 12 admits no exception, \
                  which makes this an error; it is a warning until roadmap M24.19 has landed, for \
                  atomos's own prober, which carries Python for ssh-audit as the makeshift record \
                  `PYTHON` says until then ([decision \
                  0162](../decisions/0162-one-software-advisory-step.md), as amended 2026-12-25). \
                  Once M24.19 has landed, it is an error: no acknowledgement answers it.",
        remedy: "Take the package out of `packages:`, and run the program in a development environment. Or \
                 acknowledge it in the machine's file, with why the image needs it; the \
                 acknowledgement answers that package whatever version the image \
                 holds:\n\n```yaml\nacknowledge:\n  - warning: \
                 software-against-principles\n    subject: python3\n    digest: <the digest its \
                 refusal says>\n    because: the vendor's agent of the storage array is written \
                 in Python\n```\n\nIt is acknowledged in the machine's file.";

    /// Malicious code in the finished image: a component published to
    /// attack whoever builds with it or runs it -- an error no
    /// acknowledgement passes (evening item 4.9, Q9).
    MALICIOUS_COMPONENT = "malicious-component", Security, Refused, Image, None,
        "The image holds malicious code",
        says: "The finished image holds a component an advisory database names malicious code \
               -- OpenSSF's record of it (`MAL-...`), or one RustSec files as `malicious` -- a \
               package published to attack whoever builds with it or runs it ([decision \
               0287](../decisions/0287-the-crates-of-crates-io-in-the-scan.md)):\n\n```text\nerror[malicious-component]: gw: the crate rustdecimal <version> is malicious code, MAL-2022-1: take it out of the image\n```",
        matters: "The component itself is the attack: no reason makes it right, and no \
                  distribution's word on its build outweighs it. The software-advisory step holds \
                  the image back whatever the machine's file says (Q-479's error; the \
                  coordinator's ruling on the security interfaces, told to the owner, evening \
                  item 4.9), and an acknowledgement of it is refused at its line, as one of any \
                  finding that is not held.",
        remedy: "Take the component out of the image: build it again without whatever brought it \
                 in. A crate of atomos's own programs that an advisory names malicious is a fault \
                 of atomos's -- report it.";

    /// The vulnerabilities of the finished image the step levels a hint:
    /// mended by no released version, of little weight on this machine,
    /// or held unimportant by its distribution -- said once for the image,
    /// never acknowledged (Q-479's info).
    VULNERABILITIES_OF_LITTLE_WEIGHT = "vulnerabilities-of-little-weight", Security, Information, Image, None,
        "Vulnerabilities the image holds weigh little on this machine",
        says: "The software-advisory step found vulnerabilities of the finished image that it \
               levels hints ([the step](../build/scan.md#the-software-advisory-step)): it says \
               how many, once for the image, and the report lists each with its \
               level:\n\n```text\nnote[vulnerabilities-of-little-weight]: gw: 1 vulnerability \
               weighs little on this machine -- each mended by no released version and weighed \
               below high by the risk analysis, or held unimportant by its distribution for its \
               build: the report lists every one\n```\n\nIt is never acknowledged: it is Q-479's hint.",
        matters: "A vulnerability no released version mends leaves nothing to build again; where \
                  the risk analysis weighs it below high on this machine -- its rating, the \
                  machine's exposure and its project's scale (Q-338) -- holding the image back \
                  for it would hold back every image of the same packages for nothing a person \
                  can do. One its distribution holds unimportant for its build is no problem in \
                  practice there, and the step has no false positives (Q-567). The same \
                  vulnerability on a more exposed machine, or of a larger project, is a warning, \
                  its package's ([`vulnerable-package`](vulnerable-package.md)).",
        remedy: "Nothing, unless the machine is more exposed than its file says. The day a \
                 released version mends one, it is a warning -- but one its distribution holds \
                 unimportant for its build, or of a score of 0.0, which stays a hint.";

    /// An advisory of a component that is no vulnerability: the component
    /// unmaintained, or a notice of its maintainers (decision 0287) -- a
    /// hint, never acknowledged.
    COMPONENT_UNMAINTAINED = "component-unmaintained", Security, Information, Image, None,
        "A component of the image is unmaintained, or its maintainers give notice",
        says: "An advisory database says of a component of the finished image something that is no \
               vulnerability -- RustSec's informational advisory of a crate -- it is unmaintained, \
               or a notice of its maintainers -- with the version beyond it, where one is \
               ([decision \
               0287](../decisions/0287-the-crates-of-crates-io-in-the-scan.md)):\n\n```text\nnote[component-unmaintained]: gw: RUSTSEC-2020-0144 of the crate lzw 0.10.0: RustSec's advisory of the kind `unmaintained`, not of 0.10.1-0 and later\n```\n\nThe report lists it under `maintenance`, with the rating a mirror of GitHub's gives it, which rates nothing.\n\nIt is never acknowledged: it is Q-479's hint.",
        matters: "Nobody mends what is found in it next, and nothing is known to be wrong with it \
                  today: it is no vulnerability, and holds nothing back ([the \
                  step](../build/scan.md#the-software-advisory-step)). An advisory that a crate \
                  is unsound is a vulnerability, and levelled as one.",
        remedy: "For a crate of atomos's own programs: nothing -- atomos's own sources are held to \
                 RustSec's database, which refuses an unmaintained crate. For one the project \
                 brings: move to a maintained replacement when there is one.";
}
