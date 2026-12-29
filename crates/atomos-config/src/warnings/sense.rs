// SPDX-License-Identifier: Apache-2.0

//! The entries of the catalogue of findings about the configuration's sense: it
//! says something it likely does not mean, or that the machine cannot keep --
//! each with the text of its page: what a finding of it says, why it matters
//! and what to do ([`super`]).

entries! {
    SENSE;

    /// An acknowledgement that answers no finding: a reason that answers
    /// nothing would silence the finding unread the day it is raised again.
    ACKNOWLEDGED_BUT_NOT_RAISED = "acknowledged-but-not-raised", Sense, Refused, Configuration, None,
        "A finding is acknowledged that nothing raises",
        says: "The configuration acknowledges a finding, and nothing raises it -- said as an error \
               at the acknowledgement's line. For a machine's file, `atomos validate` and the \
               build say it alike, on one path, for every finding the configuration raises by \
               itself; the build alone, for what only its tree shows -- an account's id the image \
               held. For the project's file, `atomos validate` of the whole project says it, which \
               knows every machine's -- one machine of the project cannot say what the others \
               raise.\n\nAn acknowledgement answers its own identifier and its own subject alone \
               ([acknowledging a finding](README.md#acknowledging-a-finding)). So one that names a \
               subject nothing raises the finding for is refused as well: an acknowledgement of \
               `pool-without-integrity` for the pool `data`, on a machine where only the pool \
               `scratch` raises it, answers nothing.\n\nAn acknowledgement of a finding said \
               without holding the build answers nothing either, and is refused in words of its \
               own: [`unbuilt-tpm-staging`](unbuilt-tpm-staging.md) holds the build where the TPM \
               opens the vault, and is said alone, holding nothing, where a passphrase or the \
               hypervisor opens it (the coordinator's ruling of 2026-12-28).\n\nAn acknowledgement \
               of a finding of the hardware is the exception: only a place that knows the \
               machine's hardware -- the installer, `atomos doctor` -- raises one, and neither \
               `validate` nor a build ever does, so neither can say that nothing raises it. Each \
               entry of the catalogue says where its findings are first known, and that alone \
               decides which command refuses an acknowledgement of it.",
        matters: "An acknowledgement that answers nothing is a reason nobody needs any more -- and \
                  would silence the finding, unread, the day the configuration raises it again, \
                  for the same subject or under a reason written for another.",
        remedy: "Take the acknowledgement out of the configuration, or name the subject that does \
                 raise the finding. A finding a machine's own lines raise is acknowledged in that \
                 machine's file, never in the project's.";

    /// A file that does not fit the configuration's schema: no YAML, a key
    /// the block does not take, a value of another shape (decision 0282,
    /// E1).
    SCHEMA_MISMATCH = "schema-mismatch", Sense, Refused, Configuration, None,
        "A file does not fit the configuration's schema",
        says: "A machine's file or the project's file could not be read as the schema describes \
               it: it is no YAML at all, a block holds a key that block does not take, or a value \
               has another shape than its key takes -- a list where one value goes, a word where a \
               number goes. Said as an error at the line and column the reader stopped at, where \
               it could say one, with the line shown, every value masked, and what is refused \
               marked beneath it, naming what it found and, for a key it does not know, the keys \
               the block takes and the nearest as `help:` -- every such refusal of the files read \
               at once (D-20261225-0413-6; [the example](#example) shows one).\n\nA value under a \
               key the block does not take is a fixed number of asterisks, whatever it is: it may \
               be a secret written under a mistyped name.\n\nIt is one of the kinds of refusal \
               every configuration error is ([decision \
               0282](../decisions/0282-the-configuration-language-general-words-closed-shapes-rules-held-by-checks.md), \
               E1): the reader's, before any value is judged on its own terms \
               ([`value-refused`](value-refused.md)) or against another \
               ([`contradiction`](contradiction.md)).",
        matters: "A key the schema does not know is almost always a key misspelt, and a file read \
                  past it would build a machine without what the line meant to say -- silently. \
                  Nothing in a configuration is guessed at: what does not fit the schema is not \
                  read at all ([the schema](../schema/README.md)).",
        example: {
            shows: "A gateway's file that writes `keybord` for `keyboard`: the reader stops at the key it does not know and names every key the block takes.",
            listing: "docs/listings/refused/misspelled/gw.atomos.yaml",
            said: "? failed
Validate docs/listings/refused/misspelled/gw.atomos.yaml \u{b7} 6 steps
 \u{2713} [1/6] Read configuration and resolve variables                                             [..] s
   [2/6] Check schema and coherence                                               failed after [..] s
error[schema-mismatch]: unknown field `keybord`, expected one of description, variables, keyboard, locale, sleep, packages, files, users, networks, bonds, hardware, dns, firewall, tests, kiosk, desktop, ssh, diagnostics, dyndns, services, vault, pools, file_cache, target, updates, acknowledge
 --> docs/listings/refused/misspelled/gw.atomos.yaml:3:1
  |
3 | keybord: ********
  | ^^^^^^^
  = help: did you mean `keyboard`?
error: refused: 1 refusal above
note: what it means and what to do: https://atomos.ts13.de/manual/reference/warnings/schema-mismatch.html
",
        },
        remedy: "Write the key as the block names it -- the error lists the keys it takes -- or \
                 the value in the shape its key takes, as [the schema's \
                 fields](../schema/fields.md) describe. A key no block takes any more is refused \
                 like any other; its row in the fields says what replaced it.";

    /// A value no declaration of its kind takes, on its own terms (decision
    /// 0282, E1: a refused value): what was expected, what was found and what
    /// to write.
    VALUE_REFUSED = "value-refused", Sense, Refused, Configuration, None,
        "A value is refused on its own terms",
        says: "A value fits the schema's shape and is still not one its key takes: a cache smaller \
               than one image's packages, a desktop session for nobody, a name given twice in one \
               list, a name a resolver's certificate cannot prove. Said as an error at the value's \
               line and column, with the field and what is wrong, the line shown with every value \
               masked and the value marked, what was expected, what was found and what to write \
               (D-20261225-0413-6; [the example](#example) shows one).\n\nIt is one of the kinds \
               of refusal every configuration error is ([decision \
               0282](../decisions/0282-the-configuration-language-general-words-closed-shapes-rules-held-by-checks.md), \
               E1): a value judged by itself alone, where [`contradiction`](contradiction.md) is \
               two declarations that are each valid and cannot both hold.",
        matters: "A value its key cannot take builds nothing that works, or builds something other \
                  than the file says. A value that works and is weaker than it could be is no \
                  error -- it is a held finding, acknowledged with a reason -- so what is refused \
                  here is what cannot be built as written.",
        example: {
            shows: "A gateway's file whose locale names no codeset: the value fits the schema's shape, and the error says what was expected, what was found and what to write.",
            listing: "docs/listings/refused/codeset/gw.atomos.yaml",
            said: "? failed
Validate docs/listings/refused/codeset/gw.atomos.yaml \u{b7} 6 steps
 \u{2713} [1/6] Read configuration and resolve variables                                             [..] s
   [2/6] Check schema and coherence                                               failed after [..] s
error[value-refused]: locale: missing the codeset
 --> docs/listings/refused/codeset/gw.atomos.yaml:4:9
  |
4 | locale: *****
  |         ^^^^^
  = expected: language_TERRITORY.UTF-8, such as de_DE.UTF-8, with an optional @modifier last, such as sr_RS.UTF-8@latin; or C.UTF-8
  = found:    \"de_DE\"
  = help: a codeset is required, and it must be UTF-8
error: refused: 1 refusal above
note: what it means and what to do: https://atomos.ts13.de/manual/reference/warnings/value-refused.html
",
        },
        remedy: "Write a value of the kind the error's `expected` names; its last line says what \
                 to write, and why where it is not plain.";

    /// Declarations that are each valid and cannot both hold, every line of
    /// them named (decision 0282, E1).
    CONTRADICTION = "contradiction", Sense, Refused, Configuration, None,
        "Declarations contradict each other",
        says: "Two or more declarations are each valid on their own terms and cannot all hold: a \
               desktop session beside a kiosk, DynDNS with nothing that says where the public \
               address comes from, an acknowledgement of a finding with a digest that is no \
               digest. Said as an error at the declaration reported first, then every line it \
               disagrees with -- in its own file, where that is another -- each shown with its \
               values masked and what it contributes, and what to do \
               (D-20261225-0413-6):\n\n```text\nerror[contradiction]: 192.168.10.1 is the address \
               of two hosts on \"private\": the provider gw01 and the machine files\n  --> \
               ./files.atomos.yaml:10:14\n   |\n10 |     address: \
               ************\n   |              ^^^^^^^^^^^^ networks.address: files's address on \
               \"private\"\n  ::: ./atomos.project.yaml:21:12\n   |\n21 |     range: \
               ***************\n   |            --------------- networks.range: its first host is \
               gw01's address: gw01 provides \"private\" and writes none\n   = help: the \
               provider's address -- its range's first host unless its file writes one -- is the \
               gateway, resolver and clock every client on the network is told: give the other \
               machine an address of its own, or `address: dhcp`\n```\n\nWhere the other half is \
               an absence -- something the file does not say -- there is no second line to point \
               at, and the error says what is missing. It is one of the kinds of refusal every \
               configuration error is ([decision \
               0282](../decisions/0282-the-configuration-language-general-words-closed-shapes-rules-held-by-checks.md), \
               E1: \"contradiction, naming every line\").\n\nA conflict between what the \
               configuration adds and what atomos holds where only one of the two can work is \
               this contradiction too ([decision \
               0276](../decisions/0276-conflicts-one-judgement-over-claimed-objects.md), CD-F1 \
               (a)): said with its why-path -- each holder with the field and line that make it, \
               and the object it claims -- and its ways out, in one text whichever check says it: a \
               service on a port atomos's resolver answers on reads\n\n```text\nthe service names \
               and the resolver this machine runs both claim listen:inet:host:udp/53:[::], and only \
               one of the two can hold it: the order they start in would pick which -- why: the \
               service names (services.name, line 7) claims listen:inet:host:udp/53:[::], and the \
               resolver this machine runs (networks.role, line 5) claims \
               listen:inet:host:udp/53:[::]\n```\n\nwith the check's remedy and the ways out as its \
               help. The build raises it from its tree where a copy takes over a file of the locked \
               core (`replaces_atomos` over the time service's configuration, say), which nothing \
               displaces.",
        matters: "What contradicts itself has no machine to build: whichever half atomos took, the \
                  other would be a line the file says and the machine does not keep. A \
                  contradiction has no single line at fault, so the error names every one of them \
                  rather than send the reader to a line that is very likely correct.",
        remedy: "Read the lines the error names together and change the one that says what is not \
                 meant; the error's last line says what would make them agree.";

    /// A choice the configuration has to make and does not write -- or a
    /// required fact, a site's people -- every one of them at once (Q-518,
    /// decision 0282, E1: missing).
    CHOICE_NOT_WRITTEN = "choice-not-written", Sense, Refused, Configuration, None,
        "A choice the configuration has to make is not written",
        says: "A choice applies to the configuration and its file does not write it -- or a fact \
               only the project knows is missing, how many people work from a site. Said once for \
               each, every missing one at once and never only the first, each with where it goes, \
               the line to copy, the value recommended and why -- or, where nothing is \
               recommended, what each answer costs -- and the command that writes \
               it:\n\n```text\nerror[choice-not-written]: gw01.atomos.yaml: `keyboard` is not \
               written\n --> gw01.atomos.yaml, after line 14\n  |\n  | keyboard: us  # the \
               console's layout, for a passphrase typed at boot\n  |\n  = every choice is written \
               where it applies (rules.md, D7); us is recommended: ...\n  = or run, once the \
               assistant is built (M3.61):\n      atomos machine set gw01 \
               keyboard=us\n```\n\nWhere a choice applies is itself a consequence of the files: \
               `file_cache` on a machine with a pool, `sleep` on one that provides nothing, \
               `state` in a pool's `holds` on one with several pools, the project's `time.servers` \
               where a machine of it takes time from the internet ([the \
               rules](../schema/rules.md), D7) -- and, once the plane's scheduler is built \
               (roadmap M9.24), `builds` and `tests` in the `holds` of a pool of a managed \
               project's single machines, proposed on the machine the placement model recommends, \
               in place of the list its pool writes where it writes one. A site's `people` is \
               required with nothing recommended: the line proposed writes `<count>`, which reads \
               as no number until the file writes its own.\n\nIt is one of the kinds of refusal \
               every configuration error is ([decision \
               0282](../decisions/0282-the-configuration-language-general-words-closed-shapes-rules-held-by-checks.md), \
               E1: missing).",
        matters: "Absence means nothing, never something (Q-518, [decision \
                  0100](../decisions/0100-no-implicit-choices.md)): a choice is what two competent \
                  operators who know the same facts would rightly answer differently, because \
                  their purposes differ, so nothing fills one in on the file's behalf. What was a \
                  default is now the recommendation, and a file that writes it raises nothing. An \
                  acknowledgement cannot answer a missing choice: a reason is no value, and the \
                  file would still not say what the machine does.",
        remedy: "Copy each line the error proposes into its file where it says, and change the \
                 value where your purpose differs from the recommendation's; for a site's \
                 `people`, write how many people work from it. `atomos init` writes every choice's \
                 recommendation with its reason as a comment, so a project it began meets this \
                 only for what was added later.";

    /// A held finding no acknowledgement answers -- none names it, or the
    /// one that does has lapsed -- which holds the command (decision 0154).
    FINDING_NOT_ACKNOWLEDGED = "finding-not-acknowledged", Sense, Refused, Configuration, None,
        "A held finding is not acknowledged",
        says: "A finding [held until acknowledged](README.md#four-kinds) is raised, and no \
               acknowledgement answers it: none names it -- its identifier, and its subject where \
               its entry has one -- or the one that names it has lapsed. `validate` and `build` \
               say it for every such finding at once, each with the line that raised it, what the \
               finding says, its severity, and the acknowledgement to copy into the file whose \
               line raised it ([the example](#example) shows one).\n\nThe `digest` it prints is \
               SHA-256 of the finding named by its parts, in atomos's one framing of such a name \
               (CONTRIBUTING.md \u{a7}13) -- its identifier, its subject and its facts -- what its \
               producer names it raised for, the ports, the setting, the owner and the project's \
               tier, never its wording or the line it was written at -- in 64 lower-case \
               hexadecimal digits. A finding of the hardware is acknowledged for no facts, and \
               prints none. Its severity is the risk analysis's ([the \
               catalogue](README.md#severity)).\n\nWhere an acknowledgement names the finding and \
               answers it no more, the error says why before the acknowledgement to \
               copy:\n\n```text\n   = its acknowledgement answers it no more: the facts it was \
               given for have changed: it names the digest 3f9a...c1, and theirs is now \
               7b20...e4\n```\n\n-- or `it names no digest of the facts it answers, which every \
               acknowledgement of a finding of the configuration does: theirs is ...`, or `it \
               expired on 2027-06-30`, a day after its `expires`. A finding raised at a line of \
               the project's file is acknowledged in the project's file, and the error says \
               so.\n\nIt is never acknowledged itself: the finding it names is.",
        matters: "Every finding about the configuration's described desired state stops the \
                  command until the configuration says, with a reason, that it is right anyway \
                  ([decision 0154](../decisions/0154-one-taxonomy-of-findings.md)): a weakening \
                  nobody chose in writing is not built. An acknowledgement is bound to what it was \
                  given for: its `digest`, required, answers those facts alone, so that a reason \
                  written for one port, one setting or one owner is not taken for another the day \
                  they change (evening item 3.4 (a)); one without a digest answers nothing. With \
                  `expires` it answers until that day, and the finding holds again from the day \
                  after -- an exception granted for a while ends without anybody having to \
                  remember it.",
        example: {
            shows: "A web server whose console, an administration interface, is reached from the internet, and whose file does not acknowledge it: the stop names the finding, its line, its severity and the acknowledgement to copy.",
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
        remedy: "Mend what the finding names -- its page says how -- or acknowledge it in the file \
                 the error names, with why it is right anyway: copy the lines it prints, the \
                 `digest` among them, and write the reason. For a lapsed acknowledgement, read the \
                 finding again: where the reason still holds, write the new digest or a later \
                 `expires`; where it does not, mend the configuration.";

    /// Another machine's file of the project is refused, and the machine a
    /// command is about is told nothing it says (archreview-r82 R82-12,
    /// R89-5): the refusal said whole, the command going on
    /// ([`crate::project::told`]).
    ANOTHER_MACHINE_REFUSED = "another-machine-refused", Sense, Operational, Configuration, None,
        "Another machine's file is refused, and tells this one nothing",
        says: "A command about one machine of a project -- `validate`, `build`, `publish`, \
               `install`, `restore`, `journal verify`, `protection show`, `coverage show`, `dns \
               why` or `scan` naming that machine, or naming machines of a project -- reads every \
               file of the project, as what a machine is told of the others is part of it. Another \
               machine's file is refused, and the machine the command is about is told nothing \
               that file says: the refusal is said whole, each of its diagnostics as an error says \
               it, its line shown with every value masked \
               ([D-20261225-0413-6](../decisions/0018-what-a-template-error-says.md)), under this \
               entry's label as the project is read -- once to each machine the command names, \
               however often it reads that machine, and once to a router pair, whose two members \
               are of one file -- and the command goes \
               on:\n\n```text\nwarning[another-machine-refused]: the file of desk is refused, and \
               files is told nothing it says: schema-mismatch: unknown field `colour`, expected \
               one of description, variables, [..]\n --> ./desk.atomos.yaml:7:1\n  |\n7 | colour: \
               ********\n  | ^^^^^^\n```\n\nAfter the refusals it says what waits for the refused \
               file. The project's own checks are made of what is read: of the files that read, \
               and of what the refused file tells the others -- the networks it is on and \
               provides, the addresses it writes, the variables it uses -- so that a network \
               nobody provides, a tunnel nobody ends, an address two hosts hold or a VLAN id two \
               networks of a site share is refused as the project's whatever else is. What it does \
               not tell the others waits:\n\n```text\nwarning[another-machine-refused]: what the \
               project's checks need of the file of desk beyond what it tells the others -- the \
               resolver an allowance holds on, the threat feeds, the location lookup, the backups \
               -- is checked of files without it, and again once that refusal is mended\n```\n\nA \
               file that does not read at all tells nothing, and may provide any network: it \
               refuses nothing of the project by itself. Nor does a file that misspells `networks` \
               or `pools` -- a key of its own the reader takes for one of them -- which is read as \
               telling nothing, never as being on no network.\n\nA variable of the other file's \
               that cannot be filled -- a command that failed, a file not there -- is that file's \
               refusal too, said as this warning. Its text then reads with no value for the \
               variable, so it tells the others nothing readable: a machine it may tell a fact of \
               is stopped, naming it. In a build from a record, which holds every file of the \
               project to it, it stops the build as before.\n\nWhere the project's vault holds \
               entries no machine read refers to, they are said with it rather than as \
               [`vault-entry-unused`](vault-entry-unused.md): the refused file may refer to them.",
        matters: "Each fact by the rule that tells it (`atomos_config::project::told`):\n\n- the \
                  provider of a network is told the machines on it -- their names, addresses and \
                  what they open there;\n- a machine on a network is told its provider -- its \
                  resolver, its clock, its way out;\n- a single machine's address derived from its \
                  name moves past the hosts the others on the network hold;\n- every machine \
                  trusts the clocks the project's internal CA certifies, where the project has a \
                  domain;\n- a cluster's members are told each other's addresses;\n- a link's two \
                  ends are told each other;\n- a site's backup hub and the machines it pulls are \
                  told each other;\n- the machine the project's Management Plane runs on, where it \
                  is on the perimeter, is told where it would stand better;\n- an allowance of the \
                  project's that names the machine holds on its resolver, which only its file \
                  says: every machine is told it.\n\nA fact told of a machine is read from what \
                  its file says the fact is made of: the networks it is on, with its role and \
                  address there, and its pools. Where its file as a whole is refused, those are \
                  read on their own, so that a mistake elsewhere in it hides nothing; where they \
                  do not read either, the machine may be on any network, provide any, and hold any \
                  host. A machine's address, which every fact but the plane's tells, follows from \
                  the hosts the others hold, and its openings, which the provider of its network \
                  is told, from its backups, links and cluster: a fact told through it is told of \
                  what those follow from.\n\n### When it stops the command instead\n\nA refusal of \
                  a file that says a fact the machine is told stops the command, naming the fact \
                  before every refusal of the project's files:\n\n```text\nerror[schema-mismatch]: \
                  gw01 is told the machines on the network \"private\" it provides -- their names, \
                  addresses and openings there, which desk's file says, and desk's file is \
                  refused: unknown field `colour`, expected one of description, variables, [..]\n \
                  --> ./desk.atomos.yaml:7:1\n  |\n7 | colour: ********\n  | ^^^^^^\nerror: \
                  refused: 1 refusal above\n```\n\nA refusal of the machine's own file or of the \
                  project's stops it as always, every refusal of the project's files said at once; \
                  so does a check of the project's that what is read refuses, as above. A command \
                  about every machine of the project -- `atomos validate <project>`, `atomos build \
                  <project>` -- says each machine's file's refusal as that machine's own, and none \
                  as this warning: the project's check refuses the project for any of \
                  them.\n\nWhat the modules of the machines read need of the project (Q-464) is \
                  judged among them: a need only a refused machine may meet stops the command, \
                  naming that machine's file before its refusal.",
        remedy: "Mend the other machine's file, as its refusal says; until then, the machine the \
                 command is about is built and published from the files that read.\n\nIt goes when \
                 the other machine's file is mended.";

    /// `location.lookup: google` on a machine with a desktop session: the
    /// Geolocation API's terms allow its positions to be shown on Google's
    /// maps alone, and a desktop's applications show them on any (decision
    /// 0201, the owner's P-1).
    LOCATION_ON_GOOGLE_MAPS_ONLY = "location-on-google-maps-only", Sense, Held(Low), Configuration, None,
        "Google's terms allow the positions it finds on Google's maps alone",
        says: "The project's `location.lookup` is `google` ([decision \
               0201](../decisions/0201-the-location-service.md)): every machine of it with a \
               desktop session asks Google's Geolocation API, with the project's own key, where \
               the access points around it are -- for an app a person granted its precise \
               position, while it asks -- and where its public address is.",
        matters: "Google's terms for the Geolocation API allow what it answers to be shown on a \
                  Google map alone, and to be kept for no longer than thirty days. A desktop's \
                  apps are the person's: a map app of another maker, or a web page that draws \
                  OpenStreetMap, shows the position on a map that is not Google's. Whether the \
                  project's use stays within the terms it agreed to with its key is the project's \
                  to judge, and atomos says so where the choice is written rather than deciding \
                  it.\n\natomos keeps no position longer than the service runs: the last one is \
                  held in memory alone, and nothing is written to the disk or sent anywhere else.",
        remedy: "Take `lookup: beacondb`, which asks for no key and sets no such terms, or \
                 acknowledge the warning with the reason the project's use is within the \
                 terms:\n\n```yaml\nacknowledge:\n  - warning: \
                 location-on-google-maps-only\n    digest: <the digest its refusal \
                 says>\n    because: the desktops show positions in Google Maps alone, under our \
                 agreement\n```\n\nIt is acknowledged in the project's file, where \
                 `location.lookup` is written.";

    /// A route of every port from a network whose names this machine
    /// serves to a network where a machine of the project speaks DNS
    /// (roadmap M5.61, the coordinator's ruling of 2027-01-01): what the
    /// route's clients ask of that server on port 53 this machine's
    /// resolver answers in its place -- once for each such route.
    DNS_SERVER_ANSWERED_HERE = "dns-server-answered-here", Sense, Held(Low), Configuration,
        Some("route, by its networks -- `lan->dmz`"),
        "A DNS server a route reaches is answered for by this machine",
        says: "A route carries every port from a network whose names this machine serves to \
               another network, and a machine of the project speaks DNS there -- a service of its \
               own with `speaks: [dns]`, reachable from that network, a domain controller's for \
               example. It is said once for each such route.",
        matters: "On every network whose names this machine serves, its firewall turns a client's \
                  question to port 53 of any address but its own to its own resolver, and drops \
                  DNS over TLS (roadmap M5.61, [the firewall](../modules/firewall.md)): the \
                  client is answered in its network's view -- its filtering, the project's names \
                  -- whatever resolver it was told or chose. A question to the DNS server the \
                  route reaches is one of them. The route says every port; the server is never \
                  asked from that network, and its answers -- an Active Directory domain's \
                  records, a name only it holds -- never reach the route's clients.\n\nA route \
                  that names port 53 or 853 says it would carry DNS, and is refused at its line. \
                  One of every port says nothing of DNS, and so is kept, and said here.",
        remedy: "Where the route's clients are to ask that server, leave their network's names \
                 out of this machine's: `without: [dns, ntp]` on the project's network (the clock \
                 goes with the names, as it is asked by name). Its clients then ask the resolver \
                 DHCP tells them -- the project's server that speaks DNS there, where this \
                 machine hands out the addresses -- and the bypass stays open on that network \
                 alone.\n\nWhere the route is for other traffic and the clients are meant to ask \
                 this machine, acknowledge it with that reason.";

    /// An emergency contact whose duty reads like a person's name -- two or
    /// three words, each a capital and small letters (Q-504): a contact is
    /// written by the duty it holds, and the project's history holds no
    /// person's name (Q-489) -- once for each duty.
    CONTACT_NAMED_LIKE_A_PERSON = "contact-named-like-a-person", Sense, Held(Low), Configuration, Some("emergency contact, by its duty or mail address"),
        "An emergency contact reads like a person's name",
        says: "An entry of the project's `emergency_contacts` has a `duty` that reads like a \
               person's name (Q-504): two or three words, each a capital followed by small letters \
               alone -- `Anna Weber`, `Maria Lopez Garcia`; or a `mail` whose mailbox does: two or \
               three words of letters alone, of two letters at least each, joined by dots -- \
               `anna.weber@example.org`. Said at that value's line, for every machine of the \
               project.",
        matters: "A contact is written by the duty whoever is reached holds -- `IT service desk`, \
                  `Network operations on call` -- and never by a person's name: the project's \
                  history keeps every version of its files, and holds no person's name (Q-489); \
                  the administrators' names and mail stay in their signed list alone, for \
                  accountability. A duty also stays right when the person who holds it moves on, \
                  and a name does not.\n\nThe test is a heuristic, and so a warning rather than a \
                  refusal. It catches a duty written with a capital on each word, `Network \
                  Operations`, and a mailbox of dotted words, `network.operations@`, which are \
                  written as a sentence or with a hyphen instead, or acknowledged; it does not \
                  catch a name with a particle in small letters, `Jan de Vries`, a name of one \
                  word or of four, a duty with a word all in capitals, `IT Service Desk`, or a \
                  mailbox with an initial, `a.weber@`.",
        remedy: "Write the duty the contact holds, as a sentence, with its phone and mail those of \
                 the duty -- a service desk's number, a shared \
                 mailbox:\n\n```yaml\nemergency_contacts:\n  - duty: IT service desk\n    phone: \
                 +49 30 5550100\n    mail: desk@example.org\n```\n\nWhere the duty is named so and \
                 is no person's name, acknowledge the warning with \
                 why:\n\n```yaml\nacknowledge:\n  - warning: \
                 contact-named-like-a-person\n    subject: Network Operations\n    digest: <the \
                 digest its refusal says>\n    because: the duty is the team's name, written as \
                 the organisation writes it\n```\n\nIt is acknowledged in the project's file, \
                 where `emergency_contacts` is written.";

    /// A test of the project's that asks exactly what a claim atomos derives
    /// asks (Q-566: every property tested once; decision 0277 §9): a
    /// repetition, with no bearing on security, reliability or correctness.
    TEST_REPEATS_A_CLAIM = "test-repeats-a-claim", Sense, Information, Configuration, None,
        "A test asks exactly what a claim atomos derives asks",
        says: "A test of the machine's `tests:` asks the same check, asked the same way, as a \
               claim atomos derives from the configuration and asks of every image of it -- a \
               `unit` test of a service's unit, which `services:running` asks; a `port` test of a \
               service's port from a network its `reachable_from` names, which \
               `services:reachable` asks:\n\n```text\nnote[test-repeats-a-claim]: the test \
               \"releases-runs\" asks exactly what services:running/releases asks, which atomos \
               derives from the configuration and asks of every image of it: each property is \
               tested once (Q-566), so the test may go\n```\n\n`atomos validate` and `atomos \
               build` say it among the configuration's findings, and `atomos coverage show` names \
               the claim beside the test and counts the test for nothing of the surface it \
               reaches.\n\nIt is never acknowledged: a repetition has no bearing on security, \
               reliability or correctness ([decision \
               0154](../decisions/0154-one-taxonomy-of-findings.md)).",
        matters: "Every property is tested once (Q-566): a test that repeats a derived claim costs \
                  its run's time, is broken and asked again after every disturbance with the claim \
                  it repeats, and says nothing the claim does not. What a service declares -- that \
                  it runs, is confined, and is reached where it is declared and from nowhere else \
                  -- atomos asks already; what only its author knows is what it answers ([coverage \
                  of the \
                  surface](../../manual/src/guides/testing/write-tests-of-your-own.md#see-what-your-tests-reach)).",
        remedy: "Take the test out, or make it ask what only you know: the page that shows the \
                 service works, with what it holds (`http` and `contains`), the name it answers, \
                 the file it reads. `atomos coverage show` proposes one for each part of the \
                 surface no test of yours reaches.";

    /// A consumer that reads a kind of data further back than its class's
    /// period keeps it (decision 0160): it would read what is no longer
    /// there, or keep it past what the project agreed.
    RETENTION_OUTLIVED = "retention-outlived", Sense, Refused, Configuration, None,
        "A consumer reads data further back than its class keeps it",
        says: "Something the configuration declares reads a kind of data over a window -- a \
               dashboard over thirty days of flows, a search over a quarter of DNS refusals -- and \
               the window reaches further back than the project keeps that kind. It is refused at \
               the line that writes the window, naming the consumer, the kind, its class and the \
               class's period (decision 0160). No field writes such a window yet: `atomos \
               validate` applies the check to each consumer as it arrives (the telemetry stores, \
               roadmap M7.6; flow records, M7.53).\n\nEvery kind of data atomos keeps belongs to \
               exactly one class of the project's `retention` block -- personal detail, security \
               evidence or anonymous aggregates -- and each class has one period. A consumer of a \
               kind whose class the project keeps no period for is refused the same way.",
        matters: "A consumer that outlives its class either reads what is no longer there, and \
                  shows a gap as if nothing had happened, or would need the data kept longer than \
                  the project agreed -- with a works council, say -- and so keeps it in a second \
                  place under a second period. Decision 0160 allows one period per class and no \
                  second source: even a copy of the journal in a backup is journal, to be aged by \
                  the evidence's period (roadmap M3.180).",
        remedy: "Shorten the consumer's window to the class's period, or keep the class longer in \
                 the project's `retention`, where the period of every kind of that class changes \
                 with it. The manual's page on retention gives each period's sources.";

    /// The workload's units declare more tasks than the workload's bound
    /// holds at the image's least memory (decision 0152 §4): each unit's
    /// `TasksMax=`, times the instances a socket of its starts, summed --
    /// a unit that declares none shares what is left, and is not counted.
    WORKLOAD_TASKS_BEYOND_ITS_BOUND = "workload-tasks-beyond-its-bound", Sense, Refused, Tree, None,
        "The workload's units declare more tasks than its bound holds",
        says: "Every machine bounds its workload's tasks by its memory: as many processes as half \
               of the workload's throttle holds, each at 280 KiB, laid by `atomos-init` at every \
               start ([decision 0152](../decisions/0152-layer-isolation.md) \u{a7}4, [measurement \
               0432](../measurements/0432-the-cost-of-a-process-and-the-workload-s-task-bound.md)). \
               The build reckons the same bound at the image's least memory -- what the image \
               needs at the minimum, as its record says it -- out of the `MemTotal` a machine of \
               that memory reads, less what the kernel keeps before it ([measurement \
               0240](../measurements/0240-the-memory-each-built-part-holds.md): 80 MiB, 17.5 MiB a \
               gibibyte, and 64 MiB of bounce buffers beyond 2 GiB), as `atomos-init` works it out \
               of `MemTotal` at every start; and it sums the ceilings the workload's units \
               declare: each unit's `TasksMax=`, times the instances a socket of its accepts at \
               once (`MaxConnections=`) or the image starts of a template. Where the sum is more \
               than the bound, the build is refused. It names each unit with its ceiling, the \
               bound, the least memory, and the least memory at which the sum fits.\n\nA unit that \
               declares no ceiling -- an operator's service, k3s, a unit whose `TasksMax=` is \
               `infinity` or a share of the machine's -- is not counted and never refused: it \
               shares what the units with a ceiling leave of the bound, and the finding names it \
               as doing so. Only the build sees the units the image carries, so only the build \
               raises it.",
        matters: "A unit whose ceiling the workload's bound cannot hold fails at the start of a \
                  process it was promised, on every machine the image may run on, and nothing in \
                  the configuration says so before it happens. The bound itself is not lowered or \
                  raised for it: it is what keeps a fork bomb in the workload from taking the \
                  machine's memory.",
        remedy: "Give the machine the memory the finding names -- the image's least memory rises \
                 with what its parts need -- or let fewer instances run at once: a socket's \
                 `MaxConnections=`, or fewer instances of a template.";

    /// A unit whose `TasksMax=` is below the tasks its start holds before
    /// its program runs (decision 0152 §4): systemd's executor and the
    /// helpers it forks beside itself while it sets the unit up -- a start
    /// that fails at every attempt, before its program runs.
    UNIT_TASKS_BELOW_ITS_START = "unit-tasks-below-its-start", Sense, Refused, Tree, None,
        "A unit's task ceiling is below what its start holds",
        says: "A unit's `TasksMax=` bounds every task in its group, and that includes the tasks of \
               its start. Before the program runs, systemd's executor, which becomes the program, \
               sets the unit up. For some settings it forks a helper into the unit's group beside \
               itself and ends the helper before it goes on (systemd 257):\n- for each execution \
               directory -- `RuntimeDirectory=`, `StateDirectory=`, `CacheDirectory=`, \
               `LogsDirectory=`, `ConfigurationDirectory=` -- to learn whether its file system \
               maps IDs;\n- for `PrivateUsers=` and `PrivatePIDs=`;\n- for a credential: \
               `LoadCredential=`, `SetCredential=`, `ImportCredential=` and their encrypted \
               kinds.\n\nUnder `PAMName=`, PAM's own process stays beside the program for as long \
               as it runs.\n\nThe build reads every service of the finished tree as systemd loads \
               it, with its drop-ins. Where a unit's `TasksMax=` is a number below what its start \
               holds, the build is refused. The finding names each such unit with its ceiling and \
               its start's tasks, whatever slice the unit is in.",
        matters: "The kernel refuses the helper's fork, so the start fails with \"Resource \
                  temporarily unavailable\" before the program runs, at every attempt and on \
                  every machine the image may run on. A unit that restarts starts again without \
                  end, and whatever waits for it waits in vain. BlueZ's bluetoothd, at \
                  `TasksMax=1` with its state directory, did exactly that while atomos shipped it.",
        remedy: "Give the unit a ceiling of at least its start's tasks, or take away the setting \
                 that has the executor fork a helper. The program's own tasks are not changed by \
                 this: a ceiling may be larger than what the program itself holds.";

    /// What the person adds takes an object atomos holds over by a written
    /// precedence or an explicit stand-down -- `replaces_atomos` over a
    /// file a module of atomos writes -- or atomos's claim takes effect over
    /// the person's (decision 0276 point 6, CD-F1 (a), CD-F5 (b), CD-F8
    /// (a); roadmap M3.169): atomos's component stands down there, or the
    /// addition does, and what was expected of it no longer holds. Never on
    /// the locked core, where it is a contradiction. Once for each root
    /// cause, its facts both holders and every object they meet at; known
    /// by the build, whose tree shows what atomos writes.
    CONFLICT_DISPLACEMENT = "conflict-displacement", Security, Held(Medium), Tree,
        Some("object the addition claims, in decision 0275's spelling -- `path:/etc/issue`, `listen:inet:host:udp/53:[::]`, `unit:`, `dbus:`, `control:`"),
        "An addition and atomos's component meet, and one takes effect over the other",
        says: "Something the configuration adds and something atomos holds claim one object -- a \
               file, a unit, a bus name, a socket, a control of state -- and one of the two takes \
               effect over the other by a written order, or by the configuration's own word \
               ([decision 0276](../decisions/0276-conflicts-one-judgement-over-claimed-objects.md), \
               point 6). Two such orders are known today:\n\n- **A filesystem the configuration \
               mounts below one the kernel mounts fresh at every boot** -- an entry of `mounts`, a \
               pool's dataset, at `/tmp/cache` or `/run/data`: the deeper mount takes effect there \
               over atomos's `/tmp` or `/run`. `validate` says it from the file alone, about the \
               mount's path (`path:/tmp/cache/`), at the mount's line; a mount at the very path the \
               kernel mounts is a [contradiction](contradiction.md), refused.\n- **A copy that says \
               `replaces_atomos: true`** over a file a module of atomos writes (Q-099), atomos's \
               module standing down for it. The build, which knows what every module writes, says \
               it, about the file.\n\nEach is said once for each root cause -- the addition, \
               atomos's component, the outcome -- with every object they meet at, its why-path and \
               its ways out:\n\n```text\noffice.atomos.yaml: warning[conflict-displacement] holds \
               the build until it is acknowledged\n  --> office.atomos.yaml, line 31, files\n   = \
               the copy to /etc/systemd/zram-generator.conf takes \
               path:/etc/systemd/zram-generator.conf over from atomos's memory module: atomos's \
               component stands down there, and what atomos does with it no longer holds -- why: \
               atomos's memory module claims path:/etc/systemd/zram-generator.conf, and the copy to \
               /etc/systemd/zram-generator.conf (files, line 31) claims \
               path:/etc/systemd/zram-generator.conf -- ways out: give the addition up; acknowledge \
               it, with why it is right anyway\n```\n\nThe same finding is said where atomos's \
               claim takes effect over an addition's (CD-F8): the addition is the one displaced.",
        matters: "atomos tests its components as it builds them. A component that stands down for \
                  what the person brings is no longer what atomos tested, and what it did there -- \
                  a hardening, a default the rest of the image relies on -- holds no more. That may \
                  well be right: the owner's answer CD-F1 lets the person replace any of atomos's \
                  components, but never silently. On the locked core nothing is displaced: there a \
                  claim is a [contradiction](contradiction.md), refused. The objects atomos marks \
                  so today are the time service's configuration (`path:/etc/atomos/time.yaml`) and \
                  the clock's discipline (`control:clock`), the firewall's ruleset \
                  (`path:/etc/nftables.conf`) and its aggregate (`aggregate:firewall`), the EFI \
                  system partition (`path:/efi/`) and the ZFS module's presence (`kmod:zfs`) -- \
                  decision 0276, point 9. The firewall's base replaced whole, the one displacement \
                  the core is to allow, waits for its declaration.",
        remedy: "Take the addition out, or bind it so that it claims nothing atomos holds. Where \
                 the replacement is meant, acknowledge it in the machine's file with why, naming \
                 the object as its subject and the digest of the facts the refusal prints; the \
                 acknowledgement answers those facts alone, and lapses the day either side or an \
                 object changes:\n\n```yaml\nacknowledge:\n  - warning: conflict-displacement\n    \
                 subject: path:/etc/systemd/zram-generator.conf\n    digest: <the digest the \
                 refusal prints>\n    because: the machine's swap is sized for its database, not \
                 atomos's default\n```\n\nThe build's record keeps the conflict, its claims and the \
                 acknowledgement that answers it (`conflicts` and `warnings`), for `atomos doctor`, \
                 the publication's plan and the fleet.";

    /// What an addition takes where it runs is bounded by what it may do,
    /// not derived -- a command whose effect is unread, a program whose
    /// configuration no reader of atomos's reads -- and meets what atomos
    /// holds (decision 0276 point 6): never passed as safe.
    CONFLICT_UNKNOWN = "conflict-unknown", Security, Held(Medium), Tree,
        Some("object the addition claims, in decision 0275's spelling -- `control:clock`"),
        "An addition may take what atomos holds, and what it takes is not known",
        says: "What an addition takes when it runs cannot be derived -- a build-time command whose \
               effect no reader lifts into declared resources, a program whose configuration atomos \
               has no reader for -- and only its bound is known: what its unit lets it do. That \
               bound meets an object atomos holds ([decision \
               0276](../decisions/0276-conflicts-one-judgement-over-claimed-objects.md), point 6). \
               Said once for each root cause, with the objects, its why-path and its ways out, by \
               the command that first knows the addition. No addition is known only by its bound \
               yet: the readers that give one -- a copy into a directory of fragments atomos \
               composes, a command's effect -- come with roadmap M3.164 and M3.166.",
        matters: "An unknown is never passed as safe: whether the addition and atomos's component \
                  both work depends on what the addition does, which nobody has read. On the locked \
                  core an unknown is a [contradiction](contradiction.md), refused: atomos would \
                  vouch for what it cannot know.",
        remedy: "Declare what the addition takes, so that it is derived rather than bounded -- its \
                 resources, its sockets, its files -- or narrow what its unit lets it do until its \
                 bound meets nothing atomos holds. Where neither can be done and the addition is \
                 right anyway, acknowledge it with why, naming the object and the digest of the \
                 facts the refusal prints; the acknowledgement lapses the day those facts change.";

    /// An addition would take what atomos holds, and nothing runs or
    /// activates it (decision 0276 point 6, CD-F2 (a)): a note, which
    /// holds nothing.
    CONFLICT_DORMANT = "conflict-dormant", Sense, Information, Tree, None,
        "An addition would take what atomos holds, and nothing starts it",
        says: "An addition claims an object atomos holds -- a port, a bus name, a control -- and \
               nothing runs or activates it: no module, no service, no socket, no bus activation. \
               Said once for each root cause, with the objects and its why-path, so that whoever \
               starts it by hand later knows what it meets. Nothing the configuration declares is \
               dormant yet: every block it writes runs or is laid; the claims a dormant addition \
               makes come with roadmap M3.164 and M3.166.",
        matters: "A sleeping conflict holds nothing: two claims of which one is dormant cannot both \
                  act. The moment something starts the addition, it is judged as running, and the \
                  conflict is a [contradiction](contradiction.md) or a \
                  [displacement](conflict-displacement.md).",
        remedy: "Nothing, while it sleeps. To run it beside atomos's component, bind it so that it \
                 claims nothing atomos holds.";

    /// A dataset's `zfs` block that writes it uncompressed (zfs-tuning
    /// §10.3): it weighs nothing for safety, and is said, as it costs room
    /// and saves no time.
    DATASET_UNCOMPRESSED = "dataset-uncompressed", Sense, Held(Low), Configuration, Some("dataset, as ZFS names it -- `data/odd`"),
        "A dataset is written uncompressed",
        says: "A dataset's `zfs` block writes `compression: off` ([the \
               allow-list](../schema/README.md#storage-says-how-many-disks-never-which)).",
        matters: "It weighs nothing for the machine's safety, and is said all the same (zfs-tuning \
                  \u{a7}10.3) -- LZ4, which every pool's root has, gives up early on data that \
                  does not compress, so writing a dataset uncompressed saves no time on such data \
                  and costs room on every block that would have compressed. A line that costs room \
                  and buys nothing is likelier a mistake than a decision.",
        remedy: "Take the line out, or write `zstd-` and a level where the data is cold and the \
                 disk the bottleneck. Where nothing is to be compressed -- a benchmark that \
                 measures the disks themselves -- acknowledge it with that \
                 reason:\n\n```yaml\nacknowledge:\n  - warning: dataset-uncompressed\n    subject: \
                 data/bench\n    because: the disk benchmark measures raw throughput\n```";

    /// A timezone the copy of tzdata atomos carries does not have (Q-105):
    /// a newer zone is real, and the image's own zoneinfo decides at the
    /// build.
    ZONE_UNKNOWN_TO_THE_BUNDLED_TZDATA = "zone-unknown-to-the-bundled-tzdata", Sense, Information, Configuration, None,
        "A timezone is not one the bundled tzdata has",
        says: "A site's `timezone` names a zone that the copy of tzdata atomos carries does not \
               have (Q-105). `atomos validate` says it at the zone's line, with the release of \
               that copy:\n\n```text\nnote[zone-unknown-to-the-bundled-tzdata]: Europe/Berlinn is \
               not a zone tzdata 2026f has: a zone newer than that copy is real, and the build \
               decides against the image's own zoneinfo -- after the packages are installed. A \
               name is spelled the way the zone directory spells it: Europe/Berlin, \
               America/Sao_Paulo\n```\n\nIt is never acknowledged: the build decides, not this \
               note.",
        matters: "The copy atomos carries is a release of tzdata, and zones are added after every \
                  release: a zone newer than the copy is real, and refusing it would refuse a \
                  correct file. What decides is the image's own zoneinfo, which the build reads \
                  once the packages are installed, and a zone the image does not have either stops \
                  the build there. Until then a misspelt zone and a new one look alike, so \
                  `validate` says what it noticed and stops nothing.",
        remedy: "Read the zone's name against the zone directory's spelling -- a region, a slash, \
                 a city, with underscores for spaces, `America/Sao_Paulo`. Where it is spelt right \
                 and newer than the copy, nothing: the build checks it against the image.";

    /// A program action laid a cron table or an init script, which atomos
    /// does not run: what it says is never done (decision 0326 point 14).
    CRON_OR_INIT_SCRIPT = "cron-or-init-script", Sense, Held(Low), Tree, Some("path"),
        "A program action laid a cron table or an init script, which never runs",
        says: "A program the build ran for an action laid a file for a scheduler atomos does not \
               run: one of cron's tables or periodic directories (`/etc/crontab`, `/etc/cron.d`, \
               `/etc/cron.daily` and the like, `/var/spool/cron`), or a System V init script or \
               its run-level link (`/etc/init.d`, `/etc/rc?.d`, `/etc/rc.local`). It is not \
               kept:\n\n```text\nwarning[cron-or-init-script]: /etc/cron.daily/example-updater is \
               laid for cron, which atomos does not run: what it says is never done. A timer unit \
               is the typed form\n```",
        matters: "What the file says is never done -- atomos runs no cron and no System V init -- \
                  so whoever relies on it is told before the image ships rather than after \
                  (decision 0326 point 14, the study `foreignsoftware`'s D-11a; its lab found a \
                  nightly self-updater in a cron directory, and init scripts beside units).",
        remedy: "Where the work is wanted, declare it as a timer unit or a service of a module; \
                 where it is not -- a self-updater, an init script beside the unit that starts the \
                 same service -- acknowledge it for its path with the reason.";
}
