// SPDX-License-Identifier: Apache-2.0

//! The entries of the catalogue of findings about the run: what a command met
//! on the machine it ran on, or did on its own -- each with the text of its
//! page: what a finding of it says, why it matters and what to do ([`super`]).

entries! {
    RUN;

    /// The Debian this atomos builds on nears the end of its support, or
    /// passed it (round 15's 3.5, decision 0044).
    DEBIAN_SUPPORT_ENDING = "debian-support-ending", Build, Operational, Operation, None,
        "The Debian this atomos builds on nears the end of its security support",
        says: "This atomos builds on one Debian, trixie (round 15's 3.5, [decision \
               0044](../decisions/0044-one-debian-trixie.md)), and Debian's support for it changes \
               on a day near or past: on 2028-08-09 Debian's security team hands it over to LTS, \
               which keeps fewer of its packages, and on 2030-06-30 LTS ends, and with it every \
               security update. Said from 180 days before each, and once it is past.\n\nIt is \
               never acknowledged: it is about the atomos building, not about the configuration.",
        matters: "An image built on a Debian whose security support ends is an image whose \
                  packages stop being fixed. The pin to one Debian is deliberate; a pin with no \
                  end said would be a trap nobody sees close.",
        remedy: "Build with the atomos that builds on the Debian after trixie, once there is one.";

    /// The archive's package indexes could not be read.
    INDEXES_UNREAD = "indexes-unread", Build, Operational, Operation, None,
        "The archive's package indexes could not be read",
        says: "The archive's package indexes could not be read for this build, which installs no \
               packages.\n\nIt is never acknowledged: it is about one build, not about the \
               configuration.",
        matters: "The record names the packages without their checksums.\n\nA build that installs \
                  packages does not warn: it stops. Its programs reach no network, and are given \
                  only what an index the build verified names (\u{a7}15.5), so without the indexes \
                  none of its packages could be installed.",
        remedy: "Build again once the archive can be reached; the warning says why it could not.";

    /// A resolver upstream that did not answer the machine `validate` ran
    /// on: the machine that boots the image is on another network, and its
    /// own claim asks there.
    RESOLVER_SILENT_FROM_HERE = "resolver-silent-from-here", Build, Information, Operation, None,
        "A resolver did not answer the machine the check ran on",
        says: "`atomos validate` asked each resolver in `dns.upstream` about the root servers, all \
               of them at once and each for a second and a half, and one did not answer from the \
               machine it ran on. Said once for each, at its \
               line:\n\n```text\nnote[resolver-silent-from-here]: 192.0.2.1 did not answer from \
               this machine: the machine that boots this image is on a different network than the \
               one that built it, so this is worth knowing and not worth stopping for. The image \
               claims it can reach this resolver, and that claim is checked on the machine \
               itself\n```\n\nAn address that is no address is not this note: the check of the \
               file refuses it.\n\nIt is never acknowledged: it is about the machine `validate` \
               ran on, not about the configuration.",
        matters: "The machine that boots the image is on another network than the one that checks \
                  or builds it, and a resolver that answers there may not answer here -- one \
                  inside the site's network, one a firewall on the way lets through for the \
                  machine alone. Refusing would refuse a correct file; saying nothing would hide a \
                  resolver misspelt or gone. The image claims it can reach each resolver, and that \
                  claim is asked on the machine itself, where the answer means something.",
        remedy: "Where the machine is meant to reach the resolver from a network this one is not \
                 on, nothing. Otherwise read the address against the resolver's own documentation: \
                 a resolver that answers from nowhere answers the machine neither.";

    /// A project with no vault, whose secrets' names `validate` checks
    /// against none: `atomos vault init` makes one.
    NO_VAULT_TO_CHECK_AGAINST = "no-vault-to-check-against", Build, Information, Configuration, None,
        "The secrets' names are checked against no vault",
        says: "The configuration refers to secrets by name, and there is no vault beside the \
               project's file to compare those names with. `atomos validate` and `atomos build` \
               say it once, after the summary -- whose `Secrets` row says how many are named and \
               where the vault would be -- naming the command that makes one: `atomos vault init` \
               where the project has an owner to encrypt it to, and where it lists no \
               administrator yet -- a project checked out as its files alone, an example among \
               them -- `atomos admin init`, which admits the first and makes the vault, since \
               `atomos vault init` refuses such a \
               project:\n\n```text\nnote[no-vault-to-check-against]: the secrets' names would be \
               checked against a vault without a passphrase; examples/office/atomos.project.yaml \
               lists no administrator yet: `atomos admin init examples/office/atomos.project.yaml \
               <your name> --mail <address>` admits you as its first and makes the \
               vault\n```\n\nIt is never acknowledged: it says what the command could not compare, \
               and warns of nothing.",
        matters: "Where the project has a vault, its entries' names are read without its \
                  passphrase, and each name the configuration refers to is compared with them: a \
                  reference to a secret the vault does not hold is found when the configuration is \
                  read. Where it has none, that comparison is not made. That is the ordinary state \
                  of a project just begun, not a fault of the configuration, so it is a note and \
                  stops nothing.",
        example: {
            shows: "The office example's gateway, whose project has no vault yet: the names of its secrets are checked against none, and the note says how to make one.",
            listing: "examples/office/gw01.atomos.yaml",
            said: "Validate examples/office/gw01.atomos.yaml \u{b7} 6 steps
...
note[no-vault-to-check-against]: the secrets' names would be checked against a vault without a passphrase; examples/office/atomos.project.yaml lists no administrator yet: `atomos admin init examples/office/atomos.project.yaml <your name> --mail <address>` admits you as its first and makes the vault
...
note: what each means and what to do: https://atomos.ts13.de/manual/reference/warnings/<id>.html, for no-vault-to-check-against, clients-isolated-on-a-wire, control-plane-at-the-switch, data-without-backup, unlock-key-without-escrow, instance-root-not-made, unbuilt-network-sockets, unbuilt-tpm-staging, unbuilt-journal-sealing
",
        },
        remedy: "Make the project's vault once its secrets are to be kept, by the command the note \
                 names: `atomos admin init <project file> <your name> --mail <address>` where the \
                 project lists no administrator yet, which makes the vault with the first; `atomos \
                 vault init <project file>` where it has one. Until then, nothing.";

    /// A check of a reading that builds no image whose place holds the
    /// value of a variable whose command it did not run (R139-7): judged
    /// by the build, which runs it.
    WAITS_FOR_THE_BUILD = "waits-for-the-build", Build, Information, Configuration, None,
        "A check waits for a command's value the build runs",
        says: "A variable filled by a `command` is run by whoever builds an image -- `atomos \
               build`, `atomos test`, `atomos install`, `atomos publish` -- and by no other command \
               (R139-7). `atomos validate`, `atomos diff`, `atomos doc` and the editor read the \
               configuration with a stand-in in its place, which names the variable, and say the \
               variable as a command's value not run here. Where a check refuses what stands at \
               such a place -- a port that reads no number, a name that is no name -- the refusal \
               is not the configuration's: it is said once, at its line, with the check that \
               waits:\n\n```text\nnote[waits-for-the-build]: a value holds `${release}`, a \
               command's value, not run here: what it is checked by waits for the build, which runs \
               the command -- gw.atomos.yaml:7:11: services.web.port: invalid type: string \
               \"<release: a command's value, not run here>\", expected a port -- the value \
               `${release}` put in here\n```\n\nA check that refuses only what stands at such a \
               place goes on to the next: the machine's other checks are made, and a refusal one of \
               them finds fails the command as always. Where the machine's file cannot be read at \
               all for such a value -- a field whose type the stand-in is not, a number, a list -- \
               what is checked of what was read waits with it, and the command says so of the \
               machine instead of its summary; it fails only where something else refuses. Each \
               other machine of the project is judged by what it is told of the others: it waits \
               with that file only where it is told a fact of it, and its own refusals are said all \
               the same. A refusal that waits is never said as a refusal of another machine's file \
               ([another-machine-refused](another-machine-refused.md)). Where a report of the \
               findings is asked for (`--report sarif=<file>`), each is written as a note at its \
               line, as it is said.\n\nThe project's own checks are made of its file whatever its \
               machines' files hold: each workload's dashboards and its security documents. Those \
               that read the machines' files too are made by no command while one of them waits -- \
               the workloads' findings and their observation plan. Where a check waited, an \
               acknowledgement no finding answered is not refused either: the waiting check may \
               raise its finding. One would be held to a single machine's checks only where its \
               finding is told apart by the machine it is raised of, and no finding is: its subject \
               names a pool, a network or an account, whatever machine is named alike. `atomos \
               validate` says each such check by name, in a summary of its own, *The project's \
               checks not made*.",
        matters: "In a project several administrators share, a `command:` one of them writes would \
                  otherwise run with another's rights on that person's computer at their next \
                  `validate`, `diff` or keystroke in an editor. So a reading that builds nothing \
                  runs nothing, and a check whose verdict depends on a value nobody has is not \
                  judged on a stand-in: refusing would refuse a correct file, and passing would \
                  pass one the build refuses. Saying it keeps both apart from the checks that were \
                  made.",
        remedy: "Nothing, where the value the command prints is right for the field. A machine's \
                 check that waited is made by `atomos build`, which runs the command and reads the \
                 machine again with what it prints. The project's checks *The project's checks not \
                 made* names are made by no build: `atomos validate` makes them, and every check \
                 besides, once each value they wait for is written as a literal or read from a file \
                 (`value:` or `file:`), which every command reads.";

    /// A directory a killed build left beside the build sandbox, which this
    /// build could not take away: files under subordinate ids, which only
    /// the package path's sandbox removes, where that sandbox cannot run --
    /// under `no_new_privs` (roadmap M24.6). Left where it is, and
    /// the build goes on.
    SANDBOX_LEFTOVER = "sandbox-leftover", Build, Operational, Operation, None,
        "What a killed build left beside the sandbox could not be taken away",
        says: "A directory beside the build sandbox, by its path: what a package build that was \
               killed left there, files under the subordinate ids the package path's sandbox maps \
               ([decision 0055](../decisions/0055-packages-extracted-and-installed-by-dpkg.md)), \
               which this build's warden could not take away with the builder's own id alone -- \
               and why -- and why a warden given those ids, the one thing that could, cannot start \
               here: most often `no_new_privs`, set in an agent's session or a unit with \
               `NoNewPrivileges=yes`, where `newuidmap` maps nothing.\n\nIt is never acknowledged: \
               it is about this build machine, not about the configuration.",
        matters: "The directory is no part of any image, and a recipe builds in a namespace of the \
                  builder's own id beside it (roadmap M24.6): the build goes on. But it takes \
                  space, and it stays until something removes it -- a build that leaves something \
                  behind without a word is one nobody cleans up after.",
        remedy: "Remove the directory as root -- the warning gives the command, `rm -rf` and its \
                 path -- or run one build where the subordinate ids can be mapped (a login shell, \
                 a service without `NoNewPrivileges=yes`), which takes it away itself.";

    /// A file of the project's directory nothing the build reads, which a
    /// version of the project leaves out (decision 0375): said by
    /// `validate` of every machine of the project.
    PROJECT_FILE_UNREFERENCED = "project-file-unreferenced", Build, Information, Configuration, None,
        "A file in the project's directory is read by nothing",
        says: "`atomos validate` of every machine of a project -- the project's directory or its \
               file named, or nothing named in its directory -- lists each file of the project's \
               directory that nothing the build reads is, and each source the build reads from \
               outside the project, once, after the \
               summaries:\n\n```text\nnote[project-file-unreferenced]: nothing the build reads is \
               notes.txt: a version of the project holds what the build reads alone, and leaves it \
               out; the build reads /etc/passwd from outside the project: a version of the project \
               holds what is inside it alone, and leaves it out\n```\n\nWhat the build reads is the \
               project's file and its machines' files, the lock list, every file a variable reads, \
               every source a machine copies, every file a test lays and every file a test's \
               request carries, and what the check reads beside them: every security document of a \
               copy or a workload and every dashboard of a service or a workload ([the project \
               store](../../manual/src/concepts/the-project-store.md)). The replica, the admission \
               register, the brake's records, the vault and the keys beside the project's file are \
               never a version's and are not listed, nor is a Git repository a person keeps over \
               the directory, nor the files Git reads from it -- `.gitignore`, which `atomos init` \
               writes so that the keys are ignored, `.gitattributes` and `.gitmodules`. A README \
               and a licence file (`README`, `LICENSE`, `LICENCE`, `COPYING`, with or without an \
               ending) are never called unread either, and a settings file beside the project \
               (`<machine>.settings.yaml`) is named with how it is used: read only when a build is \
               given it by `--settings`. Where a version of the project cannot be taken at all -- a \
               source in the place of the replica, the admission register, the brake's records, the \
               vault or the keys, or in a Git repository -- the note says that instead, with why. A \
               copied link that leads out of the project never gets this far: the check refuses it, \
               naming the link and its target, since a version holds a link inside the project \
               alone.",
        matters: "A version of the project holds exactly what the build reads (decision 0375): \
                  there is no ignore file to get wrong, and nothing else is taken. A file nothing \
                  reads stays in the directory and out of every version, so another administrator \
                  never sees it; said here, it is left out with a word rather than silently.",
        remedy: "Nothing, where the file is yours alone -- notes, a draft. Where the build was to \
                 read it, name it where it belongs: a copy's `from`, a test's file, a variable's \
                 `file`. Where a source from outside the project is to travel with it, move it into \
                 the project's directory and name it there.";

    /// Something built was not kept in the cache: the next build makes it
    /// again.
    NOT_KEPT = "not-kept", Build, Information, Operation, None,
        "Something built was not kept in the cache",
        says: "A step's result or an index was built but not kept in the cache.\n\nIt is never \
               acknowledged: it is about one build, not about the configuration.",
        matters: "The image is the same either way; the next build does the work again. A build \
                  that caches nothing looks exactly like one that is slow for a reason nobody can \
                  see.",
        remedy: "See why in the note -- a full disk, a cache directory somebody else owns -- and \
                 mend that.";

    /// A publication pushed and proven its version, and could not take
    /// away a version its store no longer keeps (decision 0098): kept a
    /// while longer, tried again by every later publication.
    NOT_PRUNED = "not-pruned", Build, Information, Operation, None,
        "A version the publication store no longer keeps could not be taken away",
        says: "`atomos publish` pushed the version, and the machine runs it, marked good: the \
               publication succeeded. Afterwards it prunes the store of versions beside the \
               machine's keys ([decision \
               0098](../decisions/0098-versions-pushed-without-a-management-server.md)) -- every \
               version but each generation's barrier and the newest -- and one of them, or what an \
               earlier prune left of one, could not be taken away. The note names the path and \
               what the system said.\n\nIt is never acknowledged: it is about one publication on \
               one machine, not about the configuration.",
        matters: "Nothing is wrong with the machine or the push. A version is taken away whole: \
                  renamed first to `<version>.gone`, a name nothing reads as a version, and only \
                  then removed. So a removal that stops part of the way -- a file that cannot be \
                  removed, a disk that refuses -- leaves either the version whole under its own \
                  name, kept a while longer, or a directory under `.gone` that no publication \
                  reads. Either way the store holds every version it names whole. Left alone, \
                  though, what cannot be removed takes the disk's space for good; and a failure \
                  that persists is one to look at.",
        remedy: "Read the reason in the note -- a file of another owner, a read-only file system, \
                 a full disk -- and mend it. Every later publication tries again, and says it \
                 again for as long as it cannot; a directory under `.gone` may also be removed by \
                 hand, as nothing reads it.";

    /// A version the publication store keeps whose record names it and
    /// whose generation does not read -- a record without the package
    /// atomos's release is read from: passed over by the chain and the
    /// prune, and said naming its directory and why (decision 0098).
    VERSION_PASSED_OVER = "version-passed-over", Build, Operational, Operation, None,
        "A version the publication store keeps was passed over: its generation does not read",
        says: "`atomos publish` reads every version its store keeps beside the machine's keys \
               ([decision 0098](../decisions/0098-versions-pushed-without-a-management-server.md)) \
               to plan the pushes that bring the machine to the version published: each version's \
               generation decides which versions are barriers. A version kept under its own name, \
               whose record names it, carries no generation that reads -- its record holds no \
               `base-files`, the package atomos's release is read from while images are laid from \
               Debian, or holds it at a version that is no release. The warning names the \
               version's directory and what was read.\n\nIt is said with the publication, never \
               acknowledged: it is about one version the store keeps, not about the configuration.",
        matters: "Where a version stands among the generations is known only from its record. One \
                  that does not read can be neither pushed nor taken for a barrier, and no prune \
                  takes it away; passing it over in silence would leave a version in the store \
                  that no publication uses, and a barrier the chain does not know of. So the \
                  publication goes on without it and says so each time.",
        remedy: "Take the version's directory away, and publish a build of the version again, so \
                 that its record says its generation as every build of this atomos writes it.";

    /// Packages of a project's lock that run a script when they are
    /// installed -- npm's `install` scripts, node-gyp's native build --
    /// whose scripts stay off: nothing runs, and a script runs only where
    /// the project's command allows its package by name (decision 0326
    /// point 21, `atomos_engine::ecosystem`).
    INSTALL_SCRIPTS_OFF = "install-scripts-off", Build, Information, Operation, None,
        "Packages of the project's lock have install scripts, which stay off",
        says: "A project's command builds with the packages its ecosystem's own lock pins -- an \
               npm project's `package-lock.json` -- and atomos fetches each of them before the \
               command runs without a network ([decision \
               0326](../decisions/0326-a-project-s-build-time-commands.md), point 21). Some of \
               them run a script when they are installed: npm's lock marks each \
               `hasInstallScript`, for a `preinstall`, `install` or `postinstall` script or a \
               `binding.gyp` that node-gyp compiles. The note names every such package once, by \
               its name in the registry, whatever versions of it the lock holds.\n\nIt is never \
               acknowledged: nothing runs that the note is about.",
        matters: "Every script is off: the command's environment sets npm's `ignore-scripts`, so \
                  none of these runs. Most such scripts are optional -- a notice, a download of a \
                  prebuilt binary that cannot reach a network -- and the package works without \
                  them; npm's mark also names packages whose only script is the native build they \
                  ship prebuilt. A native module that node-gyp compiles from its sources does not \
                  work without it, and the command that loads it fails there. The note says which \
                  packages those can be, so that a failure of the command points at its \
                  cause.\n\nnpm's switch reaches further than the packages' scripts: it also skips \
                  the project's own `prepare` and `postinstall` during `npm ci`, and the `pre` and \
                  `post` scripts around `npm run <name>` -- the script named itself still runs. A \
                  project that needs one of those names it in its command (`npm run prebuild && \
                  npm run build`).\n\nAllowing a script is a change of what runs, and so a held \
                  finding of its own: the project's command allows one package at a time by its \
                  name, so that a new dependency's script never runs on a consent given for \
                  another. An allowed script runs inside the command's own sandbox, without a \
                  network, its bytes held to the same rules as everything the command lays \
                  (decision 0326, points 13, 14 and 18). It is never an installation program \
                  atomos runs.",
        remedy: "Nothing where the project builds. Where its command fails loading one of the \
                 packages named, allow that one package's script in the command, with the reason \
                 -- or replace the package by one that needs none.";

    /// A build from a record of an atomos built from a tree that was not its
    /// commit, which this atomos's own mark equals (decision 0068): taken,
    /// and the mark does not show the changes beneath it to be the same.
    RECORD_OF_A_DIRTY_BUILD = "record-of-a-dirty-build", Build, Operational, Operation, None,
        "The record was built by an atomos whose tree was not its commit",
        says: "`atomos build --from-record` read a record whose atomos was built from a tree that \
               was not its commit: its commit has `-dirty` after it. This atomos says the same \
               commit with the same mark, so the record is taken ([decision \
               0068](../decisions/0068-every-program-names-its-commit.md)).\n\nIt is never \
               acknowledged: it is about one build, not about the configuration.",
        matters: "A commit names one tree; the mark names none. The atomos that wrote the record \
                  and the one that reads it may each hold changes no commit names, and not the \
                  same ones, so the build is not shown to be the record's again. A record whose \
                  atomos did not know its commit at all, or a build by an atomos that does not \
                  know its own, is refused instead: there is nothing to hold it to.\n\nThe record \
                  is taken because a developer builds from a tree with changes in it, and tests \
                  what it builds.",
        remedy: "Nothing, for a build that tests a change. For a build that is to be made again, \
                 build it with an atomos built from a commit with nothing changed: its record \
                 names that commit, and a build from it raises no warning.";

    /// A unit a plain package's script enabled, left disabled: a plain
    /// package brings programs, and a service runs only through a module
    /// (Q-398).
    PACKAGE_UNIT_DISABLED = "package-unit-disabled", Build, Information, Operation, None,
        "A package's unit is left off: a service runs only through a module",
        says: "A package of the configuration's `packages` list -- or one such a package depends \
               on -- ships a unit to be enabled -- its `[Install]` section asks to be linked in, \
               as its maintainer script enables it -- and the image's preset leaves that unit off. \
               It names the package, the unit, the package that ships the unit where that is \
               another, and the module that runs the unit, where atomos has \
               one:\n\n```text\nnote[package-unit-disabled]: network-manager brings \
               wpa_supplicant.service (from wpasupplicant); it is left disabled -- the `drivers` \
               module runs it\nnote[package-unit-disabled]: iperf3 brings iperf3.service; it is \
               left disabled -- no module runs it yet\n```\n\nIt is never acknowledged: it says \
               what the build did, and warns of nothing.",
        matters: "A plain package brings programs; a service runs only through a module (Q-398). \
                  Debian's scripts enable a package's services, sockets, timers and path units as \
                  the package is installed: on a machine somebody administers that is Debian \
                  deciding for them; on an image built from a configuration it is a daemon nobody \
                  declared, confined by nothing, logging where its package says, on every machine \
                  the image boots. So the image's preset enables what a module runs and disables \
                  every other unit, systemd's own kept, and after every install the build applies \
                  it to the units the packages ship ([the package \
                  facility](../modules/apt.md#a-plain-package-brings-programs)). The note is read \
                  from the same preset.\n\nAn operator who wrote a package under `packages` may \
                  expect its running service. The note says that there is none, and where the \
                  service comes from instead. Where a module of the configuration runs or decides \
                  the unit -- an `ssh` block beside `openssh-server`, say, or the `ssh` module's \
                  step that closes the server's configuration where no block is, and says that an \
                  `ssh` block runs it -- or a module's step asked for the same package by name -- \
                  a [`services`](../modules/services.md) entry, which runs its program as a unit \
                  of its own -- there is nothing to say, and the build says nothing.\n\nIt is said \
                  by `atomos build`, from the finished image -- each unit a package ships whose \
                  `[Install]` section names something to link it into, held to the image's preset \
                  -- so a step taken from the cache says it as well. `atomos validate` does not: \
                  what a package ships is known only from the package, and validate reads no \
                  package's.",
        remedy: "Nothing, where the programs were what was wanted. Where the service was: use the \
                 module the note names. Where it says that no module runs the unit yet, the \
                 machine cannot run it through a package alone; a service of the operator's own is \
                 a [`services`](../modules/services.md) entry, which installs the package and runs \
                 its program under a unit atomos writes.";

    /// A component's line that asks for a kernel module the machine keeps
    /// from loading -- an alias, a command in its place, its options --,
    /// left inert: the module stays blocked (the coordinator's ruling on
    /// decision 0276 point 2, 2026-12-29; roadmap M3.164).
    BLOCKED_MODULE_ASKED_FOR = "blocked-module-asked-for", Build, Information, Operation, None,
        "A component asks for a kernel module the machine blocks, which stays blocked",
        says: "A file a component of the image ships into `modprobe.d` asks for a kernel module the \
               machine keeps from loading -- one the kernel's command line blocks on every image \
               (`module_blacklist=`), or one a line that takes effect `blacklist`s -- and the \
               module stays kept from loading. It names the component's file, the module, who keeps \
               it from loading, and what the component \
               loses:\n\n```text\nnote[blocked-module-asked-for]: /usr/lib/modprobe.d/x.conf \
               (shipped by a component) asks for the module dccp, which the kernel's command line \
               (module_blacklist=) keeps from loading: a request its alias leads there loads \
               nothing\n```\n\nWhat the component loses, by its line:\n\n| The line | What it loses \
               |\n|---|---|\n| an `alias` that leads a request to the module | the request loads \
               nothing |\n| an `install` that runs a command in the module's place, the command \
               line blocking it | the command runs, and no load of the module it asks succeeds |\n| \
               `options` of the module, the command line blocking it | they set nothing |\n\nA \
               `blacklist` only keeps a module from a request by an alias and from the modules \
               loaded at boot: a request by the module's own name still loads it, so an `install` \
               and `options` of a module a file `blacklist`s are judged as any other line.",
        matters: "A module the machine's owner blocks stays blocked: atomos's own blocklist, which \
                  every image's command line carries, is the owner's word, and no component's file \
                  takes it back (the coordinator's ruling on [decision \
                  0276](../decisions/0276-conflicts-one-judgement-over-claimed-objects.md) point 2, \
                  2026-12-29; roadmap M3.164). A distribution's component ships its files for every \
                  machine it runs on, and asks for what a machine of atomos's may block; where what \
                  it asks only adds a way to the module, the component works without it, and the \
                  build says what it lost. Where the component cannot work without the module -- it \
                  names the module in `modules-load.d`, and its loader fails at every boot -- the \
                  image is refused instead, naming both.\n\nIt is said by `atomos build`, from the \
                  finished image; `atomos validate` does not, as what a package ships is known only \
                  from the package.",
        remedy: "Nothing, where the module was blocked for a reason that holds. Where the machine \
                 needs the module, the block is the thing to change, not the component's file.";

    /// A directory laying a package's archive made below a symbolic link
    /// that names nothing yet, so that the package's member could be laid:
    /// one no package laid, said with the package, its member and the link
    /// (M3.253).
    DIRECTORY_MADE_FOR_A_LINK = "directory-made-for-a-link", Build, Operational, Operation, None,
        "A directory was made where a package's link names nothing",
        says: "Laying the essential packages' files into the empty tree ([the \
               root](../build/packages.md)), a member's path went through a symbolic link -- laid \
               by that package or by one before it -- whose target was not there, and the build \
               made a directory on the way so that the member could be laid. It names the \
               directory, the package, the member, the link and what the link names, once for each \
               directory made:\n\n```text\nwarning[directory-made-for-a-link]: /usr/bin made for \
               dash_0.5.12-12_amd64.deb's /bin/dash: the link /bin names usr/bin, which was not \
               there\n```\n\nIt is never acknowledged: it is what the packages met, not what the \
               configuration describes.",
        matters: "A path is laid where the machine's kernel would find it, through the links laid \
                  before it (`Rootfs::resolve`). A link that names nothing has no place to lay \
                  below it; making the directory it names is what a write through the link on a \
                  machine would need first. But it is a repair of what the packages shipped, and a \
                  repair is never kept in silence: the directory has the mode of a directory \
                  nobody described (`0755`), and a package laid later that names the same \
                  directory decides what it is from then on.\n\nDebian's merged `/usr` meets it: \
                  base-files ships `/bin` as a link to `usr/bin`, and a package laid before \
                  base-files that names its programs under `/bin` finds no `/usr/bin` yet. It is \
                  said by `atomos build`, also when the step that laid the root came from the \
                  cache.",
        remedy: "Nothing, where the directories are merged-`/usr`'s, which base-files names as it \
                 is laid. Laying merged-`/usr`'s directories before any package, and refusing a \
                 member below a link that names nothing from then on, is the follow-up of roadmap \
                 row M3.253, which belongs to the environment's own bootstrapper \
                 (00-debianenvironment). For a directory the finding names below any other link, \
                 the package that ships the link is the one to look at.";

    /// A program the build ran in its sandbox left a process running as
    /// it ended -- an agent, a daemon its script started --, which ended
    /// with it (roadmap M15.93, the study's D-17).
    COMMAND_LEFT_A_PROCESS = "command-left-a-process", Build, Operational, Operation, None,
        "A program the build ran left a process running, which ended with it",
        says: "A program the build ran in its sandbox -- dpkg and the scripts of the packages it \
               installs, a recipe's tools, a cache builder, a project's command -- had started a \
               process that was still running when the program ended. The build ended that process \
               with it, and says the program and the process by its command \
               line:\n\n```text\nwarning[command-left-a-process]: /usr/bin/dpkg left \
               /usr/bin/gpg-agent --homedir /root/.gnupg --use-standard-socket --daemon running, \
               which ended with it\n```\n\nIt is shown and logged, never acknowledged, and kept \
               out of the image's record: it is about what one build's programs did, not about the \
               configuration or the image.",
        matters: "A program action's processes end with it (roadmap M15.93, the `foreignsoftware` \
                  study's D-17): what it left running -- an agent a script started, a daemon a \
                  package's script started although the image never runs it there -- would \
                  otherwise go on writing into the tree while the next program runs, or while the \
                  tree is read back, and what it wrote would depend on when it was stopped. So the \
                  sandbox ends every process a program left as the program ends: `SIGKILL` to \
                  every other process of the programs' PID namespace, sent by the kernel to all of \
                  them at once, and each reaped before the next program starts.\n\nA process that \
                  was ending as its program ended -- it had given its memory back, its command \
                  line with it, and proc(5) did not show it ended yet -- was not left running, and \
                  is no finding. Whether a process a program started is still there at that moment \
                  is chance, so the finding is said by the build and in its log, and the image's \
                  record, which two builds of one configuration share, does not hold it.\n\nWhat \
                  the process was there for did not happen in the build, and nothing it was to \
                  write is in the image. That is the point of the warning: a step that depends on \
                  a process staying up is one that does not do in the build what it says.",
        remedy: "Nothing, where the process was an agent or a daemon that had no business running \
                 in a build -- `gpg-agent` started by a key's import, a service a package's script \
                 started. Where a step's work needed it, the step is one that cannot be built this \
                 way: a service of the image is started by the machine that boots it, never by the \
                 build.";

    /// A write of several files -- a project's file and its vault -- that a
    /// crash cut short, finished by this command from its journal (decision
    /// 0101).
    WRITE_FINISHED = "write-finished", Build, Information, Configuration, None,
        "A write of several files that a crash cut short was finished",
        says: "A command that writes several files at once -- `atomos admin add` and `remove` \
               write the project's file and its vault, `atomos key rotate administrator` the \
               administrator's key files too -- was cut short by a crash or a forced stop between \
               two of them, and this command finished that write before it read anything. It names \
               each file it gave the text the write was to give \
               it:\n\n```text\nnote[write-finished]: a write that a crash cut short was finished \
               as its journal recorded it, before anything was read: \
               /srv/office/atomos.project.yaml given the text it was to have\n```\n\nIt is never \
               acknowledged: it says what the command did, and warns of nothing.",
        matters: "A write of several files records them first in a journal beside the first, \
                  `.atomos-edit.<id>.journal`, with the digest of what each held and of what it is \
                  to hold, sealed under a key of the user's own ([decision \
                  0101](../decisions/0101-the-configuration-editor.md)). From the moment the \
                  journal is in place the write is the whole of it: the next atomos command that \
                  reads a configuration of that directory, or writes there, gives each file that \
                  still holds what it held its new text, and takes the journal away. Only a \
                  journal sealed under the key of the user who runs the command is finished; any \
                  other is left, and said as [`write-foreign`](write-foreign.md). Done silently, a \
                  person would not know that the command they ran before did not end as it said; \
                  so it is said, once.",
        remedy: "Nothing: the write is the one the command cut short was making, and the files now \
                 say what it meant them to say. Where a file of it was changed by hand after the \
                 crash, nothing is finished and the command refuses, naming the file and the \
                 journal: put back every file the journal names as the repository has it, then \
                 remove the journal.";

    /// The machine a build or `atomos doctor` runs on short of a
    /// requirement of a build that warns -- room in the cache below a first
    /// build's, memory below a cold build's peak, the clock not
    /// synchronised, the archive not answering -- each by its id in the one
    /// requirements table (Q-318, M15.54): what one operation met on the
    /// machine, not the configuration (decision 0154).
    BUILD_MACHINE_SHORT = "build-machine-short", Build, Operational, Operation, None,
        "The machine falls short of what a build needs",
        says: "A requirement of a build machine that warns is short here: the room on the cache's \
               file system below a first build's, the memory available below a cold build's peak, \
               the clock not synchronised -- at every build's start -- or the archive not \
               answering, which `atomos doctor --for build` asks. Each is said with its id in the \
               one requirements table, what was found and what to \
               do:\n\n```text\nwarning[build-machine-short]: build.space: the cache at \
               /home/ada/.cache/atomos has 6.4\u{a0}GB free, and a first build of a project takes about \
               10\u{a0}GB -- free room on the cache's file system, or put the cache on another with \
               --cache or XDG_CACHE_HOME\n```\n\nA requirement that refuses -- below 2 GiB of \
               room, a sandbox that cannot be set up -- is no warning: the build is refused, \
               naming the requirement (where the sandbox cannot be set up, at its first package \
               step not in the cache), and the doctor exits 4.\n\nIt is never acknowledged: it is \
               about the machine the command ran on, not about the configuration.",
        matters: "What a machine needs to build images is one table, which the build's start, \
                  `atomos test` and `atomos doctor` judge alike (Q-318, [building atomos, section \
                  7](../building.md#7-what-the-machine-needs)). A shortfall that does not stop the \
                  build still makes it slower, or likely to end in a full disk or a judgement by a \
                  wrong clock; said once at the start, it is known before the build's minutes are \
                  spent.",
        remedy: "What the requirement's row says: free room or move the cache, give the build more \
                 memory, let a time daemon synchronise the clock, or let the machine reach the \
                 archive through the proxy the environment names.";

    /// A link a program action laid that starts, names or masks a unit,
    /// taken back: a service runs only as its module enables it (Q-398,
    /// decision 0326 point 14).
    ENABLEMENT_TAKEN_BACK = "enablement-taken-back", Build, Information, Tree, None,
        "A unit a program action enabled is left as its module decides",
        says: "A program the build ran for an action laid a link that starts a unit -- in a \
               `.wants`, `.requires` or `.upholds` directory --, names it again as an alias, or \
               masks it, beside the system's units. The link is taken \
               back:\n\n```text\nnote[enablement-taken-back]: \
               /etc/systemd/system/multi-user.target.wants/example.service starts, names or masks \
               example.service: taken back, as a service runs only as its module enables it \
               (Q-398)\n```",
        matters: "A service runs only as its module enables it (Q-398): enabling a unit is a \
                  decision of the configuration, which a module's typed declaration makes, never a \
                  side effect of a program run in the build (decision 0326 point 14). The unit \
                  file itself is lifted as a unit, which the module that runs it enables.",
        remedy: "Nothing, unless the unit is meant to run: then enable it as its module does, by \
                 the configuration.";
}
