# files

## Summary

What the operator shipped beside the configuration, copied into the image byte
for byte. It is the escape hatch for everything no module covers yet, and a
deliberately narrow one: a path in, a path out, and the metadata the
destination needs. No templating and no inline content, because a configuration
that carries payload stops being readable at a glance. Each entry is one step.

## Parameters

| Field | Type | Default | Required | Meaning |
| --- | --- | --- | --- | --- |
| `files[].from` | path | — | yes | A file of the project, by its path from the configuration file. Never absolute, no `..` component, and no link on its way leading out of the project: a configuration takes no file from the build machine, and a secret file is the vault's |
| `files[].to` | absolute path | — | yes | Where it goes in the image. Absolute and normalised: no `.` or `..`, no doubled or trailing slash |
| `files[].mode` | string | Git's: `0644`, or `0755` where Git records the source executable (untracked: where its owner may execute it) | for an untracked source private on disk | Octal and quoted, `"0644"`: YAML reads an unquoted `0644` as octal or as decimal by its version, so a number is refused as the file is read (Q-337). The symbolic form `ls` prints, `rw-r--r--`, and relative forms such as `u+x` are refused |
| `files[].owner` | name | `root` | no | A name has to be an account the image will have: one declared under `users`, one every Debian image has, or one a package creates ([below](#pitfalls)). A number is refused (Q-337) |
| `files[].group` | name | `root` | no | A name has to be `root`, a declared account's own group, or a group a declared account joins. A number is refused (Q-337) |
| `files[].recursive` | boolean | `false` | no | Copy a whole directory tree rather than one file |
| `files[].dot_files` | boolean | none | with `recursive` | Whether names beginning with a dot come along. Required with `recursive: true`, refused without it |
| `files[].replaces_atomos` | boolean | `false` | no | That this copy replaces a file atomos writes of its own accord — the one way past "one file, one writer", and only for one named file (Q-099). Refused where the hardening lives, over a file another block describes -- the project's own `tests:` excepted, which check its copy (Q-099 as amended 2026-12-28) --, with `recursive`, and where atomos writes nothing |
| `files[].security_documents` | list of paths | none | no | What the supplier of what this copy brings in says of it ([decision 0281](../decisions/0281-what-software-s-suppliers-and-tools-say-about-it.md), R3): its bill of materials and its statements on vulnerabilities, each a path resolved as `from` is and read by its content -- CycloneDX's JSON 1.4 to 1.7, or OpenVEX 0.2.0. Each named once. [Below](#a-suppliers-documents) |
| `files[].security_documents` | list of paths | none | no | What the supplier of what this copy brings in says of it ([decision 0281](../decisions/0281-what-software-s-suppliers-and-tools-say-about-it.md), R3): its bill of materials, its statements on vulnerabilities, and what a scanner of the project's own found in it, each a path resolved as `from` is and read by its content -- CycloneDX's JSON 1.4 to 1.7, OpenVEX 0.2.0, or a SARIF 2.1.0 log. Each named once. [Below](#a-suppliers-documents) |

What a copy carries:

| | |
| --- | --- |
| Contents | Byte for byte, including a file nothing can read as text |
| Mode | The declared one, or Git's: `0755` where the index of the checkout records the source executable -- for a file Git does not record, where its owner may execute it -- `0644` otherwise; never the umask of whoever checked the project out |
| Owner and group | The declared ones, resolved against the **image's** accounts rather than the build machine's, or `root` |
| Directories on the way | Those missing between the owner's home and the copy, the owner's with their own group and `0700`, as the home is, whatever the copy's `group` -- a copy into `~/.ssh` leaves `~/.ssh` the person's; elsewhere root's and `0755` |
| Links | As links. Following one would let a tree pull in whatever it points at |

In a tree, a declared `mode` applies to every **file** as written, and to every
**directory** as `chmod X` takes it: a search bit wherever the mode has a read
bit, because a directory that cannot be searched is one nothing can enter. A
tree declared `"0600"` has `0700` directories and `"0640"` `0750`, so what the
files keep from others the directories keep too, their names included; a
sticky bit is a file's and does not reach a directory.
Without a declared mode every directory a copy makes is `0755`. Owner and
group apply to files and directories alike.

**A reproducible image does not depend on the builder's umask.** Git records
one bit of a file's mode, whether it is executable, and nothing of a
directory's; every other bit on the build machine is the umask of whoever
checked the project out. The same `motd` is `0664` under umask 002, `0644`
under 022 and `0600` under 077, and an image that carried those bits would
differ by who built it
([§13](../../CONTRIBUTING.md#13-reproducibility-and-cache)). So a copy takes
that one bit and nothing else -- as the index of its checkout records it, or,
of a file Git does not record, as its owner's bit on disk says -- and the
cache key does the same: a checkout under another umask builds nothing again. A source's setuid, setgid or sticky
bit never reaches the image; a mode that means a sticky bit writes it, and a
mode with a setuid or setgid bit is refused at its line: no file of an image
raises a privilege ([decision
0325](../decisions/0325-no-file-of-an-image-raises-a-privilege.md)).

**A configuration takes no file from the build machine.** A source is a
file of the project, named by its path from the configuration file -- so that
one project is one image on every computer it is built on, whoever builds it.
An absolute `from` and one with a `..` are refused where they are written; a
relative `from` with a link on its way -- a directory on the way, or a
tree's root -- that names an absolute path, or climbs out of the
configuration's directory, is the same case spelled another way, and is
refused by the input check whatever mode it declares, and wherever the link
would end: a link naming `/home/alice/project/data` leads into the project
on Alice's computer and nowhere on Bob's, so one project would be another
image on each. Every reader of a project's file holds this one rule, the
rule a variable's file is opened by (`RESOLVE_BENEATH`, openat2(2)). A link
named as the source is copied as a link, so where it points is nothing the
build reads; nothing inside a tree is followed, so nothing in a tree is
anywhere but below its root. A secret file or a token is no file of the
project at all: it belongs in the [vault](../schema/README.md#how-the-vault-opens), and each refusal
says both ways (D-20261224-1424-2). A `files` entry whose source is a
vault's entry comes next (roadmap M3.139): the entry is laid at its declared
path when the machine starts, on memory that never reaches a disk, readable
by its declared owner alone unless a wider mode is written, and never in the
image; until then a secret reaches a service as a credential.

**Git's mode never widens what a source withholds.** A source **private on
disk declares its mode**, or the check refuses it before anything is built: a
file not everybody may read -- the group's or the others' read bit missing,
`mode & 0444 != 0444` -- and a directory not everybody may list and enter,
`mode & 0555 != 0555`, anywhere in a tree the copy covers. Git's `0644` or
`0755` would hand out in the image what its owner keeps from somebody here,
an untracked `0600` key or a `0700` directory of them.

The test for "private" is chosen so that **a checkout under umask 002 or 022
never meets it**: Git writes `0664` and `0775`, or `0644` and `0755`, all of
which grant everybody read and search. It is strict at the edge: a group-only
`0640` is refused with `0600`, because nothing on disk tells a file meant for
one group from a checkout under umask 027, and of the two mistakes -- a refused
build that says why, and a file the image gives everybody -- only the first is
seen. A builder under umask 027 checks the project out under 022 or declares
the modes. The default stays `0644` or `0755` either way, so the image never
depends on the umask: the check refuses, it never carries a mode across.

**This does not go through [system-file](system-file.md)**, and that is the
point of the distinction. A system file is one atomos decided the contents of,
so it carries a header saying where it came from. These are the operator's
bytes: a header would corrupt a certificate.

## Prerequisites

None declared; the copies come late in every build, and the plan works out
where from what each step reads and writes (Q-106). Accounts first, because a
copy reads the account files — it may belong to one the configuration declared,
and an owner that does not exist yet is a copy owned by nobody. Every step that
runs a program first too — every package install — because a copy may sit
inside a path a package owns: a package's files are no module's to guard, and one installed afterwards
would replace the copy without a word — dpkg keeps a changed configuration
file, and nothing else. And a copy is what an operator edits most: every step
after a changed one runs again, and among the steps left to choose the plan
puts what a line of the configuration asked for after what every image gets. Before this
order, a changed `motd` rebuilt the example gateway from its firewall onwards,
kernel included, in 65 to 70 seconds
([0023](../measurements/0023-the-copies-last.md)).

The source is read twice. The check step's third level, which `atomos
validate` and `atomos build` both run, looks at it before anything is built —
it is there, it is a file or a directory as `recursive` says, nothing in a
tree lands where the hardening lives, and a copy without a `mode` is neither
outside the project nor, untracked by Git, private on disk — and the step
reads it into its cache key, so editing the file runs the step again rather
than serving what the last build produced ([the cache
key](../build/plan.md#the-cache-key)).

## A supplier's documents

A program the project brings by a copy -- its own, or a supplier's -- may
carry what its supplier says of it: the bill of materials its build wrote
(cargo-cyclonedx, cyclonedx-gomod, Syft) and its statements on
vulnerabilities, VEX -- and what a scanner of the project's own found in
it, a SARIF 2.1.0 log (`CodeQL`'s, Semgrep's). `security_documents`
attaches them to the copy that brings the program in ([decision
0281](../decisions/0281-what-software-s-suppliers-and-tools-say-about-it.md),
R2 and R3). A supplier's program is never refused for having come by
`files` (Q11).

```yaml
# web.atomos.yaml
files:
  - from: ./vendor/shop
    to: /usr/local/bin/shop
    security_documents:
      - ./vendor/shop.cdx.json
      - ./vendor/shop.openvex.json
```

The check step's third level reads each one, and refuses at its line:

| Refused | Why |
| --- | --- |
| a file of no format read | the accepted ones are named: CycloneDX's JSON 1.4 to 1.7, OpenVEX 0.2.0, SARIF 2.1.0. SPDX is read once roadmap M4.110 does |
| a document naming another SHA-256 than the copy's, and not the copy's -- of a tree, none of its files' | it describes other bytes, the release before, typically: both digests are named |
| a document naming a SHA-256, of a copy that holds no file -- a link, copied as a link, or a tree of no file | no bytes of the copy's are any digest's |
| a CycloneDX bill without `metadata.component` | it says of nothing what it describes |
| statements none of which names the copy -- by its SHA-256 -- or a component one of its bills declares | a statement speaks for what it names and nothing else (R4) |
| a document named twice -- `./a.json` and `a.json` are one | |

A document that names no digest at all is taken, and said **unbound** beside
every statement of it; one naming the copy's is **bound**. The build holds
each document again to the bytes the finished image holds of its copy, and
refuses one about others -- the document or the copy changed since the
check. A product of a statement that names a SHA-256 names those bytes
alone: a statement of another build of the same release speaks for no node
of this copy, whatever package URL it gives; of a tree of several files,
one naming one file's SHA-256 speaks for that file, never the tree. A
document named through a link is the file the link leads to, wherever it
is read -- the check, the build and the advisory step read it alike.
Neither says who
wrote it: every one is "author unverified" until a signature is checked
against a root atomos carries (roadmap M4.111). A scanner's log names the
files it analysed -- the project's sources, as a rule, and not the copy --
so it is never refused for naming other digests: bound where it names the
copy's, unbound otherwise.

The image's bill of materials names the copy as a component of the SHA-256
the image holds at its place -- a link copied as a link by its target
(`atomos:target`), with no hash: it has no bytes of its own --, and refers
from it to each document by its
SHA-256 -- `externalReferences` of the type `bom` for a bill,
`exploitability-statement` for statements, `static-analysis-report` for a
scanner's log -- never nesting what a supplier says into what atomos
measured. Its serial number covers those digests:
another document attached is another bill (decision 0046 as 0281 amends it).
The software-advisory step ([the scan](../build/scan.md#a-suppliers-documents))
reads the documents the bill refers to where the machine's configuration
names them, matches what a supplier's bill declares as declared by the
copy's document -- apart from what atomos measured --, and says
each statement beside the finding it speaks of; no statement lowers a
finding there (R5, roadmap M4.108). Of a scanner's log it raises one
finding of the copy per run that leaves results open or did not end, with
how many and of which rules: [`scanner-results-open`](../warnings/scanner-results-open.md),
held until acknowledged, where the run bears on security or correctness or
did not end, [`scanner-results-noted`](../warnings/scanner-results-noted.md)
where it bears on neither (roadmap M4.107). What the log suppresses itself
stays open: a log never lowers a finding.

## Declared ports

None.

## Hardening

Nothing here loosens anything on its own:

- **No privilege bit at all.** A copy without a `mode` takes only the
  executable bit from its source -- Git's, or the owner's on disk of a
  source Git does not record --, so a setuid or setgid bit on the
  build machine never reaches the image — anywhere in a tree either. A mode
  that writes the bit, `"4755"`, is refused at its line, a test's file's as
  well: no file of an atomos image raises the privilege of whoever runs it
  ([decision 0325](../decisions/0325-no-file-of-an-image-raises-a-privilege.md));
  a program that needs more than its caller runs as a service, by its unit,
  and an administrator becomes root through `run0`. When every step has run,
  the build refuses a file that has one anyway
  ([what the finished image may not carry](../build/modules.md#what-the-finished-image-may-not-carry)).
- **Anything anybody may write to.** When every step has run, the build looks
  through the finished tree and refuses a file or directory with the
  world-write bit and no sticky bit
  ([what the finished image may not carry](../build/modules.md#what-the-finished-image-may-not-carry)).
- **Private key material.** The same look refuses a file that begins like a
  private key, because a key in the image is the same key on every machine built
  from the configuration. A secret the machine needs belongs in the vault.

## Tests

For a single file:

| Claim | Level | What is asked | What it proves |
| --- | --- | --- | --- |
| `files:present<to>` | L1 | Is `<to>` there? — asked of the filesystem | The file is there |
| `files:content<to>` | L1 | The file matches its source | `from` reached the image: without it, a copy that took the wrong source would leave no trace. For a copy that replaces a file atomos writes, also that the file is the copy's rather than atomos's: the claim names the `replaces_atomos` line beside `from`'s |
| `files:mode<to>` | L1 | The declared bits — or, with no `mode`, `0755` where Git records the source executable (untracked: where its owner may execute it) and `0644` otherwise (`mode-from-source`, answered where the source is) | The filesystem holds the permissions asked for |
| `files:owner<to>` | L2 | The owner's name, looked up in the image's `/etc/passwd` | The copy belongs to who it should, by the image's own numbering |
| `files:group<to>` | L2 | The group's name, in the image's `/etc/group` | The same, for the group |

For a recursive copy, instead:

| Claim | Level | What is asked | What it proves |
| --- | --- | --- | --- |
| `files:present<to>` | L1 | As above | As above |
| `files:directory<to>` | L1 | Is `<to>` a directory? — asked of the filesystem | The destination is a directory, because `recursive` says so |
| `files:tree<to>` | L1 | The tree matches its source, with the `dot_files` answer that was given | Which files arrived. One claim for the tree rather than one per file: naming the files would mean reading the tree while deriving, and the expectation set would then depend on the machine that derived it ([§13](../../CONTRIBUTING.md#13-reproducibility-and-cache)) |

A tree's mode, owner and group are not claimed. The destination is part of
each claim's name: a copy to `/etc/motd` brings `files:present/etc/motd`,
`files:content/etc/motd` and so on.

Two limits are worth knowing. The comparisons with the source need the build
tree, which a running machine does not have, so the daemon in the image reports
them as answered **elsewhere** — never as passed
([what it can answer](../boot/testd.md#what-it-can-answer-and-what-it-cannot)).
`files:present` and `files:directory` are asked of the filesystem itself rather
than through `test`, whose silence would have read the same either way.

The module's own tests (`crates/atomos-modules/tests/files.rs`) are L1: the
bytes are the bytes, a file that is not text survives, a mode not declared is
Git's whatever umask the source was checked out under (0664, 0600, setuid
4755 and the rest, written in the test's own directory) and a declared one
wins, a copy belongs to `root` unless given to somebody, an
owner is resolved in the image rather than on the build machine, a numeric id
is refused, a tree arrives with its shape and only the dot files it was
told to bring, its directories take a declared mode as `chmod X` does (every
one of the 4096 modes, in `atomos-modulekit`'s tests), and an owner the image does not have is refused rather than
guessed at. The input check's tests (`crates/atomos-config/tests/inputs.rs`)
write the sources it judges: a link on the way and a tree's root linked out of
the project, refused without a mode and passed with one; a link that stays in
the project and a link named as the source, passed; files at `0600`, `0640` and
`0604`, a `0700` directory in a tree, a `0750` root and a private dot file the
copy leaves out or takes along; and a checkout under umask 002 and 022,
`0664`, `0644`, `0775` and `0755`, passed.

## Pitfalls

Most of these succeed at build time and then do nothing, which is why the check
step refuses them, naming every line involved. Each copy, mount, generated
file, service port and access is a claim on an object, and one judgement over
the file's claims finds where two meet ([decision
0276](../decisions/0276-conflicts-one-judgement-over-claimed-objects.md)): the
refusals below for copies, and a service's or an access's port that another
service, another access or one of atomos's programs answers on, are what it
finds, each said once whatever meets whatever.

| Written | Why it is refused |
| --- | --- |
| Two copies to one `to`, in either spelling of it (`/bin/x` is `/usr/bin/x`) | The second wins, and the file does not say which is second |
| A `to` at or under a mount point: a dataset's, or one the kernel mounts fresh -- `/proc`, `/sys`, `/dev`, `/run`, `/tmp` | The copy succeeds and the mount covers it at every boot; one refusal, with the remedy of what covers it |
| `/etc/hostname`, `/etc/localtime`, `/etc/default/keyboard`, `/etc/locale.conf` | A module writes it from the machine's identity fields, and which one survives would depend on the order of the steps |
| `/etc/hosts`, `/etc/vconsole.conf`, `/usr/lib/os-release` and its link `/etc/os-release`, `/etc/machine-id`, `/etc/nftables.conf`, `/etc/atomos/time.yaml` | Every image has them, written by a module; the firewall's ruleset and the time service's file are of the locked core, which `replaces_atomos` never displaces ([decision 0276](../decisions/0276-conflicts-one-judgement-over-claimed-objects.md) point 9) |
| Anything in `/etc/ssh/sshd_config.d/`, `sysctl.d/`, `modules-load.d/`, `modprobe.d/` (`/usr/local/lib`'s included; the image's tree refuses these to every writer but the kernel's realisers, and the check asks its answer, `KernelDirectory::holding`), systemd's unit directories — `system.control` and `system.attached`, which outrank `/etc/systemd/system`, and `/usr/local/lib/systemd` among them — its generator directories, its preset directories (`system-preset`, `user-preset`: `systemctl preset`, from a package's script or at a first boot, enables what they name), the directories it runs programs from at shutdown or around sleep (`system-shutdown`, `system-sleep`), or its `*.conf.d` directories, udev's rule directories (`/etc/udev/rules.d`, and `/usr/lib`'s, `/lib`'s and `/usr/local/lib`'s: a rule there grants a graphics card to the person in front again, decision 0293), and `/etc/ssh/sshd_config`, `/etc/sysctl.conf`, `/etc/modules` or udisks's `/etc/udisks2/mount_options.conf` themselves — the last mounts UDF read-only alone (Q-636) — the account database — `/etc/passwd`, `group`, `shadow`, `gshadow`, which `users` puts together with root locked and no password anywhere —, and OpenSSL's configuration — `/etc/ssl/openssl.cnf` and Debian's `/usr/lib/ssl/openssl.cnf`, which every program's TLS starts from ([`openssl`](openssl.md)) — in a tree as well | Where the hardening lives: these are read in name order, so a file there undoes the baseline, and the hardening has no switch (§12, Q-099). The refusal names the field that says what is wanted there instead — `ssh`, `drivers`, `apps`, `users`, `services` for a preset, a unit's `ExecStop=` for what runs at shutdown or around sleep — and there is no exception for these |
| A file or a link — not a directory, alone or in a tree — above one of systemd's directories or one the kernel is set by: `/usr/lib/systemd`, `/etc/systemd`, `/lib` | It would decide what systemd or the kernel finds below it, so it is one of them (review of archreview-r16 R16-5; decision 0275), as the image's tree refuses it too. A directory there is no harm, and a tree's files below it are held to where they land: `/etc/systemd/network/10-lan.network` is a copy like any other |
| A file of SSH keys in a home -- `~/.ssh/authorized_keys`, or one beside it named so -- in a tree as well | It would grant nothing: `sshd` reads every account's keys from root's file for it under `/etc/atomos/ssh`, written from `ssh.users`, which the refusal names ([decision 0229](../decisions/0229-ssh-keys-are-declared-and-outside-the-home.md)). The rest of `~/.ssh` is the person's to be given |
| An owner or group name the configuration does not create | The file would belong to whatever the name resolved to, which is nobody |

A copy onto any other file a module writes is stopped by the build: one file has
one writer (§11c), and the build names both. **Unless the copy says so**, where
it names the file: `replaces_atomos: true` lets one copy replace one file atomos
writes of its own accord — `/etc/motd`, say, the greeting of an SSH login the
[identity](identity.md) module writes — and the build prints it with its
decisions, every time. It is atomos's component standing down for the
person's file, a displacement: the build holds it as
[`conflict-displacement`](../warnings/conflict-displacement.md), about the file
(`path:/etc/motd`), until the machine's file acknowledges it with why, bound
to the digest of what was displaced by whom ([decision
0276](../decisions/0276-conflicts-one-judgement-over-claimed-objects.md),
CD-F1 (a)); over a file of the locked core it is refused. It is the
configuration's to say and never a command line's; it is refused for a file
another block of the configuration describes (two answers in one file), for a
tree, where the hardening lives, and where atomos writes nothing (a field
claiming what is not so). The project's own tests are no such block: a test
under `tests:` that reads the replaced file checks the project's copy and
writes nothing, so it is no second answer in the file, and the copy stands
beside it -- the reference project's `motd-greets` reads its own greeting so
(the coordinator's ruling of 2026-12-28 on Q-099).

```yaml
# gw01.atomos.yaml
files:
  - from: ./motd
    to: /etc/motd
    replaces_atomos: true
acknowledge:
  - warning: conflict-displacement
    subject: path:/etc/motd
    digest: 5456a00814eecda5b0df93687d8b277a9833721925ce6fd165b45c68612565cf
    because: the greeting is the organisation's own, with its notice of use
```

**An owner is an account the image will have.** One the configuration declares
under `users`; one every Debian image has — `www-data`, `backup`, base-passwd's
whole list, with the ids it always has; or one a package creates when it is
installed — `postgres`, `redis`, `unbound` (Q-090). The check step knows both of
Debian's lists, copied into atomos rather than read off the build machine
([accounts](../build/accounts.md)), and refuses any other name with the ones it
was probably meant to be. Whether the package that creates an account is
installed is the build's to find out, in the image: it resolves the name there,
and refuses with the package that would have created it.

```yaml refused files.owner
# web.atomos.yaml
files:
  - from: ./site/index.html
    to: /srv/site/index.html
    owner: www-dat
```

**An account is named, never numbered** (C-4, Q-337). A name is checked
against the accounts the image has; an id is nothing to check, so `owner:
"33"` is refused, and so is `0`: `root` is written by its name.

**A tree is asked for, and so is the answer about dot files.** `recursive` is
never inferred from the source being a directory — a `from` that has quietly
become one would turn one file into a thousand. And `dot_files` has no default,
because both answers are wrong often enough: leaving them out drops an
`.htaccess`, taking them along ships a `.git`. One without the other is refused:

```yaml refused files.dot_files
# web.atomos.yaml
files:
  - from: ./site
    to: /srv/site
    recursive: true
```

**A relative mode needs a starting value**, and here that would be whatever the
source file happens to have:

```yaml refused files.mode
# gw01.atomos.yaml
files:
  - from: ./bin/report
    to: /usr/local/bin/report
    mode: u+x
```

**World-writable passes the check and fails the build.** `mode: "0666"` has the
right shape; the look through the finished tree is what refuses it.

**An absolute `from` is refused, with a `mode` or without**, and so, by the
input check, is a relative one with a link on its way that names an
absolute path or leads out of the project: a configuration takes no file
from the build machine.

```yaml refused files.from
# gw01.atomos.yaml
files:
  - from: /etc/app/token
    to: /etc/app/token
    mode: "0600"
```

A file the machine needs goes into the project, beside the configuration, and
is named from there; a token is no file of the project, and belongs in the
vault -- a `files` entry whose source is the vault comes next, and lays it
at its path in memory when the machine starts.

**A source Git does not record, private on disk, without a `mode` is
refused**: `ssh-keygen`'s `0600` never added to Git, a `0700` directory below
which Git records no file, a group-only `0640`. The message says `this file is
private on disk; declare the mode you mean, or add it to Git`, and names the
file, its bits and why Git records nothing of it -- it lies in no checkout,
its checkout's index does not hold it, or that index could not be read.
Writing `mode: "0600"` copies it as it was meant; adding it to Git, or making
it everybody's on disk (`chmod 0644`), says the copy may give it to everybody.

**A source Git records is taken as Git records it**, whatever its mode on
disk: a file the index of the checkout it lies in holds, and a directory it
holds a file below (roadmap M2.42). A person's own checkout on an atomos
machine, made under the mask `077` -- every file `0600`, every directory
`0700` -- builds as one under `022`, and its image is the same. The
executable bit is the one the index records: a file made executable since it
was added (`chmod +x`) stays `0644` in the image until the change is added to
Git (`git add`), as `git status` shows it; its content is the checkout's,
added or not.

## Example

The minimum: one file, root's, with Git's mode: `0644`.

```yaml
# workstation.atomos.yaml
files:
  - from: ./vimrc.local
    to: /etc/vim/vimrc.local
```

A small web host: a greeting of its own in place of atomos's, a
configuration file the web server's group may read and nobody else, and a
site copied whole, without its dot files, owned by the account that deploys
it:

```yaml
# web.atomos.yaml
users:
  - name: deploy
    service: false
    groups: [www-data]
files:
  - from: ./motd
    to: /etc/motd
    mode: "0644"
    replaces_atomos: true
  - from: ./site.conf
    to: /etc/site/site.conf
    mode: "0640"
    owner: root
    group: www-data
  - from: ./site
    to: /srv/site
    recursive: true
    dot_files: false
    owner: deploy
    group: www-data
acknowledge:
  - warning: conflict-displacement
    subject: path:/etc/motd
    digest: 5456a00814eecda5b0df93687d8b277a9833721925ce6fd165b45c68612565cf
    because: the host greets its deployers with its own words
```

`group: www-data` is accepted because a declared account joins that group. The
directory `/etc/site` is not in the image, so it is made on the way, owned by
`root` at `0755` — as is any directory above a `to` that is not there yet.

## See also

- [system-file](system-file.md) — the other way a file reaches the image, for files atomos decides
- [users](users.md) — the accounts a copy may belong to
- [packages](packages.md) — what runs before, and why
- [The schema on copied files](../schema/README.md#copied-files-are-the-narrow-escape-hatch)
