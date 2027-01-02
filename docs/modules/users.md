# users

## Summary

An account from a name, its groups and its keys. This is the small face
([§5b](../../CONTRIBUTING.md#5b-two-levels-rich-inside-curated-outside)) of the
[account](account.md) module: the block says who, and everything else about an
account — no password, a group of its own, a home nobody else can read — is
decided once, in the module this one calls. Each entry is one step, in the
order the file lists them — except that an account joining the group of another
declared account comes after it — and a person's keys a second step, after every
account: a key is what an operator changes most about one, and on its own it is
a step the plan puts at the end, where changing it runs nothing else again
([Q-106](../build/plan.md#the-order-is-worked-out)).

An entry is either a **person's** account or a **service user**, and one line
picks which ([§12b](../../CONTRIBUTING.md#12b-a-service-user-is-a-service-user)).

## Parameters

| Field | Type | Default | Required | Meaning |
| --- | --- | --- | --- | --- |
| `users[].name` | string | — | yes | The login name. 1 to 32 characters: a lowercase letter or `_`, then lowercase letters, digits, `_` and `-`. Each name once per file |
| `users[].groups` | list of strings | `[]` | no | Groups it joins besides its own. Each is one Debian makes, one a declared account brings, or one a role of the project names, which this module makes for it; each has to exist in the image when the account is made |
| `users[].shell` | absolute path | none: a choice | on a person's account | The login shell of a person's account; `/bin/bash` is recommended. Refused on a service user |
| `users[].service` | boolean | — | yes | `true` makes this a service user, `false` a person's account: a fact atomos does not guess ([decision 0100](../decisions/0100-no-implicit-choices.md)) |
| `users[].uid` | integer | the id its name leads to | no | The account's id. It may be written on any account; it is needed where the one its name leads to would be another declared account's too, which the check refuses naming both and a free id: the number its files on a pool or a mount carry (Q-125). A person's from 1000 to 59999, a service user's from 100 to 999 |

One field outside the block reaches this module too: `ssh.users[].keys`. With
`keys: [generate]`, the build makes a pair, the private half goes to the operator
and never into the image ([decision 0013](../decisions/0013-generated-key-material.md)),
and the public half is put into this account's file of keys as if it had
been declared. The account does not decide *whether* it may log in — that is
the [ssh](ssh.md) block's — this module only reads it to learn where the key
comes from.

The project's `roles` reach it as well. Each image carries
`/etc/atomos/sign-in`, the machine's table of who may sign in there:
whether its image opens a person's session (a `desktop` block), and each
role whose `sign_in` names the machine -- by itself, its site or its image
-- with the line of the project's file it is written at and the groups that
hold it. The module lays it in a step of its own, mode `0644`, root's; the
login daemon judges every sign-in by it, with the person's groups as
`/etc/group` holds them, through one judgement
(`atomos_access::sign_in::may_sign_in`): an administrator where root is
theirs; else, where a role names the machine, a member of one of its
groups; else every person where the image opens a person's session and its
administrators alone where it opens none
([the rules](../schema/rules.md#roles-and-groups)). In a project no plane
manages, a role's `groups` are groups these accounts join under `groups`:
one that no person's account joins is refused at its line, and so is one
of the system's own range or a service's (`sudo`, `users`, a package's,
a service account's). One the image lacks -- named after no account,
such as `developers` -- the module makes in a step before the accounts,
where a person's account joins it, with no account of its own and the id
its name leads to in the people's range; `atomos validate` refuses a
person whose id is that one, at the person, as two accounts sharing one
are.

What each kind of account gets:

| | A person (`service: false`) | A service user (`service: true`) |
| --- | --- | --- |
| User id | The one its name leads to, from 1000 to 59999, or its `uid` (Q-125) | The one its name leads to, from 100 to 999, the system range, or its `uid` |
| Primary group | Its own, of the same name and, where free, the same number | The same |
| Password | None: `!` in `/etc/shadow`, which no hash can produce | The same |
| Shell | `shell` | `/usr/sbin/nologin` |
| Home | `/home/<name>`, mode `0700` | `/nonexistent` — none at all |
| Keys | `/etc/atomos/ssh/<name>`, mode `0640`, root's and in the account's own group: read by `sshd` as the account, by no other account, never in its home | None, and none possible |

## Prerequisites

[`account`](account.md), the one place an account comes into existence. It
writes `/etc/passwd`, `/etc/group`, `/etc/shadow` and `/etc/gshadow` itself —
there is no `useradd` to run, because the image is assembled as data and nothing
in it is executing ([decision 0010](../decisions/0010-the-tree-is-data.md)).

Every group in `groups` has to be in the image when the step runs. Debian's
root brings the usual ones — `adm`, `audio` and their neighbours — and
every account brings its own; `video`, which opens every graphics card's
primary node, is refused to every account, a person's and a service's
alike: a process of it becomes DRM's master whenever no session holds the
card ([decision 0293](../decisions/0293-the-graphics-device-s-five-rules.md),
rule 1). The same group opens every camera's V4L2 node and every
framebuffer device; a service that records from a camera takes it from
PipeWire, never from `/dev/video*` (Q-593). A group a package creates is
there too: the step reads the account files a package's scripts write, so every
step that installs packages comes before it
([the plan](../build/plan.md#the-order-is-worked-out)).

## Declared ports

None. An account opens nothing; SSH is opened by the [ssh](ssh.md) block, and
only for the networks it names.

## Hardening

All of it is decided in [account](account.md), and none of it is a parameter:

- **No password, ever.** There is no field for one and there will not be one
  (master prompt section 20). Authentication is a key pair, and a password hash
  that reached an image would be a way in that nobody declared and nobody could
  see.
- **A group of its own.** A shared primary group makes every file a person
  creates readable by people who were never mentioned.
- **A home nobody else can read**, and the keys that log in as the account
  in a file of root's outside it, which the account reads and cannot change:
  a key in a home is one the person, a program of theirs or a filesystem
  mounted over the home -- a home that outlives a start -- could add. No
  caller gets to choose either.
- **No `/etc/skel`.** A home directory full of files nobody wrote down is the
  opposite of a declared root filesystem.
- **A name the image already has is refused, not merged.** Two accounts of one
  name are the same person only by coincidence.

Keys go into the image at build time, because the root filesystem is
read-only and what is written on top of it lives in memory: a key slipped in
afterwards is gone at the next boot.

A service user is six decisions in one line — a system id, a group of its own,
no password, no shell, no home, and nothing that could log in — and the check
step refuses every field that would contradict one of them.

## Tests

| Claim | Level | What is asked | What it proves |
| --- | --- | --- | --- |
| `users:exists/<name>` | L2 | `getent passwd <name>` | The system knows the account |
| `users:shell/<name>` | L2 | `getent passwd <name>` shows the shell — for a service user, `/usr/sbin/nologin` | The account has the shell it was given, or refuses a login |
| `users:id/<name>` | L2 | `id -u <name>` answers the `uid` the entry writes, and nothing else | A written id is a fact, the number the account's files on a pool or a mount carry: the account has it, not one an account the image had moved it to. Accounts with a `uid` only |
| `users:service_id/<name>` | L2 | `id -u <name>` is below 1000 | A service user is a system account. Service users only |
| `users:service_home/<name>` | L2 | `getent passwd <name>` shows `/nonexistent` | A service user has nowhere to live. Service users only |
| `users:no_password/<name>` | L2 | The account's entry in `/etc/shadow`, read by the test daemon, is locked: its password field begins with `!` or `*`, which no hash does — not merely no hash, because an empty field lets a login with no password in. `passwd`, which once said so, is on no image ([decision 0325](../decisions/0325-no-file-of-an-image-raises-a-privilege.md)) | The negative claim, and the one that matters: nobody gets in with a password. The account database's answer: asking the running system would need a password to try |
| `users:runs_as/<name>` | L3 | `runuser -u <name> -- id -un` prints the name | A process can run as the account, and is it |
| `users:group/<name>/<group>` | L3 | A process running as the account (`runuser … id -nG`) has the group, as a whole word | The membership is in effect, not only written. One per group. Broken by taking the account out of the group's members in `/etc/group`, written there, as `gpasswd` is on no image |
| `users:disks_refused/<name>` | L3 | A process running as the account with its ids and the groups the account database gives it (`setpriv --init-groups`) opens each block device of the machine its driver says is not removable -- the disks and what is laid over them, device-mapper's, RAID's, loop and zram devices -- and the device that holds `/` with the disks beneath it whether removable or not (a machine started from a USB or SD medium), and each of their partitions, for reading and for reading and writing: the kernel refuses every open with "Permission denied", read in the C locale whatever language the machine speaks, and at least one block device is found. Another removable device is a person's own medium, which the seat may be given, and is not opened (REQ-PERM-282) | The machine's own disks are held by its rights, never by leaving a program out ([decision 0300](../decisions/0300-the-exit-from-debian.md), point 4 as amended 2026-12-28): their nodes are root's and the `disk` group's, and nothing an account runs raises a privilege ([decision 0325](../decisions/0325-no-file-of-an-image-raises-a-privilege.md)), so util-linux's fdisk, sfdisk and wipefs reach them as root alone, by `run0`, which is an administrator's. Not made for an account the entry gives `disk`. Broken by adding the account to `disk` in `/etc/group` |
| `users:sign_in_session` | L1 | `/etc/atomos/sign-in` holds the line `session person` where the machine has a `desktop` block, `session none` where it has none | Where no role names the machine, who signs in follows from its session: every person, or its administrators alone. Origin: `desktop` |
| `users:sign_in/<role>` | L1 | `/etc/atomos/sign-in` holds the role's line: its name, the project's file and line it is written at, and its groups | The role lets its people sign in here. One per role whose `sign_in` names the machine, from the list that names it |
| `users:sign_in_held/<role>` | L1 | The same line | The groups that hold the role are the ones written. One per such role with `groups`, from them |

One more is made about every image, with or without this block:
`system:root/no_password`, L2 — `root` is locked too.

That a declared key actually lets its owner in is the [ssh](ssh.md) module's
claim, because whether anybody may log in is that block's decision.

The module's own tests are L1: `crates/atomos-modules/tests/users.rs` asserts
that the marker decides all six things and the account shows each of them, that
a person beside a service user stays a person, that a service runs as the user
it names, and that two accounts differing only in the marker are two different
steps — a cache that answered one with the other would produce an account
somebody can log into. `crates/atomos-modules/tests/account.rs` and
`crates/atomos-modules/tests/build.rs` cover the files, the modes, the keys and
the ids.

**The program that reads it** ([§7](../../CONTRIBUTING.md#generated-configuration-is-validated-by-the-tool-that-reads-it)):
`shadow_s_own_checkers_find_nothing_wrong_with_the_accounts` runs `pwck -r`
and `grpck -r` inside a copy of the image's `/etc` (`-R`, in a namespace of
their own, so that a group's members are looked up among the image's accounts
rather than the build machine's), for a person in two of Debian's groups and
a service user beside it: both find nothing; and `pwck` speaks up for a line
cut short. The `mechanism` stage runs it.

## Pitfalls

**A service user with a way in.** A shell, a key or an SSH grant on a service
user is refused, naming both lines — a service that needs a shell is a service
somebody logs in as, which is a different thing:

```yaml refused users.service
# gw01.atomos.yaml
users:
  - name: backups
    service: true
    shell: /bin/bash
```

**A name the root already uses.** `backup`, `www-data`, `nobody` and the
rest of base-passwd's accounts and groups are refused by the check step, with
the id base-passwd gives the name: every image has them, and an account
comes with a group of its own name ([accounts](../build/accounts.md)). An
account a package creates — `postgres` — is the build's to refuse, because only
the image can say whether the package came. A name atomos gives a service
account of its own — `atomos-restore`, which the [backup](backup.md)'s
restore runs as — is refused by the check step too, whatever kind of account
declares it.

**Two accounts whose ids would meet.** Each account's id is its entry's
alone -- the one its name leads to, or its `uid` -- so that nobody's id
moves when another account of the file comes or goes. Two whose names lead
to one id are refused, naming both lines and a free id; write it as the
`uid` of the one that is new, so that the other keeps the id its files on a
pool or a mount carry (Q-125).
The same holds against the image: where a pool or a mount keeps files that
outlive it, the build refuses a declared account whose id an account the
image already has holds -- one a package made -- naming who holds it and a
`uid` to write; and once a build gave an account its id, the project's
lock list keeps it, and a later build that would give it another is
refused, naming both and the `uid` that keeps the first:

```yaml refused users.name
# gw01.atomos.yaml
users:
  - name: alice
    service: false
  - name: akzd
    service: false
```

**A group nothing makes.** The check step knows the groups Debian makes —
base-passwd's, and the ones a package creates when it is installed — the
ones the configuration's own accounts bring, and the project's own a role
names, which this module makes, and refuses any other with the groups it
was probably meant to be (`audoi`: `audio` is a group Debian has).
A group a package creates, such as `docker`, passes the check; if nothing
installed the package, the build refuses, naming it. Joining the group of an
account declared **further down** the list is fine: an account is made after
every declared account whose group it joins, and otherwise in the order the
file lists them (`an_account_joins_the_group_of_one_declared_after_it`). Two
accounts joining each other's groups are a circle, refused before the build.

**The shell is not looked for.** `shell: /bin/zsh` without the `zsh` package is
an account nobody can log in to, and `users:shell` still holds, because it reads
`/etc/passwd`. Install the shell under `packages`.

**A private key pasted by mistake** is refused by its kind (an OpenSSH key, an
RSA key, an age identity and so on) rather than as a malformed public key, with
the advice to treat it as compromised. The judgement is atomos's one judgement
of a private key, the one the image's audit refuses by: a line that only names
the words `PRIVATE KEY` holds no key, and is refused as the malformed public key
it is.

## Example

The minimum: an account with no keys, for a machine somebody uses at its own
screen.

```yaml
# kiosk01.atomos.yaml
users:
  - name: kiosk
    service: false
    shell: /usr/sbin/nologin
    groups: [audio]
```

A gateway with a person who brings their own key, a colleague whose key the
build makes, and a service user for a nightly job. Neither person is in a group
that grants root: only the project's administrators who hold `full` on a
machine act as root there, through `run0` (Q-364 as changed on 2026-12-23),
once atomos's authority behind it is built (roadmap M4.125):

```yaml
# gw01.atomos.yaml
networks:
  - network: office
users:
  - name: nick
    service: false
    shell: /bin/bash
  - name: ada
    service: false
  - name: backups
    service: true
ssh:
  reachable_from: [office]
  users:
    - user: nick
      keys:
        - ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIExampleKeyDoNotUse nick@workstation
    - user: ada
      keys: [generate]

# SSH and a pool: the host key is kept in the vault (Q-128), which its TPM
# opens: atomos Setup seals the vault's unlock key to it at installation.
pools:
  - name: data
    disks: 1
    datasets:
      - name: nightly
        path: /srv/nightly
vault:
  unlock: tpm
acknowledge:
  - warning: unbuilt-tpm-staging
    digest: f0497097dcf73a1dcb9363601be08c2c627c178effd449d57e16ba26a8aba753
    because: atomos Setup seals the vault to the TPM once it is built (M8.24); until then the image is built and tested
  - warning: data-without-backup
    digest: 7701a109d2b17fe8f3d867184b9e62dd971e22ec0a9e5b20b9a9cf5f0a55309e
    because: its people keep their work in the office's own file service as well
```

## See also

- [account](account.md) — where everything an account is gets decided
- [ssh](ssh.md) — who may log in, and with which key
- [files](files.md) — files owned by a declared account
