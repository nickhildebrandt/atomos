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
| `users[].groups` | list of strings | `[]` | no | Groups it joins besides its own. Each is one Debian makes or one a declared account brings, and has to exist in the image when the account is made |
| `users[].ssh_keys` | list of strings | `[]` | no | Public keys, one `authorized_keys` line each: `ssh-ed25519`, `sk-ssh-ed25519@openssh.com` (a security key) or `ssh-rsa`, then the base64 body — the three key types `sshd` here accepts ([ssh](ssh.md)). Allowed only when the `ssh` block names the account |
| `users[].shell` | absolute path | `/bin/bash` | no | The login shell of a person's account. Refused on a service user |
| `users[].service` | boolean | `false` | no | `true` makes this a service user rather than a person's account |

One field outside the block reaches this module too: `ssh.users[].keys`. With
`keys: generate`, the build makes a pair, the private half goes to the operator
and never into the image ([decision 0013](../decisions/0013-generated-key-material.md)),
and the public half is put into this account's `authorized_keys` as if it had
been declared. The account does not decide *whether* it may log in — that is
the [ssh](ssh.md) block's — this module only reads it to learn where the key
comes from.

What each kind of account gets:

| | A person (`service` absent) | A service user (`service: true`) |
| --- | --- | --- |
| User id | The one its name leads to, from 1000 to 59999 (Q-125) | The one its name leads to, from 100 to 999, the system range |
| Primary group | Its own, of the same name and, where free, the same number | The same |
| Password | None: `!` in `/etc/shadow`, which no hash can produce | The same |
| Shell | `/bin/bash`, or `shell` | `/usr/sbin/nologin` |
| Home | `/home/<name>`, mode `0700` | `/nonexistent` — none at all |
| Keys | `/home/<name>/.ssh/authorized_keys`, mode `0600`, in `.ssh` at `0700` | None, and none possible |

## Prerequisites

[`account`](account.md), the one place an account comes into existence. It
writes `/etc/passwd`, `/etc/group`, `/etc/shadow` and `/etc/gshadow` itself —
there is no `useradd` to run, because the image is assembled as data and nothing
in it is executing ([decision 0010](../decisions/0010-the-tree-is-data.md)).

Every group in `groups` has to be in the image when the step runs. Debian's
base image brings the usual ones — `sudo`, `video`, `audio` and their
neighbours — and every account brings its own. A group a package creates is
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
- **A home nobody else can read**, and `.ssh` and `authorized_keys` at the
  modes OpenSSH insists on. Got wrong, they are a failure at the first login
  rather than at the build, which is why no caller gets to choose them.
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
| `users:service_id/<name>` | L2 | `id -u <name>` is below 1000 | A service user is a system account. Service users only |
| `users:service_home/<name>` | L2 | `getent passwd <name>` shows `/nonexistent` | A service user has nowhere to live. Service users only |
| `users:no_password/<name>` | L2 | `passwd -S <name>` reports the account locked (`L`) — not merely no `P`, because `NP`, an empty password field, lets a login with no password in | The negative claim, and the one that matters: nobody gets in with a password. The account database's answer: asking the running system would need a password to try |
| `users:runs_as/<name>` | L3 | `runuser -u <name> -- id -un` prints the name | A process can run as the account, and is it |
| `users:group/<name>/<group>` | L3 | A process running as the account (`runuser … id -nG`) has the group, as a whole word | The membership is in effect, not only written. One per group |
| `users:ssh_key/<name>/<n>` | L1 | `/home/<name>/.ssh/authorized_keys` contains the key's body | The key is where `sshd` looks. The comment at the end of a key line is ignored: nothing depends on it. One per declared key |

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

**Keys with nothing to serve them.** A key on an account no `ssh` block names
is refused: as written, the file looks as though it grants access, and it does
not.

```yaml refused users.ssh_keys
name: gw
users:
  - name: nick
    ssh_keys:
      - ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIExampleKeyDoNotUse nick@workstation
```

**A service user with a way in.** A shell, a key or an SSH grant on a service
user is refused, naming both lines — a service that needs a shell is a service
somebody logs in as, which is a different thing:

```yaml refused users.service
name: gw
users:
  - name: backups
    service: true
    shell: /bin/bash
```

**A name the base image already uses.** `backup`, `www-data`, `nobody` and the
rest of base-passwd's accounts and groups are refused by the check step, with
the id base-passwd gives the name: every image has them, and an account
comes with a group of its own name ([accounts](../build/accounts.md)). An
account a package creates — `postgres` — is the build's to refuse, because only
the image can say whether the package came.

**A group nothing makes.** The check step knows the groups Debian makes —
base-passwd's, and the ones a package creates when it is installed — and the
ones the configuration's own accounts bring, and refuses any other with the
groups it was probably meant to be (`audoi`: `audio` is a group Debian has).
A group a package creates, such as `docker`, passes the check; if nothing
installed the package, the build refuses, naming it. Joining the group of an
account declared **further down** the list is fine: an account is made after
every declared account whose group it joins, and otherwise in the order the
file lists them (`an_account_joins_the_group_of_one_declared_after_it`). Two
accounts joining each other's groups are a circle, refused before the build.

**The shell is not looked for.** `shell: /bin/zsh` without the `zsh` package is
an account nobody can log in to, and `users:shell` still holds, because it reads
`/etc/passwd`. Install the shell under `packages`.

**A private key pasted by mistake** is refused by name rather than as a
malformed public key, with the advice to treat it as compromised.

## Example

The minimum: an account with no keys, for a machine somebody uses at its own
screen.

```yaml
name: lobby_kiosk
system:
  hostname: kiosk01
users:
  - name: kiosk
    shell: /usr/sbin/nologin
    groups: [video, audio]
```

A gateway with an administrator who brings their own key, a colleague whose key
the build makes, and a service user for a nightly job:

```yaml
name: office_gateway
system:
  hostname: gw01
networks:
  - name: office
    role: consumer
    address: dhcp
users:
  - name: nick
    groups: [sudo]
    shell: /bin/bash
    ssh_keys:
      - ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIExampleKeyDoNotUse nick@workstation
  - name: ada
    groups: [sudo]
  - name: backups
    service: true
services:
  - name: nightly
    description: Copies what matters somewhere else
    command: /usr/local/bin/backup --once
    isolated: false
    subvolume: nightly
    user: backups
ssh:
  reachable_from: [office]
  users:
    - name: nick
      keys: declared
    - name: ada
      keys: generate

# SSH and a pool: the host key is to be kept in the vault (Q-128), so the
# configuration says how it opens. A TPM opens it once the installer seals it.
vault:
  unlock: tpm

storage:
  pools:
    - name: data
      disks: 1
      enforce_integrity: false
      subvolumes:
        - name: nightly
```

## See also

- [account](account.md) — where everything an account is gets decided
- [ssh](ssh.md) — who may log in, and with which key
- [services](services.md) — what runs as a service user
- [files](files.md) — files owned by a declared account
- [The schema on service users](../schema/README.md#the-one-thing-that-can-be-chosen-about-the-user)
