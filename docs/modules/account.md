# account

## Summary

The one place a user or a group comes into existence. Every module that needs
somebody to own something calls this one, and nothing else writes
`/etc/passwd`, `/etc/group`, `/etc/shadow` or `/etc/gshadow`
([§5a](../../CONTRIBUTING.md#5a-shared-logic-is-a-module-not-a-copy)).

The obvious tool is `useradd`, and it is not available:
[§3](../../CONTRIBUTING.md#3-unsafe-and-the-no-c-policy) forbids invoking a
command on a build path, and there is no machine to run it on — the image is
being assembled as data. So the module writes the four account files (and a
person's two of subordinate ids, below), which is what
`useradd` does anyway, with the parts it gets right built in: a free id from the
right range, a group of the account's own, a locked password, and a home
directory with the permissions OpenSSH insists on. A person's account gets
what `useradd` gives a new user besides: a range of 65536 subordinate ids in
`/etc/subuid` and `/etc/subgid`, which a user namespace of the person's own
maps -- a rootless container needs it, and the workflow suite proves such a namespace (Q-575, M4.79). The
range is a whole block of 65536 ids, aligned so that its lower 16 bits are
the id inside the container, in the stretch systemd's `UIDS-GIDS.md` leaves
unused between its containers' ranges and 2^31; the block is the person's
id modulo the blocks' count, of the entry alone as the id is (Q-125), so it
stays the same across builds and what a container left in the home keeps
its owners; two persons whose ids lead to one block are refused. Not shadow's
`SUB_UID_MIN` of 100000, whose ranges run into systemd's container ranges
and past 2^31, which some kernel code reads as a signed number.

It is a base module and contributes no build step of its own. The configuration
reaches it through [`users`](users.md).

## Parameters

None directly. The fields that lead here are the `users` block's, and this is
what the module makes of each:

| Field | Type | Default | Required | What the account gets |
| --- | --- | --- | --- | --- |
| `users.name` | login name: a lowercase letter or `_`, then lowercase letters, digits, `_` or `-`, at most 32 | — | yes | The login name, the comment field, a group of the same name, and `/home/<name>` for a person |
| `users.groups` | list of group names | empty | no | Membership of each, beside its own group. Each group has to be in the image already |
| `users.shell` | absolute path | none: a choice | on a person's account | The login shell; `/bin/bash` is recommended. Refused on a service user, which has none |
| `users.service` | boolean | — | yes | `true`: a service user, `false`: a person's account — see below. A fact atomos does not guess ([decision 0100](../decisions/0100-no-implicit-choices.md)) |

A service user ([§12b](../../CONTRIBUTING.md#12b-a-service-user-is-a-service-user))
is one call, `Account::service`, and the same six things every time: an id from
the system range, a group of its own containing only it, no password, the shell
`/usr/sbin/nologin`, the home `/nonexistent` (which is not created), and no keys.
The check step refuses a service user with a `shell`, or named in
`ssh.users`.

One field of another block reaches the account as well: `ssh.users[].keys:
generate` makes a key pair at build time, and the public half is what goes into
the account's file of keys instead of the declared keys
([decision 0013](../decisions/0013-generated-key-material.md)).

### The interface other modules call

`install(rootfs, &Account) -> Result<Ids, Error>`, which answers with the user
and group ids, because the caller that asked for an account usually has
something for it to own.

| Part of `Account` | Meaning |
| --- | --- |
| `name`, `comment` | Login name, and the field every tool shows and nothing parses |
| `realm` | `Person` (ids 1000–59999) or `Service` (ids 100–999). It decides the range and nothing else |
| `shell` | `Login(path)`, or `None` for `/usr/sbin/nologin` |
| `home` | `Own` (`/home/<name>`), `At(path)` for an account whose state lives elsewhere, or `None` (`/nonexistent`) |
| `groups` | Groups it joins beside its own; each must exist |
| `wanted` | The id it is to have where it is free: the one its name leads to, or the one its entry writes (`uid`, Q-125) |

`Account::person(name)` and `Account::service(name)` start from the two usual
shapes; `with_shell`, `in_groups`, `wanting` and `at_home` change one thing
each. Nothing in it can set a password or skip the account's own group, and the
id it wants is the one the configuration's names lead to, never one a caller
picks. Keys are given apart from creating the account, by
`authorize(rootfs, name, keys)`, so that a key — what an operator changes most
about one — is a step of its own the plan can put last (Q-106).

## Prerequisites

None declared. [users](users.md) declares that it runs after this module. Where
any other step runs is worked out from what it reads and writes (Q-106): a
[file](files.md) owned by an account the configuration creates comes after the
step that creates it, because it reads the account files that step writes.

What it needs from the image is the four files as the root's packages make
them, and every group an account joins. A group comes from the root, from a
package that was installed by an earlier step, or from an account created
earlier, since every account brings a group of its own name.

## Declared ports

None. An account opens nothing. Whether a person may log in over the network is
the [`ssh`](ssh.md) block's decision, and the port it needs is opened by
[the firewall](firewall.md).

## Hardening

Decided here, and no caller can change it:

- **No account has a password.** The shadow entry is `!` — not a hash nobody
  knows, but a value no hash can produce, so every tool that reads the file
  calls it locked. The group's `gshadow` entry is `!` too, and every
  ageing field is empty, because an account with no password has nothing to
  age. Authentication is by key pair.
- **Every account gets a group of its own**, with the same number as its user id
  where that number is free. A shared primary group makes every file a person
  creates readable by people who were never mentioned.
- **A home directory is `0700`**, owned by the account.
- **The keys that log in as an account are root's file for it**,
  `/etc/atomos/ssh/<account>`, `0640` in the account's own group, which
  `sshd` reads as the account
  (`AuthorizedKeysFile /etc/atomos/ssh/%u`): never in the home, where the
  person or a program of theirs could add one, and where a filesystem mounted
  over the home -- a home that outlives a start -- would hide them or bring
  its own. An account with no keys gets no file at all.
- **`/etc/skel` is not copied.** A home directory filled with files nobody wrote
  down is the opposite of a declared root filesystem.
- **An id comes from the entry** (Q-125, amended 2026-12-24). The first
  eight bytes of the name's SHA-256, taken modulo the range's length, lead to
  a number in the account's range; that is its id, unless the entry writes
  one (`uid`). It is the entry's alone, so an account keeps its number
  whatever else is added, removed or reordered — a pool or a mounted
  filesystem holds its files' owners as numbers, and the lowest free id,
  which this was before, moved every account after one that was removed. Two
  declared accounts that would share a number are refused by the check,
  naming both and a free `uid` to write on the one that is new: given the
  next free one in the order of the names, as they were until 2026-12-24, a
  person declared later and first by name took another's number, and the
  files a pool kept of one person became another's. A person's block of
  subordinate ids (`/etc/subuid`, `/etc/subgid`) is the id modulo the
  blocks' count, so it too is the entry's alone, and two persons whose ids
  lead to one block are refused alike. An account the image already has —
  the root's, or one a package made — holding the number: the next free one,
  and the build says so, from the finished tree, every time. Nothing is written down,
  and the same configuration on the same archive state still gives the same ids
  ([§13](../../CONTRIBUTING.md#13-reproducibility-and-cache)). The accounts
  packages make are theirs: Debian's `adduser` gives them the lowest free
  system id, as it always has.
- **The files keep the mode and owner the image gave them.** `/etc/shadow` is
  `0640` and `root:shadow` in a Debian image; a module that rewrote it with a
  mode of its own would be handing the password file to everybody. An account's
  own lines are appended, and of the root's lines only one field is ever
  touched: the member list of a group the account joins, which gains its name.
  Every other account stays as it was.

What it deliberately allows: the four files, and the two of subordinate ids,
are declared **replaceable**. They are a registry rather than a configuration
file — a package's maintainer script adds the system account its service runs
as, and `useradd` a person's range of subordinate ids — so a package touching
one is not
a package taking ours, and the
[anti-clobber check](../build/modules.md#what-a-package-may-not-take) leaves
them alone. The cost is written down in the module: a package *removing* an
account this project created would not be noticed here. It would be noticed by
that account's derived claims, which ask the running machine whether it exists.

## Tests

`crates/atomos-modules/tests/account.rs` reads the four files back by field, the
way `getent` would, rather than asking the module what it wrote. All of it is
level one:

| Test | What it proves |
| --- | --- |
| `an_account_is_in_passwd_with_a_group_of_its_own` | The passwd line, and a group of the same id with no other members |
| `a_person_gets_the_id_their_name_leads_to_whoever_came_first`, `an_id_the_image_already_gives_is_passed_for_the_next_free_one` | Each name's own number, in either order; the next free one past an account the image had, and the one an entry writes |
| `a_service_account_is_in_the_range_the_system_keeps_for_them`, `a_service_user_is_the_same_six_things_every_time` | The six properties of §12b, one by one |
| `nothing_can_log_in_with_a_password_because_there_is_none_to_have` | `!` in `shadow` and `gshadow`, empty ageing fields |
| `the_password_file_keeps_the_mode_and_owner_the_image_gave_it`, `what_was_in_the_files_is_still_in_them` | `0640 root:shadow` survives; the root's accounts survive |
| `a_home_directory_belongs_to_the_account_and_nobody_else_can_read_it`, `keys_land_where_openssh_looks_at_the_permissions_it_insists_on`, `several_keys_are_several_lines_and_no_keys_is_no_file`, `an_account_can_have_its_home_somewhere_else` | The home and the keys, with their modes and owners |
| `joining_a_group_adds_the_account_to_the_group_that_is_there`, `a_second_member_joins_the_first_rather_than_replacing_them`, `a_group_id_that_is_taken_is_not_handed_out_twice` | Group membership and group ids |
| `an_account_the_image_already_has_is_refused_by_name`, `a_group_that_is_not_in_the_image_is_a_spelling_mistake_and_says_so`, `a_range_with_nothing_left_in_it_says_which_range_and_how_far` | The refusals, each naming what was wrong |

The claims that the running system reflects what was written are derived from
the `users` block and answered on the booted machine:

| Claim | Level | What it asks |
| --- | --- | --- |
| `users:exists/<name>` | L2 | `getent passwd` knows the account |
| `users:shell/<name>` | L2 | `getent passwd` shows the declared shell — or, for a service user, `/usr/sbin/nologin` |
| `users:service_id/<name>`, `users:service_home/<name>` | L2 | A service user's id is below 1000 and its home is `/nonexistent` |
| `users:no_password/<name>` | L2 | The account's entry in `/etc/shadow` is locked, as the test daemon reads it. The negative claim, and the one that matters |
| `users:group/<name>/<group>` | L3 | A process running as the account has the group, as a whole word |
| `users:subordinate/<name>` | L2 | `/etc/subuid` and `/etc/subgid` hold the person's range of subordinate ids, the block the person's id leads to, the id its entry gives (`atomos_config::accounts::subordinate`) |

The acceptance boot of the office gateway example answers these for its one
account, `nick`.

## Pitfalls

- **A name the image already has is refused.** `root`, `daemon`, `nobody`,
  `_apt` and every other account or group base-passwd gives every Debian image
  are refused by the check step, naming the id Debian gives it — two accounts of
  one name are the same account only by coincidence. A name a package makes
  when it is installed is the build's to find, and stops it there. Pick a name
  of your own.
- **A group nothing created is refused at build time too.** `groups: [developers]`
  passes the check and stops the build: the configuration cannot see the image's
  groups. A group that a package creates exists only if that package was
  installed by an earlier step — `atomos validate --plan` shows the order.
- **No password means no password, anywhere.** There is no field for one and no
  console login with one; a person logs in with a key, through the `ssh` block.
- **Keys on an account do not grant access.** An account whose keys no `ssh`
  block serves is refused, rather than left looking as though it could log in.
- **A service user is not a person.** A shell, a key or SSH access on it is
  refused; a person who needs to reach what a service owns gets an account of
  their own and joins its group.

## Example

### Minimal

A person with a key, and the `ssh` block that lets the key in:

```yaml
# workstation.atomos.yaml
users:
  - name: ada
    service: false

ssh:
  reachable_from: [private]
  users:
    - user: ada
      keys:
        - ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIExampleKeyDoNotUse ada@laptop

networks:
  - network: private
```

### Realistic

Two people, one with a shell of their own and supplementary groups, one with no
shell at all, and a service user, which owns what is kept for it and logs in
nowhere:

```yaml
# gw01.atomos.yaml
networks:
  - network: private
    role: provider

  - network: external
dns:
  upstream: [9.9.9.9, 149.112.112.112]

users:
  - name: ada
    service: false
    groups: [adm]
    shell: /bin/bash
  - name: kiosk
    service: false
    shell: /usr/sbin/nologin
    groups: [video]
  - name: backups
    service: true

ssh:
  reachable_from: [private]
  users:
    - user: ada
      keys:
        - ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIExampleKeyDoNotUse ada@laptop

# SSH and a pool: the host key is kept in the vault (Q-128), which its TPM
# opens: atomos Setup seals the vault's passphrase to it at installation.
pools:
  - name: data
    disks: 1
    mirrored: false
    datasets:
      - name: nightly
        path: /srv/nightly
vault:
  unlock: tpm
acknowledge:
  - warning: unbuilt-tpm-staging
    digest: f0497097dcf73a1dcb9363601be08c2c627c178effd449d57e16ba26a8aba753
    because: atomos Setup seals the vault to the TPM once it is built (M8.24); until then the image is built and tested
  - warning: pool-without-integrity
    subject: data
    digest: 0b90201bbd7298f00fca8b9b47c7ee2e19b209178df6839969089998e808affd
    because: its one disk is backed up every night, and that copy is the repair
  - warning: data-without-backup
    digest: 7701a109d2b17fe8f3d867184b9e62dd971e22ec0a9e5b20b9a9cf5f0a55309e
    because: the page shows the machine alone, without the hub its site would have
```

### Refused

A service user has no shell
([§12b](../../CONTRIBUTING.md#12b-a-service-user-is-a-service-user)):

```yaml refused users.service
# gw01.atomos.yaml
users:
  - name: backups
    service: true
    shell: /bin/bash
```

## See also

- [users](users.md) — the small face on this module
- [ssh](ssh.md) — what decides whether an account may log in
- [systemd-unit](systemd-unit.md) — runs a service as a dynamic user, or as a
  service user from here
- [files](files.md) — may give a copied file to an account created here
- [system-file](system-file.md) — the base module for configuration files
