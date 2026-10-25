# account

## Summary

The one place a user or a group comes into existence. Every module that needs
somebody to own something calls this one, and nothing else writes
`/etc/passwd`, `/etc/group`, `/etc/shadow` or `/etc/gshadow`
([§5a](../../CONTRIBUTING.md#5a-shared-logic-is-a-module-not-a-copy)).

The obvious tool is `useradd`, and it is not available:
[§3](../../CONTRIBUTING.md#3-unsafe-and-the-no-c-policy) forbids invoking a
command on a build path, and there is no machine to run it on — the image is
being assembled as data. So the module writes the four files, which is what
`useradd` does anyway, with the parts it gets right built in: a free id from the
right range, a group of the account's own, a locked password, and a home
directory with the permissions OpenSSH insists on.

It is a base module and contributes no build step of its own. The configuration
reaches it through [`users`](users.md).

## Parameters

None directly. The fields that lead here are the `users` block's, and this is
what the module makes of each:

| Field | Type | Default | Required | What the account gets |
| --- | --- | --- | --- | --- |
| `users.name` | login name: a lowercase letter or `_`, then lowercase letters, digits, `_` or `-`, at most 32 | — | yes | The login name, the comment field, a group of the same name, and `/home/<name>` for a person |
| `users.groups` | list of group names | empty | no | Membership of each, beside its own group. Each group has to be in the image already |
| `users.ssh_keys` | list of public keys | empty | no | One line each in `/home/<name>/.ssh/authorized_keys` |
| `users.shell` | absolute path | `/bin/bash` | no | The login shell |
| `users.service` | boolean | `false` | no | `true`: a service user — see below |

A service user ([§12b](../../CONTRIBUTING.md#12b-a-service-user-is-a-service-user))
is one call, `Account::service`, and the same six things every time: an id from
the system range, a group of its own containing only it, no password, the shell
`/usr/sbin/nologin`, the home `/nonexistent` (which is not created), and no keys.
The check step refuses a service user with a `shell`, with `ssh_keys`, or named
in `ssh.users`.

One field of another block reaches the account as well: `ssh.users[].keys:
generate` makes a key pair at build time, and the public half is what goes into
`authorized_keys` instead of the declared keys
([decision 0013](../decisions/0013-generated-key-material.md)).

### The interface other modules call

`install(rootfs, &Account) -> Result<Ids, Error>`, which answers with the user
and group ids, because the caller that asked for an account usually has
something for it to own.

| Part of `Account` | Meaning |
| --- | --- |
| `name`, `comment` | Login name, and the field every tool shows and nothing parses |
| `realm` | `Person` (ids 1000–59999), `Service` (ids 100–999), or `Container`: the id a container runs as, its own and no other (Q-262). It decides the range and nothing else |
| `shell` | `Login(path)`, or `None` for `/usr/sbin/nologin` |
| `home` | `Own` (`/home/<name>`), `At(path)` for an account whose state lives elsewhere, or `None` (`/nonexistent`) |
| `groups` | Groups it joins beside its own; each must exist |
| `wanted` | The id it is to have where it is free: the one its name leads to, unless the configuration's other accounts moved it (Q-125) |

`Account::person(name)` and `Account::service(name)` start from the two usual
shapes; `with_shell`, `in_groups`, `wanting` and `at_home` change one thing
each. Nothing in it can set a password or skip the account's own group, and the
id it wants is the one the configuration's names lead to, never one a caller
picks -- but for `Account::of_a_container(name, id)`, whose id is the one a
container runs as, the first of its range and its image's user within it: it
is that id or none, an account there already being refused rather than the id
moved, as the container would not move with it
([`containers`](containers.md)). Keys are given apart from creating the account, by
`authorize(rootfs, name, keys)`, so that a key — what an operator changes most
about one — is a step of its own the plan can put last (Q-106).

## Prerequisites

None declared. [users](users.md) declares that it runs after this module. Where
any other step runs is worked out from what it reads and writes (Q-106): a
[file](files.md) owned by an account the configuration creates comes after the
step that creates it, because it reads the account files that step writes.

What it needs from the image is the four files as the base image ships them,
and every group an account joins. A group comes from the base image, from a
package that was installed by an earlier step, or from an account created
earlier, since every account brings a group of its own name.

## Declared ports

None. An account opens nothing. Whether a person may log in over the network is
the [`ssh`](ssh.md) block's decision, and the port it needs is opened by
[the firewall](firewall.md).

## Hardening

Decided here, and no caller can change it:

- **No account has a password.** The shadow entry is `!` — not a hash nobody
  knows, but a value no hash can produce, so `passwd -S` says `L` and every tool
  that reads the file agrees. The group's `gshadow` entry is `!` too, and every
  ageing field is empty, because an account with no password has nothing to
  age. Authentication is by key pair.
- **Every account gets a group of its own**, with the same number as its user id
  where that number is free. A shared primary group makes every file a person
  creates readable by people who were never mentioned.
- **A home directory is `0700`**, `.ssh` is `0700` and `authorized_keys` is
  `0600`, all owned by the account. These are the permissions OpenSSH refuses to
  work without, and getting them wrong fails at the first login rather than at
  the build. An account with no keys gets no `.ssh` at all.
- **`/etc/skel` is not copied.** A home directory filled with files nobody wrote
  down is the opposite of a declared root filesystem.
- **An id comes from the name** (Q-125). The first eight bytes of the name's
  SHA-256, taken modulo the range's length, lead to a number in the account's
  range; that is its id, so the same name keeps its number whatever else is
  added, removed or reordered — a pool or a mounted filesystem holds its files'
  owners as numbers, and the lowest free id, which this was before, moved every
  account after one that was removed. Two declared names that lead to one
  number: the first by name keeps it, the other is given the next free one, and
  every build says so. An account the image already has — the base image's, or
  one a package made — holding the number: the next free one, and the build
  says that too, from the finished tree, every time. Nothing is written down,
  and the same configuration on the same base image still gives the same ids
  ([§13](../../CONTRIBUTING.md#13-reproducibility-and-cache)). The accounts
  packages make are theirs: Debian's `adduser` gives them the lowest free
  system id, as it always has.
- **The files keep the mode and owner the image gave them.** `/etc/shadow` is
  `0640` and `root:shadow` in a Debian image; a module that rewrote it with a
  mode of its own would be handing the password file to everybody. An account's
  own lines are appended, and of the base image's lines only one field is ever
  touched: the member list of a group the account joins, which gains its name.
  Every other account stays as it was.

What it deliberately allows: the four files are declared **replaceable**. They
are a registry rather than a configuration file — a package's maintainer script
adds the system account its service runs as — so a package touching one is not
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
| `a_person_gets_the_id_their_name_leads_to_whoever_came_first`, `an_id_the_image_already_gives_is_passed_for_the_next_free_one` | Each name's own number, in either order; the next free one past an account the image had, or where the configuration moved it |
| `a_service_account_is_in_the_range_the_system_keeps_for_them`, `a_service_user_is_the_same_six_things_every_time` | The six properties of §12b, one by one |
| `nothing_can_log_in_with_a_password_because_there_is_none_to_have` | `!` in `shadow` and `gshadow`, empty ageing fields |
| `the_password_file_keeps_the_mode_and_owner_the_image_gave_it`, `what_was_in_the_files_is_still_in_them` | `0640 root:shadow` survives; the base image's accounts survive |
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
| `users:no_password/<name>` | L2 | `passwd -S` reports the account locked. The negative claim, and the one that matters |
| `users:group/<name>/<group>` | L3 | A process running as the account has the group, as a whole word |
| `users:ssh_key/<name>/<n>` | L1 | `authorized_keys` holds the key's body. Whether the key lets anybody in is the `ssh` block's claim |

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
name: workstation

users:
  - name: ada
    ssh_keys:
      - ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIExampleKeyDoNotUse ada@laptop

ssh:
  reachable_from: [private]
  users:
    - name: ada
      keys: declared

networks:
  - name: private
    role: consumer
    address: dhcp
```

### Realistic

Two people, one with a shell of their own and supplementary groups, one with no
shell at all, and a service user a service runs as:

```yaml
name: office-gateway
system:
  hostname: gw01

networks:
  - name: private
    role: provider
    address: 192.168.10.1/24
    vlan: 10

dns:
  upstream: [9.9.9.9, 149.112.112.112]

users:
  - name: ada
    groups: [sudo, adm]
    shell: /bin/bash
    ssh_keys:
      - ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIExampleKeyDoNotUse ada@laptop
  - name: kiosk
    shell: /usr/sbin/nologin
    groups: [video]
  - name: backups
    service: true

apps:
  - name: nightly
    description: Copies what matters somewhere else
    command: [/usr/local/bin/backup, --once]
    isolated: false
    subvolume: nightly
    user: backups

ssh:
  reachable_from: [private]
  users:
    - name: ada
      keys: declared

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

### Refused

A service user has no shell
([§12b](../../CONTRIBUTING.md#12b-a-service-user-is-a-service-user)):

```yaml refused users.service
name: gw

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
