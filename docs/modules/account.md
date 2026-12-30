# account

## Summary

The one place a user or a group comes into existence. Every module that needs
somebody to own something declares the account through this module's
constructors, and one composer writes `/etc/passwd`, `/etc/group`,
`/etc/shadow` and `/etc/gshadow`
([§5a](../../CONTRIBUTING.md#5a-shared-logic-is-a-module-not-a-copy);
[decision 0275](../decisions/0275-resources-every-change-a-typed-declaration.md);
roadmap M3.207).

The obvious tool is `useradd`, and it is not available:
[§3](../../CONTRIBUTING.md#3-unsafe-and-the-no-c-policy) forbids invoking a
command on a build path, and there is no machine to run it on — the image is
being assembled as data. So the composer writes the four files, which is what
`useradd` does anyway, with the parts it gets right built in: a free id from the
right range, a group of the account's own, a locked password, and a home
directory with the permissions OpenSSH insists on.

It is a base module. On every machine it declares one resource, the accounts'
owner, which carries the identifiers the project's lock list keeps for the
image; its declared action is the composer, which reads the four databases as
the packages left them — the base's accounts and every one a package's
maintainer script made — through one reader (`atomos_accounts::tables`), gives
every declared account and group its identifiers, and adds them. The
configuration reaches it through [`users`](users.md), and every other module
through the constructors.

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
is one declaration, `service` or `of_user`, and the same six things every time: an id from
the system range, a group of its own containing only it, no password, the shell
`/usr/sbin/nologin`, the home `/nonexistent` (which is not created), and no keys.
The check step refuses a service user with a `shell`, or named in
`ssh.users`.

One field of another block reaches the account as well: `ssh.users[].keys:
generate` makes a key pair at build time, and the public half is what goes into
the account's file of keys instead of the declared keys
([decision 0013](../decisions/0013-generated-key-material.md)).

### The interface other modules call

A module declares an account in its declarations — a module whose work is
still legacy steps in its legacy part's `declare(config, out)`, under the
condition function its steps ask ([modules](../build/modules.md)) — through
one of the constructors, each of which decides everything no caller has an
argument for:

| Constructor | What it declares |
| --- | --- |
| `service(out, &Own)` | One of atomos's own service accounts, an entry of `atomos_config::accounts::ATOMOS`; one of `NUMBERED_BY_NAME` at the number its name leads to, fixed (decision 0295) |
| `of_family(out, &Own, name)` | A member of a family of atomos's own (`atomos-receive-<n>`), refused for a name that is none |
| `restricted(out, &Own, program)` | A service account an SSH endpoint of atomos's logs in at, whose shell is its one program below `/usr/lib/atomos/` |
| `of_user(out, &User)` | The account a `users` entry declares: a person's, with `/home/<name>` and its shell, or a service's; its groups; its `uid` where written. The users module's alone |
| `of_project_service(out, name)` | A project's own service's account. The services module's alone |
| `system_account(out, name)` | A service account by a name of the vocabulary |
| `group(out, name)` | A group alone, with no account: what a device's udev rule gives a file to |

Each returns a handle (`AccountRef`, `GroupRef`) that only a constructor makes.
Nothing in them can set a password or skip the account's own group, and the id
an account is given is the composer's to decide: the one the lock list keeps,
else the one its name leads to, else the next free one — never one a caller
picks, but a `uid` the configuration writes.

A step that names an account by its number reads it at run time from the
databases the composer wrote — `uid(rootfs, name)`, `gid(rootfs, name)` or
`owner(rootfs, name)`, each through the one reader — and says so
(`Step::reading_account`, `Step::reading_group`), which orders it after the
composer. Keys are given apart from creating the account, by
`authorise(rootfs, name, keys)`, so that a key — what an operator changes most
about one — is a step of its own the plan can put last (Q-106).

## Prerequisites

None declared. Where every other step runs is worked out from what it reads
and writes (Q-106): the composer's action writes the four databases, so every
step that installs packages — whose maintainer scripts make accounts of their
own — comes before it, and every step that reads an account's identifiers, a
[file](files.md) owned by a declared account among them, comes after it.

What it needs from the image is the four files as the root's packages make
them, and every group an account joins. A group comes from the root, from a
package, or from another declaration: every account brings a group of its own
name, and `group` declares one alone.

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
- **An id, once given, is kept** (Q-125, amended 2026-12-24; REQ-RESOURCE-56).
  The first eight bytes of the name's SHA-256, taken modulo the range's length,
  lead to a number in the account's range (100–999 for a service, 1000–59999 for
  a person); that is its id where it is free, unless the entry writes one
  (`uid`). What atomos hands out itself starts at 200: 100 to 199 are the
  packages', whose maintainer scripts take the lowest free number from 100,
  so a service whose name leads below 200 takes the number its name leads to
  in 200–999 instead (the coordinator's ruling of 2026-12-30; the packages'
  own range is M3.381). A number the lock list keeps that a package's
  account has come to hold is refused, naming the remedy: drop the lock
  list's line and give the files of the old number to the new one. Where it is not — an account the image already has holds it, the
  root's or one a package made — the next free one after it. Every
  id the composer gives is written to the project's lock list
  (`account <image> <name> <uid> <gid>`, `group <image> <name> <gid>`), and the
  next build gives it to the same name again and to no other, an account no
  longer declared keeping its numbers reserved: a pool or a mounted filesystem
  holds its files' owners as numbers, and an id that moved would give them to
  another account. A `uid` written other than the one kept is refused, naming
  both (REQ-PERM-185). The order the modules declare in changes nothing: the
  same declarations give the same bytes. The accounts packages make are
  theirs: Debian's `adduser` gives them the lowest free system id, before the
  composer runs.
- **The files keep the mode and owner the image gave them.** `/etc/shadow` is
  `0640` and `root:shadow` in a Debian image; a composer that rewrote it with a
  mode of its own would be handing the password file to everybody. What the
  image holds is kept line for line; the composer adds the groups declared
  alone, then each account with its own group, each in the order of the names,
  and of the image's lines only one field is ever touched: the member list of a
  group an account joins, in both halves, which gains its name.

What it deliberately allows: the four files are declared **replaceable**. They
are a registry rather than a configuration file — a package's maintainer script
adds the system account its service runs as — so a package touching one is not
a package taking ours, and the
[anti-clobber check](../build/modules.md#what-a-package-may-not-take) leaves
them alone. The cost is written down in the module: a package *removing* an
account this project created would not be noticed here. It would be noticed by
that account's derived claims, which ask the running machine whether it exists.

## Tests

`crates/atomos-modules/tests/account.rs` declares through the constructors,
composes what they declare beside the accounts' owner onto a stand-in Debian
root as the engine's executor does (`tests/common/accounts.rs`), and reads the
four files back by field, the way `getent` would, rather than asking the module
what it wrote. All of it is level one:

| Test | What it proves |
| --- | --- |
| `an_account_is_in_passwd_with_a_group_of_its_own` | The passwd line, its comment its name, and a group of the same id with no other members |
| `a_person_gets_the_id_their_name_leads_to_whoever_came_first`, `an_id_the_image_already_gives_is_passed_for_the_next_free_one`, `an_account_numbered_by_its_name_has_that_number_or_no_image_and_no_other_takes_it` | Each name's own number, in either order; the next free one past an account the image had, and the one an entry writes; decision 0295's fixed number |
| `a_service_account_is_in_the_range_the_system_keeps_for_them`, `a_service_user_is_the_same_six_things_every_time` | The six properties of §12b, one by one |
| `nothing_can_log_in_with_a_password_because_there_is_none_to_have` | `!` in `shadow` and `gshadow`, empty ageing fields |
| `the_password_file_keeps_the_mode_and_owner_the_image_gave_it`, `what_was_in_the_files_is_still_in_them`, `a_file_that_does_not_end_in_a_newline_still_gets_its_line` | `0640 root:shadow` survives; the root's accounts survive |
| `a_home_directory_belongs_to_the_account_and_nobody_else_can_read_it`, `keys_land_in_root_s_file_for_the_account_which_sshd_reads_as_it`, `several_keys_are_several_lines_and_no_keys_is_no_file`, `keys_for_an_account_that_is_not_there_are_refused`, `keys_the_tree_refuses_say_which_path` | The home and the keys, with their modes and owners |
| `joining_a_group_adds_the_account_to_the_group_that_is_there`, `a_second_member_joins_the_first_rather_than_replacing_them`, `both_halves_of_a_group_join_an_account_to_one_member_list`, `a_group_id_that_is_taken_is_not_handed_out_twice`, `a_group_alone_is_made_with_no_account_and_read_back_by_its_name` | Group membership, both halves, and group ids |
| `an_account_the_image_already_has_is_refused_by_name`, `a_name_the_image_has_as_a_group_is_refused_too`, `a_group_that_is_not_in_the_image_is_a_spelling_mistake_and_says_so`, `a_group_a_package_creates_is_refused_when_the_package_did_not_come`, `a_range_with_nothing_left_in_it_says_which_range_and_how_far`, `a_group_range_with_nothing_left_in_it_is_said_though_a_user_id_is_free`, `a_file_with_a_line_that_is_no_entry_is_refused_and_left_as_it_was`, `a_tree_that_refuses_the_write_says_which_file` | The refusals, each naming what was wrong |
| `an_account_logged_in_at_by_keys_takes_a_program_atomos_writes_as_its_shell_and_no_other`, `an_account_of_atomos_s_own_is_made_from_its_entry_and_a_family_s_from_a_member_s_name`, `every_account_atomos_makes_names_a_module_of_the_registry` | The constructors' own refusals and their list |
| `an_account_layer_zero_laid_is_taken_by_name_and_id_and_never_rewritten` | Over a base laid from the recipes: every laid line kept, its names and ids never given again |
| `the_same_declarations_in_another_order_give_the_same_four_files`, `the_base_module_has_no_legacy_part` | The same bytes for any order of declaration; the owner declared on every machine |

The composer's own tests are `crates/atomos-composition/tests/composer.rs`'s:
the identifiers, kept, derived and next free, an account added between two
old ones moving neither; every name and number the image has refused; the
four databases byte for byte. Every configuration's accounts and identifiers,
the examples', the fixtures' and the pairwise variants', are held to one
table, `crates/atomos-modules/tests/golden/account/every-configuration.txt`
(`tests/legacy.rs`).

The claims that the running system reflects what was written are derived from
the `users` block and answered on the booted machine:

| Claim | Level | What it asks |
| --- | --- | --- |
| `users:exists/<name>` | L2 | `getent passwd` knows the account |
| `users:shell/<name>` | L2 | `getent passwd` shows the declared shell — or, for a service user, `/usr/sbin/nologin` |
| `users:service_id/<name>`, `users:service_home/<name>` | L2 | A service user's id is below 1000 and its home is `/nonexistent` |
| `users:no_password/<name>` | L2 | The account's entry in `/etc/shadow` is locked, as the test daemon reads it. The negative claim, and the one that matters |
| `users:group/<name>/<group>` | L3 | A process running as the account has the group, as a whole word |
| `users:disks_refused/<name>` | L3 | A process running as an account its entry does not give `disk` is refused every block device of the machine that is not removable, and the one that holds `/` though it is, and each of their partitions ([users](users.md); REQ-PERM-282) |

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
    socket: pci-0000:00:10.0
    tagged: false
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
    groups: [audio]
  - name: backups
    service: true

ssh:
  reachable_from: [private]
  users:
    - user: ada
      keys:
        - ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIExampleKeyDoNotUse ada@laptop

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
  - warning: pool-without-integrity
    subject: data
    digest: 5f7cb9d76abe931fc45b8f6d285e1a7f918d35da85d6617670de509de12d9036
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
