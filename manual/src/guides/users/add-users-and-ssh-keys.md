---
type: how-to
area: users
listing: users/office-accounts
---

# Add users and SSH keys

Give each person who signs in to a machine an account of their own, and let
them in by SSH with their key. This page adds two people, `ada` and `bert`,
to the intranet server of [Create a project and add
machines](../projects/create-a-project.md), and lets them in from the
administrators' network.

## Before you begin

- A project whose machine the people are to sign in to, which `atomos
  validate` accepts.
- Each person's public SSH key, an Ed25519 key or a FIDO2 security key's:
  the line of their `~/.ssh/id_ed25519.pub`, `ssh-ed25519 AAAA...`, which
  they send you. A private key is never sent and never written into a
  configuration: `atomos validate` refuses one pasted by mistake.
- A person on a machine is not an administrator of the project. A person
  has an account on the machines whose files name them, and signs in to
  them. An administrator is listed in the project file with a key of
  their own and the rights the project gives them -- with the right
  `full`, they sign the project's versions and open its vault -- and has no
  account on any machine for that. One person may be both; each is added
  on its own. [Manage administrators and the recovery
  key](manage-administrators.md) adds an administrator.

## Add an account for each person

A machine's `users` block lists the accounts on it, each with its name and
whether it is a person's. Write one entry for each person, in the machine's
file:

```yaml
{{#include ../../../listings/users/office-accounts/intranet.atomos.yaml}}
```

The entries under `users` say this:

- `name` is the login name: lower-case letters, digits, `_` and `-`,
  beginning with a letter or `_`, 32 characters at most.
- `service: false` makes it a person's account. Every account says which it
  is: `service: true` is an account a program runs as, with no shell, no
  home and no way to sign in.
- `shell` is the program a person's account starts at sign-in;
  `/bin/bash` is the one atomos recommends.
- `groups`, where you write it, lists the groups the account joins besides
  its own, each one Debian makes or another account brings.

An account has no password, and none can be given: a person signs in with
a key. Each account has a group of its own and a home, `/home/<name>`, that
nobody else reads. Its keys are kept apart from the home, in a file the
account reads and cannot change, so that nothing the person runs can add a
key. The keys are part of the image, and a key changed later is changed in
the configuration and comes with the next version.

## Let them in by SSH

SSH is off on a machine whose file has no `ssh` block. The machine's
`ssh` block turns it on and says two things:

- `reachable_from` names the networks SSH answers on: here `admin` alone.
  The firewall opens port 22 on those networks and on no other.
- `users` names the accounts SSH lets in, each with its `keys`. An account
  that `users` does not name is not let in, whatever keys it has.

Each entry of `keys` is a public key, as the person sent it, or `generate`:
the build then makes a key pair for the account, puts the public half into
the image and keeps the private half beside the project's keys,
`atomos.project.keys/intranet/ssh-bert`, for you to hand to the person.
The private half never enters the image.

## Verify

Ask `atomos validate` for the claims the configuration now implies, which
`atomos test` asks the running machine:

```console
$ atomos validate intranet --expectations
...
│ Users         2 [..]
...
│ users:exists/ada                 Two    users.name:[..] [..]
│ users:shell/ada                  Two    users.shell:[..] [..]
│ users:no_password/ada            Two    users.name:[..] [..]
│ users:runs_as/ada                Three  users.name:[..] [..]
...
│ ssh:reachable/admin              Four   ssh.reachable_from:[..] [..]
│ ssh:audited/admin                Four   ssh.reachable_from:[..] [..]
│ ssh:identified/admin             Four   ssh.reachable_from:[..] [..]
│ ssh:unreachable/staff            Four   ssh.reachable_from:[..] [..]
│ ssh:allowed/ada                  Two    ssh.users.user:[..] [..]
│ ssh:key/ada/0                    One    ssh.users.keys:[..] [..]
│ ssh:allowed/bert                 Two    ssh.users.user:[..] [..]
│ ssh:generated_key/bert           One    ssh.users.keys:[..] [..]
│ ssh:logs_in/bert                 Four   ssh.users.keys:[..] [..]
...
```

The summary counts two users. Among the claims are each account's -- that
it exists, has its shell and no password, and that a process runs as it
-- and SSH's: that port 22 answers from `admin`
and from no other network, that each named account is let in by sshd's own
reading of its configuration and every other account is not, that each key
is in the account's file of keys, and that `bert` signs in with the key the
build made. `atomos test` asks
them of the running machine, as [Test your
project](../testing/test-your-project.md) shows.

Once the machine runs the new version, a person signs in from the
administrators' network with their own key, at the machine's address there,
which `atomos validate` says among its decisions as `address`.

## Related

- [Manage administrators and the recovery key](manage-administrators.md)
- [Users, permissions and
  capabilities](../../foundations/linux/users-and-permissions.md) and [SSH
  and its keys](../../foundations/services/ssh.md), from the ground up.
- [Closed by default](../../concepts/closed-by-default.md), why SSH answers
  on the networks it names alone.
- `atomos validate`
