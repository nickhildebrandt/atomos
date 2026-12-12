# The administrators, as built

The model is [decision 0057](../decisions/0057-the-administrators-trust-model.md);
the formats are [decision 0060](../decisions/0060-the-administrators-keys.md).
This page is what M18.24 and M18.25 built of it, and what is left.

## Who is an administrator

A person listed in the project's file, under `administrators`, with their
public key -- and nothing else says so: not Identity (Q-392), not a
database, not a service. The list is part of the repository, changed and
reviewed as any line of the configuration is
([the schema](../schema/README.md#the-projects-administrators)).

```
administrators:
  - name: ada
    key: ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIGYjmK9wPvfr8PY2yvbuC9zknKIo4t9Hz1GCG4HsHDjv
    created: 2026-12-12
    expires: 2027-12-12
    admitted:
      by: ada
      signature: |
        -----BEGIN SSH SIGNATURE-----
        ...
        -----END SSH SIGNATURE-----
```

Each entry is a key, the day it was made and the day it stops signing, a
year later (Q-389), and who admitted it with their signature over the
entry. The project's first administrator admits themselves; every other is
admitted by an administrator whose own admission leads back to the first.
An entry with no `admitted` is a person who asked, and is none yet.

The list is checked as the project is read -- each refused at its field: a
key twice, a key that is not Ed25519, a day the calendar does not have, an
`expires` not after `created`, an admission by nobody listed, not the
admitter's signature, over another entry, or leading back to no first
administrator, and a second who admits themselves. Every command that reads
the project's machines -- `validate`, `build`, `test` -- refuses an
administrator's key past its day.

## The key

One key for the person, whatever project they administer: `atomos admin
init` makes it the first time, at `~/.ssh/id_atomos` or `ATOMOS_ADMIN_KEY`,
under a passphrase asked twice, and opens it every time after. It is an
Ed25519 key that OpenSSH reads as it is: `ssh-keygen -y` prints its public
half, `ssh-keygen -Y sign` signs with it, and Git signs commits with it
once `gpg.format` is `ssh` -- which `atomos admin init --sign-commits`
writes into the project's repository.

## Joining and leaving

```
ada$  atomos init --administrator ada          # the project, ada its first
anna$ atomos admin init anna                   # anna asks; commit and push
ada$  atomos admin add anna                    # ada admits her; commit and push
ada$  atomos admin remove anna                 # anna leaves
```

`add` is the admitter's key signing the new entry, and the vault encrypted
to the new key as well; `--key` lists and admits a person in one step from
the public key they sent. `remove` takes the entry out, re-signs with the
remover's key every admission the removed one made (the remover becomes
the first where the removed one was), encrypts the vault anew to a new key
for those who stay, and lists every entry of the vault with how it is made
anew. An administrator is removed by another.

## The project's vault

`atomos.project.vault`, committed beside the project's file, holds every
secret of the project. It has one key, and that key is encrypted to each
admitted administrator's key -- a line each, `recipient <fingerprint> …`
-- so any administrator opens it with their own key and passphrase, and no
passphrase is shared (Q-350). Every administrator reads every secret
(Q-393). A machine's own vault, made from it at every build, stays sealed
under the machine's own passphrase, which the project's vault keeps.

What a removed administrator could read, they may have kept: `remove`
encrypts the vault to a new key, which no copy they kept opens, and says
each entry to change -- what atomos derives with `atomos vault rotate`, a
person's secret with `atomos vault set` once it is changed where it is
used, a machine's own passphrase when the machine is installed anew.

**A vault sealed under a passphrase** -- every project's before this -- is
opened by no command until it is moved: by the first administrator's
`atomos admin init`, to their own key alone, or by `atomos vault move`, to
every administrator the project admits. The file is unauthenticated -- its
first administrator is the root of the admissions, and anyone who can write
to the repository can write a list of their own -- so `move` names each
recipient with their fingerprint and moves nothing until the person moving
it vouches for them: `yes` on the terminal, or `--fingerprint` for each and
no other where nobody is asked or under `--yes`. Then its passphrase is
asked once, its entries are put into a vault for them, that vault is opened
again with the administrator's key and each entry compared with the old
one's, and only then is it written in the old one's place, in one rename.
Anything that fails leaves the old one as it was. `atomos vault init` has
its list vouched for the same way.

**After that, the vault says whom it is encrypted to**, and only a holder
of its key changes it. `admin add` and `admin remove` compare the file's
administrators with the vault's recipients first and refuse any
difference, naming it; `remove` encrypts anew to the vault's own
recipients, the one leaving aside. `admin add` of a person who asked shows
their key's fingerprint, as the file has it, and signs nothing until it is
vouched for -- a key swapped into a pending entry is found there.

## A commit's signature

`atomos_vault::administrator::Commit` reads a commit object as `git
cat-file commit` gives it and says which administrator of a list signed
it: the signature over the commit without its `gpgsig` header, by a key the
project admitted, on a day that key signed. It is tested against commits
Git signed with `ssh-keygen`'s key and with the key atomos made. The push
hook of M9.21 and the publish step call it.

## Left

- The key in a TPM or on a FIDO2 key (Q-349).
- Plans and publishes signed and checked, the push hook calling the commit
  check (M9.21).
- Reads of the vault through a Management Server logged (Q-350).
- What atomos generated changed by itself when an administrator leaves,
  rather than listed (M18.23).
- Devices verifying the list's changes by a chain of trust, and the
  recovery key admitting an administrator (M18.27, M18.28).
- Reminders before a key expires and `atomos admin renew` (M18.29).
