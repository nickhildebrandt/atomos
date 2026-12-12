# The administrators, as built

The model is [decision 0057](../decisions/0057-the-administrators-trust-model.md);
the formats are [decision 0060](../decisions/0060-the-administrators-keys.md).
This page is what M18.24, M18.25 and M18.29 built of it, and what is left.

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
key twice, a key held before held again, a key that is not Ed25519, a day
the calendar does not have, an `expires` not after `created`, an admission
by nobody listed, not the admitter's signature, over another entry, or
leading back to no first administrator, a second who admits themselves, and
a renewal that is not the key before's signature over the next entry, made
while it renewed (below). Every command that reads the project's machines --
`validate`, `build`, `test` -- says each key that expires within a month,
and refuses one past the month after its day ([Renewing a key](#renewing-a-key)).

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

## Renewing a key

A key expires a year after it was made (Q-389). Expired, it signs nothing
new -- `Commit::signer` refuses a commit it signed on a day past its
`expires`, `admin add` and `remove` refuse it as the admitter, and a publish
will (M9.21) -- and what it signed before stays valid, judged by the list of
its day. Its holder renews it with `atomos admin renew`:

```
ada$  atomos admin renew                       # a new key, signed by the old
```

- **A new key, under the same passphrase**, signs nothing until the old one
  has signed its entry: the entry takes the new key, today and a year on,
  and keeps the old key under `renewed` with the old key's signature over the
  new entry, in the namespace `atomos-administrator-renewal` -- neither an
  admission's nor a commit's.
  The admission stays as it was, over the entry as it was admitted, the
  first of `renewed`, so that the chain from it to the key held now is
  checked link by link as the project is read: each renewal the key
  before's, over the next entry, made on a day it renewed on, to a key not
  held before by anybody.
- **Every admission the person made is signed again** with the new key,
  over that entry as it is now, and that entry's own `renewed` goes: the
  admitter vouches for the key it holds today. An entry's chain is therefore
  as long as the renewals since its admitter last acted, and the first
  administrator's -- whom nobody admits -- grows a line or so a year.
- **The vault is encrypted anew**, to a new key of its own, for the same
  administrators with the new key in place of the old; the vault's
  recipients must be the file's list first, as for `add` and `remove`. The
  person renewing their own key vouches for no fingerprint: it is the key
  they just made, and nobody else's is changed.
- **Git** goes on signing with the key's file; where the repository was told
  to by `--sign-commits` and names another file, it is told anew.

**What a renewal is held to**, as the project is read, and by `Administrator`
in `atomos-vault` for whatever else checks one:

- **A year at most.** Every key's `expires`, an admission's and each
  renewal's, is at most a year after its `created` (`Administrator::bounded`):
  a longer one would let a renewal backdated into the grace of a key long
  expired reach today in one step.
- **No day to come.** `validate`, `build` and `test` refuse a key, held now
  or before, whose `created` is after today (`Administrator::made_by`).
- **Forward only.** A renewal's key is made no earlier than the key before
  was, and before that key expired or within its grace.
- **One successor per key.** A key is in the whole list once, as an entry's
  key or in any `renewed`: a key renewed to two successors -- a fork -- or a
  chain written anew beside the one signed is refused at its second place,
  naming the first.

**A month after the day.** An expired key still renews itself for
`GRACE`, thirty days: the longest absence a person's year commonly has -- a
holiday, an illness -- so that a reminder missed while away does not cost
another administrator's admission, and no longer, as a stolen key and its
passphrase could renew themselves in that month as well. Together with the
month of reminders before the day, a person has two months to act. Past it,
`atomos admin renew` refuses, and so does every command that reads the
project: another administrator removes the person and admits the new key
they ask with, or the recovery key does (M18.28). The day a renewal was made
is the day its entry says, as with every signature that carries no time of
its own: what that leaves open, and what bounds it, is the
[residual risk](#residual-risk) below.

**Reminders.** `validate`, `build` and `test` say, at the end, each
administrator whose key expires within thirty days or has expired and still
renews itself, by name and day
([`administrator-key-expiring`](../warnings/administrator-key-expiring.md),
[`administrator-key-expired`](../warnings/administrator-key-expired.md));
the person at the keyboard, whose key's `.pub` the list names, is told in a
warning of their own, in capitals
([`own-administrator-key-expiring`](../warnings/own-administrator-key-expiring.md)).
`atomos admin list` shows every administrator's day.

**One key, several projects.** The key is the person's, whatever project
they administer (Q-349). The first project renewed makes the new key and
keeps the old one beside it as `id_atomos.previous`; `atomos admin renew` in
each other project finds that project listing the key before and carries the
new one there, signed by the old -- until the key before's month after its
day is over. The key before goes at the next renewal.

**A key believed stolen is not renewed: its holder is removed and admitted
again.** A renewal is signed by the old key, so whoever holds that key can
make one as well; and the old key keeps what it could read in the vault's
history. Another administrator runs `atomos admin remove <name>` -- which
takes the person's whole chain out, encrypts the vault anew without it and
lists every secret to change -- and admits the new key the person asks with,
`atomos admin init` and `atomos admin add`.

**The key before is forgotten** once every project the person administers
has been renewed: `atomos admin renew --forget-previous` takes
`id_atomos.previous` away, and refuses where the project still lists it; each
renewal's summary says so.

**Whole or not at all.** The new key, the project's file -- read again as a
project, renewal and all -- and the vault -- opened again with the new key
and held entry by entry to the old -- are made and checked before anything
is written; then each file is written beside itself and renamed over it:
the project's file, the vault, the key before, the public key, the key. A
failure puts back what was written before it. The new key waits as
`id_atomos.renewing` until it is in place, so that a run cut short between
two renames -- the power gone -- is finished by the next `atomos admin
renew`, which finds the project naming that key; one cut short before the
project named it is begun anew.

### Residual risk

What the rules above narrow and do not close, with the decided handling, as
[the build sandbox's residuals](../build/sandbox-security.md#residuals) are
written.

| | What | Effect | Handling |
| --- | --- | --- | --- |
| R1 | A renewal's day is its renewer's word: the signature carries no time, and without a Management Server nothing with a clock of its own sees the renewal before it is in the list | An old key that leaks -- from a backup, a machine given away -- can be chained forward: a renewal backdated into its month of grace, signed by it, then another by the new key the same way, a year at a time, to today; the chain reads | Bounded: a year at most per key, no day to come, forward only, one successor per key, each refused where the project is read and tested (`a_backdated_chain_is_held_to_a_year_a_link_and_to_today`, `a_key_renewed_twice_or_a_link_rewritten_is_refused_naming_both_places`); every renewal is a signed commit in a history the other administrators pull and see; `atomos admin remove` takes the person's whole chain out at once. Closed where there is a Management Server: its push hook is the clock, and refuses a renewal dated more than a day from it and a link rewritten (M9.21), and devices take only what it let in (M18.27). Recommended for every project where a leaked old key matters, by the risk analysis; accepted without one, the owner's decision pending (Q-389) |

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
