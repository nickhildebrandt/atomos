---
type: how-to
area: users
listing: projects/office-machines
---

# Manage administrators and the recovery key

Admit an administrator to a project, change what they may do, renew your
own key, remove an administrator, and use or replace the project's recovery
key. Each change is signed by an owner's key -- an administrator who holds
the right `full` -- and lands in the project file, so that every machine of
the project reads the same list.

## Before you begin

- A project of yours, in a Git repository that every administrator works
  from: the list of administrators is in the project file, and each change
  to it is a change of the file to commit.
- Your administrator key, which `atomos init` or `atomos admin init` made,
  at `~/.ssh/id_atomos`, and its passphrase. Every command below that signs
  asks for it.
- What each right allows, and why the list is the only place they are
  granted, is explained in [Administrators and their
  rights](../../concepts/administrators-and-rights.md). An administrator
  has no account on a machine for being one. [Add users and SSH
  keys](add-users-and-ssh-keys.md) adds a person who signs in to one.

## See who administers the project

`atomos admin list` shows every administrator, their rights and when each
key expires, and the recovery key with its uses. It asks for no passphrase:
the list is in the project file, in the clear.

```console
$ atomos admin list
┌─ Administrators of atomos.project.yaml ─[..]
│ reader (you)      expires [..], in [..] days [..]
│                   you@example.org [..]
│                   full [..]
│                   SHA256:[..] [..]
│                   the first, admitted by themselves [..]
│ the recovery key  made [..], vouched for by reader [..]
│                   SHA256:[..] [..]
│                   used 0 times, 0 not confirmed [..]
└─[..]
```

## Admit an administrator

Two people take part: the one to be admitted, and an owner.

1. The new administrator asks to be admitted. In their own checkout of the
   project, they run `atomos admin init <their name> --mail <their
   address>`. It makes their key where they have none, under a passphrase
   it asks for twice, and writes their entry into the project file, asking
   to be admitted. They commit the change and send it to you.
2. You admit them, with the rights they need and nothing more:
   `atomos admin add bert --right diagnostics`. A right other than `full`
   may be limited to some machines or sites, `--right
   rollout:sites=office`. The command shows the fingerprint of the key the
   file lists for them: compare it with the one they read to you, and
   confirm. Your key signs their entry and their rights, and where you
   grant `full`, the vault is sealed for their key as well.

Where the person is not listed yet, admit them in one step with their
public key, their mail address and the fingerprint they read to you, which
the command holds the key to before it signs. A key changed on its way to
you has another fingerprint, and the command refuses it, showing both,
before anything is signed or written. Without `--fingerprint` it shows
the key's fingerprint for you to compare and confirm, as in step 2;
where nobody is there to confirm -- no terminal, or `--yes` -- it
refuses. With the right fingerprint:

```console
$ atomos admin add bert --right diagnostics --mail bert@example.org --key "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIEU5/QwNu0S1xDY+jCb0EZbiWwklrjAgMqtSrgDFquz1 bert@laptop" --fingerprint SHA256:1bP3mcnTJaAorDC7YfG5wvFJU8bgbu7tbUoXJx/YVQE
┌─ Administrator admitted ─[..]
│ Name         bert [..]
│ Fingerprint  SHA256:1bP3mcnTJaAorDC7YfG5wvFJU8bgbu7tbUoXJx/YVQE [..]
│ Rights       diagnostics [..]
│ Admitted by  reader [..]
│ Vault        atomos.project.vault, not theirs: it is encrypted to the owners alone, and no right [..]
│              but `full` reads a secret (decision 0096); it keeps their admission [..]
└─[..]
```

Your key signs their admission, and asks for its passphrase first, as every
command below that signs does.

## Change what an administrator may do

`atomos admin set` appoints an administrator anew: they hold the rights
it names, and no others. Gaining `full` seals the vault for their key;
losing it seals the vault anew without them, a departure as a removal is
([Remove an administrator](#remove-an-administrator)). `--dry-run` says
what would change, and changes and asks nothing. In the project where you
admitted `bert`:

```console
$ atomos admin add bert --right diagnostics --mail bert@example.org --key "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIEU5/QwNu0S1xDY+jCb0EZbiWwklrjAgMqtSrgDFquz1 bert@laptop" --fingerprint SHA256:1bP3mcnTJaAorDC7YfG5wvFJU8bgbu7tbUoXJx/YVQE
...
$ atomos admin set bert --right rollout --right diagnostics --dry-run
┌─ Administrator would be appointed anew ─[..]
│ Name                bert [..]
│ Was                 diagnostics [..]
│ Is                  rollout; diagnostics [..]
│ Would be signed by  reader, key SHA256:[..] [..]
│ Vault               atomos.project.vault, as it is [..]
│ Asked when it runs  the passphrase of your administrator key, which signs the appointment and [..]
│                     opens the vault [..]
└─[..]
$ atomos admin set bert --right rollout --right diagnostics
┌─ Administrator appointed anew ─[..]
│ Name       bert [..]
│ Was        diagnostics [..]
│ Is         rollout; diagnostics [..]
│ Signed by  reader [..]
└─[..]
```

## Renew your key

Your key expires a year after it was made, and `atomos validate` warns of
it in the thirty days before. Renew it before the day or within the month
after: `atomos key rotate administrator` makes a new key under the same
passphrase, signed by the old one, signs every admission you made again
and seals the vault for the new key. Run it in each project you
administer, then `atomos key retire administrator` takes the old key away.
A key past the month after its day is not renewed: another owner admits
you again.

```console
$ atomos key rotate administrator
┌─ Key renewed ─[..]
│ Name          reader [..]
│ Key           [..]/.ssh/id_atomos [..]
│ Fingerprint   SHA256:[..] [..]
│ Good          from [..] to the day before [..] [..]
...
│ Vault         atomos.project.vault, encrypted anew, to the new key in place of the old [..]
├─ Next ─[..]
...
└─[..]
$ atomos key retire administrator
┌─ Key before forgotten ─[..]
│ Taken away  [..]/.ssh/id_atomos.previous [..]
...
└─[..]
```

## Remove an administrator

`atomos admin remove` takes an administrator off the list:

```console
$ atomos admin add bert --right diagnostics --mail bert@example.org --key "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIEU5/QwNu0S1xDY+jCb0EZbiWwklrjAgMqtSrgDFquz1 bert@laptop" --fingerprint SHA256:1bP3mcnTJaAorDC7YfG5wvFJU8bgbu7tbUoXJx/YVQE
...
$ atomos admin remove bert
┌─ Administrator removed ─[..]
│ Name         bert [..]
│ Fingerprint  SHA256:1bP3mcnTJaAorDC7YfG5wvFJU8bgbu7tbUoXJx/YVQE [..]
│ Vault        not encrypted anew: they held no `full`, and the vault was never theirs [..]
└─[..]
```

Where they held `full`, they could read every secret of the vault, and a
copy they kept opens with their key still. So the removal is a departure,
said in full before your passphrase confirms it, and done in the same act:
the vault is sealed anew for those who stay; every key atomos made -- the
WireGuard keys, the backup's keys, the SSH host authority, at once -- is
made anew; a service's password or a database's credential atomos made has
its next generation staged, as `atomos key rotate workload-secret` stages
it, and stays open until the builds that follow retire the one they read;
and what atomos cannot change alone stays open in the vault until it is
done, each with its next step: a secret a person put in, until `atomos
vault set` writes its new value -- one you deleted counts too, as it holds
still where it is used: the vault keeps it sealed, out of sight, until its
name is set again, or, once it is used nowhere any more, until you close
it with `atomos vault close`, confirmed by typing its name or with
`--yes=<entry>`, which records that you closed it, signed with your key;
the internal CA's root, until its rollover; a cluster's authorities; a
machine's own vault, until its pools have a new encryption root (roadmap
M19.40) -- deleting it changes its passphrase, never its pools' root; a
machine's receiver's key, which `atomos publish` takes the machine by
alone, so its new one reaches the machine on a new medium; each machine,
until it runs a version built since, which `atomos publish` sees; and each
device outside atomos given an access's new server key, until it is taken
out of the project -- one given its new profile stays open, as atomos does
not read yet that it answers under the new key. `atomos vault list` shows
what is open, with no passphrase. Where they vouched for the recovery key,
they may hold its paper: remove them with `--rotate-recovery`, which
replaces the recovery key first, as [Replace the recovery
key](#replace-the-recovery-key) describes, and has you type its words back
between its boxes -- each key's departure made with its own write, the
recovery key's first:

```console
$ atomos admin add bert --right full --mail bert@example.org --key "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIEU5/QwNu0S1xDY+jCb0EZbiWwklrjAgMqtSrgDFquz1 bert@laptop" --fingerprint SHA256:1bP3mcnTJaAorDC7YfG5wvFJU8bgbu7tbUoXJx/YVQE
...
$ atomos admin remove bert --rotate-recovery --recovery-key-file recovery.txt
┌─ Departure ─[..]
...
└─[..]
┌─ Recovery key to write down ─[..]
...
└─[..]
┌─ Recovery key replaced ─[..]
...
└─[..]
┌─ Administrator removed ─[..]
│ Name         bert [..]
│ Fingerprint  SHA256:1bP3mcnTJaAorDC7YfG5wvFJU8bgbu7tbUoXJx/YVQE [..]
│ Vault        atomos.project.vault, encrypted anew to the 1 who stay, and to the recovery key [..]
├─ Made anew by atomos, in this act ─[..]
...
├─ Open until done ─[..]
...
└─[..]
```

## Keep the recovery key's paper

The paper is the one wall around what the recovery key opens. Whoever
reads its 27 words opens the project's vault with them, and with a
device's disk or a copy of its ESP that device's vault and pools, offline:
nothing records such a read, and no warning says it. Only what the key
signs -- an administrator admitted, an approval of the velocity brake --
is recorded and said.

- Never photograph or scan the paper: programs that steal from phones
  read their galleries for recovery words, as SparkCat does by text
  recognition (Kaspersky, February 2025, and a new variant in both
  official app stores in April 2026).
- Keep it in a sealed envelope, and check the seal whenever you pass it: a
  broken seal is a paper that may have been read, and you [replace the
  recovery key](#replace-the-recovery-key).

<!-- Said as the product does it today (attack-r61-1): where the answer to
attack-r61 D1 changes what the paper reaches, the block that builds it
rewrites this section. -->

## Use the recovery key

Where no owner is left -- the only owner's computer lost, the last owner
gone -- the recovery key admits one: `atomos admin add anna --recovery
--right full`, with its 27 words typed in as the paper shows them. The use
is recorded in the project file, and `atomos validate`, `atomos build` and
`atomos test` say it as the warning `recovery-key-used` until another
administrator confirms it: `atomos admin confirm anna --because "the only
owner's computer was stolen"`. Nobody confirms a use that admitted
themselves.

## Replace the recovery key

Replace it where its paper may have been seen, or when a person who
vouched for it leaves, with `atomos key rotate recovery`. The new key's 27
words are shown once, and you type them back -- or they are written to a
file, `--recovery-key-file`, with `--blank-sheet-output` for a sheet to
write them on by hand. Only then is the vault sealed anew for the
administrators and the new key -- a departure, as a removal is, since
whoever saw the old paper could read every secret:

```console
$ atomos key rotate recovery --recovery-key-file recovery.txt
┌─ Departure ─[..]
...
└─[..]
┌─ Recovery key to write down ─[..]
│ Key         PROJECT RECOVERY KEY: opens office's machines and backups [..]
│ Written to  recovery.txt, for you alone [..]
├─ Keep it ─[..]
...
│ Then        type the 27 words back below, from the paper: nothing is made until they match [..]
...
└─[..]
┌─ Recovery key replaced ─[..]
│ Fingerprint  SHA256:[..] [..]
│ Scope        office [..]
│ Replaced     SHA256:[..], made [..]: the project's [..]
│              vault as written from now does not open with it, and it admits nobody [..]
│ Made by      reader [..]
│ Vault        atomos.project.vault, encrypted anew, to the new key in place of the old [..]
...
└─[..]
```

Between the two boxes, type the 27 words back from your paper. Then
delete `recovery.txt`, or keep it as safely as the paper. Keep the paper
where you keep other documents that must not be lost: atomos keeps the key
nowhere.

The row *Still opens* names what the replacement cannot close. Every
device installed from an image built while the old key was the project's
keeps its unlock key escrowed to the old paper on its ESPs until that
device's escrow is renewed, and an older copy of an ESP keeps it whatever
is renewed: with the device's disk or such a copy, the old paper opens
that device's vault and pools. Keep those disks and every copy of an ESP
out of reach. A device installed anew with atomos Setup, from an image
built after the replacement, gets a new unlock key, escrowed to the new
paper.

<!-- What a replacement leaves on the devices is said as the product does
it today: whether a device gets a new key of its own after it is the
owner's question esc-1, and 04-escrowrotation renews the escrows; the block
that changes either rewrites this paragraph. -->

## Verify

`atomos admin list` shows the list as it is now. Commit the project file,
so that every administrator works from the same list, and check the
project:

```console
$ atomos validate
...
```

A list changed by hand -- a right edited, an entry copied -- no longer
matches its signatures, and `atomos validate` refuses it, naming the
difference.

## Related

- [Administrators and their
  rights](../../concepts/administrators-and-rights.md)
- [Add users and SSH keys](add-users-and-ssh-keys.md)
- `atomos admin` and `atomos key`
