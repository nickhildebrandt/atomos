# The command line

```sh
atomos <command> [options]
```

Everything atomos does is a verb on this one binary. There is no daemon, no
state directory it manages behind your back, and no configuration for the tool
itself — the tool's only input is the file you hand it.

Every command speaks the same way ([§6b](../CONTRIBUTING.md), [decision
0028](decisions/0028-one-way-of-speaking.md)): it works out its **route** first
and says how many steps it has, walks it with one line per running step, prints
each finished step as a line of its own with a check mark, and ends with a
**summary** in a frame. The steps go to standard error and the summary to
standard output. Two options are the same on every command — `--verbose` for
everything that is logged, `--yes` for a run with nobody there — and are
described [at the end](#how-it-speaks).

**The command line follows [its standard](cli/standard.md)** (Q-422,
Q-501): one grammar, closed lists of verbs and nouns, common flags of one
meaning, one exit-code table, each rule with its check. Where a command
on this page departs from it today, the departure is a row of
`ci/cli-standard-gaps.tsv`, which the roadmap's blocks M3.41 to M3.45
work down; [`cli/surface.txt`](cli/surface.txt) lists every command and
flag as the program takes them.

**A project is read machine by machine** (round 15,
[projects](planning/projects.md)): in a directory with an
`atomos.project.yaml`, `atomos validate`, `atomos build` and `atomos test`
read every machine of it, one after another, each assembled from the
project and its own file -- or the one named, `atomos build gw` -- and a
directory or the project's file may be named instead. Its vault is
`atomos.project.vault` beside the project's file, and what a build makes is
kept in `atomos.project.keys/<machine>/`, a directory per machine: two
machines are two identities. `--output` names one machine's files, and is
refused where several are built.

**Every machine is one of a project** (Q-271): a configuration of a single
file, with no `atomos.project.yaml` beside it, is refused, and the command
says that `atomos init` makes the project -- the file's `name` then the
machine's entry, its networks' own fields the project's. Only `atomos test`
takes a file that is no machine's: an image built already.

**The project may be left out** wherever a command takes one: it is then
the project in the working directory, and a directory that is no project's
is said, with what makes one -- `atomos validate`, `atomos build`, `atomos
test`, and every `atomos vault` verb, whose entry then
comes first: `atomos vault set pppoe-isp`.

## `atomos init [directory]`

A project (Q-223, round 15), in the working directory or the one named: its
file, `atomos.project.yaml`, named after the directory -- its letters, digits
and hyphens, in lower case, a name by [the rules](schema/rules.md#names) --
with one site and one machine of the same name; that machine's file,
`<name>.atomos.yaml`, every block commented out, the schema's own words; its
first administrator, the person running it, as `atomos admin init` lists one
(below) -- named `--administrator`, or after the login where that is a name,
with the mail address `--mail` names, holding `full`;
the project's one recovery key (Q-384), which they vouch for and whose 27
words are shown once, to be written on paper by hand -- or, with
`--recovery-key-file <path>`, written to that file alone, which must not be
there; its blank sheet written first with `--blank-sheet-output <file>` --
typed back from the paper before the key is derived into the
project or its vault, and kept nowhere else
([the recovery key](planning/administrators.md#the-recovery-key)); the
project's vault beside it, encrypted to their key and to the recovery key; its keys directory,
for the operator alone, and in it the machine's Secure Boot db key and its
certificate, `secure-boot-db.key` and `secure-boot-db.crt` -- RSA-2048, the
certificate self-signed and named after the project, with no expiry of its
own, since firmware compares no time with it -- which every build signs with
([signed for Secure Boot](#signed-for-secure-boot), Q-405); a pair there
already is kept; beside them the machine's PCR policy key, `pcr-policy.key`,
which its images sign their PCR policy with ([decision
0065](decisions/0065-the-signed-pcr-policy.md)), kept where it is there; each
key written beside its place and linked in, whole or not at all; and the
line `.gitignore` needs, added where it does
not say it yet: the keys directory, whose private halves are in the clear;
and the project's `AGENTS.md` ([decision
0277](decisions/0277-the-project-s-own-tests-and-one-result-record.md) §10):
what an agent working on the project reads first -- what the project is,
the commands of its loop, where the manual says more and the limits it
keeps. It is the same in every project, and the manual's copy of it is the
one in its tutorial's project
([`first-image/AGENTS.md`](../manual/listings/get-started/first-image/AGENTS.md)).
It is written where none is, and added after what a person wrote where
theirs does not say it yet; one that is a symbolic link, no file or no
text is left as it is, and the summary says that the loop and the limits
are not in it.
The project's file states its one consent for what is proprietary --
processor microcode, non-free firmware and codecs under patent pools
([what is not free](../manual/src/concepts/what-is-not-free.md), Q-521) --
as `--proprietary true` or `--proprietary false` says it, or as the person
running it answers when asked, after what each answer takes is explained; an
answer that is neither is refused, and so is `--yes` without
`--proprietary`, since nobody gives that consent for anybody. The site
states how many people work from it as `--people <count>` says it -- a fact
only the project knows, which the continuity model weighs (decision 0084,
required by decision 0154); without it the site is written with a comment
in its place, `atomos validate` refuses it until the line is written, and
the summary's Next names it. So are the organisation the project is of and
its title (Q-504), as `--organisation <name>` and `--title <title>` say
them: facts only the person knows, which the document of every release
begins with -- written by the configuration's editor, quoted where they
must be, and without them written as comments that `atomos validate` asks
for until they are written; its language, a BCP 47 tag, is written as
atomos recommends it, `en`. A
single machine is a project of one: a second machine joins it with a line in
the project's file and a file of its own. **The vault is committed, not
ignored**: it is encrypted, and whoever builds the project needs it. A
directory that holds a project or a configuration already is refused, and an
administrator's key that cannot be made leaves nothing behind.

```
$ mkdir office && cd office && atomos init --administrator ada --mail ada@example.org --proprietary true --people 12
a passphrase for your new administrator key:
the same passphrase again:
┌─ Administrator ──────────────────────────────────────────────────────────────────────────────────┐
│ Name         ada                                                                                 │
│ Mail         ada@example.org                                                                     │
│ Rights       full: the project's owner                                                           │
│ Key          /home/ada/.ssh/id_atomos, made now                                   │
│ Public key   ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIB/WJ00RGnaQENzJXD1/hsgCuWuR0xj7xke2qiXPG+q6    │
│ Fingerprint  SHA256:J+xkceQZq4UaBUtC7xwNtLbmIUc6tOHW+HhmNpW8cIg                                  │
│ Good         from 2026-12-24 to the day before 2027-12-24                                        │
│ Vault        ./atomos.project.vault, encrypted to your key                                       │
└──────────────────────────────────────────────────────────────────────────────────────────────────┘
┌─ Recovery key to write down ─────────────────────────────────────────────────────────────────────┐
│ Key  PROJECT RECOVERY KEY: opens office's machines and backups                                   │
│      Words: English (Englisch)                                                                   │
├─ The 27 words ───────────────────────────────────────────────────────────────────────────────────┤
│ 1   balance  2   child    3   anger                                                              │
│ 4   govern   5   ability  6   planet                                                             │
│ 7   online   8   hub      9   nose                                                               │
│ 10  wrong    11  mind     12  toward                                                             │
│ 13  clarify  14  remain   15  potato                                                             │
│ 16  pipe     17  check    18  swap                                                               │
│ 19  mirror   20  equal    21  replace                                                            │
│ 22  polar    23  gold     24  orphan                                                             │
│ 25  guard    26  forum    27  blanket                                                            │
├─ Notice ─────────────────────────────────────────────────────────────────────────────────────────┤
│ Nobody and no window will ask you for these words; to recover, an administrator types them into  │
│ `atomos admin add --recovery` on their own computer.                                             │
├─ Keep it ────────────────────────────────────────────────────────────────────────────────────────┤
│ Write it    by hand, word by word as numbered, on paper, and keep the paper where a safe keeps   │
│             things: it is shown once, and atomos keeps it nowhere, not in the vault, not in the  │
│             project                                                                              │
│ On a sheet  `--blank-sheet-output <file>`, given to the command that shows the words, writes     │
│             their blank sheet before them -- the title and 27 numbered boxes, no word -- for any │
│             printer; the words go in by hand, never through a printer, as its spool keeps what   │
│             it prints                                                                            │
│ Then        type the 27 words back below, from the paper: nothing is made until they match       │
│ Use it      `atomos admin add --recovery <name>` admits an administrator with it when none is    │
│             left; every use is recorded and said                                                 │
└──────────────────────────────────────────────────────────────────────────────────────────────────┘
the recovery key's 27 words, typed back from your paper:
┌─ Recovery key made ──────────────────────────────────────────────────────────────────────────────┐
│ Fingerprint  SHA256:hmkAbP2roVdDQodIUuqcRlfy5AS/Ybnr+KBdaU8Me10                                  │
│ Scope        office                                                                              │
│ Made by      ada                                                                                 │
│ Vault        ./atomos.project.vault, encrypted to it as well                                     │
│ Recorded     made                                                                                │
└──────────────────────────────────────────────────────────────────────────────────────────────────┘
┌─ Project made ───────────────────────────────────────────────────────────────────────────────────┐
│ Project      ./atomos.project.yaml                                                               │
│ Machine      ./office.atomos.yaml                                                                │
│ Vault        ./atomos.project.vault                                                              │
│ Keys         ./atomos.project.keys                                                               │
│ Secure Boot  db key and certificate made in ./atomos.project.keys/office                         │
│ PCR policy   pcr-policy.key made in ./atomos.project.keys/office                                 │
│ .gitignore   /atomos.project.keys/                                                               │
│ AGENTS.md    written: the loop and the limits for agents                                         │
├─ Next ───────────────────────────────────────────────────────────────────────────────────────────┤
│ organisation, title       whose the project is, and what: write them in the project's file       │
│ atomos validate           what it describes                                                      │
│ atomos vault set <entry>  a secret a block names as vault:<entry>                                │
└──────────────────────────────────────────────────────────────────────────────────────────────────┘
```

## `atomos admin <verb> [config] [name]`

The project's administrators ([decision 0057](decisions/0057-the-administrators-trust-model.md),
[the model as built](planning/administrators.md)): each a person listed in
the project's file with a key of their own, which signs -- Git's commits
among what it signs -- their mail address, and the rights they hold, of
atomos's fixed catalogue ([decision 0096](decisions/0096-the-administrators-rights.md)):
`full`, or any of `rollout`, `enrol`, `diagnostics` and `lock`. The
project's file is the one list of who is one. The vault is encrypted to
those who hold `full` -- the owners -- and only an owner admits, appoints,
removes another, publishes and releases.

A right is named with `--right` as the file writes it, and where it is held
after a colon: `--right full`, `--right diagnostics` for every machine,
`--right lock:sites=berlin,hamburg`, `--right rollout:machines=gw,nas`. One
the catalogue lacks, a right twice, one beside `full`, `full` narrowed, or a
scope naming nothing or a machine or site the project lacks is refused.

| Verb | |
| --- | --- |
| `init <name> --mail <address>` | List yourself, with your mail address: your key, made where you have none -- at `ATOMOS_ADMIN_KEY`, or `~/.ssh/id_atomos` beside OpenSSH's own keys, under a passphrase asked twice and held to the password policy's standard (decision 0270): fifteen characters at least, in their normal form, not on the list of compromised passwords and not made of `atomos` -- and your entry in the project's file, its public key, the day it was made and the day it expires, a year later (Q-389). One key for the person, whatever project they administer: where it is there, its passphrase is asked once and nothing is made. Where the project has no administrator yet, you are its first, admitted by yourself and holding `full`, and its vault is made for your key; a vault already there, with no administrator listed to open it, is refused. Otherwise the entry asks to be admitted: commit it, and an administrator runs `add`. With `--sign-commits`, the project's Git repository is told to sign every commit and tag with the key (`gpg.format ssh`, `user.signingKey`, `commit.gpgSign`, `tag.gpgSign`), written into its configuration -- a worktree's, its repository's -- and found before anything is made |
| `add <name> --right <right>…` | Admit one who asked, to the rights each `--right` names, `--external true` where they are of another organisation and `--external false`, or nothing, where they are of the staff ([`external-administrator`](warnings/external-administrator.md)): their key as the file lists it said by its fingerprint, and vouched for before anything is signed -- `yes` typed on the terminal, or, where nobody is asked or under `--yes`, `--fingerprint SHA256:…` as they read it to you; a key swapped into their entry is refused there -- then your key signs their entry and then their appointment, mail, `external` and rights, and, where they hold `full`, the vault is encrypted to their key as well. With `--key 'ssh-ed25519 …' --mail <address>`, one who is not listed yet is listed and admitted at once. Refused for a key that is no administrator's of the project, or has expired, and for you where you do not hold `full` |
| `add --recovery <name> --right <right>…` | Admit one with the project's recovery key, to the rights named, where no administrator is left to (Q-384): its 27 words typed in as the paper shows them -- on one line or several, in either case, with the rows' numbers or without, each word by its first four letters; a word that is none is refused at its place, one word miscopied is corrected and said ("word 14 is probably 'alarm'; correct your paper too"), two are refused by the check words -- or read from `--recovery-key-file <path>`, and refused where they are not the project's recovery key: of another kind of code, or of another project, whose recorded scope the key is derived for. Who is admitted, and how their fingerprint is vouched for, as for `add`; then the recovery key signs their entry and appointment (`admitted.by: recovery`), the vault -- opened with it, no administrator's key asked -- is encrypted to their key as well where they hold `full`, and the use is recorded under `recovery.used`, signed by the key and naming the admission by its digest: `validate`, `build` and `test` say it until another administrator acknowledges it, with `acknowledge` |
| `confirm <name> --because <why>` | Confirm the oldest use of the recovery key that admitted `<name>` and waits: your signature over the use and the reason, on one line, written under that use's `confirmed` -- and the use said no more. Refused where it admitted you, or your admission leads back through the one it admitted or through another use nobody confirmed: nobody vouches for their own admission, nor by way of another. Where nobody can, the use stays said, and says why. A confirmation is its administrator's word: removed, they take it with them, and the use is said again. In the project `-p`/`--project <path>` names, or the one in the working directory; with `-n`/`--dry-run`, everything is checked and nothing written |
| `set <name> --right <right>…` | Appoint an administrator anew: the rights named take the place of theirs, `--external true` or `--external false` says whether they are of another organisation or of the staff -- left out, they stay as they were -- and your key signs their admission again over the new appointment. Gaining `full` encrypts the vault to their key as well; losing it encrypts the vault anew, to a new key, without them, and says every entry as `remove` does. Yours alone where you hold `full`. In the project `-p`/`--project <path>` names, or the one in the working directory; with `-n`/`--dry-run`, everything is checked and nothing written |
| `list` | Every administrator the project lists, with no passphrase asked: their mail address and what they hold, who admitted them, how often their key was renewed, its fingerprint, and when it expires -- or since when it has, and until when it renews itself; you marked as yourself |
| `remove <name>` | Take an administrator out: the vault encrypted anew, to a new key, to those who stay; those they admitted admitted again by you -- you the first, where they were; and every entry of the vault said, as each could be read by them: what atomos makes with `atomos key rotate` -- the SSH host authority `--at-once`, then every machine built and `atomos ssh trust` run on each remaining administrator's computer, never through the transition a routine rotation keeps (decision 0268) -- a machine's own passphrase made anew when the machine is installed anew, and what a person put in with `atomos vault set` once it is changed where it is used. An owner removes another; an administrator removes themselves only where they admitted nobody, did not found the project, and signed nothing of the recovery key, and nobody else's key is asked. The vault is encrypted anew only where the one leaving held `full`. Who vouched for the recovery key may hold its paper: they are removed only with `--rotate-recovery`, which replaces the key first -- shown, or written to `--recovery-key-file`, its blank sheet first with `--blank-sheet-output`, and typed back from the paper -- and every other removal says, under *To rotate*, to replace it where they ever saw it. What they signed of the recovery key, its replacements, is signed again by you; their acknowledgements leave with them |

```
$ atomos admin init anna --mail anna@example.org --sign-commits
a passphrase for your new administrator key:
the same passphrase again:
┌─ Administrator asked for ────────────────────────────────────────────────────────────────────────┐
│ Name         anna                                                                                │
│ Mail         anna@example.org                                                                    │
│ Key          /home/anna/.ssh/id_atomos, made now                                                 │
│ Public key   ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIB5osusUa99xJpyzfoU/O5Y1zWZ7EjVCZ6nLyjRUbW2h    │
│ Fingerprint  SHA256:WuwjAHPd4CL85E1jluoJVuwr2OV9itnO3dHdZqoArcw                                  │
│ Good         from 2026-12-12 to the day before 2027-12-12                                        │
├─ Next ───────────────────────────────────────────────────────────────────────────────────────────┤
│ An administrator   runs `atomos admin add anna --right …` on this entry, once it is committed    │
│ Git signs with it  ./.git/config                                                                 │
└──────────────────────────────────────────────────────────────────────────────────────────────────┘

$ atomos admin add anna --right diagnostics --right lock:machines=office
anna will be admitted with anna (SHA256:WuwjAHPd4CL85E1jluoJVuwr2OV9itnO3dHdZqoArcw). Is each fingerprint the one its holder has? Type yes to go on: yes
the passphrase of your administrator key:
┌─ Administrator admitted ─────────────────────────────────────────────────────────────────────────┐
│ Name         anna                                                                                │
│ Fingerprint  SHA256:WuwjAHPd4CL85E1jluoJVuwr2OV9itnO3dHdZqoArcw                                  │
│ Rights       diagnostics; lock on office                                                         │
│ Admitted by  ada                                                                                 │
│ Vault        atomos.project.vault, not theirs: it is encrypted to the owners alone, and no right │
│              but `full` reads a secret (decision 0096)                                           │
└──────────────────────────────────────────────────────────────────────────────────────────────────┘

$ atomos admin set anna --right full
the passphrase of your administrator key:
┌─ Administrator appointed anew ───────────────────────────────────────────────────────────────────┐
│ Name       anna                                                                                  │
│ Was        diagnostics; lock on office                                                           │
│ Is         full                                                                                  │
│ Signed by  ada                                                                                   │
│ Vault      atomos.project.vault, encrypted to their key as well                                  │
└──────────────────────────────────────────────────────────────────────────────────────────────────┘

$ atomos admin remove anna
the passphrase of your administrator key:
┌─ Administrator removed ──────────────────────────────────────────────────────────────────────────┐
│ Name         anna                                                                                │
│ Fingerprint  SHA256:WuwjAHPd4CL85E1jluoJVuwr2OV9itnO3dHdZqoArcw                                  │
│ Vault        atomos.project.vault, encrypted anew to the 1 who stay                              │
├─ To rotate ──────────────────────────────────────────────────────────────────────────────────────┤
│ Why  anna could read every entry, and a copy of the vault they kept opens with their key still   │
│ isp  put in by a person: change it where it is used, then `atomos vault set isp`                 │
└──────────────────────────────────────────────────────────────────────────────────────────────────┘
```

```
$ atomos key rotate administrator
the passphrase of your administrator key:
┌─ Key renewed ────────────────────────────────────────────────────────────────────────────────────┐
│ Name          ada                                                                                │
│ Key           /home/ada/.ssh/id_atomos                                                           │
│ Fingerprint   SHA256:iIZYrNbB59mp4SZLuiwhi5zQU8oBcJqvkT6WZwvFG94                                 │
│ Good          from 2027-12-01 to the day before 2028-12-01                                       │
│ Renewed from  SHA256:M0pfGDWca81vbsjthsihGZLc2jzEfwGVL/q8U+8RzrM, good to the day before         │
│               2027-12-12, which signed it                                                        │
│ Vault         atomos.project.vault, encrypted anew, to the new key in place of the old           │
├─ Next ───────────────────────────────────────────────────────────────────────────────────────────┤
│ Commit          atomos.project.yaml and its vault, and push                                      │
│ Other projects  run `atomos key rotate administrator` in each other project you administer: the  │
│                 key before, kept as /home/ada/.ssh/id_atomos.previous, signs it there; once each │
│                 is, `atomos key retire administrator` takes it away                              │
└──────────────────────────────────────────────────────────────────────────────────────────────────┘

$ atomos admin list
┌─ Administrators of atomos.project.yaml ──────────────────────────────────────────────────────────┐
│ ada (you)  expires 2028-12-01, in 366 days                                                       │
│            ada@example.org                                                                       │
│            full                                                                                  │
│            SHA256:iIZYrNbB59mp4SZLuiwhi5zQU8oBcJqvkT6WZwvFG94                                    │
│            the first, admitted by themselves, renewed once                                       │
│ anna       expired 2027-11-30; renews itself until the day before 2027-12-30                     │
│            anna@example.org                                                                      │
│            full                                                                                  │
│            SHA256:WuwjAHPd4CL85E1jluoJVuwr2OV9itnO3dHdZqoArcw                                    │
│            admitted by ada                                                                       │
└──────────────────────────────────────────────────────────────────────────────────────────────────┘
```

```
$ atomos admin add --recovery bert --right full --fingerprint SHA256:M9l2ioXwjWLlEJYlB0vWtVp+8l1YM1rTRbY7n9qks6s
the recovery key's 27 words, as they stand on the paper:
┌─ Administrator admitted by the recovery key ─────────────────────────────────────────────────────┐
│ Name         bert                                                                                │
│ Fingerprint  SHA256:M9l2ioXwjWLlEJYlB0vWtVp+8l1YM1rTRbY7n9qks6s                                  │
│ Rights       full                                                                                │
│ Admitted by  the recovery key, SHA256:hmkAbP2roVdDQodIUuqcRlfy5AS/Ybnr+KBdaU8Me10                │
│ Vault        atomos.project.vault, encrypted to their key as well                                │
├─ Recorded ───────────────────────────────────────────────────────────────────────────────────────┤
│ Use   on 2026-12-24, under recovery.used in atomos.project.yaml, signed by the recovery key      │
│ Said  by validate, build and test, until another administrator confirms it: `atomos admin        │
│       confirm bert --because <why>`                                                              │
└──────────────────────────────────────────────────────────────────────────────────────────────────┘

$ atomos admin confirm bert --because "ada's laptop was wiped, and nobody else administered it"
the passphrase of your administrator key:
┌─ Use of the recovery key confirmed ──────────────────────────────────────────────────────────────┐
│ Use      on 2026-12-24, admitting bert, whose key is                                             │
│          SHA256:M9l2ioXwjWLlEJYlB0vWtVp+8l1YM1rTRbY7n9qks6s                                      │
│ By       carl                                                                                    │
│ Because  ada's laptop was wiped, and nobody else administered it                                 │
│ Said     no more by validate, build and test: your signature over the use and the reason stands  │
│          for it                                                                                  │
└──────────────────────────────────────────────────────────────────────────────────────────────────┘

$ atomos admin remove ada
error: ada vouched for the recovery key, and may hold its paper: `--rotate-recovery` replaces it as they leave

$ atomos admin remove ada --rotate-recovery --recovery-key-file ../recovery.txt
the passphrase of your administrator key:
┌─ Recovery key to write down ─────────────────────────────────────────────────────────────────────┐
│ Key         PROJECT RECOVERY KEY: opens office's machines and backups                            │
│ Written to  ../recovery.txt, for you alone                                                       │
├─ Keep it ────────────────────────────────────────────────────────────────────────────────────────┤
│ Write it    by hand, from the file, word by word as numbered, on paper; keep the paper where a   │
│             safe keeps things, then take the file away, or keep it as safely: atomos keeps the   │
│             key nowhere else                                                                     │
│ On a sheet  `--blank-sheet-output <file>`, given to the command that shows the words, writes     │
│             their blank sheet before them -- the title and 27 numbered boxes, no word -- for any │
│             printer; the words go in by hand, never through a printer, as its spool keeps what   │
│             it prints                                                                            │
│ Then        type the 27 words back below, from the paper: nothing is made until they match       │
│ Use it      `atomos admin add --recovery <name>` admits an administrator with it when none is    │
│             left; every use is recorded and said                                                 │
└──────────────────────────────────────────────────────────────────────────────────────────────────┘
the recovery key's 27 words, typed back from your paper:
┌─ Recovery key replaced ──────────────────────────────────────────────────────────────────────────┐
│ Fingerprint  SHA256:P2TD8OOs5+UcJBeCY7yi3q80LDwaelIq17nxe3K+4gA                                  │
│ Scope        office                                                                              │
│ Replaced     SHA256:hmkAbP2roVdDQodIUuqcRlfy5AS/Ybnr+KBdaU8Me10, made 2026-12-24: it opens       │
│              nothing written from now, and admits nobody                                         │
│ Made by      carl                                                                                │
│ Vault        atomos.project.vault, encrypted anew, to the new key in place of the old            │
│ Recorded     replaced, by the administrator whose key is                                         │
│              SHA256:hfDebjDVqP97pwdSpCOX4CC/1m5IqYi1VLN3VnCk9vU                                  │
├─ To rotate, where the old key may have been seen ────────────────────────────────────────────────┤
│ isp  put in by a person: change it where it is used, then `atomos vault set isp`                 │
└──────────────────────────────────────────────────────────────────────────────────────────────────┘
┌─ Administrator removed ──────────────────────────────────────────────────────────────────────────┐
│ Name         ada                                                                                 │
│ Fingerprint  SHA256:J+xkceQZq4UaBUtC7xwNtLbmIUc6tOHW+HhmNpW8cIg                                  │
│ Vault        atomos.project.vault, encrypted anew to the 2 who stay, and to the recovery key     │
├─ To rotate ──────────────────────────────────────────────────────────────────────────────────────┤
│ Why  ada could read every entry of atomos.project.vault, and a copy of the vault they kept opens │
│      with their key still                                                                        │
│ isp  put in by a person: change it where it is used, then `atomos vault set isp`                 │
└──────────────────────────────────────────────────────────────────────────────────────────────────┘
```

**Every use of the recovery key is said** by `validate`, `build` and `test`,
with their other warnings at the end, until another administrator
confirms it, signing the use and the reason --
[`recovery-key-used`](warnings/recovery-key-used.md): not by `acknowledge`,
which would silence the next use unread, and not by a line written by hand,
which is anyone's.

**A key's day is said before it comes.** `validate`, `build` and `test` say,
with their other warnings at the end, each administrator whose key expires
within thirty days -- [`administrator-key-expiring`](warnings/administrator-key-expiring.md)
-- or has expired and renews itself still --
[`administrator-key-expired`](warnings/administrator-key-expired.md) --
naming the person and the day; your own, whose `.pub` beside your key the
list names, in a warning of its own, in capitals --
[`own-administrator-key-expiring`](warnings/own-administrator-key-expiring.md).
A key past the month after its day is refused by them, at its `expires`,
until another administrator acts.

The project's file is changed by the configuration editor
([decision 0101](decisions/0101-the-configuration-editor.md)), so that its
comments, its order and its indentation stay as they were: each change is
read again and held to what it was to change, and the file is read as a
project before it is written -- nothing is written that does not read as
one. The project's file and its vault are put in place together, or
neither: a command that fails part of the way leaves both as they were,
the vault written first. A crash or a kill between the two leaves a
journal of the write beside them, and the next atomos command that reads
the project finishes it and says so
([`write-finished`](warnings/write-finished.md)) -- unless a file of it
was changed by hand in between, which it refuses, naming the file and the
journal to remove once the files are put back from the repository. The
journal is sealed under a key of the user's own, kept outside the project
in `${XDG_STATE_HOME:-~/.local/state}/atomos/journal.key`: a journal, or a
file under a name atomos writes, that a repository brings along or another
user left is never honoured or taken away, and each is said once
([`write-foreign`](warnings/write-foreign.md)) while the read goes on.

**Whom the vault is encrypted to is the vault's to say.** The project's file
is anyone's who can write to the repository; the vault's recipients change
only by a holder of its key. `add` and `remove`, and `atomos key create
recovery`, `atomos key rotate recovery` and `atomos key rotate
administrator` (below), therefore compare the two before they change
anything -- the administrators the file admits and its recovery key: one
of them whom the vault is not encrypted to, or a key the vault is
encrypted to that is none of them, is refused, each named with its
fingerprint -- a list changed behind the vault's back is never signed, nor
re-encrypted to. `remove` encrypts anew to the vault's own recipients, the
one leaving aside, the recovery key among them.

## `atomos key <verb> <key>`

The key material of a project and of its administrators, one noun for all
of it ([decision 0285](decisions/0285-the-command-line-standard.md),
roadmap M3.43): each key named by its kind, and each verb taking the kinds
it has an act for and no other -- `--help` lists them, and a kind it has no
act for is refused as usage. Every verb acts on the project
`-p`/`--project <path>` names -- its file or its directory -- or on the one
in the working directory, and takes no project as a word of its own.

| Verb | |
| --- | --- |
| `create recovery` | Make the project's recovery key, for a project that has none: its 27 words are shown once, in nine numbered rows of three under the title "PROJECT RECOVERY KEY", to be written on paper by hand -- or written to `--recovery-key-file <path>` alone, never over a file that is there -- and typed back from the paper; only once they match is the key derived, under the scope its block records (the project's name that day), vouched for by your key and the vault encrypted to it as well. A mistake typed back names its place, never a word; nothing typed, or a third mistake, ends it with nothing made and the file taken away again, as it is where the project's file or vault cannot be written, both put back as they were. Refused where the project has one. With `--blank-sheet-output <file>`, its blank sheet is written to that file first, before the words are shown, and the file must not be there -- the title and 27 numbered boxes, no word -- for any printer, the words then written in by hand |
| `create pcr-policy --machine <name>` | Make the machine's PCR policy key, `pcr-policy.key`, in its keys directory -- the project's `atomos.project.keys/<machine>/`, or the one `--keys <directory>` names -- where it holds none: for another machine of the project, before its first build, or knowingly in place of one lost, after which every installed machine of it opens its sealed secrets by its recovery path once and seals them again ([signed for Secure Boot](#signed-for-secure-boot), decision 0065). A build never makes one. Refused where a key is there |
| `create secure-boot-db --machine <name>` | Make the project's Secure Boot db key and its certificate, `secure-boot-db.key` and `secure-boot-db.crt`, in the machine's keys directory -- the project's `atomos.project.keys/<machine>/`, or the one `--keys <directory>` names -- as `atomos init` makes them for a project's first machine ([signed for Secure Boot](#signed-for-secure-boot), Q-405): for a project none of whose machines holds one. A project has one db key, made once, and every other machine of it takes a copy: refused where a half of the pair is in the directory, or in another machine's keys, which is the project's and is named to copy |
| `rotate recovery` | Replace the project's recovery key: the new one shown, or written to `--recovery-key-file <path>`, with its blank sheet first under `--blank-sheet-output <file>`, and typed back from the paper, as `create recovery` does; the new key vouched for by you, the old one kept under `recovery.rotated` with the day, your name, how many uses stood and your signature over the old key, the new and those uses -- what the old key signs is taken only where the replacement covers it; the vault encrypted anew, to a new key of its own, for the administrators and the new recovery key; and every entry of the vault said with how it is made anew, for where the old paper may have been seen |
| `rotate administrator` | Renew your administrator key (Q-389), before it expires or within the month after: a new key under the same passphrase, its entry signed by the old key and the old kept under `renewed`; every admission you made signed again by the new key; the vault encrypted anew, to the new key in place of the old -- its recipients the file's list first, and no fingerprint to vouch for, since the key is the one just made. The key before is kept as `<key>.previous`, and the same command in each other project you administer carries the new key there, signed by it. Everything is checked before anything is written, each file is written beside itself and renamed, and a failure puts back what was written before it; a run cut short is finished by the next. Where the repository signs commits with the key's file, it goes on doing so. Refused past the month after the key's day: another administrator admits a new one then ([renewing a key](planning/administrators.md#renewing-a-key)). A key believed stolen is not renewed: another administrator removes its holder and admits them again, as a renewal is signed by the very key that was stolen |
| `rotate <kind> [--of <name>]` | Make anew what the project derives, in place of what the vault holds (M3.5), each by its kind: `ca-root`, the internal CA's root, `ca_root`, and with it the certificates issued under it, `telemetry_<machine>`; `wireguard`, the server key of the access to a network, `wireguard_<network>`, or a link's two ends' keys at once, `wireguard_<link>_<end>`, `--of` the network or the link; `pair-authority`, a router pair's authority, `--of` the pair; `receiver`, the key a machine's receiver of pushed versions answers with, `--of` the machine; `backup`, an SSH key of the backup's, `--of` its entry, `backup_pull_keeper` for one; `ssh-host-authority`, the project's SSH host authority. `--of` takes the key's entry in the vault as well, and is needed only where the project derives more than one key of the kind. Its entry into the vault and its public part into the project's keys directory, over the one there; the summary names the machines to build again, each of which trusts or carries the old one until it is, and a device or a peer given the public part by hand is given the new one. The keyring's [expiry watch](boot/atomos-keyring.md#the-expiry-watch) says every day from sixty days before the root ends that it is time. What a person put in is no kind of key: `atomos vault set` replaces it. What is missing is not rotated but made, by the build. The SSH host authority is rotated through a transition: its old public half is kept as `ssh-host-authority.previous.pub` and trusted beside the new one by every machine built and every client `atomos ssh trust` writes for, until `retire ssh-host-authority`; with `--at-once` -- where its key left with somebody -- it is trusted no longer from the next build on. Either way the summary names `atomos ssh trust` |
| `retire administrator` | Take away your administrator key before its last renewal, `<key>.previous`, once every other project you administer is renewed -- refused where this one still lists it |
| `retire ssh-host-authority` | End the transition a rotation of the SSH host authority began: the one it replaced trusted no longer, by the next build of each machine and by `atomos ssh trust`. Refused while a machine whose keys are kept beside the project carries a certificate of it -- build it first -- and where no rotation is in its transition |

`create` takes `-n`/`--dry-run`: everything is checked, nothing is written
and nothing is asked, and the summary says what would be made.

## `atomos ssh <verb> [config] [machine]`

The project's SSH host certificates ([decision 0268](decisions/0268-ssh-host-certificates-from-the-project-s-vault.md),
[the module](modules/ssh.md#the-host-certificate)): each machine's host key,
made on the machine, recorded once in the project's file, certified at every
build of the machine by the project's SSH host authority -- a key the build
makes in the vault and never puts on a machine -- and trusted by every
client with one `@cert-authority` line.

| Verb | |
| --- | --- |
| `admit <machine> --key <key> --fingerprint <SHA256:...>` | Record the machine's host key under `host_keys` in the project's file, in place of one recorded before, which it revokes: the key as `ssh-ed25519 <base64>` -- the two words after the host on `ssh-keyscan -t ed25519`'s line -- or a file holding it, and its fingerprint as the machine's own console says it (`ssh-keygen -lf /run/atomos-ssh-host-key-agent/ssh_host_ed25519_key.pub`), which vouches for it. Refused for a fingerprint that is not the key's, a key that is not Ed25519, a key the project revoked, and a machine that is none of the project's single machines or pair members -- a class's devices share one image, which no certificate of one device's key belongs in. The next build of the machine certifies it |
| `revoke <machine>` | Move the machine's recorded key from `host_keys` to `revoked_host_keys`: every machine built after holds every host key to the revocation list its image carries, and every computer `trust` writes refuses it. Never admitted again; the machine's next key is |
| `trust` | Have this computer's OpenSSH client take the project's machines by their certificates alone, in `~/.ssh` or the directory `--ssh-directory` names: into its `known_hosts`, `@cert-authority` for the project's names -- every name below its domain, or each single machine's and pair member's name where it has none -- with the authority's public half (and, through a rotation's transition, the one it replaced), and `@revoked *` for each key revoked, each marked `atomos:<project>`, the lines marked so before taken out; `atomos-<project>.revoked`, the keys revoked; `atomos-<project>.conf`, a `Host` block of the project's names with `StrictHostKeyChecking yes`, Ed25519 alone for host keys, authorities' signatures and the keys it signs in with (`HostKeyAlgorithms`, `CASignatureAlgorithms`, `PubkeyAcceptedAlgorithms`), and `RevokedHostKeys` naming that list -- an uncertified key of a project's machine refused, never asked about; and, first in its `config`, `Include` of that file under a `# atomos:<project>` line, so that nothing after it weakens it. Nothing else of either file is touched. Refused where another project's authority trusted there is for patterns that take a name this project's take -- decided by OpenSSH's own pattern rules, so that `*.example` meets `*.office.example` and `g?` meets `gw` -- naming both projects, their patterns and the name; before a build made the authority, and for a project of classes alone without a domain, which names no machine a certificate is for. Run it again after `revoke`, after an `admit` that replaced a key, and after `atomos key rotate ssh-host-authority` or `atomos key retire ssh-host-authority` ([above](#atomos-key-verb-key)) |

The build certifies: where SSH answers on a single machine whose key the
project records, it opens the authority from the vault -- asking for the
administrator's passphrase once, as for a key it makes -- and issues a
certificate for the machine's names, for 365 days, kept as
`atomos.project.keys/<machine>/ssh-host-certificate.pub`, and the image
carries it. A certificate that still holds -- the key, the names and the
authority the same, more than 60 days left -- is used again, and the vault
not opened for it. A build where no administrator's key is
(`ATOMOS_ADMIN_KEY`, `~/.ssh/id_atomos`) -- an automatic update -- never
opens the vault: it ships the certificate kept and says, as
[`ssh-host-certificate-ending`](warnings/ssh-host-certificate-ending.md),
how long it holds once it is within 60 days of its end, or that the image
carries none; `validate` says the same of the certificate kept.

## `atomos device <verb> [-p <path>] [-n] <machine>`

The admission register of a project without a plane
([decision 0379](decisions/0379-one-admission-register-of-signed-acts-certified-by-the-majority.md),
item 15): every decision on whether one of the project's machines is
admitted is an act your administrator key signs, judged by the register's
rule of who signs and by the [velocity brake](decisions/0097-the-velocity-brake.md),
and appended to the register's log -- kept beside the project's file as
`atomos.project.register`, the project's store until the store of roadmap
M9.38 holds it. Without a plane a project has exactly one administrator,
who acts alone (D-20261225-0852): the register's first act, logged by the
first command that writes it, grants your key `full` until the day the
project's file says it expires, and it must be an owner's key the
project's file admits; where the file names a recovery key, the second
act, signed by you, names it, so that the register's history replays from
its log alone. A project with a plane is refused: its register is the
plane's, written by the majority of its sites.

Every verb takes the project as `-p/--project <path>`, its file or its
directory -- the one in the working directory where none is named -- and
rehearses with `-n/--dry-run`: the act made, signed and judged by the
register's rule against the register as it stands, founded first in the
rehearsal where it is not yet, and the standing it would leave said;
nothing is written, neither the register nor the vault. The velocity brake
weighs an act only as it is logged, over the entries and the time then.
Every act is judged so before anything is written for it: one the rule
refuses -- the founding by a key that is no owner's among them -- leaves
the vault and the project's directory as they were.

| Verb | |
| --- | --- |
| `admit <machine> --identity <file>` | Admit the machine by its public identity: the file of its TPM's endorsement key's public area, as the TPM writes it, or -- with `--subject foreign` -- a foreign device's WireGuard key in base64; `--subject guest` for a virtual machine. `--role infrastructure` for a machine that serves others (a router, a server), `endpoint` (the default) for one that serves a person; `--site <name>` where the project's file places it at none, and a `--key-sha256 <SHA-256>` for each key bound to it -- its TPM's usage keys, its WireGuard key. No class and no owner are admitted yet: the project's file declares no classes of machines, and without a plane only the administrator's key signs. Its id is the SHA-256 of the project, its kind and its identity; it is admitted once |
| `lock <machine>` | Lock it: reversible by `unlock`. An infrastructure machine's lock first says what the register and the project's file place at its site, and is confirmed by typing its name -- under `--yes` by giving it, `--yes=gw`; an endpoint's lock reads no name, and refuses one given |
| `unlock <machine>` | End its lock; refused once it is wiped, which `revoke` and then `lift` admit again |
| `revoke <machine>` | Revoke it: final until `lift` |
| `lift <machine>` | End its revocation |
| `wipe <machine>` | Order it, locked, to wipe itself |

Each says the act, its id, the machine's standing now and its entry in the
log; an act past one of the brake's limits is logged -- the one
administrator holds `full`, which no limit holds back (D-20261224-1452) --
and said as an alert, one at half a limit as a note. `atomos publish`
reads the register before every push and pushes nothing to a machine it
locked, wiped or revoked.

Where the project keeps a register, its one administrator is the only
one: `atomos admin add` -- by the recovery key too, `--recovery` -- admits
nobody, refused before anything is written, as a grant to any other
person is (D-20261225-0852). Each entry of the project's file is one
person with one key, so that your own new key is a renewal. Owners the
file lists beside you are nobody to the register: what they change of the
list is no act of it, and what it would have to log it refuses. The
administrator list's other changes are its acts: `atomos admin set` a
scope and `atomos admin remove` a removal of a key it lists, and the
recovery key -- made by `atomos key create recovery`, replaced by `atomos
key rotate recovery` or by `atomos admin remove --rotate-recovery` -- an
act naming it, counted by the brake as an administrator added. Each is judged by the
register's rule and the velocity brake before the project's file is
written, so that one they refuse changes nothing, and is kept as
`atomos.project.register/pending` until the file is written, then logged.
A run stopped between the two leaves it there, and the next command that
writes the register finishes it first: logged where the project's file now
says it -- the rights given, the key no longer listed, the recovery key
named -- and discarded, with an alert saying which act, where the file
does not. `atomos key rotate administrator` logs the renewal as one act
once the files are written: the new key granted to the same person with
the same rights in place of the old, which it removes, signed by the old
key alone -- a key past the days it renews itself on renews itself no more
(Q-389). A run stopped before is finished by the next, which finds the
register still listing the key before and logs the renewal -- `atomos key
retire administrator` keeps that key until it has. The log's
checkpoint is signed by a key made from a seed the project's vault keeps,
`register_checkpoint`, made by the first write and never printed; its
verifier is kept as `atomos.project.register/verifier`, so that a push
reads the register without opening the vault. Whoever can write the
project's directory can replace the register with its verifier, as they
can take it away.

## `atomos validate [config]`

Reads a configuration, checks it, and says what it describes. Builds nothing.

Each machine's summary has a **Risk** section: the level of what is at stake
on it (low, medium, high, critical -- CVSS's words, the one severity of
atomos), the three factors it is made of -- how it is reached, the traffic
of others it carries, the data it keeps -- each with its reason, and what it
recommends, never requires ([the rule](schema/rules.md)). Each finding's
severity is that level against the scale of the machine's project, its
people and machines ([the catalogue](warnings/README.md#severity)).

Where the machine's modules need others on it that its file does not ask
for, the summary ends with **Pulled in** ([Q-464](QUESTIONS.md#settled)):
each such module, with the chain of needs that brought it -- `networks needs
networkmanager on its machine`. Nothing comes onto a machine without being
said there, and what a module needs is what [`atomos module
show`](#atomos-module-verb) says of it. A project whose module needs another
in its project that no machine of it has is refused before any machine is
said valid -- judged over every machine of the project, also where one is
validated alone -- naming the machine best suited to carry it: nothing is
placed across machines, and a build refuses it the same way before it
builds.

A build where any step ran rather than came from the cache says **why**, in a
box of its own after the summary (Q-312): each run of steps with one reason
is a row, its first step, how many more, and the reason. What the run knows
itself -- `--fresh`, a step that installs packages ran before it, the
archive's state not known -- is said as it is; a result the cache did not
hold is explained by the record of the build before, beside the image:

| Reason | When |
| --- | --- |
| no build here before | no record beside the image |
| atomos changed, from 0.x | another atomos built the one before, whose modules' epochs are other ones |
| the step changed | its key is another, and every key before it is the same: what the configuration says of it, what it reads, or its module |
| built on "...", which changed | a step before it changed, and every key after a change is another |
| the archive moved | the keys are the same, and the archive is in another state |
| the same step, its result let go from the cache | the key is the same, and the result is gone: let go to keep the cache in its bounds, or removed |

Every build ends with a table of what the machine needs of its hardware,
**what the image needs**, at the **minimum** and the **recommended** level --
`atomos doctor` shows the same table beside what a machine has -- as the
build's record and the
signed update manifest carry it ([the requirements](requirements.md),
[decision 0099](decisions/0099-hardware-requirements-per-image.md)): the
**memory** to boot and run (Q-289), rounded up to a quarter of a gibibyte --
the boot image three times, the firmware's copy, the initrd and the archive
unpacked, since every machine reads its system from its slot (decisions
[0061](decisions/0061-the-system-on-partitions-of-its-own.md),
[0063](decisions/0063-one-machine-type.md)), the rest of the machine, and
what each part it carries held at most in the acceptance runs, each with a
quarter to spare in whole mebibytes -- of a machine's start and a push, which
never meet, the one that needs more
([measurement 0240](measurements/0240-the-memory-each-built-part-holds.md))
--, the **processors**, the
**capabilities** of the processor and the platform, the **disks** and the
**network ports**. `atomos test` boots every image in exactly that memory, as
its build's record says it, and refuses a record that says none: such a
build is of an older atomos and is built again; a disk, which carries no
record, in what the system itself needs. The installer refuses a machine below the minimum before it writes
anything, and every update the machine is offered before it is staged;
below the recommended level it warns, and the installer holds the
configuration to acknowledging it.

Validating a project's machines together ends with one more box, **what the
internet reaches, across the project**: each machine with a network the
internet reaches into, and what it reaches there, service by service -- its
`exposure` decision (Q-336) -- or that no machine has one. A public service
is never found only by reading every machine's summary.

It is **not** a pure text check. Three levels run in order — syntax, coherence,
then inputs — and the third resolves every path the configuration names and
looks at it. So `validate` answers "would this build run through, here and
now", which means it needs the files the configuration refers to. There is no
switch to skip that.

Before all three, the **resolution phase**: the file is read as YAML, every
entry of its `variables` -- and of the project's, which are known in every
machine file of the project -- is filled once, a literal, a file, a command
run on the build machine, and the values are substituted into the file as
read wherever a value is `${name}` or holds one (§14b). Nothing is rendered:
a value goes into the parsed file as one value, never as text. So `validate`
runs the same commands a build would, and a configuration whose variables
cannot be resolved fails here rather than halfway through a build. The
Variables section lists the project's and the machine's variables, each with
where it came from and how -- written, read from a file, printed by a
command -- because a command's output is an input and somebody will ask
where a version number came from; never with its value, which may be
anything and which no line says: the record of the build names a literal's
and a command's, and a file's by its SHA-256 (REQ-BUILD-717). The gateway of
[docs/listings/variables](listings/variables/gw.atomos.yaml) takes its release
from a value and its revision from Git: the commit of this repository, which
its description says, shown as `[..]`, as it is another at every commit.

```
$ atomos validate docs/listings/variables/gw.atomos.yaml
Validate docs/listings/variables/gw.atomos.yaml · 6 steps
 ✓ [1/6] Read configuration and resolve variables                                             [..] s
 ✓ [2/6] Check schema and coherence                                                           [..] s
 ✓ [3/6] Check build inputs on this machine                                                   [..] s
 ✓ [4/6] Check secret references against the vault                                            [..] s
 ✓ [5/6] Gather the files and values the build reads                                          [..] s
 ✓ [6/6] Derive build plan                                                                    [..] s
┌─ Configuration valid ────────────────────────────────────────────────────────────────────────────┐
│ File          docs/listings/variables/gw.atomos.yaml                                             │
│ Name          gw                                                                                 │
│ Description   gateway 2.4.1 [..]                                                                 │
│ Packages      0                                                                                  │
│ Users         0                                                                                  │
│ Expectations  198                                                                                │
│ Build steps   20                                                                                 │
├─ Variables ──────────────────────────────────────────────────────────────────────────────────────┤
│ release   a literal                                                                              │
│ revision  printed by /usr/bin/git rev-parse --short=12 HEAD                                      │
├─ Decisions ──────────────────────────────────────────────────────────────────────────────────────┤
│ host name    gw                              because its name in the project, line 21            │
│ timezone     UTC                             because its site's `timezone`, line 9 of the        │
│                                              project file                                        │
│ resolver     none: it asks nothing beyond    because it is on no network of its own making       │
│              itself                                                                              │
│ forwarding   off                             because it is on no network of its own making       │
│ persistence  none: a stateless image         because `target: installation` declares no pool, so │
│                                              nothing written while it runs outlives a boot, no   │
│                                              installer is needed, and the checks an installer    │
│                                              makes of the hardware do not run                    │
│ state        in memory, lost at every boot:  because no pool is declared to keep it on, so the   │
│              the last time the clock was     machine loses the last time the clock was known     │
│              known synchronised, the         synchronised, so that a machine whose real-time     │
│              timers' records                 clock lost the time starts at its image's date      │
│                                              until a time server answers, rather than at the     │
│                                              time it last knew -- which leaves nobody            │
│                                              unprotected: the time service sets the clock from   │
│                                              servers that prove who they are either way; the     │
│                                              machine loses when each timer last fired, so that a │
│                                              run missed while the machine was off or restarting  │
│                                              is not made up -- a machine off at a timer's        │
│                                              moment, or started again more often than its        │
│                                              period, never runs it                               │
│ journal      in memory, at most 64 MiB, 90   because no pool is declared, so it is lost at every │
│              days                            boot; the journal is security evidence, and the     │
│                                              project's `retention.security_evidence` says 90     │
│                                              days, line 14 of its file                           │
│ proprietary  both vendors' processor         because the project's `proprietary: true`, line 12  │
│              microcode, loaded early; the    of its file                                         │
│              general firmware                                                                    │
│ built        uki                             because `target: installation`, line 10: an         │
│                                              installation boots its UKI, which the installer     │
│                                              lays onto the machine's disks                       │
├─ Risk ───────────────────────────────────────────────────────────────────────────────────────────┤
│ level    low                                                                                     │
│ reach    no network the internet reaches into                                                    │
│ traffic  it carries no other machine's traffic                                                   │
│ data     it keeps no data an image does not make again                                           │
└──────────────────────────────────────────────────────────────────────────────────────────────────┘
```

```
$ atomos validate examples/office/gw01.atomos.yaml
Validate examples/office/gw01.atomos.yaml · 6 steps
 ✓ [1/6] Read configuration and resolve variables                                             [..] s
 ✓ [2/6] Check schema and coherence                                                           [..] s
 ✓ [3/6] Check build inputs on this machine                                                   [..] s
 ✓ [4/6] Check secret references against the vault                                            [..] s
 ✓ [5/6] Gather the files and values the build reads                                          [..] s
 ✓ [6/6] Derive build plan                                                                    [..] s
┌─ Configuration valid ────────────────────────────────────────────────────────────────────────────┐
│ File          examples/office/gw01.atomos.yaml                                                   │
│ Name          gw01                                                                               │
│ Description   Gateway for the Berlin office                                                      │
│ Packages      0                                                                                  │
│ Users         1                                                                                  │
│ Expectations  439                                                                                │
│ Build steps   38                                                                                 │
│ Secrets       2 named; no vault at examples/office/atomos.project.vault                          │
│ Vault         opened by the TPM, sealed to this machine's boot measurements -- by atomos Setup   │
│               at installation, and by the machine itself again at its first start                │
├─ Decisions ──────────────────────────────────────────────────────────────────────────────────────┤
│ host name     gw01                            because its name in the project, line 47           │
│ timezone      Europe/Berlin                   because its site's `timezone`, line 14 of the      │
│                                               project file                                       │
│ plane         the project's Management Plane  because the project's `plane`, the one place a     │
│               runs on files                   managed project writes (Q-511, Q-621)              │
│ resolver      this machine, on the loopback   because it serves private, admin                   │
│ forwarding    on                              because it serves private, admin                   │
│ dnssec        every answer checked against    because it serves private, admin, and its clients  │
│               the root's keys                 ask it                                             │
│ upstream      asked over TLS on port 853, as  because every resolver `dns.upstream` names, from  │
│               dns.quad9.net                   line 62, is one atomos knows, and all prove that   │
│                                               name                                               │
│ threats       refused as the feeds list       because this machine resolves upstream, and the    │
│               them: abuse.ch Feodo Tracker    project takes them (`threats`, line 55 of its      │
│               (CC0 1.0, for any use)          file)                                              │
│ exempt                                                                                           │
│ api.met.no, deb.debian.org, digicert.com, dns.quad9.net, epss.empiricalsecurity.com,             │
│ feodotracker.abuse.ch, github.com, globalsign.com, lencr.org, letsencrypt.org, ntppool3.time.nl, │
│ ntppool4.time.nl, nvd.nist.gov, objects.githubusercontent.com, office.example.com,               │
│ osv-vulnerabilities.storage.googleapis.com, pki.goog, ptbtime1.ptb.de, ptbtime4.ptb.de,          │
│ release-assets.githubusercontent.com, sectigo.com, security-tracker.debian.org,                  │
│ snapshot.debian.org, static.crates.io, static.rust-lang.org, sth1.nts.netnod.se,                 │
│ sth2.nts.netnod.se, usertrust.com, www.cisa.gov, www.ecb.europa.eu, www.spamhaus.org             │
│                                               because what the machine and atomos need           │
│                                               themselves -- its domain, the names it serves and  │
│                                               reaches, where it takes its updates and its feeds  │
│                                               from, the hosts atomos's own tools reach --        │
│                                               whatever a feed lists                              │
│ blocked       dropped and logged as the       because this machine forwards for others           │
│               feeds list them, to and from    (firewall.routes): a client calling a botnet's     │
│               every network it forwards for:  controller or a hijacked netblock at a literal     │
│               abuse.ch Feodo Tracker (CC0     address, which no resolver sees, is stopped here   │
│               1.0, for any use), Spamhaus                                                        │
│               DROP (Spamhaus's DROP Fair Use                                                     │
│               Policy, free of charge and                                                         │
│               revocable, credit to The                                                           │
│               Spamhaus Project)                                                                  │
│ persistence   on the pool system              because `target: installation` has a pool, so what │
│                                               it keeps there -- its journal, its device vault,   │
│                                               the datasets it mounts -- outlives a boot          │
│ state         kept on the pool system: Kea's  because the machine has a pool, so each place its  │
│               leases, the threat feeds'       services keep state in is a dataset of its own on  │
│               zones and lists and what the    it, which outlives a boot: system/atomos-kea at    │
│               fetcher knows of each, the      /var/lib/kea, system/atomos-feeds at               │
│               last time the clock was known   /var/lib/atomos-feeds, system/atomos-timesync at   │
│               synchronised, the timers'       /var/lib/systemd/timesync, system/atomos-timers at │
│               records                         /var/lib/systemd/timers                            │
│ filesystem    ZFS, OpenZFS built for this     because a pool is ZFS (decision 0054): the build   │
│               image's kernel                  compiles the OpenZFS release this atomos pins,     │
│                                               once per kernel, and signs its module with the     │
│                                               machine's Secure Boot db key                       │
│ journal       kept on the pool system, a      because it is the pool that holds the machine's    │
│               tenth of it at most, 90 days    state, and the journal has a dataset of its own    │
│                                               there, which atomos's standard bounds; the journal │
│                                               is security evidence, and the project's            │
│                                               `retention.security_evidence` says 90 days, line   │
│                                               41 of its file                                     │
│ proprietary   both vendors' processor         because the project's `proprietary: true`, line 39 │
│               microcode, loaded early; the    of its file                                        │
│               general firmware                                                                   │
│ address       192.168.10.1/24 on private      because this machine provides private: its range's │
│                                               first host                                         │
│ address       192.168.11.1/28 on admin        because this machine provides admin: its range's   │
│                                               first host                                         │
│ address       the PPPoE session's on          because its `pppoe` block dials the session, which │
│               external                        is given the address                               │
│ names         on private: files as            because this machine runs private, and the         │
│               192.168.10.5                    project's other machines on it are asked for       │
│                                               there, by their names                              │
│ trust         nothing of the instance's yet:  because the clock of gw01 is served with a         │
│               its root is not made            certificate of the internal CA, and every machine  │
│                                               of the project may ask it                          │
│ exposure      nothing                         because the internet reaches into external, and    │
│                                               reaches what is named for it there                 │
│ idle timeout  7440 s for a connection out of  because a translator forgets an idle connection    │
│               external, the kernel's 432000   after two hours and four minutes at the least (RFC │
│               s for every other               5382), longer than TCP's keepalive; one routed or  │
│                                               to this machine is not taken up again where the    │
│                                               SYN proxy answers, and is kept                     │
│ bogons        refused on external             because no sender on the internet has an address   │
│                                               of the special-purpose blocks (RFC 6890) -- where  │
│                                               this machine's own address there is one the        │
│                                               internet routes to                                 │
│ fragments     to this machine, dropped on     because nothing this machine runs or translates    │
│               private and admin               there takes one: no service over UDP of the        │
│                                               operator's, no WireGuard, no link, no TCP port the │
│                                               internet reaches, nothing translated out of it     │
│ connections   6 % of the memory, 131072       because this machine carries other machines'       │
│               entries at least                connections: it serves a network, or the internet  │
│                                               reaches something of its (measurement 0097)        │
│ ingress       XDP on private (early, dhcp,    because what the ruleset drops anyway is dropped   │
│               storm), admin (early, storm)    before the stack, DHCP is limited per client where │
│                                               Kea's packet socket sees a frame before the        │
│                                               ruleset, and broadcast and multicast where this    │
│                                               machine provides the network (decision 0086)       │
│ built         uki                             because `target: installation`, line 98: an        │
│                                               installation boots its UKI, which the installer    │
│                                               lays onto the machine's disks                      │
├─ Protection ─────────────────────────────────────────────────────────────────────────────────────┤
│ Admission            22 not built (M5.72)                                                        │
│ Isolation            6 at run time (M5.74), 2 not built (M5.71)                                  │
│ Firewall             21 held, 4 not built (M5.71)                                                │
│ Threat lists         6 held, 6 by design or another machine's                                    │
│ Ingress program      20 held, 2 not built (M5.71), 1 by design or another machine's              │
│ Intrusion detection  18 not built (M5.58), 2 by design or another machine's                      │
│ Decoys               5 not built (M5.128)                                                        │
│ Rate limits          21 held, 2 not built (M5.71), 2 by design or another machine's              │
│ Destination host     14 by design or another machine's                                           │
│ Each cell            atomos protection show                                                      │
├─ Risk ───────────────────────────────────────────────────────────────────────────────────────────┤
│ level    medium                                                                                  │
│ reach    the internet reaches nothing                                                            │
│ traffic  it serves private, admin, 1 route through it                                            │
│ data     it keeps the pool system                                                                │
├─ Pulled in ──────────────────────────────────────────────────────────────────────────────────────┤
│ networkmanager  networks needs networkmanager on its machine                                     │
└──────────────────────────────────────────────────────────────────────────────────────────────────┘
note[no-vault-to-check-against]: the secrets' names would be checked against a vault without a passphrase; `atomos vault init examples/office/atomos.project.yaml` makes one
warning[clients-isolated-on-a-wire]: the clients of "private", "admin" are kept apart where what one sends another passes this machine, and on a wire it passes only where the switch keeps its ports apart -- protected ports, an isolated private VLAN: on any other switch they reach each other directly. Isolation there depends on the switch, and atomos enforces it once the wiring is detected (M5.74)
warning[data-without-backup] acknowledged: the office example has no hub; the studio's shows a site whose hub pulls its machines
warning[instance-root-not-made]: every machine of the project is to trust the internal CA's root, as the clock of gw01 is served with a certificate of the internal CA, and every machine of the project may ask it -- and the root is not made: this image trusts it not, until a build of a machine of the project makes it in the project's vault and the image is built again
warning[unbuilt-network-sockets]: networks is not built yet: a network without `socket:` does not come up: which socket it is on is the machine's settings', which a build given them binds -- `--settings`, as `atomos install --settings` builds -- while the settings a medium carries for atomos Setup are not read for it until roadmap M8.2
warning[unbuilt-tpm-staging] acknowledged: atomos Setup seals the vault to the TPM once it is built (M8.24); until then the image is built and tested
warning[unbuilt-journal-sealing]: the journal's seal is not built yet: journald seals nothing, and atomos's own sealer is not built (M4.123) -- until then a journal kept on a pool is not tamper-evident: whoever becomes root on the machine can change or remove an entry without a trace, and no copy of it is kept anywhere else
```

**Decisions** are everything the configuration implies without saying so — a
machine that serves a network asks its own resolver and forwards packets, a
machine with a pool keeps what it writes there, one without is stateless — each
with what it was derived from (§6a). They are always in the summary, of
`validate` and of `build` alike, because a derived decision only somebody who
asked for it can see is a silent one for everybody else. `build` adds one more:
which Debian release the image's packages are, as `base-files` says it.

**Warnings** come last, all of them together, each by its identifier in
[the catalogue](warnings/README.md), whose page says why it warns and what to
do. Among them are the parts of the file that are settled in the schema and
that nothing builds yet — the machine will lack what they say, and a file
accepted and not acted on is a decision made silently unless it is said; one
such finding goes when the part it names is built. `build` says the same and
the image's own, and the manifest keeps them. A finding about the
configuration holds `validate` and `build` until the configuration
acknowledges it, with its reason and, where the finding is one of several,
its subject ([acknowledging a finding](warnings/README.md#acknowledging-a-finding),
decision 0154).

The count of build steps is the point. Every declaration in the file is a claim about the
finished system, and validating tells you how many claims you just made — before
anything is built, and without a VM.

| Option | |
| --- | --- |
| `--expectations` | List the claims, each with its level and the declaration it came from |
| `--plan` | List the steps a build would take, in order, with the beginning of the key each one's result is cached under — enough to find the whole key in a build's manifest — and the limit each declares ([decision 0051](decisions/0051-every-step-has-a-time-limit.md)) |
| `--settings <file>` | The settings of the one machine the image is for: with a configuration, bound as [`atomos build --settings`](#atomos-build-config) binds them, its networks to their sockets; alone, the file checked by itself ([below](#atomos-validate---settings-file)) |

A machine is bound to its sockets here as its build binds it, by the one
function: what its file names itself, and the settings where `--settings`
names them. So what a build of the same files would refuse is refused here,
at the line: a **stateless** image -- one without a pool, which nothing
installs -- whose network neither its file nor the settings bind,
`the network staff is bound to no socket, and this image is stateless`. A
class binds its networks by the PCI slot its cards are in, as udev names it
(`pci-0000:00:10.0`), which every device of the class has alike -- never by a
card's hardware address, which is one device's
([the schema](schema/README.md)). A machine that is installed leaves what its
file does not bind to the installer.

The count of build steps is always shown, because a configuration that plans no steps
builds nothing and that is worth seeing without asking for it. Working the plan
out needs no network: it is a function of the configuration, the modules and the
files the configuration ships, which are read because a step's key covers what
it reads ([the plan](build/plan.md)) — so `validate` can answer it on a machine
that could not run the build. What `validate` does ask of the network is said
as it does it: a variable's command runs, and the resolvers the configuration
names are tried, with what this machine noticed printed and never a reason to
fail.

```
$ atomos validate examples/office/gw01.atomos.yaml --expectations
...
├─ Expectations ───────────────────────────────────────────────────────────────────────────────────┤
│ identity:image_id               level One    from atomos.project.yaml: machines.name:47          │
│ identity:named                  level Two    from atomos.project.yaml: machines.name:47          │
│ identity:hostnamectl            level Three  from atomos.project.yaml: machines.name:47          │
│ identity:issue                  level Two    from atomos.project.yaml: machines.name:47          │
│ identity:pretty_hostname        level One    from description:12                                 │
│ identity:os_release             level One    from atomos.project.yaml: machines.name:47          │
│ system:hostname/file            level One    from atomos.project.yaml: machines.name:47          │
│ system:hostname/live            level Three  from atomos.project.yaml: machines.name:47          │
│ system:fqdn                     level Three  from atomos.project.yaml: domain:9                  │
...
```

```
$ atomos validate examples/ci --plan
...
├─ Build plan ─────────────────────────────────────────────────────────────────────────────────────┤
│ 1.   apt        [..]          5 min   Lay the root filesystem: Debian's essential and required   │
│                                       packages                                                   │
│ 2.   bus        [..]          2 min   Install the system bus (dbus)                              │
│ 3.   firewall   [..]          2 min   Configure firewall (nftables): deny everything             │
│ 4.   hardening  [..]          2 min   Harden kernel settings                                     │
│ 5.   health     [..]          2 min   Watch the hardware's health (smartmontools)                │
...
```

Each step's key, the second column, is shown as `[..]`: it changes with
every change to the module or the files the step reads, and a key copied
into this page would only be true of the commit it was copied on. Run the
command to see the keys of your tree; the documentation check holds every
other column to what it prints (§8).

A step whose limit is an hour or more is listed under *Long limits*, with
or without `--plan`, with the reason its module gives: such a limit is
justified where it is set and read here. The limits are the ones the modules
declare; what a step installs is added when it is built, from the archive's
index, which validating does not read. The build's own phases are all under
an hour, which their limits' type holds when it compiles.

A claim marked `(default)` instead of a line number was derived from a default
the file does not contain. That distinction is deliberate: pointing at a line
the user never wrote is worse than saying there is no line.

### A project, its machines told of each other

Given a project, `validate` reads every machine of it together, and each is
told what the others are to it before it is checked: the
[studio](../examples/studio/atomos.project.yaml) names no address of a
server anywhere, and its router answers each server's name with the address
that name leads to, which the server takes as its own. Each says so among
its decisions, with what it was derived from.

```
$ atomos validate examples/studio
Validate examples/studio/router.atomos.yaml · 6 steps
...
│ names         on servers: files as            because this machine runs servers, and the         │
│               192.168.20.14; intranet as      project's other machines on it are asked for       │
│               192.168.20.150                  there, by their names                              │
...
Validate examples/studio/files.atomos.yaml · 6 steps
...
│ address      192.168.20.14 on servers, from  because files writes no address on servers, which   │
│              its name                        router provides: one is derived from its name,      │
│                                              among the range's hosts outside the run handed out, │
│                                              and its provider's resolver answers the name with   │
│                                              it                                                  │
...
Validate examples/studio/desk.atomos.yaml · 6 steps
...
┌─ What the internet reaches, across the project ──────────────────────────────────────────────────┐
│ router  WireGuard into remote on udp/51820, and nothing else                                     │
└──────────────────────────────────────────────────────────────────────────────────────────────────┘
┌─ Workloads and the entries that keep their data ─────────────────────────────────────────────────┐
│ workload wiki             runs                   2 copies (line 148)                             │
│ workload wiki             cluster                none: no site writes one (sites.cluster), and   │
│                                                  nothing runs it (line 146)                      │
│ workload wiki             objects                Namespace workload-wiki, Deployment             │
│                                                  workload-wiki/wiki; its image by its digest,    │
│                                                  never pulled; its memory its request and its    │
│                                                  limit (line 146)                                │
│ workload wiki             placement              spread by the scheduler                         │
│ workload wiki             identity               spiffe://studio.example.com/workload/wiki (line │
│                                                  146)                                            │
...
│ database cluster wiki-db  placement              on files, intranet (line 134)                   │
...
│ bucket wiki-attachments   placement              across the object storage's servers             │
...
│ the scheduler             memory                 1GiB spread over the machines that may run it:  │
│                                                  wiki                                            │
└──────────────────────────────────────────────────────────────────────────────────────────────────┘
┌─ Observation of the workloads ───────────────────────────────────────────────────────────────────┐
...
│ wiki      service row  verdict, open findings' count, link /d/d-b2ab21bb383e0be04efbd423070cbe94 │
│                        (examples/studio/atomos.project.yaml, line 146)                           │
└──────────────────────────────────────────────────────────────────────────────────────────────────┘
warning[unbuilt-workloads] acknowledged: the wiki's lines are checked now and run once its images and providers are (M5.35, M5.9, M23)
```

The project's workloads and the entries that keep their data are said once,
after its machines, as none of them is a machine's ([the
workloads](schema/README.md#a-workload-keeps-its-data-in-entries-of-their-own)):
for each workload how many copies run and where, the cluster that runs it
and the objects it is given there, its identity, and for each
of its references the instance and the objects it needs, the credential,
the network path that opens, what appears in its container, what is
measured and what is backed up; for each entry its placement, protection,
observation and upgrade; and the memory each machine is asked for, summed --
each with the line of the project file it follows from. What their lines
raise is held as a machine's findings are, until the project's file
acknowledges it naming its subject. A workload's image is read as a
registry names one, and refused unless pinned by its digest.

Where the project names a domain, every workload's observation follows --
each native service and each workload of the cluster, whether it writes
`metrics` and `dashboards` or nothing: its folder in Grafana, its data
sources and the routes that hold them to its own series, the scrape where it
serves metrics, each section of its dashboard and whether it is there, the
people's dashboards it names, and its row on the Service page, each with the
line it follows from ([Observing a workload](../manual/src/guides/services/observe-a-workload.md)).

## `atomos diff -p <path> --baseline <path>`

Shows what a change of the project changes in each image, **before
anything is built** (the owner, 2026-12-24). Each machine of the project
and of its **baseline** -- the state the change is measured against, an
earlier commit's checkout -- is read and planned as `validate` reads and
plans it, by its name in both, and the two are compared machine by
machine. A machine only the project has is new, and everything of it is
added; one only the baseline has is gone.

Each part is what atomos derives already, said where it changed:

| Section | What it says |
| --- | --- |
| **Build** | Each step a build takes anew, and why: a new step, the step changed (with what it said before, where its summary is another), or built on the first step before it that is new, changed or gone -- a step's key chains every step before it ([the plan](build/plan.md)), so one change early takes every step after it with it; then each step gone. The steps that keep their keys are counted: a build takes their results from the cache where it holds them |
| **Packages** | Each Debian package a step installs now, or no longer, with the line that asks for the step |
| **Decisions** | Each decision of the summary whose answer is another, from what to what, and those new or gone |
| **Openings** | Each port the firewall opens or no longer opens, on which network, and why, with the line that asks for it: the list the firewall writes its rules from (`atomos_config::openings`), not a second account of them. It is what the machine itself answers; what a gateway's routes and forwards let through, its port forwards and a narrowing to countries are the network question's below, and show here only through the steps and claims they change |
| **Claims** | Each claim the image makes added, gone, or asking otherwise -- packages, services, accounts, files, the firewall, everything its test holds it to -- with the line it comes from |
| **Findings** | Each finding of the catalogue raised now, or no longer, with the line that raises it |

The summary's first rows say the files, how many steps run anew and how
many are gone, and the risk where its level is another. A thing is known across the two by what it
is, never by where it is written: a line that moved and says the same is no
change. It reads both and the files they name, runs the commands their
variables name as `validate` runs them, asks nothing of the network itself,
and writes nothing. The baseline is read by this atomos: a machine either
side of which `validate` refuses -- a checkout older than a change of the
configuration's form, say -- is said with what refused it, in a summary of
its own and as a member `{"machine", "refused": {"baseline" or "project":
why}}`; every other machine is compared all the same, and the command then
fails. With every machine compared, it exits with 0 whether or not anything
changed; `--json` answers every change as one document on standard output,
its members those of the summary.

Both sides are projects, each named by its directory or its
`atomos.project.yaml`; `-m` names the machines to compare. The baseline is
a directory, never a Git revision: no part of atomos reads a Git repository
([CONTRIBUTING](../CONTRIBUTING.md) §5). `git worktree add ../baseline
HEAD` makes the last commit's. What a build wrote beside the project --
the instance's root, its SSH host authority, a machine's certificate --
binds both sides alike: it is the instance's, not a commit's, a checkout
holds none, and it is no change of the project. What is said of the
project's administrators' keys is said of the project alone: the baseline
is never built, and a key renewed since is no reason to refuse its past.

```
$ atomos diff -p docs/listings/diff/project --baseline docs/listings/diff/baseline
Plan gw from docs/listings/diff/baseline/gw.atomos.yaml · 6 steps
 ✓ [1/6] Read configuration and resolve variables                                             [..] s
 ✓ [2/6] Check schema and coherence                                                           [..] s
 ✓ [3/6] Check build inputs on this machine                                                   [..] s
 ✓ [4/6] Check secret references against the vault                                            [..] s
 ✓ [5/6] Gather the files and values the build reads                                          [..] s
 ✓ [6/6] Derive build plan                                                                    [..] s
Plan gw from docs/listings/diff/project/gw.atomos.yaml · 6 steps
 ✓ [1/6] Read configuration and resolve variables                                             [..] s
 ✓ [2/6] Check schema and coherence                                                           [..] s
 ✓ [3/6] Check build inputs on this machine                                                   [..] s
 ✓ [4/6] Check secret references against the vault                                            [..] s
 ✓ [5/6] Gather the files and values the build reads                                          [..] s
 ✓ [6/6] Derive build plan                                                                    [..] s
┌─ Changes to gw ──────────────────────────────────────────────────────────────────────────────────┐
│ Baseline     docs/listings/diff/baseline/gw.atomos.yaml                                          │
│ Project      docs/listings/diff/project/gw.atomos.yaml                                           │
│ Build steps  9 run anew, 0 gone; 13 keep their keys, and a build takes their results from the    │
│              cache where it holds them                                                           │
├─ Build ──────────────────────────────────────────────────────────────────────────────────────────┤
│ 14.  Install packages:     a new step            from packages:10                                │
│      tcpdump                                                                                     │
│ 15.  Set hostname: gw      built on "Install                                                     │
│                            packages: tcpdump",                                                   │
│                            which is new                                                          │
│ 16.  Configure the         the step changed;                                                     │
│      journal: in memory,   was "Configure the                                                    │
│      30 days               journal: in memory,                                                   │
│                            90 days"                                                              │
│ 17.  Write atomos Setup's  built on "Install                                                     │
│      target, its install   packages: tcpdump",                                                   │
│      program's service     which is new                                                          │
│      and what the image                                                                          │
│      declares its                                                                                │
│      installation lays                                                                           │
│      out                                                                                         │
│ 18.  Write OS              built on "Install     from atomos.project.yaml: machines.name:16      │
│      identification: gw    packages: tcpdump",                                                   │
│                            which is new                                                          │
│ 19.  Set system locale:    built on "Install     from locale:6                                   │
│      C.UTF-8               packages: tcpdump",                                                   │
│                            which is new                                                          │
│ 20.  Set timezone: UTC     built on "Install     from atomos.project.yaml: sites.timezone:8      │
│                            packages: tcpdump",                                                   │
│                            which is new                                                          │
│ 21.  Place the base and    built on "Install                                                     │
│      the workload in       packages: tcpdump",                                                   │
│      slices of their own   which is new                                                          │
│ 22.  Install the power     built on "Install                                                     │
│      service: the power    packages: tcpdump",                                                   │
│      profiles and the      which is new                                                          │
│      empty battery's                                                                             │
│      power-off                                                                                   │
├─ Packages ───────────────────────────────────────────────────────────────────────────────────────┤
│ added  tcpdump  from packages:10                                                                 │
├─ Decisions ──────────────────────────────────────────────────────────────────────────────────────┤
│ journal  in memory, at most    was in memory, at     because no pool is declared, so it is lost  │
│          64 MiB, 30 days       most 64 MiB, 90 days  at every boot; the journal is security      │
│                                                      evidence, and the project's                 │
│                                                      `retention.security_evidence` says 30 days, │
│                                                      line 13 of its file                         │
├─ Claims ─────────────────────────────────────────────────────────────────────────────────────────┤
│ changed  journal:keep                from atomos.project.yaml: retention.security_evidence:13    │
│ added    packages:installed/tcpdump  from packages:10                                            │
└──────────────────────────────────────────────────────────────────────────────────────────────────┘
```

```
$ atomos diff -p docs/listings/diff/project --baseline docs/listings/diff/baseline -m gw --json
...
{
  "result": {
    "machines": [
      {
        "machine": "gw",
        "baseline": "docs/listings/diff/baseline/gw.atomos.yaml",
        "project": "docs/listings/diff/project/gw.atomos.yaml",
        "steps": [
          {
            "change": "added",
            "position": 14,
            "module": "packages",
            "summary": "Install packages: tcpdump",
            "declared": {
              "field": "packages",
              "line": 10,
              "in_project": false
            }
          },
...
        ],
        "kept": 13,
        "packages": [
          {
            "change": "added",
            "name": "tcpdump",
            "from": {
              "field": "packages",
              "line": 10,
              "in_project": false
            }
          }
        ],
        "decisions": [
          {
            "change": "changed",
            "about": "journal",
            "was": "in memory, at most 64 MiB, 90 days",
            "now": "in memory, at most 64 MiB, 30 days",
            "because": "no pool is declared, so it is lost at every boot; the journal is security evidence, and the project's `retention.security_evidence` says 30 days, line 13 of its file"
          }
        ],
        "openings": [],
...
        "findings": []
      }
    ]
  },
  "findings": []
}
```

Who reaches what is the network's part of the same command, one model and
one output: the openings above are the list the firewall's rules are
written from, and the question of whether one machine reaches another at a
port, answered with the rule that decides -- through a gateway's routes,
forwards and narrowing too -- is added to it, with the picture of the
network in the project's generated documentation, which shows the same data
and marks what changed ([roadmap](planning/roadmap.md), the row of `atomos
diff`).

## `atomos vault <verb> [config]`

The configuration never holds a secret — it holds `vault:<entry>` — so this is
where the secrets themselves are typed, into a file beside the project's,
`atomos.project.vault`. One vault per project, for all its machines, because
that is what a `vault:` reference means: the same name is the same secret in
every file of the project. A project is named by its directory, its file or a
machine's file in it, or by nothing in its directory. **The vault is
encrypted to every administrator's key** (Q-350, Q-393): no passphrase of its
own, and each administrator opens it with theirs -- the passphrase a verb
asks is that of your administrator key
([the project's vault](planning/administrators.md#the-projects-vault)).

```
$ atomos vault set examples/office pppoe-isp
the passphrase of your administrator key:
the secret for "pppoe-isp":
Store pppoe-isp in examples/office/atomos.project.vault · 3 steps
 ✓ [1/3] Open the vault with your administrator key                                            1.5 s
 ✓ [2/3] Store entry pppoe-isp                                                                 0.0 s
 ✓ [3/3] Seal and write the vault                                                              0.0 s
┌─ Entry stored ───────────────────────────────────────────────────────────────────────────────────┐
│ Vault    examples/office/atomos.project.vault                                                    │
│ Entry    pppoe-isp                                                                               │
│ Entries  1                                                                                       │
└──────────────────────────────────────────────────────────────────────────────────────────────────┘

$ atomos vault list examples/office
List examples/office/atomos.project.vault · 1 step
 ✓ [1/1] Read the entry names, which are in the clear                                          0.0 s
┌─ Vault examples/office/atomos.project.vault ─────────────────────────────────────────────────────┐
│ Entries  1                                                                                       │
├─ Names ──────────────────────────────────────────────────────────────────────────────────────────┤
│ pppoe-isp                                                                                        │
└──────────────────────────────────────────────────────────────────────────────────────────────────┘
```

Everything a command asks is asked **before its first step**, and the work
follows: a passphrase typed wrong is found by opening the key, after the
secret has been typed too, rather than in the middle of a route.

**Whom a vault is encrypted to is vouched for.** The project's file is
anyone's who can write to the repository, so `init` says each administrator
by name and fingerprint first and writes nothing until they are vouched for
-- `yes` typed on the terminal, or, where nobody is asked or under `--yes`,
`--fingerprint SHA256:…` given for each of them and for no other.

| Verb | |
| --- | --- |
| `init` | Make a vault that does not exist yet, encrypted to every administrator the project admits, each said by name and fingerprint and vouched for first (above) -- which asks no passphrase, as encrypting needs their public keys alone. A project that lists none is refused, saying `atomos admin init`, which makes the first administrator's vault itself. A second one where one exists is refused: it would take every secret in the old one with no way back |
| `set` | Put a secret in, or replace the one that is there: typed at the terminal, or with `--file <file>` the file's content as it is -- a key, a certificate, a token handed over in one -- and with `--file -` standard input to its end, after the passphrase's line -- refused where standard input is a terminal, which would show the secret as it is typed; or, with `--generate`, a secret nobody chose: `--length` letters and digits, 32 unless said, 16 to 4096, each drawn from the machine's randomness -- and never shown |
| `rename <from> <to>` | Give an entry another name, its secret as it was. A name taken already is refused; where the configuration still says `vault:<from>`, the summary names the lines that have to say `vault:<to>` |
| `delete` | Take an entry out |
| `list` | Show what is in it — **without a passphrase**, because the names are stored in the clear on purpose |
| `verify` | Open the vault and each entry in it, and say so -- or which does not open -- and how many administrators' keys it is encrypted to |
| `show <entry> --reveal` | Print one secret on standard output, as it was put in and nothing added -- in base64, said beside it, where it is no text. Without `--reveal` it is refused before anything is asked |

What the project derives -- the internal CA's root, a WireGuard key, a
pair's authority, a receiver's key, the backup's keys, the SSH host
authority -- is made anew by [`atomos key rotate`](#atomos-key-verb-key),
not put in with `set`.

**A secret is printed only when it is asked for by name** (Q-224): a command
that prints secrets is one that ends up in a shell history, a terminal
scrollback and somebody's screen recording, and what needs a secret is the
machine, which takes it from the vault directly. `show` prints one, and only
with `--reveal`, which says that is what is wanted.

**Nothing is typed on the command line.** An argument is visible in the process
list to every account on the machine, so a passphrase and a secret are read
from the terminal with the echo off — or, where nobody is there to type them,
a passphrase from standard input, one line each, in the order they would
have been asked, and a secret with `--file -`, standard input to its end
after those lines: which is what a script should be using anyway. A secret
is typed only at a terminal: without one, `set` names its source. Under
`--yes` a standard input that is the terminal is refused before anything is
asked, naming the answers that would have been read from it.

### What the check step does with it

`validate` resolves every `vault:` reference against the vault, and needs no
passphrase to do it. A reference the vault does not hold is an **error**, with
the line it is written on -- but for what the project derives, which the
build makes (below), and which the summary's `Secrets` row names with the
field that wants it. A vault that is not there at all is a **note**: a
configuration is often read on a machine that is not the one holding its
secrets, and refusing there would make `validate` useless. What needs the
secret is the machine: `build` refuses a configuration whose vault opens at
boot without the vault beside it, because the image carries it
([decision 0031](decisions/0031-the-vault-opened-at-boot.md)), however it
opens -- the TPM's way too
([decision 0258](decisions/0258-the-vault-sealed-to-the-tpm-at-installation.md)).

## `atomos validate --settings <file>`

Reads the file that says **which machine** an image runs on, by the one reader
`atomos build` and `atomos install` read it with, refuses one that
contradicts itself, and says what it binds. Named alone -- in a project's
directory too -- the file is all that is checked, and the answer says so in
one line; `--expectations` and `--plan`, which list what a build of a
configuration expects and does, are refused with it. Named with a
configuration, `atomos validate gw01.atomos.yaml --settings
gw01.settings.yaml`, the configuration is bound by the file as
[`atomos build --settings`](#atomos-build-config) binds it, by the same
function: whatever that build refuses of the two files is refused here in
the same words -- the file naming another machine, a network the
configuration does not declare, a stateless image's network bound nowhere --
and the expectations and the plan listed are those of the machine as bound.

```
$ atomos validate --settings gw01.settings.yaml
Check gw01.settings.yaml · 1 step
 ✓ [1/1] Read settings and check them for contradictions                                       [..] s
┌─ Settings usable ────────────────────────────────────────────────────────────────────────────────┐
│ File      gw01.settings.yaml                                                                     │
│ Checked   the settings file alone; name a configuration to check it against                      │
│ Hostname  gw01                                                                                   │
│ Layout    0e5c1d2b9a7f4e63                                                                       │
├─ Bonds ──────────────────────────────────────────────────────────────────────────────────────────┤
│ uplink  lacp (802.3ad)  a4:bb:6d:00:1f:01, a4:bb:6d:00:1f:03                                     │
├─ Networks ───────────────────────────────────────────────────────────────────────────────────────┤
│ wan      uplink             untagged, and the bond's device has this name                        │
│ private  a4:bb:6d:00:1f:02  untagged, and the socket answers to this name                        │
│ guests   a4:bb:6d:00:1f:02  tagged, on top of private                                            │
├─ Pools ──────────────────────────────────────────────────────────────────────────────────────────┤
│ data  2 disk(s), created here  S3Z8NB0KA12345, S3Z8NB0KA67890                                    │
└──────────────────────────────────────────────────────────────────────────────────────────────────┘
```

It is run on [the settings file](settings.md)'s example, and the
documentation check holds it to what that prints (§8); the time it took is
shown as `[..]`. What it says is what the file *means* rather than what it
says — the file is right there to read. The row worth the whole command is the third network's: a
tagged network names the socket it sits on top of, which is what a VLAN's parent
is and the thing somebody is usually checking.

This exists before the installer does for one reason: a settings file written by
hand is how a machine built for its wiring gets its bindings -- a virtual
machine's, a test's -- and a file nobody can check
is a machine that does not come up. What it refuses is in
[the settings file](settings.md).

## `atomos dns why <name> [config]`

Says why a machine's resolver refuses a name as a DNS threat, or would, and
gives the lines that let it through ([decision
0089](decisions/0089-dns-threat-feeds.md), [the threats
module](modules/threats.md)). It is run where the configuration is: the
`atomos` command is not on the machine. The configuration is read as
`atomos validate` reads it, every machine it names in turn; the name as a
feed's reader reads one -- in lower case, its final dot taken off -- and a
text that is no such name, `localhost` for one, is refused with why.

What it says, in this order, and where it stops:

1. **A machine that asks no resolver upstream** refuses nothing as a threat:
   it fetches no feed. Nor does one whose project's `threats` takes no feed
   of names, which is said with the line.
2. **A name the machine never refuses** -- its domain, what it serves or
   reaches, where it takes its updates and its time from, each feed's own
   host -- is said with what it is; so is every name below one.
3. **A name the project's `allowances` lets through for every client**,
   or one below it, is said with its reason and the line of the project's
   file it is written on. An allowance for the clients of some networks
   alone is said too, and the machine still asked, for everyone else.
4. **The machine's resolver** is asked the name, as a client asks it: over
   DNS, at its address on each network it serves until one answers, and
   then for the version of each feed it keeps -- since when, how many
   entries -- a TXT record of `<feed>.versions.threats.atomos.ts13.de`. A
   computer that is no client of the machine is answered REFUSED, and
   is said to be.
5. **A resolver the machine asks upstream** is asked the name too, in the
   order the configuration names them, for the answer without the feeds;
   it is sent the name to do so, in the clear, as every DNS question is.
6. **Feodo Tracker's list** is fetched now, over the fetcher's own client
   and held to its own reader, and the addresses of the upstream answer it
   lists are said. A feed fetched with abuse.ch's key is not fetched here:
   the key is in the vault.

The two answers tell the refusals apart. A name a feed lists by name
(URLhaus, ThreatFox) is answered NXDOMAIN with authority and recursion said
unavailable. An answer refused for an address in it (Feodo Tracker) is
NXDOMAIN with recursion said available -- as a name that does not exist is
-- and only the upstream answer, which names the address, tells the two
apart. The journal line that shows each refusal on the machine is always
said: it names the feed, and is the only word on a refusal where the
machine cannot be asked.

Where the machine refuses the name, or might, the lines that let it through
follow the summary, on standard output as they are, to go into the
project's `allowances` with the reason in your words -- the one place a name
is let through -- on the machine asked about alone, its `machines` line
deleted to let it through on every machine of the project, and, as a
comment, the networks the machine serves, to let it through for their
clients alone.
Exits with 0 wherever it could answer, and 1 where the name or the
configuration does not read.

```text
$ atomos dns why c2.example.net examples/office/gw01.atomos.yaml
Ask why c2.example.net is refused, on examples/office/gw01.atomos.yaml · 7 steps
 ✓ [1/7] Read configuration and resolve variables                                              0.0 s
 ✓ [2/7] Check schema and coherence                                                            0.0 s
 ✓ [3/7] Check build inputs on this machine                                                    0.0 s
 ✓ [4/7] Check secret references against the vault                                             0.0 s
 ✓ [5/7] Ask gw01's resolver, at 192.168.10.1                                                  0.0 s
 ✓ [6/7] Ask a resolver gw01 asks upstream: 9.9.9.9, 149.112.112.112                           0.0 s
 ✓ [7/7] Fetch abuse.ch Feodo Tracker now                                                      0.0 s
┌─ c2.example.net on gw01 ─────────────────────────────────────────────────────────────────────────┐
│ File            examples/office/gw01.atomos.yaml                                                 │
│ Refused         yes, by an address in its answer: NXDOMAIN with recursion said available, while  │
│                 149.112.112.112 answers c2.example.net -- abuse.ch Feodo Tracker lists           │
│                 45.33.32.156 now                                                                 │
│ Machine         192.168.10.1 answered NXDOMAIN, without authority, recursion said available      │
│ Upstream        149.112.112.112 answered NOERROR, without authority, recursion said available:   │
│                 45.33.32.156, 1.1.1.1                                                            │
│ Let it through  with the lines below, in the project's file examples/office/atomos.project.yaml, │
│                 its reason in your own words: they let it through on this machine alone, until   │
│                 their `machines` line goes                                                       │
│ Its journal     on gw01, `journalctl --unit=unbound.service --grep 'c2.example.net'` shows each  │
│                 refusal of it, under the feed's word: `rpz: applied [<feed>] ...`                │
├─ Each feed, as gw01 keeps it ────────────────────────────────────────────────────────────────────┤
│ abuse.ch Feodo Tracker  kept since 2026-12-15T00:00:00Z, 312 entries; now it lists 45.33.32.156  │
└──────────────────────────────────────────────────────────────────────────────────────────────────┘
allowances:
  - name: c2.example.net
    because: <why it is safe>
    # networks: [private, admin]   -- for their clients alone
    machines: [gw01]   # delete the line to let it through on every machine
```

(The command's own test: a publisher of its own standing in for Feodo
Tracker, and resolvers of its own for the machine and upstream -- no real
name is listed for long.) A name the configuration settles is answered
without asking anybody:

```text
$ atomos dns why www.office.example.com examples/office/gw01.atomos.yaml
...
┌─ www.office.example.com on gw01 ─────────────────────────────────────────────────────────────────┐
│ File     examples/office/gw01.atomos.yaml                                                        │
│ Refused  never: office.example.com is the instance's domain, and the machine never refuses it,   │
│          nor a name below it, whatever a feed lists                                              │
└──────────────────────────────────────────────────────────────────────────────────────────────────┘
```

## `atomos module <verb>`

Says which modules atomos builds images from and what each needs of the
others, as the registry holds them -- the one graph `validate` closes a
machine's modules over and every build orders its steps by ([Q-464](QUESTIONS.md#settled), roadmap
M3.60). Reads no project.

A module **needs** another **on its machine** where it cannot work without
it on every machine it is on: wherever it is, the other comes with it,
pulled in where the machine's file does not ask for it, and it comes first
in the order. A module plans its steps from the machine's file alone, so a
need is declared only where it holds for every configuration: one pulled in
plans no steps of its own until a module can be configured by another
(roadmap M3.60). It needs another **in its project** where some machine of the
project, its own or another, must have it: nothing is placed across
machines, and `validate` and every build refuse a project where no machine
has it, naming the machine best suited to carry it. Conflicts are never declared: they
come from what the modules write.

| Verb | |
| --- | --- |
| `list` | Every module, in the order their steps run -- each one level after the last of those it needs on its machine or comes after -- with its needs |
| `show <name>` | One module: its level, what it needs on its machine and in its project, what it comes after, and which modules need it on theirs. Refused, naming `list`, for a name no module has |

```
$ atomos module list
┌─ Modules ────────────────────────────────────────────────────────────────────────────────────────┐
├─ Level 1 ────────────────────────────────────────────────────────────────────────────────────────┤
│ account                                                                                          │
...
│ zfs             needs kernel on its machine                                                      │
├─ Level 4 ────────────────────────────────────────────────────────────────────────────────────────┤
│ desktop  needs memory on its machine                                                             │
...
├─ Level 5 ────────────────────────────────────────────────────────────────────────────────────────┤
│ networks  needs networkmanager on its machine                                                    │
└──────────────────────────────────────────────────────────────────────────────────────────────────┘
```

```
$ atomos module show networkmanager
┌─ Module networkmanager ──────────────────────────────────────────────────────────────────────────┐
│ Level           3                                                                                │
│ On its machine  nothing                                                                          │
│ In its project  nothing                                                                          │
│ Comes after     system-file, systemd-unit, apt                                                   │
│ Needed by       networks                                                                         │
└──────────────────────────────────────────────────────────────────────────────────────────────────┘
```

Every machine with a network has the `networkmanager` module so, and its
`validate` says it under **Pulled in**: `networks needs networkmanager on
its machine`. NetworkManager itself is installed by the step `networks`
plans for it.

## `atomos render [config]`

Prints the configuration as it reads once its variables are resolved — the text
that is actually checked, planned and built (§14b) — and nothing else, so it can
be piped. A configuration with a loop in it has lines its source does not, and
an error about line 40 after rendering is a line of this text: `validate` and
`build` say so when it happens.

## `atomos build [config]`

Builds the system the configuration describes and writes it as one file a
machine can be started from: a Unified Kernel Image.

```
$ atomos build examples/office/gw01.atomos.yaml --output gw.efi
Build examples/office/gw01.atomos.yaml · 67 steps
 ✓ [ 1/67] Read configuration and resolve variables                                            0.0 s
 ✓ [ 2/67] Check schema and coherence                                                          0.0 s
 ✓ [ 3/67] Check build inputs on this machine                                                  0.0 s
 ✓ [ 4/67] Check secret references against the vault                                           0.0 s
 ✓ [ 5/67] Make ca_root, ssh_host_authority, receiver_gw01 in examples/office/atomos.project.vault 2.4 s
 ✓ [ 6/67] Bring the machine's vault in examples/office/atomos.project.keys/gw01 up to date    0.3 s
 ✓ [ 7/67] Check output paths and boot programs                                                0.0 s
 ✓ [ 8/67] Open build cache in [..]/.cache/atomos                                              0.0 s
 ✓ [ 9/67] Derive build plan                                                                   0.0 s
 ✓ [10/67] Verify signed Debian archive release                                                0.1 s
 ✓ [11/67] Read package indexes                                                                8.1 s
 ✓ [12/67] Check build sandbox                                                                 0.2 s
 ✓ [13/67] Fetch rescue shell (busybox-static)                                                 0.0 s
 ✓ [14/67] Lay the root filesystem: Debian's essential and required packages                   8.0 s
 ✓ [15/67] Install the system bus (dbus)                                                       0.9 s
 ✓ [16/67] Configure firewall (nftables): deny by default, 11 openings, 1 forwarding route     0.8 s
 ✓ [17/67] Harden kernel settings, and enable IP forwarding                                    0.5 s
 ✓ [18/67] Watch the hardware's health (smartmontools)                                         0.7 s
 ✓ [19/67] Install Linux kernel, microcode and firmware                                       11.1 s
 ✓ [20/67] Install manual page viewer (man-db)                                                 2.4 s
 ✓ [21/67] Swap to compressed memory (zRAM, zstd), and bound every login                       1.1 s
 ✓ [22/67] Find the accounts systemd makes up by name (libnss-systemd)                         0.6 s
 ✓ [23/67] Install the libraries atomos Setup's install program links                          0.5 s
 ✓ [24/67] Configure time synchronisation over NTS (atomos-time), serving 192.168.10.0/24, 192.168.11.0/28 5.3 s
 ✓ [25/67] Trust the instance's root                                                           0.6 s
 ✓ [26/67] Build OpenZFS 2.4.5 for the kernel, sign and install it                            13.4 s
 ✓ [27/67] Set keyboard layout: de                                                             3.4 s
 ✓ [28/67] Install the libraries atomos-keyring links                                          0.8 s
 ✓ [29/67] Keep the vault's passphrase sealed to the TPM                                       1.7 s
 ✓ [30/67] Set system locale: de_DE.UTF-8                                                      3.8 s
 ✓ [31/67] Install NetworkManager to manage the interfaces, and pppd to dial                   2.8 s
 ✓ [32/67] Configure DNS forwarding (Unbound) over TLS: 9.9.9.9, 149.112.112.112               3.1 s
 ✓ [33/67] Configure DHCP (Kea) on: private                                                    2.5 s
 ✓ [34/67] Install OpenSSH server                                                              2.5 s
 ✓ [35/67] Threat feeds: refuse what feodo list; drop what feodo, drop list                    0.8 s
 ✓ [36/67] Take a version an administrator pushes into the free slot, and count a new version's boots 0.9 s
 ✓ [37/67] Set hostname: gw01                                                                  0.0 s
 ✓ [38/67] Compile the XDP ingress program and attach it: 1:private/10=early,dhcp,storm@192.168.10.0 2:admin/11=early,storm 0.0 s
 ✓ [39/67] Configure the journal: on the pool system, 90 days                                  0.0 s
 ✓ [40/67] Write atomos Setup's target, its install program's service and what the image declares its installation lays out 0.0 s
 ✓ [41/67] Write OS identification: gw01                                                       0.0 s
 ✓ [42/67] Configure DHCP and DNS for network private                                          0.0 s
 ✓ [43/67] Configure DNS for network admin                                                     0.0 s
 ✓ [44/67] Allow SSH login: nick                                                               0.0 s
 ✓ [45/67] Trust the SSH host authority [..]                                                   0.0 s
 ✓ [46/67] Create and import the pools system and mount /srv, /var/log/journal, /var/lib/kea, /var/lib/atomos-feeds, /var/lib/systemd/timesync, /var/lib/systemd/timers 0.0 s
 ✓ [47/67] Set timezone: Europe/Berlin                                                         0.0 s
 ✓ [48/67] Create user account: nick                                                           0.0 s
 ✓ [49/67] Copy file: ./motd to /etc/motd                                                      0.0 s
 ✓ [50/67] Authorize SSH keys for nick: 2 keys                                                 0.0 s
 ✓ [51/67] Place the base and the workload in slices of their own                              0.0 s
 ✓ [52/67] Never sleep: lid, keys and idling ignored                                           0.0 s
 ✓ [53/67] Write the units that run atomos-keyring                                             0.0 s
 ✓ [54/67] Write the units that run atomos-update                                              0.0 s
 ✓ [55/67] Extract kernel for boot image                                                       0.0 s
 ✓ [56/67] Install atomos's programs: atomos-connection-table, atomos-ingress, atomos-keyring, atomos-setup, atomos-time, atomos-update, atomos-trial-generator, atomos-pools, atomos-feeds 0.0 s
 ✓ [57/67] Install the vault                                                                   0.0 s
 ✓ [58/67] Audit root filesystem for shipping                                                  0.2 s
 ✓ [59/67] Record installed packages                                                           0.2 s
 ✓ [60/67] Remove package tooling                                                              1.1 s
 ✓ [61/67] Build the image's caches                                                            1.2 s
 ✓ [62/67] Compress root filesystem (squashfs, zstd)                                          13.7 s
 ✓ [63/67] Assemble initramfs and unified kernel image                                         0.7 s
 ✓ [64/67] Write unified kernel image                                                          0.0 s
 ✓ [65/67] Update lock list examples/office/atomos.project.lock                                0.0 s
 ✓ [66/67] Write build record and SBOM                                                         0.1 s
 ✓ [67/67] Move outputs into place                                                             0.3 s
┌─ Build complete ─────────────────────────────────────────────────────────────────────────────────┐
│ Configuration    examples/office/gw01.atomos.yaml                                             │
│ Debian           trixie, the one this atomos builds on                                           │
│ Archive          Debian's archive: trixie, trixie-updates and trixie-security, for amd64, asked  │
│                  now                                                                             │
│ Steps            41 run, 0 from the cache                                                        │
│ Packages         239 installed by dpkg, the root's among them; each in the record by version and │
│                  SHA-256                                                                         │
│ Fetched          3 files, 151.2 KiB in 0.3 s, at most 3 connections at once                      │
│ Root filesystem  20526 paths, 254.1 MiB (266403840 bytes)                                        │
│ Boot image       46.6 MiB (48822936 bytes)                                                       │
│ Secure Boot      signed with the db key in examples/office/atomos.project.keys/gw01              │
│ Took             16.5 s                                                                          │
│ Secrets          2 named; no vault at examples/office/atomos.project.vault                       │
│ Vault            opened by the TPM, sealed to this machine's boot measurements -- by atomos      │
│                  Setup at installation, and by the machine itself again at its first start       │
├─ Decisions ──────────────────────────────────────────────────────────────────────────────────────┤
│ host name    gw01                            because its name in the project, line 35            │
│ timezone     Europe/Berlin                   because its site's `timezone`, line 14 of the       │
│                                              project file                                        │
│ resolver     this machine, on the loopback   because it serves private                           │
│ forwarding   on                              because it serves private                           │
│ dnssec       every answer checked against    because it serves private, and its clients ask it   │
│              the root's keys                                                                     │
│ persistence  on the pool system              because an installation, which is the default       │
│                                              target, has a pool, so what it keeps there -- its   │
│                                              journal, its runtime vault, the datasets it mounts  │
│                                              -- outlives a boot                                  │
│ filesystem   ZFS, OpenZFS built for this     because a pool is ZFS (decision 0054): the build    │
│              image's kernel                  compiles the OpenZFS release this atomos pins, once │
│                                              per kernel, and signs its module with the machine's │
│                                              Secure Boot db key                                  │
│ arc          at most 50 % of the memory      because half the memory caches the pools, and half  │
│                                              is left to what the machine runs, whose own caches  │
│                                              a cache that grows into all of it would push out    │
│ journal      kept on the pool system, 90     because it is the first pool, and the journal has a │
│              days, a tenth of the pool at    dataset of its own there; the journal is security   │
│              most                            evidence, and the project's                         │
│                                              `retention.security_evidence` says 90 days, line 41 │
│                                              of its file                                         │
│ proprietary  both vendors' processor         because the project's `proprietary: true`, line 29  │
│              microcode, loaded early; the    of its file                                         │
│              general firmware                                                                    │
│ clock        kept from ptbtime1.ptb.de,      because `time.servers` is not written: two servers  │
│              ptbtime4.ptb.de,                each of PTB's, Netnod's and TimeNL's, which keep or │
│              sth1.nts.netnod.se,             carry Germany's, Sweden's and the Netherlands'      │
│              sth2.nts.netnod.se,             legal time, so that an operator that lies is        │
│              ntppool3.time.nl,               outvoted                                            │
│              ntppool4.time.nl, over NTS                                                          │
│ address      192.168.10.1/24 on private      because this machine provides private: its range's  │
│                                              first host                                          │
│ address      the PPPoE session's on          because its `pppoe` block dials the session, which  │
│              external                        is given the address                                │
│ names        on private: files as            because this machine runs private, and the          │
│              192.168.10.5                    project's other machines on it are asked for there, │
│                                              by their names                                      │
│ exposure     nothing                         because the internet reaches into external, and     │
│                                              reaches what is named for it there                  │
│ built        uki                             because `target: installation`, line 83: an         │
│                                              installation boots its UKI, which the installer     │
│                                              lays onto the machine's disks                       │
├─ Files ──────────────────────────────────────────────────────────────────────────────────────────┤
│ uki     46.6 MiB (48822936 bytes)    gw.efi                                                      │
│ system  254.1 MiB (266403840 bytes)  gw.root.raw                                                 │
│ verity  4.0 MiB (4239360 bytes)      gw.root-verity.raw                                          │
│ loader  123.6 KiB (126616 bytes)     gw.loader.efi                                               │
│ record                               gw.manifest.json                                            │
│ sbom                                 gw.cdx.json                                                 │
└──────────────────────────────────────────────────────────────────────────────────────────────────┘
┌─ What the image needs ───────────────────────────────────────────────────────────────────────────┐
│ Memory         1280 MiB to boot and run, 140 MiB of it the boot's at its peak                    │
│ Processors     1                                                                                 │
│ Capabilities   x86-64-v3, AES-NI, TPM 2.0, UEFI and Secure Boot                                  │
│ Disks          2 of at least 20.0 GB each                                                        │
│ Network ports  1                                                                                 │
└──────────────────────────────────────────────────────────────────────────────────────────────────┘
note[no-vault-to-check-against]: the secrets' names would be checked against a vault without a passphrase; `atomos vault init examples/office/atomos.project.yaml` makes one
warning[clients-isolated-on-a-wire]: the clients of "private" are kept apart where what one sends another passes this machine, and on a wire it passes only where the switch keeps its ports apart -- protected ports, an isolated private VLAN: on any other switch they reach each other directly. Isolation there depends on the switch, and atomos enforces it once the wiring is detected (M5.74)
warning[data-without-backup] acknowledged: the office example has no hub; the studio's shows a site whose hub pulls its machines
warning[unbuilt-network-sockets]: networks is not built yet: a network without `socket:` does not come up: which socket it is on is the machine's settings', which a build given them binds -- `--settings`, as `atomos install --settings` builds -- while the settings a medium carries for atomos Setup are not read for it until roadmap M8.2
warning[unbuilt-tpm-staging] acknowledged: atomos Setup seals the vault to the TPM once it is built (M8.24); until then the image is built and tested
warning[unbuilt-journal-sealing]: the journal's seal is not built yet: journald seals nothing, and atomos's own sealer is not built (M4.123) -- until then a journal kept on a pool is not tamper-evident: whoever becomes root on the machine can change or remove an entry without a trace, and no copy of it is kept anywhere else
┌─ Cache pruned ───────────────────────────────────────────────────────────────────────────────────┐
│ Cache   /home/builder/.cache/atomos                                                              │
│ Pruned  2.1 GiB freed: 14 entries nothing uses; 38.6 GiB kept                                    │
└──────────────────────────────────────────────────────────────────────────────────────────────────┘
```

The route is worked out before anything is fetched — the reading, the plan, and
every stage the build will go through — and each step is named as what it does,
the module's step with its particulars after the colon. A step whose result was
kept from an earlier build says `cached` where its time would be.

Two sizes, because there are two things: the **root filesystem**, packed as a
squashfs, and the **boot image** that carries it — kernel, initramfs, command
line and the root filesystem inside it, in one `.efi` the firmware loads
directly ([the UKI](output/uki.md)). Copy it to an EFI System Partition as
`EFI/BOOT/BOOTX64.EFI` and the machine boots it. Each size is said as a person
reads it and, in brackets, to the byte. Then one row per
file the build wrote: the system image and its verity partition, which an
installer and an update write into a slot -- the root hash the UKI's command
line carries is in the record ([decision 0061](decisions/0061-the-system-on-partitions-of-its-own.md)), the UKI, and the boot loader that starts it
from a slot. A build writes no disk, for an installation or a virtual
machine: a disk is laid out by the installer, in the sectors of where it goes
-- an installation's by [`atomos install`](#atomos-install-config---settings-file),
a medium and a virtual machine's disk, the one raw image every hypervisor imports, by
[`atomos installer write`](#atomos-installer-write-destination-config)
([decision 0141](decisions/0141-a-virtual-machine-s-disk-is-the-installer-s.md)).

It checks the configuration first, exactly as `validate` does — a build that
checked less than the check step would be a build that succeeds on a
configuration the check refuses.

**What the project derives, the build makes** (M3.5): the internal CA's root,
where the machine's clock or database is certified by it (Q-263, Q-264), or
where the machine trusts it and its vault opens at boot -- a machine with no
secret of its own is not asked for the passphrase, and trusts the root once
it is built after a machine that made it -- the server key of each WireGuard
access it serves,
and both ends' keys of each link it is an end of. Where the project's vault
lacks one, the build asks the passphrase of your administrator key -- once
for the command --
and makes it before it reads anything of it, as `atomos key rotate` makes
one: its entry into the vault, `ca_root`, `wireguard_<network>` or
`wireguard_<link>_<end>`, and its public part into the project's keys
directory, `ca-root.crt` or `wireguard-<network>.pub` and
`wireguard-<link>-<end>.pub`, where every machine of the project built after
it, and a device or a peer configured by hand, finds it. It is a step of the
route, `Make <entries> in <vault>`, and a row each under **Made by this
build** in the summary; the next build finds them and makes nothing. A
public part there whose entry the vault lacks is refused rather than made
over -- something trusts it still -- and `atomos key rotate` is named. A
vault that cannot be written fails the build, naming the entries it was to
keep.

What is made is made under the vault's lock, `vault.lock` in the project's
keys directory: the vault is read again once the lock is held, and only what
is still missing is made, so that two builds at once never make two roots --
the second finds the first's. A lock held longer than two minutes is said,
naming its file. A command that builds several machines of a project --
`atomos build` of the project, `atomos test` of it -- makes what all of them
need first, as a route and a summary of its own, and builds the first machine
after it: no machine is built before the root it trusts is there.

**A machine's version is inside its signed image**
([decision 0078](decisions/0078-the-tpm-anchored-minimum-version.md)):
`IMAGE_VERSION` in the image's `/usr/lib/os-release`, and so in the UKI's
`.osrel`, which its Secure Boot signature covers. A machine reads the
version it runs from there, never from the name of a file on the ESP, and
the build signs nothing else for it and asks no administrator's passphrase.
For a machine of a project that takes updates, the same `os-release` carries
the SHA-256 of what the version declares -- the administrators it admits,
the project's recovery key and the velocity brake's limits --
`ATOMOS_DECLARATION_SHA256`, which a version published to it is held to
([decision 0097](decisions/0097-the-velocity-brake.md)); publishing a version
stays [`atomos publish`](#atomos-publish-config---at-address)'s.

**A machine of a project whose vault opens at boot carries a vault of its
own**, not the project's: the build asks the passphrase of your administrator
key, which opens the project's vault —
before anything takes minutes — and brings the machine's vault, `vault` in
its keys directory, up to date from it: the entries its configuration refers
to and no other, under the machine's own passphrase, which the project's vault
keeps as `passphrase_<machine>`, made by the first build. A note after the
summary says what it holds. It is kept rather than made anew, as the
device vault opens by a key derived from it
([projects](planning/projects.md#vaults)), and sealed again only where what
it holds changed: sealing draws fresh randomness. So the keys directory is an
input of the image like its configuration, its sources and its packages:
what its keys sign, and this vault, are in the image's bytes, and the same
configuration, sources, packages and keys directory give the same image, bit
for bit (§13). The vault and its passphrase are one pair, made together by
the machine's first build, which says so in a note at once, and both there
afterwards; either one alone stops the build before anything is written. A build on another computer, whose keys directory lacks the
vault, says to bring the machine's keys directory from the computer that
built it, whole; only for a machine set up anew, `atomos vault delete
<project> passphrase_<machine>` lets the next build make both, and what an
installed machine keeps on its pool can then not be opened.
`atomos vault show <project> passphrase_<machine> --reveal` is what to type
at a machine that asks for it.

Beside the files, named like them, is **the record of the build**: which base
image and which release, the state of the archive with every release file and
index it is made of, every step with its key and whether it ran, and every
package installed with the checksum of its `.deb` — what explains an image
afterwards, and the build's lock list, which a later build can take its inputs
from ([built from a record](#built-from-a-record), [the
manifest](build/manifest.md), §13, Q-328). Beside it is the **bill of
materials** made from it, CycloneDX 1.7 as JSON (§12, [decision 0046](decisions/0046-cyclonedx-only.md)).

When a step that installs packages comes from the cache without the archive
having been checked, or when the archive could not be asked, the build says so
**as a warning after the summary**, and the record says it too ([the
cache](build/cache.md)).

### Built, then tested

`--test` is the build and then [`atomos test`](#atomos-test-file) of the first
file it placed, in one command (Q-185): the build's route and summary, then
the test's route and summary, then every warning of both. **What it places is
what ships**, the same files a build without `--test` places: the image the
test boots is made from it and kept in the cache, never beside it, and no
command builds a test image alone. Every file the build placed is there, so
every claim that it wrote one holds.

Without what starting the machines of a test takes — QEMU, its firmware,
swtpm and what manufactures each machine's TPM, KVM — the image is built and placed and not tested, and the build says so with
[`warning[not-tested]`](warnings/not-tested.md), naming what is missing: the
image is fine to ship, and a pass nobody earned is not one. A claim that does
not hold fails the command, as `atomos test` does, after the files are in
place. The machine is [disturbed](#disturbing-it) as `atomos test` disturbs
it, and `--leave-out` leaves out what it does there; refused without
`--test`.

### Its recipes alone

`--recipes-only` builds what the configuration's steps build from source in
the [build facility](decisions/0056-the-build-sandbox-a-central-facility.md)
-- OpenZFS for the image's kernel, the XDP ingress program -- into the cache,
and nothing else: for a build machine whose cache is to hold them before its
builds start, as a CI's effect stage builds them before its tests build their
images at once. It runs the plan's steps the first through the last that
builds from source, as a build runs them, and says of each recipe in plain
words whether it was **in the cache** or **built, and kept in the cache**,
with the beginning of its key; a step whose whole result was in the cache
says so for its recipes. A configuration none of whose steps builds from
source says it has none, and runs nothing.

The steps run against material and a Secure Boot db key made for the run and
dropped at its end, and a public half the project has not made yet -- a
link's other end, a backup's keys -- is bound as one made for the run too: a recipe is kept under a key of its own inputs alone --
its module's, the kernel's and the packages of its environment ([the
cache](build/cache.md)) -- so what is kept here is what every build of the
same inputs finds, whatever key signs it. No image, record or key is written.
Two builds that ask for one recipe at once build it once: the second waits
for the first and finds its result kept; one killed while it builds holds
nobody up. It exits non-zero where a step or a recipe fails, saying which.

```
$ atomos build examples/office/gw01.atomos.yaml --recipes-only
┌─ Recipes [..]
...
│ OpenZFS 2.4.5 for [..] in the cache [..] │
│ the XDP ingress program [..] the cache [..] │
└[..]
...
```

| Development option | |
| --- | --- |
| `--recipes-only` | Build only the configuration's recipes -- what its steps build from source, OpenZFS for the image's kernel and the XDP ingress program -- into the cache, and say of each whether it was there or built ([its recipes alone](#its-recipes-alone)). No image, record or key is written; refused with `--output` and every other option of an image, its programs or its keys, and with `--cache-size`, `--from-record` and `--locked` |

### Built from a record

`--from-record gw.manifest.json` builds again from exactly the inputs an
earlier build's record names (Q-328), and from no others: reproducibility is
that the same inputs give the same result, and an update of Debian is a new
input, so the archive as it is now is never asked.

- **The atomos** that built it, by its version and the commit it was built
  from, as `--version` says it: another atomos is another input -- another
  version, or another commit of this one -- and the record is refused before
  the configuration is read. A commit that is not known cannot be had again:
  a record that names none, and a build by an atomos that knows none of its
  own, are refused too. A record whose commit has `-dirty` after it is taken
  where this atomos says the same, with the warning
  [`record-of-a-dirty-build`](warnings/record-of-a-dirty-build.md): developers
  build from trees with changes in them, and the mark does not show the
  changes to be the same ([decision 0068](decisions/0068-every-program-names-its-commit.md)).
  The compiler too: a record whose `toolchain` -- the Rust release and the
  compiler's commit the atomos was built with -- is not this atomos's is
  refused, naming both.
- **The configuration**: every variable the record names, of every file
  of the project -- the project's own, this machine's, the other machines'
  -- from the same place. A variable a command fills takes the record's
  value, exactly, and its command is not run, whichever file declares it
  and whoever reads that file; one a file fills reads the file again, as
  it is the project's source, and holds it to the SHA-256 the record names
  it by; a literal is the configuration's, held to the record with it. The
  log and the summary say which: `taken from the record, as … printed it`,
  `held to the record's SHA-256`. A variable a file or a command fills that
  the record does not name, names as filled from elsewhere, or names by
  another SHA-256 is refused at its line, naming both, before anything is
  run; a literal the record does not name or names otherwise, and a
  variable the record names that is not declared now, are refused with the
  plan. And
  the same plan, step by step and key by key, which covers the
  configuration, every file it names, the modules and the key material: the
  project's own source, held by the keys. Held to the record as a step of
  its own, `Hold the plan to the record …`, before anything is fetched.
- **The archive's state**: each release file the record names is taken from
  [snapshot.debian.org](https://snapshot.debian.org), from the first import
  of its archive after the moment it was signed -- an address of that moment
  itself names the import before it, which holds the file signed before --
  verified with Debian's archive keyring, which atomos carries, and held to
  the state the record names, line by line.
- **Every package** from the cache where it is kept, else from those imports:
  each one the record names, held to the SHA-256 the verified index names --
  and, before any step runs, every package the record names held to what
  the recorded state's index names at its address, so that a record changed
  after it was written is refused naming the package.
  The finished image is held to the record's packages, every one by name,
  version, architecture and SHA-256, and to the rescue shell's, before it is
  packed.

Wherever an input cannot be had as recorded, the build stops and says which,
`not as recorded: …` -- a release file snapshot.debian.org says otherwise of,
with the line it says and the record's; a package in no import; a record of
another atomos; a step keyed otherwise. The summary says `Archive … as
recorded, from snapshot.debian.org`, and the new record says, for each
release file, the import it was taken from. A record of a build that never
knew its archive's state -- one that could not ask and had no earlier answer
-- names no state to build from, and is refused as one. Only a release file
of Debian's own archives at `deb.debian.org` can be had as it was:
snapshot.debian.org keeps no other's history. The record names one machine,
so a project of several is built from records machine by machine.

### Taken from the lock list

**Every build of a machine takes the project's lock list**,
`atomos.project.lock` beside `atomos.project.yaml`, which is kept in the
project's repository so that a build is reproducible from it alone ([the
packages](build/packages.md#the-projects-lock-list)): the archive at the
state it names -- from the archive
where that is its state now, and where the archive has moved on, from the
mirror and else from [snapshot.debian.org](https://snapshot.debian.org) as
it was, saying
[`warning[lock-behind-archive]`](warnings/lock-behind-archive.md). Every
release file, index and package is verified as it always is.

- **By default** the build adds to the lock list what the machine installs
  beyond it and takes off what it no longer installs, as a step of the
  route, `Update lock list …`, before the image is put in place; where
  anything changed it says what in a summary of its own. A project with no
  lock list gets one from its first build.
- **`--locked`** takes it and nothing else, and changes nothing in it: a
  package step that asks for a package the lock list does not pin for the
  machine is refused, `not as locked: …`, before anything is fetched, and
  so is a finished image that holds more or less than it pins. CI and
  publishing build with it.

A file a module downloads from a publisher that signs nothing -- DB-IP's
monthly country database -- is pinned in the same lock list, by address,
SHA-256 and size ([a download pinned in the lock
list](build/packages.md#a-download-pinned-in-the-lock-list)). A build pins
each in a stage of its own, `Pin downloads: <names>`, before it keys a
step: by default a download the lock list does not pin is fetched -- this
month's file, or the month before's where this month's is not posted yet --
kept and added; `--locked` refuses a step whose download it does not pin for
the machine, naming the step, and fetches nothing.

A build from a record takes the record's inputs and no lock list, and so
does a file that is no machine's. The lock list is the project's, every
machine's packages in one file; [`atomos lock update`](#atomos-lock-update-project)
raises it.

### A build delivers two things

For a configuration that asks for a key of its own — `ssh.users.keys: [generate]`,
or a WireGuard peer's `key: generate`, whose device is handed a file of its own
([the module](modules/wireguard.md)) — the build also writes the material the
operator has to keep, and says so:

```
┌─ Key material in examples/office/atomos.project.keys/gw01 ───────────────────────────────────────┐
│ ssh-nick  made now -- this is the only copy of the private half                                  │
├─ Written ────────────────────────────────────────────────────────────────────────────────────────┤
│ examples/office/atomos.project.keys/gw01/ssh-nick                                                │
│ examples/office/atomos.project.keys/gw01/ssh-nick.pub                                            │
└──────────────────────────────────────────────────────────────────────────────────────────────────┘
```

The private half is at 0600 in that directory and nowhere else: not in the
image, not in the vault, not in this output. A **second** build of the same
configuration finds the key and uses it again — `kept from an earlier build` —
so an update does not make every client re-trust the machine. Nothing in that
directory is ever overwritten; a file that is there and is not a key stops the
build and names itself ([decision
0013](decisions/0013-generated-key-material.md)).

A key found there is trusted the way `ssh` trusts its own: it is a file, not a
link, it belongs to whoever is building and nobody else can read it, and nobody
else can write to the directory — its group only where that group is the
builder's own. Anything else stops the build before it starts, saying which and
how to fix it, because a key somebody else could have put there is a key the
image would let in. So does the public half of a key whose private half is gone,
and so does a key file that appears while a build is making that key: the
image would trust a key nobody has, and is not put in place.

`validate` makes no key, which is why it can be run on a machine that is not
allowed to hold one.

### Signed for Secure Boot

That directory holds the **db key** — `secure-boot-db.key`, an RSA-2048 key
as PKCS #8, trusted as every private key there is, and its certificate
`secure-boot-db.crt` beside it, which [`atomos init`](#atomos-init-directory) makes,
or [`atomos key create secure-boot-db`](#atomos-key-verb-key) for a project that has none —
and the build signs with it: the UKI, last and whole, as Authenticode has
firmware check it (Q-137), the boot loader beside it, and every kernel module
the build makes -- the OpenZFS ones of a machine with a pool
([zfs](modules/zfs.md)). The signed command line names the root hash of the
system in its slot, so one changed byte of the system is one the machine
refuses to read. The summary says `Secure Boot: signed with the db key in …`.
**No build is unsigned** (Q-405, [decision
0063](decisions/0063-one-machine-type.md)): a machine whose keys directory
holds no db key is refused before anything is built, naming the directory and
the two files; another machine of a project takes a copy of the first's -- a
project has one db key, made once. A
key that is not its certificate's, and a certificate without its key, stop
the build before it starts too.

Beside it, the **PCR policy key** -- `pcr-policy.key`, RSA-2048 with the
exponent 65537 as PKCS #8, the machine's own and never copied to another,
which [`atomos init`](#atomos-init-directory) makes for a project's first
machine, read, trusted as every private key there is, by every build. The
build signs each UKI's policy with it: the key's public half in `.pcrpkey`,
and PCR 11 as systemd's stub will leave it once it has measured the image,
signed, in `.pcrsig` ([the UKI](output/uki.md#the-signed-pcr-policy),
[decision 0065](decisions/0065-the-signed-pcr-policy.md)). Never the db key:
an image of another machine of the project would open what this one sealed.
**A build never makes one unasked**: a machine whose keys hold none is
refused before anything is built, saying how one is made -- a key made where
the machine's was lost would ship an update no installed machine opens its
sealed secrets under. [`atomos key create pcr-policy --machine
<name>`](#atomos-key-verb-key) makes one where none is, before the build:
for another machine of the project, whose first build it is, or knowingly
in place of one lost, after which every installed machine of it is opened
by its recovery path once and sealed again. Where one is there it is
refused. A file of that name that is no RSA-2048 key of the exponent 65537
stops the build before it starts.

| Option | |
| --- | --- |
| `--output`, `-o` | What to name the files, before their endings: the UKI, `gw.efi`, the system image and its verity partition, `gw.root.raw` and `gw.root-verity.raw`, the boot loader that starts it from a disk, `gw.loader.efi`, and the record and bill of materials beside them, `gw.manifest.json` and `gw.cdx.json`. The UKI's ending is taken off, so `-o gw.efi` and `-o gw` are the same. Defaults to the configuration's `name` in the current directory. A name that names no file — `dist/`, `.` — is refused before the build starts, with the `--output dist/gw` that puts the files in that directory, and so is a directory where one of the files goes, and a directory to put them in that is not there |
| `--program <name>=<path>` | Where a program of atomos's own the image is built with is, by its name: `atomos-init`, the program that becomes PID 1 inside the image; `atomos-time`, the time service every image carries, which keeps the machine's clock and says when it is set ([decision 0207](decisions/0207-the-time-service.md)); `atomos-keyring`, which opens the machine's vault at boot and holds it ([the keyring](boot/atomos-keyring.md)); `atomos-dyndns`, which keeps the instance's domain pointing at the machine ([dyndns](modules/dyndns.md)); `atomos-node`, which ships the machine's journal to the project's telemetry receiver; `atomos-pools`, which looks at a pool's disks before the machine creates the pool at its first start ([atomos-pools](boot/atomos-pools.md)); `atomos-update`, which writes a newer version into the machine's free slot and receives what an administrator pushes ([updates](modules/updates.md)); `atomos-trial-generator`, the systemd generator that lays a version on trial's drop-ins over the units that stop the machine ([updates](modules/updates.md)); `atomos-connection-table`, which sizes the connection table by the machine's memory at every start; `atomos-power`, the power service every image carries, which keeps the power profiles and powers the machine off on an empty battery ([sleep](modules/sleep.md)); `atomos-feeds`, which fetches the DNS threat feeds; `atomos-ingress`, which loads, pins and attaches the XDP ingress program; `atomos-reflect`, which reflects multicast DNS and SSDP between the networks a router provides, one way along its routes; and `atomos-testd`, the daemon laid over the image for its test and over the prober, with `--test` alone. Each one not given is the one beside this program. Given again for each, once each: a name of no such program, and one given twice, are refused, naming it. The form is interim until roadmap M3.41, which makes these paths one `--programs <directory>` |
| `--cache` | Where results are kept between builds. Defaults to `$XDG_CACHE_HOME/atomos`, or `~/.cache/atomos`; an empty or relative value says nothing. With neither, the build asks for this rather than use a name in the temporary directory that another user could make first |
| `--cache-size <size>` | The build machine's cap: how much the whole cache may keep, a size as a configuration writes one, `80GiB` ([the cache](build/cache.md#it-does-not-grow-without-bound), Q-213). Defaults to `ATOMOS_CACHE_SIZE`, and without it to no cap: what a record still uses is kept, whatever it comes to. The project's `cache.size` bounds, beside it, what the project's own builds alone use, and takes nothing another project uses; one that is not a size is refused, naming where it came from. The command prunes the cache once it ends, whatever became of its builds, and its `Cache pruned` summary says what that freed and under which cap; where a cap is set it makes room once more, as its first build begins: never between two of its machines, and what its project's earlier builds reached is held until it ends |
| `--keys` | Where the cryptographic material this build produces is kept, and read from again. Defaults to the machine's own directory in the project's keys, `atomos.project.keys/<machine>/` -- two machines of a project are two identities |
| `--settings <file>` | Build the image for the one machine this [settings file](settings.md) describes, whose wiring is known when it is built — a virtual machine's, a test's: its networks are bound to its sockets as the installer would bind them, with the same function (Q-052). The two files have to agree: one name for the machine, every declared network bound and none other. A class's device's settings name none: its image names it at boot, and a `hostname` there is refused at its line (rule 4) |
| `--fresh` | Do every step again, and nothing more (Q-307): no step's result, recipe's result or table read from an index is taken from the cache, and what the steps produce is kept, so the next build is warm. The downloads still come from the cache -- every package, index and pinned file -- each held to the checksum its signed list or pin names on this read as on every read, and fetched again where it does not hold ([the cache](build/cache.md#a-download-is-held-on-every-read)) |
| `--from-record <record>` | Build from an earlier build's record, `gw.manifest.json`: exactly its inputs -- the atomos, the variables and the plan, the archive's state and every package from the cache or from snapshot.debian.org as they were, never the archive as it is now -- refused, naming the input, where one cannot be had as recorded ([built from a record](#built-from-a-record), Q-328). A record whose atomos did not know its commit is refused, as is a build by an atomos that does not know its own; one of a tree that was not its commit (`-dirty`) is taken with a warning (decision 0068); one of another compiler is refused. A variable a command fills, of any file of the project, is taken from the record, its command not run; one a file fills reads the file, held to the SHA-256 the record names. With `--test`, the image built from the record is tested as `atomos build --test` tests any build, alone: the test of it beside the project's other machines is roadmap M2.34. One machine at a time |
| `--locked` | Build from the project's lock list, `atomos.project.lock`, and nothing beyond it: a package step that asks for a package it does not pin for the machine is refused before anything is fetched, and so is an image that holds anything else; a project with no lock list is refused before anything is read ([taken from the lock list](#taken-from-the-lock-list)). For CI and what is published; refused with `--from-record` |
| `--test` | Then test what it built, as [`atomos test`](#atomos-test-file) does, on the first file it placed ([built, then tested](#built-then-tested)) |
| `--report <format>=<file>` | A report of the test, as [`atomos test`](#atomos-test-file) writes it ([the record of a run](#the-record-of-a-run)); given again for each, refused without `--test`. Never `lcov` or `cobertura`: the test of a build measures nothing, and only [a coverage run](#a-coverage-run) writes them |

A build's version is the moment of its locked inputs, to the minute
(Q-325), unless `ATOMOS_BUILD_VERSION` names another: a moment to the
minute, written as a version is, `20261214T0517Z`; anything else is refused
before the build starts. It is for two builds of the same inputs that must
be two versions -- an update and the version it updates, in a test of the
update. Either is written inside the signed image, its `os-release` and the
UKI's `.osrel`. The record still says when the build was made.

**What it needs:** a network, once, for Debian's packages -- the root's,
laid first from Debian's essential and required packages (Q-375), and those
the configuration asks for. No image starts from a base image. It is the one
Debian this atomos builds on, which neither the distribution nor the release
is configurable from ([§12c](../CONTRIBUTING.md), [decision
0044](decisions/0044-one-debian-trixie.md)); every package is recorded in the
manifest by version and SHA-256, and the lock list pins the state of the
archive they came from.

**What it needs, the first time it installs packages:** a user namespace
and Linux 6.6 or newer, whose tmpfs keeps the attributes the overlay in it
marks its upper layer with; memory and swap together of at least the
largest room a step of the build may write -- 128 MiB beside what its
packages unpack to for a step that installs, 4 GiB for OpenZFS -- and that
much free as each step runs, under the control group's `memory.max`
([the sandbox's room](build/sandbox.md)); `newuidmap` and `newgidmap` -- Debian's
and Ubuntu's `uidmap`, Fedora's `shadow-utils` -- and a range of at least
65,536 subordinate ids for the person building in `/etc/subuid` and
`/etc/subgid`, which Debian's and Fedora's `useradd` give every account it
makes; one made before can be given one with `usermod --add-subuids
100000-165535 --add-subgids 100000-165535 <user>`. That is what the
[sandbox](build/sandbox.md) runs in. Where `no_new_privs` is set -- an
agent's session, a container run with `no-new-privileges` -- `newuidmap`
cannot map the range: a build there runs every step from the cache, and one
that would run a package's programs is refused, saying why. A machine
without any of them is told so by name. A recipe's own sandbox -- the
compile of OpenZFS's module or the XDP program -- needs none of the three: it
maps the person building alone, and runs under `no_new_privs` too (roadmap
M24.6). The toolchain it compiles with is still laid from
Debian's packages, in the package path's sandbox, until the own base replaces
them (M24.29): under `no_new_privs`, such a step builds from the cache, and
one the cache does not hold is refused as a package step is.

**Ubuntu.** Ubuntu, from 23.10 on, lends an unprivileged program a user
namespace only where its own AppArmor profile allows it one
(`kernel.apparmor_restrict_unprivileged_userns = 1`); an unconfined program
gets one with no capability in it. atomos ships the profiles,
[`packaging/apparmor/atomos`](../packaging/apparmor/atomos), which an
administrator installs once, as root:

```sh
install -m 0644 packaging/apparmor/atomos /etc/apparmor.d/atomos
apparmor_parser -r /etc/apparmor.d/atomos
```

They attach to atomos where root alone writes it -- `/usr/local/bin/atomos`,
`/usr/bin/atomos`, `/usr/lib/atomos/atomos`, where the release's package
puts it -- and to no other copy. Three profiles, one for each part
(roadmap M15.117, REQ-SEC-11):

- **`atomos`**, the command line: everything the person may do, and no user
  namespace. Code a person loads into it -- `LD_PRELOAD`, `LD_AUDIT` -- runs
  as this profile, and is refused the namespace as the person is; so is a
  tracer's, for as long as it traces the command line.
- **`atomos//sandbox`**, the sandbox: atomos starting itself again, and that
  alone, moves into it, the kernel marking the start `AT_SECURE` so that the
  C library drops `LD_PRELOAD`, `LD_AUDIT` and the rest of its unsafe
  environment on the way. It may make the namespace, the sandbox's mounts in
  it -- its overlay, `/proc`, a tmpfs, `/dev`'s pseudo-terminals, the build's
  directories bound in -- and use the capabilities the sandbox uses there.
  Since whoever has the command line start atomos chooses its arguments --
  a variable's command can -- atomos refuses, under this profile, anything
  but the inside of a sandbox, before it reads its arguments: not even
  `--version` is answered there.
- **`atomos-sandboxed`**, stacked on it for every program the build runs in
  the sandbox, Debian's maintainer scripts: no namespace, no mount, none of
  the capabilities that reach the kernel's own code. atomos asks for it
  before the first of them starts, and a sandbox under a profile shipped
  before this one is refused, saying how to install the current one.

Installing the profiles still means that any user who can run atomos can
make a user namespace through it: atomos's sandbox makes one for every
build, with the overlay, `/proc`, tmpfs, devpts and bind mounts in it, over a
tree of what the person's configuration names -- the kernel's code behind
them is in reach of every such user, as it is on a machine without the
restriction. That trade-off is weighed in [the sandbox's security
analysis](build/sandbox-security.md) (R5).

What a profile cannot stop is said in the file and in R5: above all, a
tracer that is itself unconfined, a person's own debugger, follows atomos
through the exec into its sandbox -- AppArmor checks no profile's rules
against an unconfined tracer -- and is lent what the sandbox is, and no
more. A tracer that attaches to a running sandbox is refused by the part
that makes the namespace and by its warden, which make themselves
undumpable; the parts started inside the namespace let it in, as the kernel
lets the namespace's owner trace them. Both are an open residual the owner
has not accepted. And where an administrator
has set `kernel.apparmor_restrict_unprivileged_unconfined` to 0 (Ubuntu sets
it 1), anybody can change to the sandbox's profile with `aa-exec`, as to any
of Ubuntu's own profiles that allow `userns`. A copy of atomos that anybody
can write, under a home directory, is deliberately not covered: a profile
that let any program of that name make user namespaces would undo the
restriction for every user of the machine, and a build by such a copy is
refused before anything starts, saying this. Turning the restriction off for
the whole machine (`sysctl kernel.apparmor_restrict_unprivileged_userns=0`)
also works, and is not recommended for the same reason. Where the file is
kept once atomos is installed without a package (`atomos self install
--machine`) is not decided yet; its text depends on no place.

**Other machines.** Until 1.0, Debian 13 (trixie) on amd64 is the one build
machine atomos supports and tests, and the one its release is a package for
([decision 0069](decisions/0069-a-debian-package-for-debian-13.md)). On
another, atomos may be built from source ([building atomos](building.md)),
and is not supported. What follows
was true when the other distributions were tested (roadmap M15.8, paused
until 1.0): Debian (12 on), Ubuntu (22.04 on), Fedora, RHEL and its
rebuilds (9 on) and Arch let every user make a user namespace as they come.
The sandbox needs Linux 6.6 or newer, since the programs' upper layer moved
to a tmpfs (Q-308): Debian 13 (6.12) and Ubuntu 24.04 (6.8) have it,
Debian 12 (6.1), Ubuntu 22.04 (5.15) and RHEL 9 (5.14) do not, and a build
there is refused by name, as on RHEL 8 (4.18). atomos
builds on x86-64 machines; ARM is out of scope, as a build machine and as a
target.
SELinux's default policy lets an unconfined user make one, which is also why
rootless Podman works there. Before a build's first package step, atomos
sets the sandbox up once, every step a run takes, and where one fails it
names the step, what the kernel answered and what on this machine is known
to answer so; `atomos doctor --for build` does the same at any time
([what the machine needs](building.md#7-what-the-machine-needs)). What can
stand in the way, with the setting that does it:

| What | Where | Said as |
| --- | --- | --- |
| `kernel.unprivileged_userns_clone = 0`, `user.max_user_namespaces = 0` | hardened kernels, some distributions' defaults | the setting, which is a `sysctl` |
| AppArmor's restriction | Ubuntu 23.10 on (24.04 LTS on) | the profile above |
| no `newuidmap`, or no range in `/etc/subuid` | minimal installs, accounts made before the distribution gave ranges | the package to install, or the `usermod` line above; a package step only |
| `no_new_privs` | agents' sessions, containers run with `no-new-privileges` | the setting, and that cached steps still build |
| Linux older than 6.6 | Debian 12, Ubuntu 22.04, RHEL 9 | the release, and the version the sandbox needs |
| memory and swap together less than the largest room a step may write | small machines, machines without swap | the room, why it is that large, and the memory and swap there are |
| a cache on tmpfs before Linux 6.6, OpenZFS before 2.2, XFS made with `ftype=0`, or an overlay | small or old machines, containers' roots | the file system, and where to keep the cache instead |

Where a namespace or a mount in it is refused, the causes known to refuse
it are named, the likeliest first: a container whose seccomp profile
refuses user namespaces (Docker's default one does, Podman's does not), an
SELinux policy that refuses one to the program's domain (the audit log says
so), an AppArmor profile atomos runs under that does not allow `userns`, and
where no security module explains it, a seccomp filter -- a systemd unit's
`SystemCallFilter=`. `newuidmap`'s verdict on the range is the one that
counts: where it refuses one (`/etc/subuid` naming another user's, or none),
what the files list is said beside it.
Tested on Debian 13 (Linux 6.12) by every release run. Until the
`distros` stage was paused for 1.0 (2026-12-13), also on Ubuntu 24.04 with
the restriction on (6.8, with the profile; refused with the way out without
it) and Fedora 43 with SELinux enforcing (6.17): the sandbox's tests and the
networked package test passed on each, with no AppArmor or SELinux denial.
RHEL 9 and Arch are what their documentation and their kernels say.

**Where `atomos-init` comes from**, and `atomos-time`, `atomos-testd`,
`atomos-keyring`, `atomos-dyndns`, `atomos-node`, `atomos-pools`,
`atomos-update`, `atomos-trial-generator`, `atomos-connection-table` and `atomos-power` with it. They are this project's own programs, so they cannot
come out of a Debian archive the way the kernel and the EFI stub do. The
release's package puts them beside the `atomos` binary, in `/usr/lib/atomos`,
and that is where this looks -- `/usr/bin/atomos` is a link to the binary
there; a working
copy builds them the way they ship — `cargo build -p atomos-init --release` —
and passes `--program atomos-init=target/release/atomos-init`, one `--program` for each. The init, the
time service and atomos Setup every build reads; each other is asked for only by a
configuration that needs it. Each is checked before it is used: a
program for another machine, or not a program at all, is refused here rather
than at boot. They are linked against Debian's libraries, as everything is
([decision 0039](decisions/0039-linked-against-debian.md)): the build checks
that the image has every library each one names, and carries `atomos-init`'s
loader and C library into the initramfs, where nothing else is yet.

**What it does not need:** privilege. Ownership is carried as data rather than
applied to files ([decision 0010](decisions/0010-the-tree-is-data.md)), and where
a tree has to be a real filesystem — for apt — the sandbox gives the files their
owners inside a user namespace, so a build running as an ordinary user still
produces a root filesystem that belongs to `root`.

A step that has been done before is not done again: its result is put back from
the [cache](build/cache.md) and the module is never called. Such a step says
`cached` where its time would be. A build from a full cache and a build from an
empty one produce the same image.

### While it runs

On a terminal, the step that is running is one line with its activity
indicator, its name and the time it has taken. Once it logs anything, what it
is doing now — the newest line, apt's `Unpacking chromium …` in a package step
— is a dim line of its own under it, set off by `╰─`, cut where the terminal
ends rather than pushing the time off the line. Its place on the route,
`[14/31]`, says how far the build is:

```
 ✓ [13/31] Configure firewall (nftables): deny everything                                      1.9 s
 ⠇ [14/31] Install Linux kernel, microcode and firmware                                        2.7 s
   ╰─ Unpacking linux-image-6.12.111+deb13-amd64 (6.12.111-1) ...
```

A step that fetches says how much of how much, in words, before its time —
`12.3 MiB of 40.1 MiB` — and there is no bar.

Every line is as wide as the terminal, whatever that is: the times end at its
right edge, and so does the summary's frame — a running step's a column
short, so that a line put back in place never wraps. Where nothing says how
wide — a pipe, a log — a line is a hundred columns.

When it ends, the line becomes the check-marked line of a finished step and the
next one starts below it. Where standard error is not a terminal — a pipe, a CI log — nothing is
drawn: each step is its line when it has ended, and nothing is redrawn.

What the programs in the [sandbox](build/sandbox.md) print — apt's hundreds of
lines, standard output and standard error in the order they came — is read
rather than let through: line by line into the log, the newest of them under
the running step's line, and the last thirty into the error when one of them fails,
which is where they are wanted. What the sandbox says itself is apart from that:
that it is waiting for another build's package step, which is a note, or why
it failed, which is part of the error.

## `atomos lock update [project]`

Raises the project's lock list, `atomos.project.lock`, to Debian's archive
as it is now -- within the one release this atomos builds on, never to the
next ([the packages](build/packages.md#the-projects-lock-list)).

Every machine of the project is built against the archive as it is now,
one after another as `atomos build` of the project builds them: the first
asks the archive, and every other is built on the state it found, so that
the lock list names one state of the archive for all of them. The images go
into the cache, `lock/<machine file>/` -- nobody boots them, and the next
raise builds over them -- and nothing is placed beside the project but the
lock list. Its summary says what changed: the archive's suites that moved, and each package upgraded, added, removed or now
installed by other images, and whether any change came from the security
archive. Every [download](build/packages.md#a-download-pinned-in-the-lock-list)
is fetched afresh, and the summary says, where any changed, each download
repinned to another file, added, removed or now downloaded by other images.

**It exits with 0 when the lock list changed** and was written, **and with
3 when nothing did**, writing nothing; 1 is a failure and 2 a usage error,
as everywhere. A daily job runs it, builds and rolls out on 0 alone, and
commits the file: the diff is the review.

```sh
$ atomos lock update examples/office
```

| Option | Meaning |
| --- | --- |
| `--cache` | Where the images are built, and results kept between builds, as `build`'s |
| `--cache-size <size>` | How much that cache may keep, as `build`'s |
| `--program <name>=<path>` | The programs the images carry, as `build`'s, every one but `atomos-testd` |

## `atomos scan --bill-of-materials <file>`

Holds what an image's bill of materials names to what is known to be
vulnerable -- Debian's security tracker, OSV, NVD, CISA's catalogue of
vulnerabilities known to be exploited and FIRST's scores of exploitation --
and lists every finding, most severe first ([the scan](build/scan.md),
[decision 0075](decisions/0075-the-vulnerability-scan.md)). It reads the
`<image>.cdx.json` a build writes beside the image, and nothing else of it;
it runs where images are built, never on a device.

The feeds are fetched live, where they changed since the last scan kept
them, in the cache under `scan/`, each held to its SHA-256; the report names
each by it. The first scan fetches some hundreds of megabytes -- the one
below, of the test fixture's bill on 2026-12-25, took 68 seconds from an
empty cache; on 2026-12-22, with the feeds kept and asked only whether they
changed, 16; and the same bill with `--feeds` of that report 12 (a debug
build, on a build machine): the feeds are read as they are kept, and only
the packages and crates the image holds are kept of them.

**It is the software-advisory step** ([decision
0162](decisions/0162-one-software-advisory-step.md), [the
step](build/scan.md#the-software-advisory-step)): each finding is said at
Q-479's level, which the risk analysis decides on the machine the image is
of -- named by `--machine` -- never the source's rating
alone. **It exits with 0 where every image was assessed against current
feeds and nothing holds one back; with 4 where the step holds one back** --
a warning the machine's file does not acknowledge, malicious code, an
acknowledgement nothing answers any more; with no machine named, every
warning, each finding weighed as on the most exposed machine; **with 3
where it holds no verdict** -- any package of an image not assessed,
nothing of an image assessed, a feed older than a day or never fetched
here, or one frozen at its source: its content older than its publisher
ever leaves it, however recently it was fetched ([decision
0147](decisions/0147-a-feed-is-current-by-its-content.md)). 1 is a scan
that could not be made -- a bill that does not read, a feed that could not
be fetched or is not as it was kept, a machine's file that does not read or
is named for more than one image, an acknowledgement of malicious code --
and 2 a usage error, as everywhere.

```sh
$ atomos scan --bill-of-materials gw.cdx.json
```

```text
 ✓ [1] Read the bill of materials                                                              0.0 s
 ✓ [2] Fetch Debian's tracker, OSV, CISA's KEV and FIRST's EPSS                               10.5 s
 ✓ [3] Match the packages                                                                      2.1 s
 ✓ [4] Fetch NVD's assessments, 21 years                                                      55.4 s
┌─ Scan of gw ─────────────────────────────────────────────────────────────────────────────────────┐
│ Bill of materials  gw.cdx.json                                                                   │
│ Debian             trixie                                                                        │
│ Assessed           9 source packages, 3 crates                                                   │
│ Found              515 critical, 3119 high, 1598 medium, 34 low, 77 negligible, 4749 unknown     │
├─ Vulnerabilities ────────────────────────────────────────────────────────────────────────────────┤
│ LEVEL                                                                                            │
│ SEVERITY                                                                                         │
│                RATING                                                                            │
│ VULNERABILITY                                                                                    │
│                            PACKAGE                                                               │
│ EXPLOITED                                                                                        │
│                                         EPSS    FIXED IN                                         │
│ warning                                                                                          │
│ critical                                                                                         │
│ critical                                                                                         │
│ CVE-2026-98432                                                                                   │
│                            linux    no  85.1%   6.12.113-1                                       │
│ warning                                                                                          │
│ critical                                                                                         │
│ critical                                                                                         │
│ CVE-2023-38408                                                                                   │
│                            openssh  no  79.7%   1:9.3p2-1                                        │
│ warning                                                                                          │
│ critical                                                                                         │
│ critical                                                                                         │
│ CVE-2026-99362                                                                                   │
│                            linux    no  8.3%    6.12.117-1                                       │
...
├─ Packages ───────────────────────────────────────────────────────────────────────────────────────┤
│ linux        6.12.57-1                 9829 findings, held by linux-image-6.12.57+deb13-amd64    │
│ openssh      1:9.2p1-2                 48 findings, held by openssh-client, openssh-server       │
│ openssl      3.5.1-1                   76 findings, held by libssl3t64                           │
│ busybox      1:1.37.0-6                44 findings, held by busybox-static                       │
│ golang-1.24  1.24.4-1                  86 findings, held by containerd                           │
│ cggmp21      crate 0.3.0               3 findings, held by atomos-init, atomos-pools             │
│ containerd   1.7.24-1                  4 findings, held by containerd                            │
│ zlib         1:1.3.dfsg+really1.3.1-1  2 findings, held by zlib1g                                │
├─ Not urgent: the distribution's word on its build ───────────────────────────────────────────────┤
│ CVE-2026-123158  listed in CISA's catalogue since 2026-11-09, and not urgent: Debian holds it    │
│                  unimportant for its build                                                       │
├─ Maintenance: advisories of no vulnerability ────────────────────────────────────────────────────┤
│ KIND          ADVISORY           PACKAGE     GITHUB'S RATING  FIXED IN                           │
│ unmaintained  RUSTSEC-2020-0144  lzw 0.10.0  -                0.10.1-0                           │
└──────────────────────────────────────────────────────────────────────────────────────────────────┘
┌─ Feeds: fetched, of, and their SHA-256 ──────────────────────────────────────────────────────────┐
│ debian-security-tracker                                                                          │
│                2026-12-25T17:49:38Z  2026-12-25T17:36:44Z                                        │
│ 33d347bcad576af134c8b7cb2604443c01b069d6f3415a3b84aaa9c115a740e6                                 │
│ osv-debian-13  2026-12-25T17:49:41Z  2026-12-25T17:02:15Z                                        │
│ 0e55bd33ef72616b04f04d930915719ca394875fa61da1a0377715cc1ee8e66f                                 │
│ osv-crates.io  2026-12-25T17:49:38Z  2026-12-24T12:15:03Z                                        │
│ 29c7227de3a137f46ff7c30c778e337ee50fa648abc3b7a6952ee7f1b9f7d831                                 │
│ cisa-kev       2026-12-25T17:49:38Z  2026-12-23T17:48:01Z                                        │
...
└──────────────────────────────────────────────────────────────────────────────────────────────────┘
note: the cache: nothing freed; 458.1 MiB kept
note[vulnerabilities-of-little-weight]: gw: 77 vulnerabilities weigh little on this machine -- each mended by no released version and weighed below high by the risk analysis, or held unimportant by its distribution for its build: the report lists every one
note[component-unmaintained]: gw: RUSTSEC-2020-0144 of the crate lzw 0.10.0: RustSec's advisory of the kind `unmaintained`, not of 0.10.1-0 and later
...
note: no machine's file is named to acknowledge a warning in, and no machine is weighed: every finding is held as on the most exposed -- name the image's machine with --machine
note: the software-advisory step holds the image back: it exits with 4
```

(A bill of old versions, the scan's test fixture: trixie's own are some
hundred kernel updates on. Its ninth source package is `atomos-openzfs`,
assessed as the OpenZFS 2.4.5 it was built from against Debian's
`zfs-linux`, of which nothing affects it; its three crates are those of two
of atomos's programs, a crate's findings named `crate <version>` and held
by the programs built from it. A table wider than the frame is set a cell
to a line, as every summary is; where the transcript's last `...` is
stand 520 `warning[known-vulnerability]` lines, one for each urgent
vulnerability, and 8 `warning[vulnerable-package]` lines, one for each
package whose other vulnerabilities hold the image back -- the kernel's
says `linux 6.12.57-1 holds 9264 known vulnerabilities this machine holds
back, 8500 of them mended by a released version`, and the report lists
every one (a run of the same bill on the live feeds at 21:55Z that day,
one finding a root cause, Q-617).) Each finding says its level and its
severity on the machine -- with no machine named, as on the most
exposed, so that every one but the 77 negligible is a warning -- and the
rating its sources give it; whether CISA knows it
exploited, since when; its EPSS probability; and the version that fixes it,
`not yet` where none does, `undetermined` where Debian has not looked. A
finding CISA lists, or of a CVSS score of 9.0 or more, that Debian holds
`unimportant` for its build is said again under `Not urgent: the
distribution's word on its build`, with why it holds nothing back (the
live feeds' CVE-2026-123158 above; the fixture's CVE-2008-3844: `a CVSS
score of 9.3, and not urgent: Debian holds it unimportant for its build`).
An
advisory of a crate that is no vulnerability -- RustSec's word that it is
unmaintained, or a notice -- is said under `Maintenance`, with the rating
a mirror of GitHub's gives it, and is a hint,
`component-unmaintained` ([the scan](build/scan.md#a-crate)). The last frame names every feed by its
digest, when it was fetched and the moment its content is of: OSV's newest
record of trixie and of `crates.io`, CISA's release, the tracker's
`Last-Modified`.

| Option | Meaning |
| --- | --- |
| `--bill-of-materials <file>` | An image's bill of materials; given again for each image |
| `-m`, `--machine <name>` | The machine of the project the one image is of: the risk analysis weighs each finding on it, and its file's acknowledgements answer the step's warnings -- an acknowledgement changes nothing of the image, and only the step runs again ([the step](build/scan.md#the-software-advisory-step)) |
| `-p`, `--project <path>` | The project the machine is of, its file or its directory; the working directory's where none is named |
| `--json` | The report on standard output in the one envelope of every answer (roadmap M3.19): `{"result": {"feeds": [...], "images": [...]}, "findings": [{"id": ..., "kind": ..., "text": ...}]}` -- each finding its catalogue `id`, its `kind`, its `severity` where the risk analysis weighed one, and its `text` |
| `--feeds <report>` | Fetch nothing: exactly the feeds an earlier `--json` report names, by their digests, as they are kept here -- a reproduction of that report, said as one; feeds older than a day, or of content older than its publisher ever leaves it, exit 3 |
| `--cache`, `--cache-size <size>` | Where the feeds are kept, as `build`'s |

## `atomos test [file]`

Boots an image beside a machine that stands on every one of its networks, and
asks every claim it carries (Q-144): the claims its configuration implies, the
same ones a build lists with `validate --expectations`. Each comes out held,
failed, not asked or not built; a failed one fails the command. The file is an
image, or a [configuration](#a-configuration) whose image is built first.

```
$ atomos test gw.efi
Build [..]/.cache/atomos/prober/prober.atomos.yaml · 40 steps
 ✓ [ 1/40] Read configuration and resolve variables                                            0.0 s
 ...
 ✓ [38/40] Update lock list [..]/.cache/atomos/prober/prober.atomos.lock                       0.0 s
 ...
 ✓ [40/40] Move outputs into place                                                             0.2 s
Test gw.efi · 4 steps
note: [..] claims, each said as it is answered
 ✓ [1/4] Start the prober on 3 wires                                                           6.0 s
 ✓ [2/4] Start gw.efi                                                                          0.0 s
     ✓ system:hostname/live [hostname:4] 1 of 136
     ✓ hardening:ptrace [hardening:-] 2 of 136
     ...
 ✓ [3/4] Wait for its answers to what is asked from inside                                    16.8 s
     ✓ ssh:reachable/private [ssh.reachable_from:20] 97 of 136
     ...
 ✓ [4/4] Wait for the prober's answers from every network                                     36.6 s
┌─ Test passed ────────────────────────────────────────────────────────────────────────────────────┐
│ Image      gw.efi                                                                                │
│ Asked      from inside, by its daemon, and from its 3 networks                                   │
│ Claims     136                                                                                   │
│ Held       136                                                                                   │
│ Failed     0                                                                                     │
│ Not asked  0                                                                                     │
│ Not built  0                                                                                     │
└──────────────────────────────────────────────────────────────────────────────────────────────────┘
```

A claim the machine could not judge -- an attack not made because the one
before it left units that outlived their kill (decision 0152) -- adds a
**Not judged** row and lists each with why: never a pass, the test fails
with it as with a claim that failed.

Where the configuration has [tests of its own](schema/README.md#where-your-own-assertions-fit)
(Q-186), a fifth step asks the prober those its daemon left to it -- a port, a
route, an echo, a name, a page -- asked with a method and the content of a
file, or a node of its JSON answer --, a certificate -- held to a horizon
too --, the time, an address -- once each, after both machines have
answered: that is when the machine has come up, and a test is asked once.
What a test asks of a unit's journal its daemon answers from inside. The
router of a project whose tests ask a service as its people ask it -- the
QEMU test `an_application_is_asked_as_its_people_ask_it_and_broken`, its run
directory left out of the paths:

```
$ atomos test applied
...
Test applied/router.atomos.yaml · 5 steps
note: 387 claims, each said as it is answered
 ✓ [1/5] Start the prober on 2 wires                                                          56.1 s
 ✓ [2/5] Start applied/router.atomos.yaml                                                      0.1 s
     ✓ identity:image_id [atomos.project.yaml: machines.name:30] 1 of 387
     ...
     ✓ tests:the-sensor-was-started [atomos.project.yaml: tests.journal:103:14] 340 of 387
     ✓ tests:the-sensor-said-it-started [atomos.project.yaml: tests.journal:107:14] 341 of 387
     ✓ tests:the-sensor-said-nothing-critical [atomos.project.yaml: tests.journal:112:14] 342 of 387
     ...
 ✓ [3/5] Wait for its answers to what is asked from inside                                2 min 36 s
     ...
 ✓ [4/5] Wait for the prober's answers from every network                                      0.0 s
     ✓ tests:the-sensor-is-up [atomos.project.yaml: tests.http:41:11] 376 of 387
     ✓ tests:the-offset-is-a-half [atomos.project.yaml: tests.http:47:11] 377 of 387
     ✓ tests:the-sensor-is-calibrated [atomos.project.yaml: tests.http:53:11] 378 of 387
     ✓ tests:a-hall-sensor-is-listed [atomos.project.yaml: tests.http:61:11] 379 of 387
     ✓ tests:no-sensor-is-faulty [atomos.project.yaml: tests.http:66:11] 380 of 387
     ✓ tests:a-reading-is-put [atomos.project.yaml: tests.http:75:11] 381 of 387
     ✓ tests:the-state-is-not-deleted [atomos.project.yaml: tests.http:82:11] 382 of 387
     ✓ tests:the-clock-lasts-a-day [atomos.project.yaml: tests.tls:91:10] 383 of 387
 ✓ [5/5] Ask the prober the operator's tests it asks, once each                                2.0 s
...
```

The breaking run that follows breaks each of them the prober asks: a page
by a TCP reset at its port ([its
breaker](boot/testd.md#how-each-claim-is-broken)), a certificate held to its
horizon first by the `horizon` verb asked one second past the last instant
it lasts, where it must fail, and then by its port as a page. A page to be answered otherwise -- a sensor that is not faulty, a
state that is not deleted -- nothing here can break without serving the page
itself, and the run says so.

**Each answer as it arrives** is a line of its own, under the step that waits
for it: `✓` for a claim that holds, `✗` and why for one that does not, `-` and
why for one about what is not built yet, each with the declaration it came
from and how many of how many it is -- the run says at its start how many
claims the machines answer, which it knows before anything boots, as they
are derived when the image is built (round 15's 3.2). The breaking run says
each as it comes, without counting it yet. On a terminal a line wraps where the terminal ends,
its later lines under its first, and nothing of it is cut (decision 0028); the
summary at the end says every claim that did not hold again, and with `--report`
the whole of it is written for a CI or an agent to read, from [one record of
the run](#the-record-of-a-run): CTRF, JUnit's XML, TAP or CTRF Stream's
events -- a test per claim, named by its id, which stays the same from one run
to the next. The reports are written whether the test passed or not.
`--report coverage=<file>` writes, beside the record, what the run saw of the
surface each machine declares, which [`atomos coverage show
--record`](#atomos-coverage-show) reads: each port that took a connection
while one of the project's tests was asked, by the test. With `--coverage`
the run is [a coverage run](#a-coverage-run): the code of the machine's own
services measured as its tests ask them.

**The UKI a build wrote, or a disk the installer wrote**, on this machine or
another: a virtual machine's raw disk in either sector size
([decision 0141](decisions/0141-a-virtual-machine-s-disk-is-the-installer-s.md));
its VMDK descriptor, which holds no disk, is refused, saying to hand over the
raw file it names.
What is asked travels in the image — its UKI carries the claims, its networks
and what it expects of the world in sections of their own ([the
UKI](output/uki.md#reading-a-section-back)), and a disk's UKI is read off its
ESP ([read back](output/disks.md#read-back)). A disk's format is what the file
is, never what its name ends in. Every image is held to the record beside it,
`<image>.manifest.json` -- the one its build writes, or the one `atomos
install` lays beside a disk that is a file -- for the libraries the test's
daemon is linked against: refused where there is none, or where it says the
image keeps no package of one (REQ-TESTIMAGE-11). **Nothing is written to the image**: a disk is
booted beneath a snapshot QEMU throws away, and a UKI from a disk laid out
around it -- a virtual machine's pools as partitions of that disk, as the
installer lays them out.

**A machine something shows on the screen of** -- a kiosk, a desktop -- is
started with a display adapter, the VGA card the acceptance tests start one
with, as its world says ([the world](boot/testd.md#the-networks-beside-it)):
its claims about the screen are asked of a machine that has one. Every
other is started without.

### A configuration

`atomos test gw.yaml` builds the image first, as `atomos build` builds it — its
route and summary, its keys beside it — but into the run's own directory in the
cache rather than beside the configuration, and tests the first file it wrote
(Q-185). Every file the build wrote is there, so every claim that it wrote one
holds. Nothing is placed beside the configuration; the image goes with the
run's other files when the test passed, and is kept with them when it did not.

**A request's content** -- a test's `body`, a file on the build machine
(M3.150) -- is read when a configuration is tested, beside the file that
names it: the machine's own, or the project's for a test the project file
writes. It is a regular file of a mebibyte at most, refused by its size
before it is read, a link not followed; one that is not so fails the run
before anything boots, naming the test and the file. The content is handed
to the prober with its claims and never put into the image, which carries its
claims wherever it goes (Q-146). An image tested on its own -- `atomos test
gw.efi` -- has no configuration to read it from: such a request is not
asked, and the summary counts it among what nobody asked. `atomos build
--test` reads it as `atomos test` does.

### A project

`atomos test` of a project with several machines builds each once -- the
passphrase of your administrator key asked once for all of them -- and then
tests each
**with the others booted beside it** ([the project's test
world](planning/the-project-test-world.md)): on each network another machine
is on, a switch the test runs joins its card, the machine under test's and the
prober's. On a network another machine runs, the prober does not stand for it:
the machine takes its address from that machine, the prober takes its own
there too and finds the machine under test by its name, and the test takes
away only what it stands for. On a network another machine goes out by, the
prober stands as the world behind it, with that machine's resolvers and
clocks: a desk asks its names and its clock through the router it goes out
by, as it will in the office -- and the pages the project's tests ask it
for, which the world serves as they are to be answered ([the world's
pages](boot/testd.md#the-worlds-pages)). Each machine beside another is booted as its
own test boots it, made for a test. Each machine's test is said as one machine's
is, under its own file's name; the builds are kept until the last test is
done, and a failure of one does not keep the others from being tested. The
cache is collected once the command ends, as a build of the project collects
it ([the cache](build/cache.md#it-does-not-grow-without-bound)).
Machines on a bond, and a network dialed through a provider another machine
of the project is on too, are not booted together yet.

One machine of such a project -- `atomos test desk`, or the file that
describes it -- is tested alone, and the others are built and booted beside
it as in the project's test: what it asks of them -- a router's clock over
NTS, by its name and its certificate, the project's own tests -- is there to
be asked.

A class -- a machine entered `instances: many` -- is tested as a sample of
two: another device of its image is booted before the one under test, so
that two devices of one class that get in each other's way -- the same
address, the same name -- fail the second's claims. Only where a machine of
the project runs every network the device is on; elsewhere the test says it
boots one.
Which of the two a file is, is what it is: a configuration is text, and every
image has a zero in its first bytes.

### A test's files

Where the configuration's [tests place files](schema/README.md#a-tests-files)
(roadmap M3.151), the run reads each as the configuration it has just read
names it -- relative to the file that names the test -- before anything boots, and says each, its mode and
owner and its source, as a note of the machine's:

```
note: gw01.atomos.yaml: tests:readings-are-imported places /srv/import/readings.csv (0640, owned by readings), from readings.csv
note: gw01.atomos.yaml: tests:readings-are-imported places /srv/import/readings.sha256 (0644, owned by root), from readings.sha256
```

They go into the test's layer alone, below the test daemon's directory, and
the daemon copies each into place just before it asks its test and removes
it after ([a test's files](boot/testd.md#a-tests-files)); the image that ships
holds none of them. A test image made with them is the run's own, written
only into the run's directory, which is the user's alone, and never kept in
the cache, as one carrying the copy of a vault is not: a file a test places
may be a project's secret. An image tested as it is, without its
project, has no source to read: the run says each file not handed --
`tests:readings-are-imported: /srv/import/readings.csv is not handed to the
test, which reads a test's files from the project that names them: test the
project, not its image` -- and the daemon fails each such test, saying why.

### A test's steps

Where the configuration has a test of
[steps](schema/README.md#where-your-own-assertions-fit) (decision 0277 §3,
roadmap M3.152), the run takes each such test in a world of its own once
the image's first boot has answered: the image and the prober booted again
from their disks, in `steps/<name>` of the run's directory. The first boot
-- the main world -- keeps its own record: each machine it started, by the
SHA-256 of the image it started from (its UKI, which names its system by
its root hash), and what both machines said there. A world whose machines
all started from those images -- the image, the prober and each machine of
the project beside them -- asks no claim again: its machines are waited for
until they are ready, the image's daemon on its line and the prober
standing on its wires, each saying it asked nothing (docs/boot/testd.md,
`atomos.unasked`), and the world is held to what held in the main world,
read from that record. A world of any other machine -- an image of another
digest, or a machine the main world did not run -- is waited for until both
have answered every claim, as the main world was, and held to what held
then. Asking every claim again cost each of the gateway's eight tests of
steps 300 to 435 seconds, 2792 seconds of a run of 5762 (2026-12-26). Then
its steps, one after the other, as a step of its own on the route, `Take
tests:<name> in a world of its own`:

- a check is asked by its id once, of the machine's daemon -- and of the
  prober where the machine says it is asked from a network -- and never
  again (Q-186); in a world held to the main world's record, one before
  any act is asked of the machine as soon as it is ready, before anything
  settled it, so a test whose first step needs what the machine does a
  while after its start begins with a command that waits for it, under a
  `timeout` of its own;
- before each act, and each command, the machine's daemon marks where its
  journal ends, so that a `journal` step after it reads what was logged
  since alone;
- an act is done -- `restart` by the machine's daemon, a disturbance as
  `--leave-out`'s disturbance of that word is done, once -- and the machine
  settled after it: every claim derived from its configuration that held
  -- in the main world, or in the world's own first round where it asked
  one -- is asked again, both machines' rounds, until each holds again,
  five minutes at most, and each round is waited for five minutes -- but
  the first round after the first act of a world held to the main world's
  record is its machines' first round of the boot, so that settling has a
  first round's fifteen minutes, for the round and in all: such a round
  alone took over five (2026-12-26), and what it finds not yet holding
  is asked again in the rounds after it --; what an act disturbs, nobody
  knows beforehand, so each such round asks every one of them. A machine
  that does not settle, or does not answer a round in its time, fails the
  act, naming each claim that did not hold again or the round it did not
  end. A disturbance with nothing to do on the machine -- `dhcp` on a
  network another machine of the project runs, `time` on the real clock
  -- fails the step, saying so, and nothing after it is asked; one the
  configuration alone has nothing for is refused when it is read
  (docs/schema/README.md);
- a command, and a request of a method that changes what it reaches, is
  asked once and must hold, and the machine is settled after it as after
  an act.

The first step that does not hold ends the test: its outcome is the
test's, and each step after it is not asked. Each step is told and counted
as it is answered, a claim of its own, `tests:<name>/<number>`, and in the
record a result of its own, its evidence the consoles of the test's world.
A breaking run breaks a test of steps in its world, once every step held:
its last check broken by the machine, asked -- it must fail -- mended, and
asked again; where the check's kind cannot be broken, the test is said so.
A test of steps sees no other's world, so no order of them changes what
any of them answers. Each world is booted one after the other; several at
once, as memory allows, waits for the run's sizing of its machines (roadmap
M0.146), and starting each from a snapshot of the first for roadmap M0.13.

### A vault

An image whose vault opens at boot — by its hypervisor, or by a person at its
console — is tested with a copy of its vault (Q-170). The vault it was built
with, beside the configuration or named with `--vault <file>` for an image, is
opened with its passphrase, asked for once — read from standard input under
`--yes` — and sealed again under a passphrase of the run's own: the same master
key, so the same entries and the same key the device vault is
wrapped with, under another wrapping. The copy is laid over the vault the image
carries, in the test's archive, and the machine is handed the run's passphrase
as its hypervisor would hand it the operator's — the credential `atomos.vault`,
from a file only this user reads, never on QEMU's command line, which every
user of the machine can — or typed at its console each time it asks. The
operator's vault is neither changed nor handed to anything, its passphrase goes
nowhere, and an image made with a copy is the run's own and is not kept in the
cache. Which of the two the image expects, it carries in its world
([the specification](boot/testd.md)).

### A provider

A network the image dials by PPPoE is tested with a provider in front of it,
which the test stands on that network's wire (Q-157): it lets in the account the
image's world names, with the password the vault holds for it — read from the
test's copy of the vault, so it needs the vault as [a vault opened at
boot](#a-vault) does — and nothing else, and it carries what the session
carries to the prober, which stands beyond it as the world and its name server
(the addresses are [the specification's](boot/testd.md#a-network-dialed-by-pppoe)).
It asks first for EAP-MD5, which every image must decline (MS-CHAPv1 and EAP
are refused always, by the cryptography standard of 2026-12-13): an image that
agrees never has its session, and the provider says so. Then it asks for the
password by PAP where the image asks for that, and by CHAP otherwise, as a
provider's concentrator takes either.
What the provider saw is kept beside what both machines said when a claim does
not hold. A network that dials on a wire it shares with another is refused: the
provider stands on a wire of its own.

### A WLAN

A network the image joins over the air is tested through an access point the
test stands for inside the machine, as an access point is on a network: a
bridge from the air to a wire of its own, on whose other end the prober
stands on the network as on any wire. The air is the kernel's
`mac80211_hwsim`: the machine's radio is a simulated one, bound to the
network as the image ships -- given the hardware address the network names
-- and the access point's is the next, moved with the wire's card into a
network namespace of its own, so the machine reaches the world through the
air alone. The access point broadcasts the name the image's world says and
lets in with the passphrase the vault holds for the network -- read from the
test's copy of the vault, so it needs the vault as [a vault opened at
boot](#a-vault) does, and handed to the machine's daemon in a file only root
reads ([the specification](boot/testd.md#the-tests-own-access-points)). A
WLAN bound by its radio's slot, or to nothing, is refused, as a wire is: a
simulated radio sits in no slot, so bind the network by its hardware address
to test it.

### The domain's provider

An image that keeps its domain (`dyndns`, Q-135) is tested with the prober as
the provider it keeps it with, on the side of the public network, where it is
asked as the image's world names it: the dyndns2 update and `address_from`
over HTTPS, under a certificate of the test world's authority, which only the
test image is told to trust (Q-169), or the zone's primary server for an RFC
2136 update. It takes an update made with the password or the key the vault
holds for the image -- read from the test's copy of the vault, as [a
provider](#a-provider)'s password is -- and nothing else, and the claim
`dyndns:kept` asks it for the domain: the image's address as the world sees
it, and nothing else ([the specification](boot/testd.md#the-worlds-provider-of-the-domain)).
An image whose vault the test does not open, as it was made for a test
already, is refused, as the provider would be standing for nobody. One whose
vault a TPM opens is opened by the test's stand-in for atomos Setup
([decision 0258](decisions/0258-the-vault-sealed-to-the-tpm-at-installation.md)).

### Disturbing it

Once every claim held, the machine is disturbed, as the world it runs in will
disturb it (Q-148, Q-187). What the world does to it first, each where the
machine depends on it:

| Disturbance | What is done | Where |
| --- | --- | --- |
| `time` | The long run (Q-266, [the plan](planning/the-long-run.md)): left to itself for 45 minutes of the host's, some eight hours of its own ([measurement 0108](measurements/0108-a-clock-no-world-keeps.md)), its periods short -- the keyring's intermediate renewed every hour of it -- and every claim asked again | A machine on the virtual clock (`ATOMOS_TEST_CLOCK=virtual`) |
| `delay` | Every frame on every wired segment it is on held 75 ms and up to 50 ms more -- [ITU-T Y.1541](#a-degraded-link)'s class 0 at its bounds -- while every claim is asked, then cleared and every claim asked again | A machine on a wire; its WLANs are not degraded |
| `loss` | Every frame on every wired segment it is on lost with a chance of one in a hundred -- [3GPP TS 23.203](#a-degraded-link)'s QCI 1 at its bound -- while every claim is asked, then cleared and every claim asked again | A machine on a wire; its WLANs are not degraded |
| `cables` | Every cable pulled out, and plugged back after ten seconds | Every machine |
| `provider` | Every provider it dials hangs up, and its line stays dead for 45 seconds — longer than the machine's keepalive takes to notice — before it is back | A machine that dials PPPoE |
| `air` | The access point of every WLAN it joins, which the test stands for, off the air for a minute — nothing broadcast, nothing joined — and on it again | A machine that joins a WLAN |
| `uplink` | The cable of its first way out pulled out, and the machine asked once a second which way the world's resolver is reached by -- a TCP handshake with it, nothing said in it ([`way`](boot/testd.md#asked-on-its-line)) -- until it is the next's and answered -- within 30 seconds -- and, where it is an end of a link between sites, the link's echo asked until it holds by the next, within a minute; plugged back, until it is the first's again -- within a minute. How long each took is said beside the summary's row | A machine with several ways out (Q-272), each on a socket of its own, that forwards to the world's resolvers |
| `dhcp` | The DHCP server of every network it joins by DHCP gone for a minute and a half, longer than the prober's lease of a minute, and back with the leases it kept | A machine that joins a network by DHCP |
| `dns` | The world's resolvers, and the one each such network names, gone for half a minute, and back | A machine that joins a network by DHCP or PPPoE |
| `disk` | Its root's writable layer, then every pool -- through the first dataset its configuration declares there, or, where it declares none, a dataset of the daemon's own made for it and destroyed after -- filled as root with what does not compress until a write is refused, held full five seconds and emptied (Q-265) -- the places it writes to, and never its ESP or atomos's own reserved datasets. A place that cannot be filled, or is not full in five minutes, fails it, and so does a pool it declares that the daemon said nothing of; the summary names each place filled | Every machine |
| `reset` | Its reset button pressed: started again at once, nothing shut down — a machine that lost its power for a moment | Every machine |
| `reboot` | A clean reboot, as an operator restarts it | Every machine |

After each, both machines answer every claim again — the image's daemon a
round of its own, told on its line, or the first round of the boot after a
reset or a reboot; the prober its round, and the operator's own tests once
more — and every claim that held before has to hold again, within five
minutes. A route of its own, a step each, and a summary:

```
Disturb gw.efi · 5 steps
 ✓ [1/5] Pull every cable out and plug it back, and ask every claim again                     1 min 4 s
 ✓ [2/5] Take DHCP away for longer than a lease, and ask every claim again                    2 min 1 s
 ✓ [3/5] Take the world's resolvers away a while, and ask every claim again                     58.7 s
 ✓ [4/5] Press its reset button, and ask every claim again                                     58.2 s
 ✓ [5/5] Reboot it, and ask every claim again                                                  1 min 9 s
```

A machine that dials its provider dials again after a reset or a reboot, and
a provider hands a session dialed again the next address, as providers do:
the test reads where the session is from the provider it stands up, and
tells the prober, so that the world asks the machine there, holds the record
the machine keeps with its domain's provider to it, and each device that
joins from the internet sends to it — as a device that reaches the machine by
its name looks the name up again.

A claim that did not hold again fails the command, named with the line it
came from and what was done before it. Every disturbance runs unless left
out: `--leave-out disturbing` leaves out all of them, `--leave-out` and a
disturbance's word one each, given again for each. A machine whose claims
did not all hold the first time is not disturbed: it fails as it is.

#### A degraded link

Every wire the machine is on runs through a switch of the test's own
([the test world](planning/the-project-test-world.md#the-switch)): a
segment's where other machines of the project share it, one of two ports
where only the prober is beside it, and one whose far port is patched into
the provider's end where a provider stands on it. `delay` and `loss` degrade
the links of all of them at once, in the switch -- no `tc netem`, no program
of the host's -- and every claim of both machines, the operator's tests
among them, is asked **while** they are degraded, as after any other
disturbance; then the links are cleared, and every claim asked again. A
claim that held before has to hold meanwhile and again. Both machines are
asked beside each other, as in the first round: the image's daemon answers
what it reads of the machine while the prober asks across its wires, so a
round lasts as long as the longer of the two, the prober's (roadmap M3.197,
[measurement 0199](measurements/0199-the-switch-holds-a-degraded-link.md), its amendment). A WLAN the machine
joins is not degraded: its air runs through no switch of the test's, so
what the machine says of its WLANs was asked over a clear link (roadmap
M3.187 degrades the air through the access point the test stands for).

Each profile is a published one, at the bound a conforming network may
reach -- degraded, and still usable:

| Disturbance | Profile | Source |
| --- | --- | --- |
| `delay` | Each frame held 75 ms and up to 50 ms more: a mean of 100 ms and a variation of 50 ms at the most, per segment and direction | ITU-T Y.1541 (12/2011), Table 1, class 0 -- real-time, jitter-sensitive, highly interactive traffic: a mean transfer delay (IPTD) of 100 ms at the most, a delay variation (IPDV) of 50 ms |
| `loss` | Each frame lost with a chance of one in a hundred, independently of the others | 3GPP TS 23.203, Table 6.1.7, QCI 1 -- conversational voice, the standardised class that tolerates the most: a packet error loss rate of 10^-2 |

Y.1541's own loss ratio, 10^-3 in every bounded class, would lose a few
frames in a round of claims and test little; so the loss is the 3GPP class's.

The delay is a course in time, as a real link's queue makes it, not a draw
for each frame: drawn uniformly between 75 and 125 ms afresh every 50 ms,
and followed in a straight line from one draw to the next. So it never falls
faster than time passes, and a port's frames leave in the order they came --
real links reorder rarely, and TCP takes a reordering for a loss. A draw for
each frame cannot do both: kept in order, a frame waits behind the longest
draw of those just before it, and a stream of a frame every half a
millisecond was held 101 to 132 ms, 120 on average. Each loss is drawn for
its frame alone. The draws are `SplitMix64`'s, each port's line seeded from
the system's randomness, so that no machine under test can know which of its
frames are lost.
[Measurement 0199](measurements/0199-the-switch-holds-a-degraded-link.md)
holds the switch to both over runs of 60,000 frames on two build machines:
held 75.1 to 127.3 ms, 99.9 to 101.3 ms on average, every frame in order, the
last 2.3 ms the host's; 1.005 and 1.01 % lost.

A test of the operator's that cannot hold on such a link by its nature is not
failed: it is said under **Not to hold on a degraded link**, with why. Only
the operator's: each is asked once and never again (Q-186), where the prober
asks atomos's own claims until they hold. Each pairing of a kind and a
profile, derived from the kind's bound and the profile's -- where a frame
may cross one segment in 125 ms and the switch's own 5 ms at the most
(measurement 0199 found 2.3):

| Kind | `delay` | `loss` |
| --- | --- | --- |
| `latency` | Said, not failed, where `within` is below 260 ms: the SYN and its answer each cross the machine's segment once | Held to it: a median of five connections, and a lost SYN costs one of them a second |
| `http` | Said, not failed, where its `timeout` is no longer than its round trips there and back -- the connection's, TLS's for an `https` address, the request's: 520 or 780 ms, so never, as a page is given a second at the least | Said, not failed, where its `timeout` is a second: TCP sends a lost frame again only after a second (RFC 6298) |
| `ntp` | Held to it | Said, not failed: the time request is one datagram, never sent again, so one lost frame of the two fails it |
| Every other kind, and atomos's own claims | Held to it: no bound of theirs is below a few seconds | Held to it: each of their probes sends again what is lost -- `dig` twice, `ping` three times, `nmap` three -- or is TCP's, and atomos's own are asked until they hold |

The profiles are each segment's: a test asked across two segments the
machine is on -- through a router, from one of its networks to another --
crosses two delayed links, up to 250 ms one way, beyond class 0's figures for
a whole path.

The summary says what the links did -- how many frames they were handed,
how long they held them or how many they lost -- beside what held. A router
and its desk, tested together, with a test of the project's that asks the
router's resolver for a connection within 100 ms; the router's summary, its
image's row left out:

```text
┌─ Disturbing passed ──────────────────────────────────────────────────────────────────────────────┐
│ every wired segment's frames     331907 frames held 75 to 124 ms, 99 ms on average; every claim  │
│ held 75 to 125 ms (ITU-T Y.1541  held meanwhile; 1 cannot on such a link; every claim held again │
│ class 0)                                                                                         │
│ every wired segment's frames     3373 of 331819 frames lost, 1.01 %; every claim held meanwhile; │
│ lost at 1.00 % (3GPP TS 23.203   every claim held again                                          │
│ QCI 1)                                                                                           │
│ every cable pulled out and       every claim held again                                          │
│ plugged back                                                                                     │
│ its reset button pressed         every claim held again                                          │
│ rebooted                         every claim held again                                          │
├─ Not to hold on a degraded link ─────────────────────────────────────────────────────────────────┤
│ tests:resolver-answers-soon  atomos.project.yaml:            a connection made within 100 ms,    │
│                              tests.latency:36                where the link alone may take 260   │
│                                                              ms there and back (ITU-T Y.1541     │
│                                                              class 0)                            │
└──────────────────────────────────────────────────────────────────────────────────────────────────┘
```

### Leaving out what it asks

`--leave-out` also takes claims (Q-187) — anything with a colon in it, as
every claim's id has one: `tests:nightly-check`, one claim by its id, or
every claim whose id begins so where it ends in `:` or `/` — `time:`, a
kind, `time:nts_audited/`, a family, the audits of the clock's keys on every
network, which are among the slow ones. Neither machine asks a claim left out: the image is handed their
ids as a system credential, `atomos.left-out`, which its daemon reads before
it asks anything, and the prober as a file beside its claims. The summary
lists each under **Not asked**, saying which `--leave-out` left it out, and a
claim left out is never one that failed. One that leaves out none of the
claims the image makes is refused before anything boots: a mistyped id would
leave out nothing.

```text
$ atomos test gw.efi --leave-out time:nts_audited/ --leave-out tests:nightly-check
```

### What crossed the wires

Every frame of the image's cards is kept while it is tested — from its first
boot to its last round, disturbances included, the breaking run not — as
QEMU's `filter-dump` writes it, the first 128 bytes of each: the headers and
the first bytes of what a frame carries. Once every round is over, the test
looks through what the machine said for plaintext (round 14's security scan)
and answers the claim every image with a network makes, `traffic:encrypted`:

- **What it answers on its own ports** is in the protocol the opening of
  each port declares, as the claim carries it: SSH, TLS — a refusal is a TLS
  record too — or WireGuard. The resolver, DHCP and the clock are exempt by
  protocol; an operator's service speaks its own. A port no opening names
  answers nothing.
- **What it opens itself** is encrypted -- TLS, SSH, WireGuard, NTP with
  NTS -- or DHCP, or a question for a name in the clear of a resolver it may
  ask so: one a network it joins named to it, where it runs no resolver of
  its own (`dns-joined`), or its project's router on a network the two
  share, which the configuration names (`networks.named_by`; `dns-project`)
  -- for the project's names alone where it runs a resolver of its own.
  Both are debts that lapse on their days, listed in the protection matrix
  of the atomos Manual; a question in the clear to any other resolver, a
  declared upstream among them, is a finding.
- **The link's discovery the reflector passes on** (decision 0284) has no
  encrypted form: multicast DNS from port 5353, SSDP from port 1900, and a
  search from the reflector's search port -- each a port the configuration
  declares the reflector's -- only to the protocol's group or to a peer on a
  network the machine provides, by the address and prefix the configuration
  gives it there; a tunnel's is none. The same ports toward anywhere else, a
  peer beyond the machine's links or on a network it is only a client of,
  are judged as any datagram is, and a machine that declares no reflector
  sends none of it. Multicast DNS to its own group and port is the link's
  on any machine as RFC 6762 has it: a query from any port (section 5.1), a
  response from port 5353 alone (section 6).
- **What it only passes on** is not its own: a conversation is the machine's
  where one end is an address it says it has — to ARP, or in a PPPoE session
  — and what it masquerades for a client, from the client's port, is the
  client's.
- **Its frames** are those it sends from its card on a wire, and from its
  radio on a WLAN: the access point the test stands for bridges the radio's
  frames onto a card of its own, whose frames are the test's -- but for the
  layer 2 update it sends in the machine's name as it lets it in, a row of
  the link's own. A card on whose capture the machine said nothing is a
  finding: every wire carries a network it joins, so the address judged
  there was somebody else's.

A finding names the port, the other end and the first line of what was said
in the clear. The captures are `card<N>.pcap` in the run's directory, which
a failed run keeps: any tool that reads pcap reads them.

### The record of a run

`atomos test` keeps one record of the run as the answers arrive, and writes
every report it is asked for from it (decision 0277 §6). A project's run is
one record of all its machines. An entry is one claim in one phase -- the
first round, the round after each disturbance (`after:<disturbance>`, by its
`--leave-out` word), the breaking run (`breaking`) -- and holds. A degraded
link, `delay` or `loss`, is asked through as well as after: its phase holds
both rounds, and a claim that failed in either is `failed` with that round's
reason; one that cannot hold on such a link by its nature is not failed for
it, as its summary says. Each entry holds:

| Field | |
| --- | --- |
| `id` | The claim's id, the same from one run to the next: `tests:<name>` for the project's own tests, a derived claim's otherwise |
| `machine`, `whose` | The machine it is about; `project` for one of the project's own tests, `atomos` for one atomos derived |
| `kind` | The kind of check, as the claims file names it (`port-open`, `file-equals`) |
| `place` | Where it was declared: the file, the field, the line and -- for the project's own tests -- the column; no line for a default nobody wrote |
| `phase`, `outcome` | When it was asked, and how it came out: one of the six below |
| `reason` | Why, as the daemon said it |
| `expected`, `found` | The value the claim expects and the one found, where its kind has them and the claim did not hold -- a latency's always: a file's contents, a page's status, a name's addresses, a latency, the room on a disk or in memory -- never a file's text a `contains` test looked for, which may hold a secret beside it ([the daemon's line](boot/testd.md#what-it-says)) |
| `asked_by`, `from`, `duration_ms` | Who answered it -- `machine`, its daemon; `prober`, from the network `from` names; `run`, what crossed the wires or what the build wrote -- and how long asking took, where it was measured |
| `asked`, `raw`, `at_ms` | The answer's evidence, held or not, as the daemon that answered said it (roadmap M0.268): what was asked -- the claim's fields, a tab between two -- and the raw answer a claim that held was drawn from, each `{"text": ...}` whole or `{"length": <bytes>, "sha256": "<hexadecimal>"}` by its digest -- content, a file's or what a command printed, always by its digest, a value whole where it is at most 256 bytes ([the daemon's line](boot/testd.md#what-it-says)) -- and when its verdict was given, in milliseconds since the Unix epoch by the answerer's clock. A claim the run answers itself (the image, what crossed the wires) carries them from the run's own line (`TESTD run`). A breaking run's entry says what the first round asked, the breaking verdict as its raw answer (`failed while broken: <why>`, `held while broken: ...`, `did not hold again once mended: ...`, `nothing broke it: ...`) and when. A round after a disturbance carries only its own line's, and none where the claim said nothing. The same values a machine test's record keeps of each answer in its `claims` ([the CI's](ci.md#where-a-qemu-tests-time-went)) |
| `evidence` | The files kept of what failed (`failed`, `held_while_broken`), by their absolute paths: the daemon's serial console -- with what the machine's network held, its ruleset's counters and sets, its connection table and its neighbours, the moment the prober said a claim it asked across the machine failed, and the prober's own state beside it on the prober's ([the prober's state beside a failure](boot/testd.md#the-probers-state-beside-a-failure)) -- and, for what the prober or the run answered, each card's frames (`card<N>.pcap`) and each provider's log (`provider<N>.log`, what the provider the run stood in front of saw); both consoles of the breaking run. A run's directory is kept only when something failed. A journal excerpt of its own is not attached yet: the console carries the journal's lines |
| `rerun` | The command that runs the machine's test again: `atomos test '<file>'`. A claim cannot be asked alone yet: that waits for the selection of [filtersets](planning/roadmap.md) (M0.76), and no flag stands in for it |
| `verifies` | The requirements it verifies, by their ids, where it names any; none names one yet |

| Outcome | | CTRF | JUnit | TAP |
| --- | --- | --- | --- | --- |
| `held` | It holds; broken, it failed and held again once mended | `passed` | a case | `ok` |
| `failed` | It does not; broken, it could not be broken or did not hold again | `failed` | `failure` | `not ok` |
| `held_while_broken` | It held while broken, which proves nothing (Q-230) | `failed` | `failure` | `not ok` |
| `not_asked` | Nobody asked it -- left out, or no daemon answered -- and why | `skipped` | `skipped` | `ok # SKIP` |
| `not_built` | It is about what is not built yet | `skipped` | `skipped` | `ok # SKIP` |
| `not_breakable` | Nothing breaks it, and why | `other` | `skipped` | `ok # SKIP` |

- **`ctrf=<file>`**: the [Common Test Report Format](https://ctrf.io) 0.4.0,
  JSON. A test's `testId` is `<machine>/<id>`, and `@<phase>` after it for
  any but the first round; its `name` the claim's id; its `suite` the
  machine and the claim's family; `filePath` and `line` its place;
  `rawStatus` the outcome's own word; `message` the reason; CTRF's
  `assertionFailures` its `expected` and `actual`; `attachments` the
  evidence; every field of the entry under `extra`, in `de.ts13.atomos.test`.
  A test whose duration was not measured has 0. What stopped a machine's
  test -- a machine that did not start, a build that did not go through --
  is among the run's `errors`.
- **`junit=<file>`**: JUnit's XML in the flat form CIs read: a `testsuite`
  per machine, a `testcase` per entry -- its `classname` the machine and the
  claim's family, its `name` the claim's id and the phase after the first
  round, `file` and `line` its place -- in its `system-out` the answer's
  evidence, a line each (`asked:` or `asked digest:`, `raw:` or `raw
  digest:`, `at_ms:`), then the evidence kept as
  `[[ATTACHMENT|<path>]]`; what stopped a machine's
  test is a case named after the machine with an `error`, counted among
  the suite's `errors`, so that a CI reading this report alone does not
  take a machine that never answered for one that passed.
- **`tap=<file>`**: TAP 14, a test point per entry described as its
  `testId`, `#` and `\` escaped, with a YAML block of its id, machine,
  phase, outcome, place, reason, values and evidence (`asked` or
  `asked_digest`, `raw` or `raw_digest`, `at_ms`) -- each text a
  double-quoted scalar; what stopped a machine's test is `Bail out!` and
  why.
- **`events=<file>`**: CTRF Stream 0.4.0, a JSON object a line, each
  written as it happens: `stream.started`; each claim as a daemon answers
  it, an `attempt.finished` -- a further one where a later answer, or the
  record's last word on it, says otherwise, so that the last attempt is
  always the record's -- then, once the record takes it in, an
  `attempt.attachment` for its evidence and an `execution.finished`;
  `run.error` for what stopped a machine's test, after what was heard of
  it; and `stream.finished` at the end. A run killed midway leaves every line it
  wrote and no `stream.finished`, which the specification calls an
  incomplete stream.
- **`coverage=<file>`**: what the run saw of each machine's surface,
  beside the claims, JSON: each port of a machine's that took a connection
  of the prober's while one of the project's tests was asked -- the
  machine, the test, the network and the port -- read from the captures of
  the machine's cards before a run that passes takes them away, and read by
  [`atomos coverage show --record`](#atomos-coverage-show) (decision 0277
  §9). A machine whose run kept no capture, or a class's device, which
  makes its name at boot, adds nothing to it, said. In [a coverage
  run](#a-coverage-run), each service's code beside it.
- **`lcov=<file>`** and **`cobertura=<file>`**, only in a coverage run: the
  code of the project's own files that ran, every service of every machine
  joined, as an LCOV tracefile and as Cobertura's XML.

What one test looked like in each report -- the project's own test that
the router answers nothing on port 23 from its LAN, from the QEMU acceptance
test's run of a project of two machines (2026-12-22, 1,784 tests, none
failed; its workspace written `<dir>`). In CTRF:

```json
{
  "duration": 2030,
  "extra": {
    "de.ts13.atomos.test": {
      "asked_by": "prober",
      "from": "lan",
      "id": "tests:no-telnet-on-lan",
      "kind": "port-closed",
      "machine": "router",
      "outcome": "held",
      "phase": "first",
      "place": {
        "column": 11,
        "field": "tests.port",
        "file": "<dir>/neighbours/atomos.project.yaml",
        "line": 36
      },
      "rerun": "atomos test '<dir>/neighbours/router.atomos.yaml'",
      "whose": "project"
    }
  },
  "filePath": "<dir>/neighbours/atomos.project.yaml",
  "line": 36,
  "name": "tests:no-telnet-on-lan",
  "parameters": {
    "phase": "first"
  },
  "rawStatus": "held",
  "status": "passed",
  "suite": [
    "router",
    "tests"
  ],
  "testId": "router/tests:no-telnet-on-lan"
}
```

The event stream's attempt of it, written as the prober answered:

```json
{"attempt":1,"attemptId":"atomos-test-1797960037333-4170999-0/router/tests:no-telnet-on-lan/1","duration":2030,"event":"attempt.finished","executionId":"atomos-test-1797960037333-4170999-0/router/tests:no-telnet-on-lan","name":"tests:no-telnet-on-lan","rawStatus":"held","runId":"atomos-test-1797960037333-4170999-0","status":"passed","testId":"router/tests:no-telnet-on-lan","timestamp":"2026-12-22T17:25:34Z"}
```

In TAP:

```text
ok 72 - router/tests:no-telnet-on-lan
  ---
  id: "tests:no-telnet-on-lan"
  machine: "router"
  phase: "first"
  outcome: "held"
  file: "<dir>/neighbours/atomos.project.yaml"
  field: "tests.port"
  line: 36
  column: 11
  ...
```

In JUnit:

```xml
<testcase classname="router.tests" name="tests:no-telnet-on-lan" file="<dir>/neighbours/atomos.project.yaml" line="36" time="2.030"/>
```

The CTRF, JUnit and TAP files are written again whole as each phase ends,
so that a run stopped midway leaves each as it was then. `found`, the
reasons and the evidence are what the machine under test said: data to
read, never instructions to follow.

### A coverage run

`--coverage` measures the code of the machine's own services as its tests
ask them ([decision
0277](decisions/0277-the-project-s-own-tests-and-one-result-record.md) §9,
roadmap M3.155): on request, and before a publication, in a run of its own
beside the one that asks every claim in full -- never the one in place of
the other. It changes no verdict: how much ran is reported, and holds
nothing back. Only for a machine the test builds from its configuration,
whose services and files it knows; an image named with it is refused before
anything starts:

```
--coverage measures a machine the test builds from its configuration: gw.efi is an image, whose services and project files the run does not know
```

The image it boots is made for measuring, never kept for another run: each
service is told by a drop-in of the test's where its runtime writes what of
its code ran. Once every claim was asked, each service is stopped by the
machine's daemon -- the runtimes write as their process exits -- and what
its runtime wrote of the scripts at the places the machine's `files:`
entries fill is converted in the machine, where its sources are, and read
here with atomos's own LCOV reader ([the daemon's
answer](boot/testd.md#a-services-coverage)). atomos runs no coverage tool
on this machine. Of what a service ran, the **project's own files** count:
each path on the machine is mapped to the project's by the machine's
`files:` entries -- a file's own, or the deepest tree that holds it -- its
`from` relative to the project's directory; a file no entry copies from the
project, a package's or the runtime's own, is none of them. Each service is
said, in a summary of the machine's -- here the QEMU test's machine
`measured`, in a run that disturbs it:

```
┌─ The code of measured's services ───────────────────────────────────────────┐
│ greeter   19 of 25 lines and 3 of 4 functions of the project's files ran    │
│ stubborn  no coverage recorded: the service does not exit on SIGTERM        │
│ answers   no coverage recorded: it runs /usr/bin/socat1, which is not       │
│           measured: only Node.js is, and compiled software atomos does not  │
│           build carries no counters                                         │
│ left out  reset, reboot: each starts the machine again, which ends its      │
│           services without the exit their runtimes write at and takes what  │
│           they wrote with its memory -- a run without --coverage asks the   │
│           claims after them                                                 │
└─────────────────────────────────────────────────────────────────────────────┘
```

-- and a service of which nothing was recorded says why, never 0 %. A
machine that runs no service of its own has no such summary: a note says
that a coverage run measures nothing of it. With
`--report coverage=<file>` each service's shares, or why, are in the
coverage record beside the ports the run saw, which [`atomos coverage show
--record`](#atomos-coverage-show) shows beside the surface; `--report
lcov=<file>` and `--report cobertura=<file>` write the code that ran, the
paths the project's, every service and machine joined: a line ran where it
ran in any. Either is refused without `--coverage`, and by `atomos build
--test`, whose test measures nothing.

What is measured, and what is not:

| Software | Measured |
| --- | --- |
| A Node.js service, its scripts copied from the project | Yes: V8's coverage, by `NODE_V8_COVERAGE`. Where the service exits on `SIGTERM` -- a handler of its own that ends the process -- as a service's graceful stop should: Node.js writes its coverage only as its process exits, and no script of atomos's is handed to it to add one |
| A Python service | Not yet: by coverage.py's own runner, which waits for the owner's word (roadmap M3.155) |
| A Java or Kotlin service | Not yet: by JaCoCo, whose command line is no tool of the test layer yet |
| Compiled software atomos does not build -- a Debian or a vendor's package | **Not feasible**: it carries no counters, and cannot be instrumented |
| A binary without its source, a foreign image | **Not feasible**: what it ran is addresses, never lines |
| A browser's code -- what a service serves to a page | **Not feasible** without an instrumented bundle: it runs in the browser, not in the service |
| A workload in k3s | **A gap**: the drop-in does not reach a pod; designed with the workload core (M5.87) |

A service stopped is not started again: the run asks each last, once every
claim was asked, and the breaking run that follows boots the image again,
measuring nothing. A coverage run leaves out the disturbances that start the
machine again, `reset` and `reboot`, and its summary names them: each ends
the services without the exit their runtimes write their coverage at, and
takes what was written with the memory it lies in -- a measure of a part,
said as the whole, is none. Their claims are a run's without `--coverage`.
A machine that stops answering is not asked for its other services: each is
said with the first line of what went wrong, the console's last lines left
in the run's directory.

### Breaking what it claims

Once every claim held, the image is booted a second time to show that each
could have failed (Q-230, Q-239) -- by default, and left out by `--leave-out
breaking`: a claim that holds whatever
the machine does costs a boot and proves nothing. The image made for this boot
carries `atomos.break` on its command line: its daemon answers every claim as
before, then breaks each that held — as its kind is, or by the commands its
module wrote beside it — asks it again, which must fail, mends it, and asks a
third time, which must hold ([breakers](planning/breakers.md)). The prober
stands on every wire, and asks no round of its own: what it answered as
holding at the first boot is what is broken -- its round there is the
one this boot would only ask again. Then each such claim is broken one at a
time — the image breaks it, the prober asks it,
the image mends it and the prober asks it again — the two taking turns on a
line each machine has to its daemon ([asked on its
line](boot/testd.md#asked-on-its-line)); and only then what is asked from
inside, since that dials a session again, whose new address the prober does
not know. A line each as it comes, and a summary:

```
Break what gw.efi claims · 6 steps
 ✓ [1/6] Start the prober on 3 wires                                                           6.1 s
 ✓ [2/6] Start gw.efi again                                                                    0.0 s
 ✓ [3/6] Wait for its answers                                                                 17.2 s
 ✓ [4/6] Wait for the prober's answers                                                        31.0 s
note: [..] claims, each said as it is broken
 ✓ [5/6] Break each the prober asks while it asks, and mend it                              3 min 40 s
     ✓ ssh:reachable/private [ssh.reachable_from:20] 1 of 131: tcp/22 at 192.168.10.1 does not answer from private
     ...
 ✗ [6/6] Break each claim that held, ask it, mend it and ask it again                       1 min 52 s
     ✓ system:hostname/live [hostname:4] 31 of 131: nothing in the output of hostname matched "gw01": broken-by-a-test
     ✗ hardening:running/atomos-time-serve.service [hardening:-] 32 of 131: it held while it was broken
     - hardening:kexec [hardening:-] 33 of 131: a latch the kernel keeps once set: cleared to break the claim, it would not set again without a reboot
     ...
```

How many claims are broken is said once both machines have answered: every
one that held, from the networks and from inside, each counted as it is
broken (round 15's 3.2).

`✓` is a claim that failed while broken and held again once mended, as it
should, and says why it failed while broken -- what was asked found instead;
`✗` one that held while broken, or did not hold again once mended —
either fails the command; `-` one nothing broke, and why. The record holds
each as an entry of the phase `breaking` ([the record of a
run](#the-record-of-a-run)). Each `✗` is said again once the run has broken
everything, with what the image's console said while it was broken -- the
journal's lines of every unit, the daemon's own left out, the last 40 -- so
that a breaker that went wrong says who started, stopped or asked for what,
and when, wherever the command's output is kept.

**A refusal of AppArmor fails the run** (the owner, 2026-12-06; roadmap
M4.97): every run ends by asking the image's daemon once more whether
AppArmor refused anything in the boot (`hardening:apparmor/nothing_denied`),
which reads the kernel's own audit records -- never a line a program wrote
that only looks like one -- and names each refusal by its profile, its
operation and what it was asked of; and whether any of those records could
have been lost unseen. A breaker whose break is a refusal declares the
refusal it provokes in its definition (`Breaker::Refusing`: the profile, the
operation and the object's name), and the breaking run excuses exactly that
refusal while the breaker is broken -- and holds the breaker `✗` where it
never came. Every other refusal fails the run. A machine the project's own
QEMU tests boot is judged on its serial line by the same reader of the
kernel's record: any refusal printed there fails the test that booted it, as
does a record that does not read, the kernel's notice that it lost records
or lines, a serial of its records missing where the console shows the
kernel's notices -- the level its records are printed at -- and a console
that shows the kernel's lines without them. Only the lines the kernel began
are read, never one journald forwarded; a line a process writes straight
to the console the serial line cannot tell from the kernel's, which the
daemon's claim can.
A breaker's declared refusal is excused by the daemon alone: breakers run
under `atomos test`, whose machines the daemon's claim judges.

**What boots is the image made from it for a test** (Q-184): its stub, its
kernel and its root filesystem as they are, its command line the test
fitting's — the serial console, the journal on it, the rescue shell, and every
record of the kernel's audit in its log, the printk rate limit off — and the
test's parts in an archive after the image's own, which `atomos-init` lays over
the root: the [daemon](boot/testd.md) that answers from inside, the claims it
reads, its unit. It is kept in the cache, under `tests/`, by the image's SHA-256
and the daemon's, and made again only when it is not there; never beside the
image. It is kept while the image it was made from is there, and collected as
anything else the cache holds once it is not ([the
cache](build/cache.md#it-does-not-grow-without-bound)). A disk image is started from **its own disk**, the one disk the machine
has, as once installed: beneath a qcow2 overlay in the run's directory that
holds its ESP written again -- every file as it was, the test image under the
name the version has there, boot counter and all, and the list of its pools'
members the test's -- while the table, both slots and its pools' partitions
are read from the image, which QEMU opens read-only. So the firmware names the
ESP of the disk its slot is on, as `atomos-init` requires (decision 0067), and
systemd-boot starts, counts and blesses the version as on the machine. A UKI
is started from a disk the test writes around it, its system in slot A.

**Two machines.** The image gets a card on each socket its bindings look for
— the hardware address a network is bound to, or the PCI slot — with every
network the socket carries on it, tagged as the image expects; and as
much memory as it needs to boot and run: the minimum its build's record
says, which the machine holds its hardware to -- its UKI three times, the
rest of the machine and each part it carries; a disk, which carries no record, is
given its UKI three times and the rest of the machine, the system read from
its slot. A machine held to a floor of more, the Management Plane's (Q-513),
is given that floor's memory, with a blank NVMe disk of the floor's bytes
beside it ([the world's disks](boot/testd.md#the-worlds-disks)).
It runs with KVM on
the processor of the machine running it; for the long run (Q-266,
[the plan](planning/the-long-run.md)) `ATOMOS_TEST_CLOCK=virtual` runs it on
QEMU's virtual clock instead, which leaps to its next timer whenever it
idles, its processor emulated, and everything waited for is waited for twenty
times as long. The prober keeps the real clock, whatever is chosen: on the
virtual one, its patience with an answer passed in a moment of the real one
([measurement 0077](measurements/0077-a-test-on-the-virtual-clock.md)).
On the virtual clock no clock outside the machine keeps its time, which
leaps while it idles ([measurement
0108](measurements/0108-a-clock-no-world-keeps.md)), so the world keeps the
machine's: the harness reads how far it is behind the host's from the
machine's QEMU and answers the prober that time, which its time servers
serve and a DHCP flood's budget is counted in
([decision 0132](decisions/0132-the-world-keeps-the-machine-s-clock.md)).
`ATOMOS_TEST_CLOCK` says `real`, as without it, or `virtual`, and anything
else is refused.
At the other end of every wire is [the prober](planning/the-prober.md), standing
for whatever the image expects there: the DHCP server where it takes an
address, a client where it hands them out, the world's resolvers on its public
network. The prober's configuration is compiled into this program; it is built
the first time into `prober/` under the cache — the route before the test's —
with a cache of its own there, `prober/cache`, whose downloads are the
cache's: its steps are never the machine's, so a machine built from nothing
still finds the prober built, and several caches can share one `prober/`.
**It is built from a lock list of its own**, `prober/prober.atomos.lock`,
which its first build writes and every build after takes, as a project's is
taken: the archive's state and every package it installs, resolved once. A
publication of Debian's leaves its steps in the cache and a test's inputs
what they were. An atomos that brings another prober takes the lock list
away with the configuration it writes anew, and its first build resolves it
against the archive as it is then; so does removing the file. A
second test on the same prober waits until the first has built it, and says
so. A wire is a Unix socket in a directory only the
user running the command can open. The prober is started as the image is:
from the image made from it for a test, with the daemon that asks laid over
it.

**Who asks what.** The daemon laid over the image answers what can be asked
from inside: what the kernel reports, which services run, which files must not
be there. What only a network can answer — which ports answer from where, what
crosses between two networks — the prober asks.

**When a claim fails**, it is listed with the declaration it came from — the
field and the line of the configuration the image was built from — and what was
found, and the command exits with 1, saying where what both machines said on
their serial lines is kept: under `test/` in the cache. When nothing fails,
that is removed.

| Option | |
| --- | --- |
| `--memory <MiB>` | The image's memory, instead of its UKI three times and a gibibyte, or its floor's where that is more |
| `--cache <dir>` | Where the prober is built and kept, and a run's files; the user cache when not said |
| `--cache-size <size>` | How much that cache may keep, as `build`'s |
| `--program <name>=<path>` | Where a program of atomos's own is, as [`atomos build`](#atomos-build-config) takes it: `atomos-init` and `atomos-time`, which the prober is built with too, as every image is, `atomos-testd`, the daemon laid over it and over the image, and, for a configuration, the programs its image carries; each beside this program when not said |
| `--report <format>=<file>` | A report of the run, every claim in every phase and its answer, for a CI or an agent to read: `ctrf`, `junit`, `tap` or `events` ([the record of a run](#the-record-of-a-run)); `coverage`, the ports that took a connection while a test of the project's was asked -- and in a coverage run each service's code -- for [`atomos coverage show --record`](#atomos-coverage-show); with `--coverage`, `lcov` and `cobertura`, the code that ran. Given again for each |
| `--coverage` | [A coverage run](#a-coverage-run): the machine's own services measured as its tests ask them, and how much of the project's files ran said for each, or why no coverage was recorded. For a machine the test builds from its configuration; it changes no verdict |
| `--leave-out <what>` | Leave out what is done to the machine once every claim held: `breaking`, the image booted again to [break each claim](#breaking-what-it-claims), which runs unless left out (Q-239) -- an image made for a test already is booted as it is and not broken, and says so; [`disturbing`](#disturbing-it), all of it; `time`, `delay`, `loss`, `cables`, `provider`, `air`, `uplink`, `dhcp`, `dns`, `disk`, `reset` or `reboot`, one each. Or [claims](#leaving-out-what-it-asks), which neither machine asks: an id, or every claim it begins where it ends in `:` or `/`. Given again for each |
| `--unbroken <claims>` | Claims the breaking run answers and does not break -- one by its id, or every claim whose id begins so where it ends in `:` or `/` (`firewall:answers/`) -- said among what was not broken, with the flag that said it. For a run that leaves to another the proof that they can fail: the release tier's tests leave `firewall:answers/`, a scan of every port twice for each network, to the gateway's ([measurement 0073](measurements/0073-where-a-breaking-boot-spends-its-time.md)). One that names no claim the image makes is refused, and so is any beside `--leave-out breaking`; given again for each |
| `--vault <file>` | For an image whose vault opens at boot: the vault it was built with, of which the test opens a copy (Q-170) |
| `--keys <dir>` | The keys directory: for a machine of a project, the one its build keeps its material in, `atomos.project.keys/<machine>/` unless said; for an image, the one it was built with, which an image's test is refused without. Its db key's certificate is what the firmware enrols ([under Secure Boot](#atomos-test-file)). The instance's root there, `ca-root.crt`, is handed to the prober, which asks every server of the internal CA's by it, as a device given it does (Q-198), and so are the files the build wrote there for its devices, `wireguard/<peer>/<network>.conf`, which it joins as, and the keys it made the accounts, `ssh-<account>`, which it logs in with (Q-159); without them those claims are not asked, and the summary says why |
| `--peer <network>/<name>=<file>` | A device's own file, as wg-quick reads it, which the prober stands on that network as instead of the test's own device there (Q-251): its key has to be the one the image lets in for that device, at the address it lets it in at, or the test is refused before anything boots. Given again for each device; and the keys directory need not hold anything for that network |
| `--settings` | For a configuration, what [`atomos build`](#atomos-build-config) takes it for |

**What it needs** is QEMU, Debian's OVMF firmware, swtpm for every machine's
TPM and swtpm-tools' `swtpm_setup`, which manufactures it as a PC's TPM is,
and KVM — the ninth exception of [§15](../CONTRIBUTING.md) — and it says what
is missing before it builds anything. For a file system the image mounts by its label or its
UUID, the test stands in a disk of its own making ([the world's
disks](boot/testd.md#the-worlds-disks)). What a virtual machine cannot be wired the way the image
expects is refused before anything starts, naming the network: one bound to no
socket, whose card the image would not know; one bound to a slot that is not on
the first bus; one on a bond; two that both arrive untagged on one socket.

**Under Secure Boot, always** (roadmap M0.47, [decision
0062](decisions/0062-an-ovmf-variable-store-of-our-own.md); owner,
2026-12-13). Every machine a test starts -- the one under test, each of its
project's machines beside it, and the prober -- starts on Debian's OVMF built
for Secure Boot, enforced, on QEMU's Q35, from variables atomos writes
itself: the machine's [db certificate](#signed-for-secure-boot) in PK, KEK
and db. So it starts as on hardware that trusts its project's key, and its
kernel, which enforces module signatures (`module.sig_enforce=1`), loads the
out-of-tree modules its build signed -- a ZFS image loads `zfs.ko`, and what
its pools do is asked. The test says so before it boots. **A machine whose
keys hold no db key is refused**, before anything is built, saying that
`secure-boot-db.key` and `secure-boot-db.crt` belong there; an image tested
without `--keys`, or without the db certificate in them, is refused too. The
test reads that certificate alone, never the key, and holds the boot loader
the image starts by to it before anything boots: one another key signed,
which the firmware would never start, is refused saying so. What the test
makes of an image is **never signed with the db key**: it carries a rescue shell and a daemon that runs what it is asked, and
every machine that trusts the key would start it. It is signed with a key of
the run's own, made in memory and gone with the run, which the firmware's db
holds beside the db certificate and nothing else trusts. The prober is a
machine of keys of its own, never the project's: it starts on firmware that
enrols its own db certificate, which signed its systemd-boot, and a run key
of its own, which signs the test image it starts. An image made for a test
already is started as it is, and boots only where its build signed it.

## `atomos coverage show`

How much of the surface a machine declares for its own software the
project's own tests reach (decision 0277 §9, roadmap M3.154): each service's
ports, each by every network its `reachable_from` names, its unit, the paths
it `reads`, and the datasets of the machine's pools those paths are on --
the deepest that holds a path, as the kernel resolves a path to a mount, and
any below one. Beside each part, the claims atomos derives that ask it --
that the unit runs and is confined, that the port is reached from where it
is declared -- and the project's tests that do, by what each asks: a port
from its network, a page by its URL's port, a name by a resolver's
`udp/53`, the time by a clock's `udp/123`, a unit's or a path's name among
the words a test says, a path at or below the declared one. What atomos
derives asks that the service is there and kept apart; what it answers only
its author knows, which is what the count is of: a test that asks exactly
what a derived claim asks is said beside the claim, as information
([`test-repeats-a-claim`](warnings/test-repeats-a-claim.md)), and counts
for nothing.

For each part no test of the project's reaches, a test to copy is the
command's answer, on standard output: every field atomos knows filled --
the name, the kind, the machine's name and its domain, the port, the network
-- and the one only its author knows left open, `<page>`, `<name>` or
`<file>`, which [`atomos validate`](#atomos-validate-config) refuses in the
field it is written in until it is written. A TCP port is proposed a page,
over HTTPS on 443, over HTTP on any other -- on a port but 80, where it
serves HTTP, which only its author knows. Some parts have none, and say why:
a port over UDP but a resolver's, whose answer no other kind asks from a
network; a unit, whose behaviour no kind asks yet; a dataset that holds a
path the service reads, which the path's test reaches as well.

```
$ atomos coverage show -p examples/studio -m intranet
Show what asks the surface of examples/studio/intranet.atomos.yaml · 4 steps
 ✓ [1/4] Read configuration and resolve variables                                              [..] s
 ✓ [2/4] Check schema and coherence                                                            [..] s
 ✓ [3/4] Check build inputs on this machine                                                    [..] s
 ✓ [4/4] Check secret references against the vault                                             [..] s
┌─ The surface of intranet ────────────────────────────────────────────────────────────────────────┐
│ File     examples/studio/intranet.atomos.yaml                                                    │
│ Reached  1 of 3 parts by the project's own tests, by what they ask -- a run's record adds what   │
│          it saw (--record)                                                                       │
├─ The service intranet ───────────────────────────────────────────────────────────────────────────┤
│ tcp/80 from servers        atomos's claims: firewall:answers/servers,                            │
│                            services:reachable/intranet/servers/tcp/80; the project's tests:      │
│                            tests:intranet-answers-in-time                                        │
│ the unit intranet.service  atomos's claims: services:enabled/intranet,                           │
│                            services:running/intranet, services:command/intranet,                 │
│                            services:confined/intranet, services:reads/intranet/srv/intranet,     │
│                            hardening:exposure/every_unit_held,                                   │
│                            hardening:apparmor/every_process_profiled; the project's tests: none; │
│                            nothing proposed: no kind of test asks what a unit does yet: its      │
│                            behaviour shows at its ports and in its files, and what it logs with  │
│                            `journal` (roadmap M3.150)                                            │
│ the path /srv/intranet     atomos's claims: files:present/srv/intranet,                          │
│                            files:directory/srv/intranet, files:tree/srv/intranet,                │
│                            services:reads/intranet/srv/intranet; the project's tests: none;      │
│                            proposed: intranet-reads                                              │
└──────────────────────────────────────────────────────────────────────────────────────────────────┘
# intranet: tests to copy under tests:, each with the part only you know to write
tests:
  # <file>: a file intranet reads under /srv/intranet
  - name: intranet-reads
    file: /srv/intranet/<file>
```

The project is `-p`, its file or its directory, the one in the working
directory where none is given; `-m` names a machine of it, given again for
each, every machine where none is -- the project and its machines are the
scope, the coverage what is shown, by the standard verb `show` (the
command-line standard of roadmap M3.40: CLI-010, CLI-022, CLI-023). It
reads the configuration and binds it as `validate` binds it, so that the
claims it names are those `validate --expectations` lists (the binding
[`atomos protection show`](#atomos-protection-show) says); it reads the
record and changes nothing. The noun is
the kind of thing shown, as the standard's CLI-003 asks: the project's
coverage of its surface, which the roadmap (M0.30) names and `--json` is to
give as its result type -- no block of the configuration, which declares
the surface and the tests, and coverage is what relates the two. It is not
yet a row of the standard's closed list of nouns, which it joins once that
list is the repository's.

**What a run saw**, with `--record <file>`: what `atomos test --report
coverage=<file>` wrote --

```json
{
  "connections": [
    {
      "machine": "served",
      "test": "tests:answers-in-time",
      "network": "lan",
      "port": "tcp/8080"
    }
  ],
  "services": []
}
```

-- each port of a machine, by its host name, that took a connection while a
test of the project's was asked, and the network it took it on. A port a
run saw so is reached by that test, whatever the test names; a connection of
a test the machine no longer has, or of one that repeats a derived claim, is
said and counts for nothing, and so is a record that names none of the
machines shown -- a host name a machine's settings gave it, which this
command does not read. The record is the run's, as every report of it is
([the record of a run](#the-record-of-a-run)): written whole by `atomos test`
or `atomos build --test`, each machine's connections taken in as its first
round ends.

The run reads them from the captures of the machine's cards ([what crossed
the wires](#what-crossed-the-wires)) at its end, before a run that passed
takes them away; nothing is kept longer for it. A test's time is told by
where each capture stood before it was asked and once it was answered, not
by a clock: QEMU writes each frame to the capture as it passes the card,
before the frame reaches the switch, so every frame of a connection the test
made lies between the two. A port took a connection where the machine
answered the prober's SYN with SYN and ACK from it (RFC 9293), or, over
UDP, answered a datagram the prober sent it first -- each to the prober's
card, from an address the machine's card claims to ARP: what a router only
forwards from another network, and what a machine asks of its own accord,
is no connection of its. Only what the prober asks has a time of its own: a
test the machine's daemon asks reaches the surface by what it names alone,
and one another machine of the project asks (`by`) is that machine's claim,
which no machine's surface counts yet. A run that keeps no capture -- an
image that claims nothing of what crosses its wires -- says so, and so does
a class's device, whose name is made at boot: the record holds nothing of
either.

**Each service's code**, where the record is [a coverage
run's](#a-coverage-run): its `services` -- each a machine, by its host
name, a service, and how much of the project's files it ran, or why no
coverage was recorded:

```json
{"machine": "measured", "service": "greeter",
 "recorded": {"lines": {"covered": 4, "of": 5}, "functions": {"covered": 2, "of": 3}}}
{"machine": "measured", "service": "stubborn",
 "unrecorded": "the service does not exit on SIGTERM"}
```

-- shown beside each service's surface and atomos's claims, one report
([Q-333](QUESTIONS.md)), as a row of its own, `Its code`: the shares, `no
coverage recorded:` and why, or `not measured`, where the run measured
other services but not this one. A record of a run that measured nothing
says nothing of code.

## `atomos doc show`

The project's release document, as its model: `atomos.doc/1`, the
`model.json` every release's document carries and every form of it is
rendered from ([decision
0314](decisions/0314-the-release-document-a-signed-archive-of-json-and-html.md),
roadmap M14.1). The answer on standard output is the model's canonical
JSON (RFC 8785) as it is, with no line end after it, so that what is stored
is what its digest is taken of; its schema, JSON Schema 2020-12 generated
from the model's types, is in the manual's reference.

The model holds what atomos builds a source for, and nothing else: the
project's metadata -- its organisation, title and language, mandatory in
the project's file (Q-504) -- the sites and machines, each machine's risk
analysis with the findings its configuration raises and the answer to
each, the claims each machine's test image carries with how each is broken,
the emergency contacts by their duty where the project writes any, and,
for each `--bill` named, the image's bill of materials. Nothing in it names
a person (Q-489): an account a claim names is `account-<n>`, its place
among the machine's accounts. A part whose source is not there is not in
the model, and nothing in it says so.

A project that does not say whose it is has no document, and is refused as
[`atomos validate`](#atomos-validate-config) refuses it
([docs/listings/refused/unnamed](listings/refused/unnamed/atomos.project.yaml)):

```
$ atomos doc show -p docs/listings/refused/unnamed
? failed
Collect the release document of docs/listings/refused/unnamed/atomos.project.yaml · 4 steps
 ✓ [1/4] Read the project and every machine of it                                              [..] s
   [2/4] Assemble each machine                                                    failed after [..] s
error[choice-not-written]: docs/listings/refused/unnamed/atomos.project.yaml: `organisation` is not written
                             --> docs/listings/refused/unnamed/atomos.project.yaml, after line 19
                              |
                              | organisation: <organisation>  # the organisation the project is of, as it names itself
                              |
                              = every choice is written where it applies (rules.md, D7); nothing is recommended here: the organisation a project is of is a fact only the project knows: the first line of the release document every version comes with (Q-504, decision 0314), which nothing derives
                              = or run, once the assistant is built (M3.61): atomos project set organisation=<organisation>
error[choice-not-written]: docs/listings/refused/unnamed/atomos.project.yaml: `title` is not written
                             --> docs/listings/refused/unnamed/atomos.project.yaml, after line 19
                              |
                              | title: <title>  # the project's title for a reader: the release document's
                              |
                              = every choice is written where it applies (rules.md, D7); nothing is recommended here: a project's title is a fact only the project knows: the title of the release document every version comes with (Q-504, decision 0314), which nothing derives
                              = or run, once the assistant is built (M3.61): atomos project set title=<title>
error: refused: 2 refusals above, each of them to mend
```

## `atomos protection show`

Shows each machine's **protection matrix** ([Q-494](QUESTIONS.md#settled),
roadmap M5.69): for every class of flow through every network the machine
runs or stands on -- a client to another client of its network, one network
to another along a route or with none, the internet reaching a service or
anything else, a client to its provider's openings, the link's control
plane, discovery, a WireGuard peer, a link between sites -- each protection
layer the class requires (the fixed table of the manual's chapter "How
atomos protects each network"), and what that layer is there. `-p` names the
project, as every command's scope does, and `-m` a machine of it, given
again for each; every machine of the project where none is.

A cell is **held** by the one claim that proves it on the running machine,
a claim the machine's configuration derives and its test breaks to show it
can fail (`held`); **absent by design**, with why (`design`); held by
**another machine** -- the network's provider, the machine a flow reaches --
in its own matrix (`other`); known only **at run time**, judged there by its
roadmap row (`run M5.74`: whether the switch on a wire keeps its ports
apart); **not built** yet, by the roadmap row that builds it (`M5.58`); or a
**gap** a weakening the configuration writes opens (`GAP`), whose finding --
`clients-not-isolated` for `isolation: none`, `threat-feed-left-out` for a
free feed left out -- names every cell it opens, and which the build holds
until it is acknowledged. A cell a class requires that none of these
accounts for is atomos's own fault, and this command, `validate`, `coverage
show` and a build refuse the configuration for it, naming the cell. All four
derive the claims once they have bound the machine one way, by one function:
to the internal CA's root it trusts, the project's SSH host authority and
the host certificate kept for it, and the sockets its file names -- and a
settings file's, where `validate --settings` or `build --settings` names
one; a build binds besides what it makes, a certificate due and the key
material, and the others write nothing. So the cells this command shows hold
the claims `validate --expectations` lists of the same files, which an image
built of them carries where the build is given no `--keys` or `--settings`
of its own. The matrix shown is of the machine bound so, so that a VLAN its
socket carries untagged is said as the image has it; the build report's
section `Protection` counts the cells of the machine that build bound, by
layer, and names this command for the cells. The table comes first, then
every cell said in full under its flow, on standard output.

```
$ atomos protection show -p examples/office -m gw01
Show the protection matrix of examples/office/gw01.atomos.yaml · 4 steps
 ✓ [1/4] Read configuration and resolve variables                                             [..] s
 ✓ [2/4] Check schema and coherence                                                           [..] s
 ✓ [3/4] Check build inputs on this machine                                                   [..] s
 ✓ [4/4] Check secret references against the vault                                            [..] s
# examples/office/gw01.atomos.yaml

Flow                                       ADM       ISO       NFT       LST       XDP       IDS       DEC       RL        HOST
C1 private: its other clients              M5.72     run M5.74 held      -         held      M5.58     M5.128    held      -
C3 private: another atomos server on it    M5.72     M5.71     M5.71     -         M5.71     design    -         M5.71     other
C5 private: admin                          M5.72     -         held      -         held      M5.58     M5.128    held      -
C6 private: external                       M5.72     -         held      held      held      M5.58     -         held      -
...
C1 private: its other clients (client to client, same network, not allowed)
  ADM  not built yet: roadmap row M5.72
  ISO  known only at run time, judged there by M5.74
  NFT  the drop between its clients, each attempt counted, held by `networks:peers_counted/private`
  XDP  the ingress program, dropping before the stack, held by `ingress:attached/private`
  IDS  not built yet: roadmap row M5.58
  DEC  not built yet: roadmap row M5.128
  RL   the ceiling of connections per client, held by `firewall:ceiling/concurrent`

...
```

## `atomos installer write <destination> [config]`

Writes the project's **installer medium** onto a stick or a disk, or into a
file standing for one
([decision 0133](decisions/0133-the-installer-lays-out-the-disk-s-own-sectors.md),
Q-324): every machine of the project whose target is an installation, on
one medium. Named for one virtual machine, it writes that machine's disk
into a file instead, as the one raw image every hypervisor imports ([a virtual
machine's disk](#a-virtual-machines-disk), [decision
0141](decisions/0141-a-virtual-machine-s-disk-is-the-installer-s.md)). Either
is laid out for the disk it is written onto, never copied from an image laid
out for no disk in particular. Building it and writing it are two acts, so
this is a command and nothing in a configuration.

```text
atomos installer write <destination> [config] [--images DIR] [--keys DIR] [--settings MACHINE=FILE]... [--cache DIR] [--sector-size BYTES]
```

```text
$ atomos build office/gw01.atomos.yaml --settings gw01.yaml
$ atomos build office/files.atomos.yaml --settings files.yaml
$ sudo atomos installer write /dev/sdb office/atomos.project.yaml --settings gw01=gw01.yaml --settings files=files.yaml
$ atomos installer write office-medium.img office --settings gw01=gw01.yaml --settings files=files.yaml --sector-size 4096
$ atomos installer write runner.img examples/ci/runner.atomos.yaml --images build
```

| Option | |
| --- | --- |
| `<destination>` | The disk, by the name the kernel gives it -- `/dev/sdb`, never a partition of it nor a link to it -- or a file, made or written over; a virtual machine's disk only a file, named `.img` or `.raw`, its descriptor written beside it |
| `[config]` | The project, its directory, or one of its machines, whose project is meant -- but a virtual machine, which names its own disk; the project in the working directory where none is named |
| `--images <dir>` | Where the machines' finished builds are, each `<machine>.efi` with its system and record beside it, as `atomos build` writes them; the working directory where none is named |
| `--keys <dir>` | Where the project's db certificate is found; each machine's own keys, `atomos.project.keys/<machine>/`, where none is named |
| `--settings <machine>=<file>` | A machine's [settings](settings.md) -- its name, its wiring, each pool's disks by their serials -- which atomos Setup installs it onto; given again for each machine the medium carries, and for every one. A virtual machine's disk carries none |
| `--cache <dir>` | Where the image written onto a device is laid out first; the user cache where none is named |
| `--sector-size <bytes>` | For a file: 512, where it is not given, or 4096 for a 4Kn disk the file is written onto later, or for a hypervisor told to present a virtual machine's disk in 4096-byte sectors. A device answers for itself and is refused it |

- **The project's machines, each installed.** Every machine of the project
  whose target is an installation goes onto the medium, in the project's
  order; naming one machine names its project. A virtual machine is no
  machine a medium carries: naming one writes its disk, and a project of
  virtual machines alone has no medium -- the command says to name one.
- **Each machine with its settings.** `--settings <machine>=<file>` gives
  each machine the medium carries its settings, which name the disks
  Setup installs it onto by their serials. Each is held to what of the
  machine's configuration Setup holds it to without its disks -- a single
  machine's name it, a class's device's name nothing, every socket carries
  what the socket rule says (Q-121), each pool is given as many disks as it
  declares (Q-370) -- before anything is opened; whether each disk is
  there and large enough, Setup sees on the machine. A machine given none
  or one not carried is refused, naming the machines it carries, and one
  given twice is refused too. The machine's
  networks come up on the sockets its settings name where its build was
  bound by the same settings (`atomos build --settings`): the start reads no
  network from the settings on the ESP until roadmap M8.2.
- **What each build is, is held to its record** before anything is
  written, as [`atomos install`](#atomos-install-config---settings-file)
  holds it: the record beside the UKI is the machine's, every file it names
  is the one by its SHA-256, and the UKI and the boot loader are ones the
  db key signed where `--keys` -- or the machine's own keys -- hold
  `secure-boot-db.crt`. Each file is opened once, never through a link,
  and what is written is read through what was verified: a file put at its
  name afterwards is never read, and one written to in place is refused, its
  system hashed again as it is written.
- **One boot loader every machine trusts.** The firmware starts one
  systemd-boot from the medium, and each machine's firmware trusts what the
  project's db key signed (Q-405): the pair `atomos init` makes once, which
  every machine of the project takes a copy of. Machines whose db
  certificates differ are refused, naming them.
- **What is on it.** The partition table; an ESP of a gibibyte, larger
  where the machines' UKIs need it, holding systemd-boot at the fallback
  path, its `loader/loader.conf`, an entry for each machine,
  `loader/entries/<machine>.conf`, titled `atomos Setup: <machine>` and
  listed in the project's order (`sort-key`), and each machine's UKI and
  its `settings.yml` under
  `EFI/atomos/<machine>/`; and each machine's system and verity partition
  beside the ESP, `medium-<n>` and `medium-<n>-verity`, as large as they
  hold to the mebibyte, copied from their build files as the medium is
  written and never held in memory. A medium carries one version of each
  machine and no second slot: the versions a machine keeps are an installed machine's
  ([`docs/output/disks.md`](output/disks.md#the-installer-medium)).
- **It installs the machine chosen, and nothing by itself.** systemd-boot
  shows its menu and waits for a choice however long it is left (`timeout
  menu-force`): a medium left in a machine that starts from it writes no
  disk, and choosing a machine there is the consent to write over the disks
  its settings name. The entry chosen starts the machine's UKI in atomos
  Setup's profile (`options @1`,
  [decision 0260](decisions/0260-atomos-setup-the-uki-s-second-profile.md)),
  never its system. Setup installs the machine onto the disks its settings
  name, the disk it started from refused as in use, writes a boot entry for
  them first in the firmware's boot order and starts the machine again from
  them ([the setup module](modules/setup.md)). A machine chosen in another
  machine, whose disks its settings do not name, installs nothing: Setup
  waits a minute for them and stops, saying which. Setup saying what each
  disk holds before it writes, and refusing one that holds another
  machine's installation, is roadmap M8.50.
- **In the destination's own sectors.** A device is laid out in the
  logical sectors the kernel says of it (`BLKSSZGET`), 512 bytes or 4096
  (4Kn), and refused `--sector-size`. A file is a disk of 512-byte sectors,
  or of 4096 where `--sector-size 4096` says the disk it is written onto
  later has them.
- **Opened once, by its own name.** The destination is opened as a path,
  never through a link, and what was opened is asked what it is: a block
  device, or a regular file, which is written through what was opened. A
  link is refused, saying where it leads. Under `/dev`, where the kernel
  names its disks, only a device is written: a name there the kernel made
  nothing of -- a stick not settled yet -- is refused, never made a file
  in memory. What is under `/dev` is known by its file system's device
  number, so `/dev` reached through a link or mounted elsewhere is `/dev`
  too, and a file not there yet is made in the directory opened for it,
  never through a link. What was written is read back through what it was
  written through.
- **The disk is named and confirmed** before a byte is written: its name
  as the kernel gives it, `sdb`, with its maker, model, size, serial and
  whether it comes out, as the kernel knows them under `/sys`, and its name
  typed in full. Under `--yes` the name is `--yes`'s value,
  `--yes=sdb`: given for another disk, or not given, nothing is written;
  given where a file is written, which has no name to confirm, it is
  refused. The serial is the disk's, its controller's or the USB device's
  above it, and never a hub's beyond that. With no terminal and no `--yes` the command is refused before its first
  step.

Everything else that would stop it is asked first too, and the answer says
that nothing has been written:

| Refused | Because |
| --- | --- |
| Not root, for a device | Writing to a disk needs it; the builds are named with `--images`, as root never builds |
| A partition, `/dev/sdb1` | A medium is a whole disk with its own table |
| A link, `/dev/disk/by-id/...` | A disk is written by its own name; the message names where the link leads |
| A name under `/dev` that is not there, or a file there | Only a device the kernel made is written under `/dev` |
| A disk that is mounted, or one of its partitions is | The message names where |
| A disk something else holds -- a swap, a RAID, a volume group | Opened for this program alone, which the kernel refuses then |
| A disk of other sectors than 512 or 4096, or one whose sectors the kernel does not say | No disk atomos lays out has them |
| A disk smaller than the medium | It does not fit |
| `--sector-size` for a device | The device answers for itself |
| A file of a build the medium is written from | Writing it would destroy what it reads |
| Machines signed by different db keys | No one boot loader starts them all |

**Onto a device, past the page cache**: what the medium holds is written,
and where it holds nothing within its partitions the device is told to zero
the range itself (`FALLOC_FL_ZERO_RANGE`, the kernel's `BLKZEROOUT`) -- a
stick holds whatever was on it before, and a disk that can zero a range does
it without the zeroes crossing the bus. Between the last partition and the
device's last mebibyte, on a stick larger than the medium, what was there
is left: nothing reads it, and a stick that cannot zero a range would have
every byte of it written. The last mebibyte is zeroed with the table's
backup, where an md superblock or a ZFS label of what the disk was would
otherwise still be found. It finishes by making sure everything reached
the device, so a stick pulled out when it says so has the medium on it.
Into a file, the medium is laid out there, sparse. Either way it is read
back: systemd-boot where the firmware looks, and every machine's UKI and
entry where it starts them.

The summary names the project, each machine and its version, where the
medium went, the sectors it is laid out in, how it starts and how long it
took. **A file is laid out for a disk of exactly its size**, its table's
backup at its end, which the summary says: written onto a larger stick
later, the backup is not at the stick's end. A stick or a disk is written
by naming its device, for which the medium is laid out whole.

### A virtual machine's disk

A virtual machine is started by a hypervisor from a disk image it imports,
and the installer writes that image, laid out for the hypervisor that starts
it, from the machine's finished build
([decision 0141](decisions/0141-a-virtual-machine-s-disk-is-the-installer-s.md)).
A build writes no disk: what sectors a hypervisor takes is known when the
machine is delivered, not when it is built, and a disk in other sectors is a
second `write` of the same build, never a second build.

```text
$ atomos build examples/ci/runner.atomos.yaml --output build/runner
$ atomos installer write runner.img examples/ci/runner.atomos.yaml --images build
$ atomos installer write runner-4k.img examples/ci/runner.atomos.yaml --images build --sector-size 4096
```

- **The machine named.** A virtual machine named alone -- by its file, or by
  its name in the project's directory -- is its disk, never a medium. A
  project whose machines are all virtual machines has no medium, and the
  command says to name one.
- **One image for every hypervisor** (Q-427, the owner's): the disk is
  written as a raw disk, byte for byte, sparse -- each piece that holds
  anything where it goes, the rest a hole the file system does not store --
  into a file named `.img` or `.raw`, which QEMU, libvirt and Proxmox import
  as it is ([the disks](output/disks.md#a-virtual-machines-disk)). Beside
  it, under the same name ending `.vmdk`, the installer writes the flat
  VMDK descriptor VMware reads the same file through: `runner.img` and
  `runner.vmdk`, moved together. At the descriptor's place the installer
  writes over only nothing, an empty file, or a descriptor whose extents
  name this disk alone -- one an earlier write left; a descriptor of
  another disk (a VMware machine's own `runner.vmdk` beside its
  `runner-flat.vmdk`, or the one `runner.img` left where `runner.raw` would
  put its own) and a file of anything else are refused, never written
  over. No format of any one hypervisor's is written, and Hyper-V is not supported (Q-425). Any other name -- `.qcow2`,
  `.vmdk`, `.vhd`, or none -- is refused before anything is read, naming the
  decision and the name to write instead.

  | Hypervisor | Takes |
  | --- | --- |
  | QEMU, libvirt, Proxmox VE | `runner.img`, as it is (Proxmox: `qm disk import`) |
  | VMware Workstation, Fusion | `runner.vmdk`, beside `runner.img` (not yet run on VMware: roadmap M11.7) |
  | VMware vSphere | `runner.vmdk` and `runner.img` uploaded together, then `vmkfstools -i runner.vmdk -d thin` into the datastore (not yet run on VMware: roadmap M11.7) |

- **The sectors, by `--sector-size`.** 512 bytes where it is not given, as a
  hypervisor presents a virtual disk unless it is told otherwise; 4096 for a
  hypervisor told to present the disk in them -- QEMU's
  `logical_block_size=4096`. Neither file records a logical sector size:
  the hypervisor is told it apart from the file, and finds the
  partition table only where it presents the sectors the disk is laid out
  in. One parametric path lays out both
  ([decision 0133](decisions/0133-the-installer-lays-out-the-disk-s-own-sectors.md)).
- **Into a file only.** A device is refused as the destination, before
  anything is written: a hypervisor imports a file. A file there is written
  over, and so is its descriptor; one of the build it is written from is
  refused, and so is a descriptor's place that is a link or the disk's own
  file under a second name. A medium, which is a raw disk, is refused a file
  named for another format -- `.qcow2`, `.vmdk`, `.vhd`, `.vhdx`, `.vdi` --
  which a hypervisor would read as no such disk.
- **What the build is, is held** before a byte is written, as for a medium:
  the build in `--images`, `<machine>.efi` with its system, its boot loader
  and its record beside it, to its record, every file by its SHA-256, and
  the UKI and the boot loader to the db certificate in `--keys`, or in the
  machine's own keys where none is named. The installer needs no vault and
  no private key.
- **What is on it.** The layout every disk of atomos's has
  ([the disks](output/disks.md)): a protective MBR and a GPT; an ESP holding
  systemd-boot, the UKI and the list of the pools' members; slot A with the
  system and its verity partition; slot B, empty, for the first update; and
  a partition for each pool's member, marked by a GUID drawn as it is
  written -- as `atomos install` draws an installed machine's (Q-543) -- and
  named by it in the list, empty, which the machine creates its pool on at
  its first start ([storage](modules/storage.md)). Whole, it is as large as a disk of
  atomos's is held to be ([decision 0099](decisions/0099-hardware-requirements-per-image.md)),
  in whole mebibytes, and the file holds only what is written.
- **Read back** through the file it was written to: the UKI its ESP holds
  is the build's, systemd-boot starts it, and the list of members on it is
  the one drawn for it, each member a partition of its table; and the
  descriptor as it was written.

The summary, `Virtual machine's disk written`, names the machine and its
version (`Machine`), the raw file (`Written to`), the descriptor beside it
(`For VMware`), the sectors it is laid out in and, for 4096, what the
hypervisor has to be told (`Laid out in`), its size to the machine and what
the file takes of the file system, measured (`Size`), each pool's partition
and its size, or none (`Pools`), and how long it took (`Took`).
[`atomos test`](#atomos-test-file) boots the raw file as it was written, in
either sector size; handed the descriptor, it says to hand it the raw file.

## `atomos install [config] --settings <file>`

A machine whose wiring is known in advance, installed onto its disks without
the installer's screens (Q-139, [the installer](planning/the-installer.md),
V4): built as `atomos build --settings` builds it -- its networks bound to its
sockets -- and written, a disk at a time, by the one layout every disk of
atomos's is laid out by ([decision 0141](decisions/0141-a-virtual-machine-s-disk-is-the-installer-s.md)): the partition table, an ESP with the UKI, the machine's ID and the
copy of its settings beside it, the system in slot A -- the
`<name>.root.raw` and `<name>.root-verity.raw` its build wrote, held as the
UKI's command line names them, slot B empty
([decision 0061](decisions/0061-the-system-on-partitions-of-its-own.md)) --
and the pool's partition, the rest of the disk, empty and marked as the
pool's `n`th member, which the machine creates
the pool on at its first start (Q-370) -- every disk a pool declares, its
number among them its order in the settings. A class's device is installed the same
way, its settings without a `hostname`: it is named at boot by its class and
the machine ID written here, and said meanwhile by its class's name. A
virtual machine is refused before anything is built: its disk is written
into a file by [`atomos installer write`](#a-virtual-machines-disk), one way
for each delivery.

A machine whose vault its TPM opens (`vault: { unlock: tpm }`) is refused as
well, by `install`, `install --beside` and an installer medium's `installer
write` alike, before anything is built or written: only atomos Setup seals the vault to its TPM as
it installs it ([decision 0258](decisions/0258-the-vault-sealed-to-the-tpm-at-installation.md)),
and Setup does not seal yet (M8.30), so it refuses the machine too -- installed,
the machine would find no seal and stop at every start. `validate` and `build` hold it with
[`unbuilt-tpm-staging`](warnings/unbuilt-tpm-staging.md); `atomos test`
stands in for Setup.

```text
$ atomos install box.atomos.yaml --settings box.settings.yaml --disk S3Z8NB0KA12345=/srv/images/box.raw
$ atomos build box.atomos.yaml --settings box.settings.yaml -o dist/box
$ sudo atomos install box.atomos.yaml --settings box.settings.yaml --image dist/box.efi
$ sudo atomos install laptop.atomos.yaml --settings laptop.settings.yaml --image dist/laptop.efi \
    --beside /dev/disk/by-id/usb-SanDisk_Extreme_55AE_323334-0:0
```

- **Root never builds.** Building and writing are two privileges: writing a
  device takes root, and building takes the project's keys, which are their
  owner's, and a build sandbox whose subordinate ids Debian gives no root.
  Run as root, `atomos install` builds nothing and takes a finished build,
  `--image`, the UKI `atomos build --settings` wrote; without one it is
  refused before anything else, naming both steps: `atomos install builds
  nothing when it runs as root: building and writing are two privileges, and
  the project's keys are yours. Build the machine as yourself first, ...`.
  An ordinary user may still build and install in one run onto a disk that
  is a file; a device is theirs to write only as root, and refused there.
- **What `--image` names is held to its record** before anything is written:
  the record beside it (`dist/box.manifest.json`) is of this machine, and
  the UKI, `box.root.raw`, `box.root-verity.raw` and the boot loader
  `box.loader.efi` are each the file it names by its SHA-256 -- and, where
  the project's keys hold `secure-boot-db.crt`, the UKI and the boot loader
  are ones the db key signed, their Authenticode signatures checked as the
  firmware checks them. Without the certificate they are not checked, and
  that is said.
- **Every disk is admitted before anything is written, and before the
  build**: each held to every rule of the command at once -- root, a block
  device, a whole disk and no partition of it, nothing of it mounted, and
  opened for this program alone (`O_EXCL`), which the kernel refuses where
  a swap, a RAID or a volume group holds it; a file of the disk's size
  standing for one, never one under `/dev`, nor a FIFO -- and one disk named
  for two members refused. A refusal names the disk and its pool, `the disk
  S2 of the pool data: /dev/sdc is in use -- mounted at /media/stick -- and
  nothing has been written`, and is true of every disk: none is written
  before the last is admitted. What was admitted is what is written and
  read back, through the descriptor opened then -- never by its name again
  -- so nothing can take a disk between the two
  ([decision 0133](decisions/0133-the-installer-lays-out-the-disk-s-own-sectors.md)).
  `--beside` admits its disk the same way under its own policy: a whole
  disk shared with the systems on it, whose other partitions may be
  mounted, never opened alone; and its ESP, before the build too, once
  the disk's table says where it is: the partition the kernel lists there,
  told by the numbers of what was opened, nothing of it mounted, opened
  alone, and written through that one descriptor.
- **A disk is what was opened**, never what its name says: a link in
  `/dev/disk/by-id`, `/dev/disk/by-path` or `/dev/mapper` is measured, and
  read in sysfs, as the device it opens, by its numbers.
- **Its disks are found by their serials**, as the settings file names them
  pool by pool: udev's link in `/dev/disk/by-id` that names the serial of a
  whole disk, exactly; one not attached yet is asked for again each time the
  kernel or udev reports a block device, up to 60 seconds, said before the
  wait. `--disk <serial>=<path>` names one
  that is not attached: a device, or a file of the disk's size, made that
  size first (`truncate -s 500G box.raw`), which a pipeline writes for a disk
  it does not have.
- **A disk named for a serial is held to it**, by the rule a disk is found
  by, before anything is built or written. Its serials are read from what
  the kernel shows -- a virtio disk's own, a SATA or SAS disk's unit serial
  number (`vpd_pg80`), an NVMe controller's, a USB stick's -- and from
  udev's links in `/dev/disk/by-id`, where `lsblk`'s serial is, also of a
  SATA disk in a USB enclosure; each as udev writes it.
  - Where the kernel shows the disk's own serial, that decides: another
    than the one named is refused, naming the path, both serials and udev's
    links -- a typo in `--disk` never writes over another disk.
  - Where it shows none of the disk's own -- nothing, or the USB bridge's
    of an enclosure -- a link of udev's that names the serial identifies
    the disk.
  - A disk no source identifies -- a file standing for a disk, a disk that
    reports none, one whose links name another serial -- is installed as
    `--disk` names it: the confirmation says that no serial identifies it,
    with every serial its bridge and udev's links show, and so does the
    summary. Under `--yes`, where nobody reads that, a disk a serial shows
    of is refused instead.
- **A disk that is a file is given the build's record beside it**,
  `<disk>.manifest.json`, once it is read back: [`atomos
  test`](#atomos-test-file) holds an installed disk to what its version
  keeps by it, as it holds a build's image by the record beside it.
- **The machine the disks are for is held to what the image needs of its
  hardware** before anything is written ([decision
  0099](decisions/0099-hardware-requirements-per-image.md)): refused below
  the image's minimum, and below its recommended level where the risk
  analysis requires the warning acknowledged and the configuration does
  not. That machine is this one only where every disk is a device fixed in
  it. A disk that is a file, one carried by what anybody takes out -- USB,
  an SD card, Thunderbolt, FireWire, a removable medium -- or
  **`--for-another-machine`**, on either path, make it another machine's,
  whose hardware is not judged here: the installation says so, and that the
  machine's updates and `atomos doctor` on it check it.
- **Each is held to what it must hold** before any is written -- its
  partition table, an ESP of a gibibyte, the two slots and the least a pool
  is (decision 0061) -- and a disk too small is refused, naming what it holds
  and what it would have to.
- **Writing over a device is confirmed** by typing the machine's name, every
  disk said by its path, serial and what it is -- a device by its name as the
  kernel gives it, maker, model, size and serial as the kernel shows them, a
  file by its size -- or `--yes`. A device is written as
  [`atomos installer write`](#atomos-installer-write-destination-config)
  writes one, past the page cache, every range of a partition nothing is
  written to zeroed by the device.
- **Every disk is laid out in its own logical sectors**, 512 bytes or 4096
  (4Kn), its table and its ESP's FAT counted in them
  ([decision 0133](decisions/0133-the-installer-lays-out-the-disk-s-own-sectors.md)):
  a device's as the kernel says them (`BLKSSZGET`); a disk that is a file
  is laid out in 512, or in what **`--sector-size <bytes>`** says, `4096`
  for a 4Kn disk the file is written onto later. A device is refused the
  option.
- **The hardware selection is said, where it was not detected.** Which
  socket each network is on and which disk each pool is are the settings',
  never read from the machine that installs. Where that is not the machine
  the disks are for -- a disk that is a file, one carried by what anybody
  takes out, `--for-another-machine` -- or a socket the settings name is not
  on it, the installation says so first, as
  [`hardware-selection-not-detected`](warnings/hardware-selection-not-detected.md):
  why, and what to check on the machine before it first starts -- each
  socket by name, each pool's disk by its serial -- and that `atomos doctor`
  there says whether it carries the image.
- **The machine's ID is made here**, the same on every disk's ESP, as the
  firmware may start any of them ([Q-130](planning/decided.md#q-130--the-machine-id-beside-the-pool-on-the-esp)).
- **Every pool's member is listed** on every disk's ESP, `EFI/atomos/members.id`,
  by its partition's GUID, drawn at random for it, and with what carries the
  disk as the kernel says it — `external` for one on USB, an SD card,
  Thunderbolt, FireWire or removable, `internal` otherwise and for a file:
  the machine creates a pool on listed partitions alone, never on one merely
  marked, nobody foresees which, and one it finds carried otherwise is
  refused. A disk anybody can take out is installed only for a pool whose
  configuration says `external: true`, and refused for any other before
  anything is written, as the machine would refuse its member (Q-370, [storage](modules/storage.md#created-at-the-first-start-never-forced-never-degraded)).
- **Every disk is read back**: the UKI its ESP holds, where the firmware
  looks, the one built.
- **A pool of several disks** is installed onto every one of them, each
  marked as its member by its number, and the machine creates the pool on
  them at its first start, as built (Q-370, which superseded Q-290's mirror
  made at the installation). Q-370 as amended on 2026-12-20 (R-39) moves
  the pool's creation into the installer, atomos Setup (M8.24), which is
  not built yet.
- **`--beside <disk>`** installs a machine without a pool onto a disk that
  holds another system, its ESP shared and the slots in free space
  ([the installer](planning/the-installer.md#a-disk-that-already-holds-other-systems)):
  everything that would refuse it is refused before a byte is written --
  room on the ESP among it, counted in clusters for every file it writes
  (the version's UKI under `EFI/Linux/`, systemd-boot under `EFI/atomos/`
  and at the fallback path where atomos owns it, the settings, the
  machine's ID), `EFI/atomos/previous.efi` given back first -- the disk
  read and written past the page cache, each file put in place before what
  starts it, and a failure part-way undone, every byte put back. Where the
  fallback path is another system's, a UEFI boot entry, `"atomos"`
  `HD(<n>,GPT,<the ESP's GUID>,<start>,<size>)/File(\EFI\atomos\atomos.efi)`,
  goes first in the firmware's `BootOrder` -- one that names that loader
  there already taken again, otherwise the first free `Boot####` -- written
  through efivarfs, last, once everything else reached the disk, and undone
  with the rest: only where this machine starts from the disk -- its
  firmware started it from the disk's ESP, another of its entries names
  that ESP, or its root is on the disk. A disk this machine does not start
  from, a machine UEFI did not start and variables efivarfs does not show
  are refused before the build; **`--for-another-machine`** says the disk is
  another machine's, and it, like a disk that is a file, is never written
  into this machine's firmware: the summary names the entry the firmware it
  starts on needs. Under Secure Boot, the firmware's `db` must hold the
  project's db certificate, or the installation is refused with the remedy
  -- enrol it in the firmware's setup, or turn Secure Boot off; with Secure
  Boot off, the summary says so.

What it builds is kept beside the cache (`atomos-install/`), not in the
working directory: what is installed is the disks.

Where it builds, what the image carries of atomos's own is taken as
[`atomos build`](#atomos-build-config) takes it: each program by
`--program <name>=<path>`, and `--manual` and `--desktop`, each beside this
program unless said.

## `atomos publish [config] --at <address>`

Pushes a machine its new version, where its project has no Management
Server ([decision
0098](decisions/0098-versions-pushed-without-a-management-server.md)):
builds the machine's image -- or takes a finished build, `--image` --
signs its manifest with your administrator key for this machine, and hands
it to the machine's writer over mutual TLS, through the machine's receiver,
which writes it into the free slot and starts the machine again into it
([updates](modules/updates.md)).
Then it waits until the machine runs it, marked good.

```
$ atomos publish office/gw.atomos.yaml --image build/gw.efi --at gw.office.example.com
Verify the build at build/gw.efi · 2 steps
 ✓ [1/2] Hold it to build/gw.manifest.json                                                     0.0 s
 ✓ [2/2] Hold its UKI to office/atomos.project.keys/gw/secure-boot-db.crt                      0.0 s
note: gw counts 1 publications by ada (20261216T0900Z): the actor's 1 in the last hour of a limit of 5 and 1 in the last day of 20, the project's 1 of 10 and 1 of 40
note: Push 20261216T0900Z to gw
note: Waiting for 20261216T0900Z: it was not reached: [..]
note: Waiting for 20261216T0900Z: it runs 20261216T0900Z, on trial
note: gw runs 20261216T0900Z, marked good
```

**The machine first.** Its report is read before anything is pushed: the
project and the machine it says it is -- nothing is pushed to one that says
otherwise -- the version it runs, as its signed image says it, and whether
it is on trial. A machine on trial is waited for. The manifest is signed
for the machine's name besides, and its writer refuses one for another.

**Hop by hop.** A version's generation is its Debian release, as its
build's record names it. The first version published of each release is
that release's barrier, and every version of the next release requires it:
a machine two releases behind is pushed the first barrier, then the next,
then the version asked for, each waited for -- asked every quarter of a
minute, for an hour at most -- until it runs it, marked good. A
machine that falls back to the version before is said, and nothing after
it is pushed. Every version published is kept beside the machine's keys,
`published/<version>/`, for as long as it is its release's barrier or the
newest; what the store no longer keeps is taken away once the last hop
settled, and what cannot be is the warning
[`not-pruned`](warnings/not-pruned.md), tried again by the next
publication -- the push has succeeded by then. One publication to a machine
runs at a time: it holds `published/lock` from asking the machine first to
the prune, and another waits two minutes for it, then stops naming it. A
run cut off is run again: it goes on where the machine is, and
where the machine runs the version asked for already, it pushes nothing.
Where the line dropped while a system was handed over, the machine kept
what came of it, and the run again hands over the rest alone, saying how
much the machine holds (`gw holds the first ... of the ... bytes of ...`).

**A server of a cluster keeps its quorum** (roadmap M5.244, [decision
0148](decisions/0148-k3s-the-cluster-of-a-site.md)). A server of a site's
cluster starts again into a version only once it took the cluster's one
turn and found the other voters of the cluster's etcd keeping the quorum
without it; two administrators publishing to two servers at the same
moment never take both, as exactly one takes the turn. It waits for that
for one start of k3s, four minutes, and the waiting is said. Where the
quorum is not kept within it, the machine stays on the version it runs,
the new one written and taken at the next publication, and the
publication fails with the machine's counts -- how many of how many
voters answered -- and what to do: bring the missing servers back, then
publish again, or force it with `--risk-quorum`, which says what is
lost. Once it runs the version, marked good, the next hop is pushed -- and
the command ends, so that the next server may be published to -- only once
the machine says it is back in its cluster with the quorum whole, asked
for a quarter of an hour at most, then said with how it stood last.

**The connection.** atomos's own TLS, both ends showing a certificate:
TLS 1.3, the hybrid ML-KEM key agreement and the suites of the policy's
server profile. For each connection, `atomos publish` makes a key and has
your administrator key issue its certificate, valid from five minutes
before now to ten after, for this machine and one use --
`update:<machine>` to hand a version over, `report:<machine>` to read the
report. The machine's receiver admits it before it reads a byte, or ends
the handshake; with TLS 1.3 that refusal is read on the first read after
it, and said with what it most likely is -- a key the machine does not
admit, or a clock more than five minutes behind this computer's or ten
ahead of it -- the machine's journal saying which. **The machine is taken by its key**: the
receiver has to answer with the key the project made for it, whose public
half is `receiver-<machine>.pem` beside the project's keys; any other is
refused, both fingerprints said, before anything is shown to it -- and no
name of the machine's is sent in the clear. A machine whose vault does not
open at boot, a machine no network reaches the receiver of
(`updates.reachable_from`), and a class run no receiver, and are refused
before anything is asked: update them by their installer stick.

| Option | Meaning |
| --- | --- |
| `--at <address>` | The machine's address or name, on a network its receiver answers on (`updates.reachable_from`) |
| `--port <port>` | The port its receiver is reached on, 7443 by default -- its own, or one a forwarding between answers on |
| `--image <uki>` | A finished build's UKI, `<machine>.efi`, its record, its system and its verity partition beside it, as `atomos build` wrote them, rather than a build made here |
| `--settings <file>` | The settings file of the computer that builds, as for [`atomos install`](#atomos-install-config---settings-file); required without `--image` |
| `--program <name>=<path>` | Where a program of atomos's own is, for a build made here, as [`atomos build`](#atomos-build-config) takes it -- every one but `atomos-testd`, which no machine that ships carries. Each one not given is the one beside this program |
| `--cache <dir>` | Where results are kept between builds, for a build made here. Defaults to the user cache |
| `--keys <dir>` | The keys directory the db certificate is in, and where the versions published are kept, where it is not the machine's |
| `--planned` | Hold each hop's manifest back as `manifest.planned` in the versions kept of the machine, and push nothing, until [`atomos approve`](#atomos-approve-statement) approves it; a publication that wants four eyes or the recovery key is held back without it |
| `--risk-quorum` | Restart a server of a site's cluster into each hop even where the other voters of the cluster's etcd do not keep the quorum without it. What is lost: while it starts, the cluster may lose its quorum -- no object of Kubernetes changes, no workload is placed, no lease or leader election holds -- and a second server away at once loses it for certain, until enough are back |

**The velocity brake counts each hop first** ([decision
0097](decisions/0097-the-velocity-brake.md)). The manifest declares what
the version carries that decides whom its machine trusts and how it brakes
-- the administrators, the recovery key's public half and the velocity
brake's limits -- as the version's own build recorded them, so that a key
renewed since never strands a machine behind a barrier, held first to the
digest the kept version's UKI carries in its signed `.osrel`, and the
version that `.osrel` names to the version kept: a record that declares
nothing or another declaration than its image, or an image without a
version, is refused, nothing pushed -- take the version's directory in the
store away and publish a build of the version again. A build of
a version kept already whose UKI is another -- the configuration changed
and built again from the same lock -- is refused before it is kept: lock
the inputs again (`atomos lock update`) once the archive moved on, for a
version of its own (roadmap M9.78). A machine that runs the target version
as another system than the one kept under it -- installed from the
configuration before it changed -- is refused the same way, never "runs it
already". It is what
the machine counts the update by, and what its writer holds to the image it
brings. Before anything is pushed, each hop is counted as the
machine will count it, against the version published before and the lower
of both versions' limits, and each act is said with its counts. A hop with
an act wanting four eyes or the recovery key -- every publication where the
version published before admits several administrators, as each publication
there wants four eyes -- is held back as with `--planned`, nothing pushed:
a second administrator's [`atomos approve`](#atomos-approve-statement)
`--machine` approves it, and `atomos publish` run again pushes the manifest
approved, its statement unchanged, and hands the machine's writer the
approval as it asks for it. Where the machine will block a hop by its count
alone, that is said as an alert, with the command that approves it, and the
hop is pushed, so that the machine blocks it and says so -- the publication
then fails with the machine's refusal. Each hop is recorded as the machine
will decide it in the project's record,
`atomos.project.brake/<machine>.record` beside the project's file, which
[`atomos brake show`](#atomos-brake-show-config) shows and whose alerts
every `atomos` run in the project's directory says first. The manifest
pushed before is kept beside the new one as `manifest.before`, what an
approval counts against.

## `atomos approve [statement]...`

Approves what the velocity brake holds ([decision
0097](decisions/0097-the-velocity-brake.md)): a publication a machine
blocked, named by the statement the machine said -- the SHA-256 of its
manifest -- or by `--machine`, which takes the publication `atomos publish`
held back where there is one. It looks in the versions kept of each of the
project's machines, beside its keys. Each publication is counted as the
machine counts it, against the manifest published before it, and **every
act is shown before anything is signed**: the version published, each
administrator added or removed, each limit raised. Then it signs one
approval with your administrator key: the project, the reason, and for each
publication its signer and every act it makes, written beside it as
`approval.<SHA-256>`, which `atomos publish` hands the machine's writer as
it asks for it. A machine takes it only where it names every act the
machine counts itself, so an approval never covers more than was shown.

```
$ atomos --yes approve 152d42e2307544fcfac85b7c0a037b0e7ee37f30ac1b4598014797ce447f2aff --because "bert joins the team"
┌─ To be approved ─────────────────────────────────────────────────────────────────────────────────┐
├─ gw, 20261216T0100Z published ───────────────────────────────────────────────────────────────────┤
│ Statement  152d42e2307544fcfac85b7c0a037b0e7ee37f30ac1b4598014797ce447f2aff                      │
│ Signed by  ada                                                                                   │
│ Act        1 publications: 20261216T0100Z                                                        │
│ Act        1 administrator grants: bert                                                          │
├─ Approval ───────────────────────────────────────────────────────────────────────────────────────┤
│ Because  bert joins the team                                                                     │
└──────────────────────────────────────────────────────────────────────────────────────────────────┘
┌─ Approval awaiting another signature ────────────────────────────────────────────────────────────┐
│ Machine    gw, 152d42e2307544fcfac85b7c0a037b0e7ee37f30ac1b4598014797ce447f2aff                  │
│ Because    bert joins the team                                                                   │
│ Signed by  ada                                                                                   │
│ Needs      gw: the recovery key's signature, `atomos approve --recovery`                         │
└──────────────────────────────────────────────────────────────────────────────────────────────────┘
```

What the approval needs is what the machine asks, held to the
administrators and the recovery key the version it runs declares:

- **Four eyes**, where it runs with several administrators: a second
  administrator runs the same command, without `--because` -- they are
  shown the acts the first signed, counted again, and sign the reason the
  first gave. One of the two must be neither the publication's signer nor
  an administrator the signer added in the last day.
- **The one administrator**, where it runs with one -- but an act that adds
  a second needs **the recovery key**: `--recovery` signs with it, typed
  from its paper or read from `--recovery-key-file`. The recovery key gives
  any approval alone, and every use is said.

The same key twice is one pair of eyes, and refused; so is an approval
there that names other acts than the publications make now, or another
reason. A key the project does not admit, or that does not sign today,
signs nothing. Without `--yes`, the person is asked to say `yes` once every
act was shown. Once complete, a held-back publication is put in place, the
approval beside it already, for `atomos publish` to push, and the project's
record says the acts approved, by whom. Nothing waits: an approval is
complete the moment its last signature is made.

| Option | Meaning |
| --- | --- |
| `<statement>` | A statement a machine blocked, as it says it: the SHA-256 of a manifest; given again for each |
| `--machine <name>` | A machine whose publication is approved: the one held back where there is one, the one published otherwise; given again for each |
| `--keys <dir>` | The keys directory the versions of the one `--machine` are kept beside, where it is not the machine's, as `atomos publish --keys` names it |
| `--against <manifest>` | The manifest the machine runs, where it is not the one published before -- a machine that missed versions; for one machine alone |
| `--because <sentence>` | Why, in a sentence every administrator reads; the first signature gives it |
| `--recovery` | Sign with the project's recovery key |
| `--recovery-key-file <file>` | Read the recovery key from this file rather than ask for it |
| `--config <path>` | The project; the one in the working directory where none is named |

## `atomos brake show [config]`

What the velocity brake counts of what was published from here, as the
project's record (`atomos.project.brake/`) forecasts each machine's count:
the alerts first -- a publication blocked until approved, a count at half
its limit or more -- then each class the machines count, with its limits
for one administrator and for all of them and the counts in the last hour
and the last day, then every plan and publication; last, what the versions
kept of each machine hold back and published, and which have an approval
beside them. The record is advice: each machine counts on its own, by its
own clocks, and decides.

```
$ atomos brake show
The velocity brake, as atomos.project.brake records what was published from here (decision 0097): advice -- each machine's own count decides.

== gw

administrator grants: at most 3 an hour and 5 a day by one administrator, 6 and 10 by all
  all: 1 in the last hour, 1 in the last day
  ada: 1 in the last hour, 1 in the last day

administrator removals: at most 5 an hour and 10 a day by one administrator, 10 and 20 by all
  all: 0 in the last hour, 0 in the last day

publications: at most 5 an hour and 20 a day by one administrator, 10 and 40 by all
  all: 1 in the last hour, 1 in the last day
  ada: 1 in the last hour, 1 in the last day

weakenings: at most 5 an hour and 10 a day by one administrator, 10 and 20 by all
  all: 0 in the last hour, 0 in the last day

Released: 152d42e2307544fcfac85b7c0a037b0e7ee37f30ac1b4598014797ce447f2aff administrator grants by ada, 1 (bert), by ada and the recovery key

Released: 152d42e2307544fcfac85b7c0a037b0e7ee37f30ac1b4598014797ce447f2aff publications by ada, 1 (20261216T0100Z), by ada and the recovery key

== What the versions kept hold
gw: 20261216T0100Z published, 152d42e2307544fcfac85b7c0a037b0e7ee37f30ac1b4598014797ce447f2aff, an approval beside it
gw: 20261216T0000Z published before, d40c1d5382128849d1265030b85093fa8a8205c52a84e69787b4889611553c3e
```

On the machine, `atomos-update brake` shows what the brake counts there --
the alerts first, each class's limits and counts, every plan and release --
reading the ledger and never writing it, and `atomos-update brake metrics`
answers the same by `io.systemd.Metrics` on the connection its socket hands
it, for `atomos-node` to ship to the project's receiver
([decision 0324](decisions/0324-io-systemd-metrics-the-one-way-metrics-are-read.md)).

## `atomos restore [config]`

Orders a restore of a machine's pools from its site's backup hub (Q-300,
Q-454, [`backup`](modules/backup.md#a-restore)): it writes the order beside
the machine's keys, `restore.order` in the machine's keys directory, and the
machine's next image carries it -- built by `atomos build`, put on the
machine by `atomos publish` or `atomos install`. The order is exactly as
authentic as the image; atomos opens no other way into a machine for it.

As the machine starts with the order, it fetches the pool's backups of one
moment, holds each to being a snapshot it took and reads every file with the
pool's key, starts again, and -- before anything of the pool is mounted --
puts them in the place of the live datasets, which it keeps aside as
`<pool>/atomos-replaced`, never mounted. `--confirm` orders what the last
restore kept aside destroyed, in a later image; nothing else destroys it.

```console
$ atomos restore examples/studio/files.atomos.yaml --at 20261214T020000Z
note: The order [..] restores the pool projects of files as it was at 20261214T020000Z, from intranet's backups
note: It is in examples/studio/atomos.project.keys/files/restore.order, and the next image of files carries it: `atomos publish`, or `atomos build`, then `atomos install`
note: As it starts, files fetches the backups, holds each to being a snapshot it took and reads it whole, starts again and puts them in place; what they replace stays in projects/atomos-replaced, never mounted, until `atomos restore --confirm`
$ atomos restore examples/studio/files.atomos.yaml --confirm
note: It confirms the restore [..] of the pool projects: what that kept aside in projects/atomos-replaced is destroyed
note: It is in examples/studio/atomos.project.keys/files/restore.order, and the next image of files carries it: `atomos publish`, or `atomos build`, then `atomos install`
$ atomos restore examples/studio/files.atomos.yaml --at yesterday
? failed
error: "yesterday" is not a moment as a backup's snapshot names one: YYYYMMDDTHHMMSSZ, in UTC, as `atomos restore` and the hub's list say them -- 20261214T020000Z
```

A moment is one the hub holds a backup of every dataset of the pool at; the
machine refuses one it does not, and says the moments it holds. An order
for a pool replaces the one before it; a restore waits while an earlier
one's replaced datasets are kept unconfirmed.

| Option | Meaning |
| --- | --- |
| `--pool <pool>` | The pool to restore, given again for each; every pool of the machine where none is named |
| `--at <moment>` | The moment, `YYYYMMDDTHHMMSSZ` in UTC, as a backup's snapshot names it; the newest the hub holds of every dataset where none is named |
| `--confirm` | Confirms the restore ordered last: what it kept aside is destroyed |
| `--keys <dir>` | The machine's keys directory, where it is not the project's |

## `atomos doctor`

Holds the machine it runs on to what it needs in each of three roles,
`--for` naming one alone, `--image` the target alone, and every one held
where neither is named (Q-318, roadmap M15.54):

- **as a build machine and as a test machine**, to every requirement of
  the one table the build's start and `atomos test` judge too -- each by
  its id, with when it is judged and what failing it does: [building atomos,
  section 7](building.md#7-what-the-machine-needs). The build sandbox is
  proven by setting it up once in the cache's directory (`--cache`), every
  step of a run's, as a build does before its first package step; a step
  that fails is named, with what the kernel answered and what on this
  machine is known to answer so. Where it fails, a build still finishes
  from the cache, and its first package step not in the cache is refused
  before a package is fetched. The archive is asked as a build asks it,
  through the proxy the environment names: `--for build`, and a bare
  `atomos doctor`, reach the network ([downloads](downloads.md));
- **as a target**, to what an image needs of its hardware, as below.

As a target it holds the machine to what an image needs of its hardware (Q-318,
[the requirements](requirements.md), [decision
0099](decisions/0099-hardware-requirements-per-image.md)): the memory, the
processors, the capabilities of the processor and the platform, Secure
Boot's state, the disks and the network ports -- the processor's
capabilities as CPUID says them, everything else as the kernel does:
`/sys/devices/system/memory`, `/sys/devices/system/cpu/online`, `kvm`, the
IOMMU groups, the TPM, the firmware's `SecureBoot` and `SetupMode`
variables, the disks fixed in the machine and the wired ports. Beside them,
the image's minimum and its recommended level, read from the record beside
the build `--image` names. The comparison is the one the installer makes
before it writes and the machine's updater before it writes a version: what
they refuse, the doctor says is missing. Run without `--image`, it says
what the machine has and holds it to nothing but Secure Boot.

```
$ atomos doctor --image build/gw.efi
┌─ As a target ────────────────────────────────────────────────────────────────────────────────────┐
│ Memory         2048 MiB                                                                          │
│ Processors     2                                                                                 │
│ Capabilities   x86-64-v3, AES-NI, TPM 2.0, UEFI, Secure Boot                                     │
│ Secure Boot    off                                                                               │
│ Disks          vda of 21.4 GB                                                                    │
│ Network ports  enp0s2                                                                            │
└──────────────────────────────────────────────────────────────────────────────────────────────────┘
┌─ What the image needs ───────────────────────────────────────────────────────────────────────────┐
│ Memory         1280 MiB to boot and run, 140 MiB of it the boot's at its peak                    │
│ Processors     1, 4 recommended                                                                  │
│ Capabilities   x86-64-v3, AES-NI, TPM 2.0, UEFI and Secure Boot                                  │
│ Disks          2 of at least 20.0 GB each                                                        │
│ Network ports  1                                                                                 │
└──────────────────────────────────────────────────────────────────────────────────────────────────┘
warning[below-recommended-processors] acknowledged: a household's traffic, measured light enough here
error[secure-boot-not-enforced]: Secure Boot is off: the firmware starts whatever it is given, and nothing holds the machine to atomos's signed images -- turn it on in the firmware's setup
error[below-image-minimum]: disks: 2 disks of 20.0 GB, 20.0 GB at the minimum, and the machine has 1 disk of 21.4 GB
note: the machine falls short of the image's minimum, which the installer and every update refuse: it exits with 4
```

**It exits with 0 where the machine meets the image's minimum, its
firmware enforces Secure Boot and it meets every requirement of a build and
a test machine that refuses, with 4 where it falls short of the minimum, its
firmware has Secure Boot off or in setup mode, or a requirement that refuses
is short** -- a requirement that only warns is said and changes nothing; the code a
subject that is wrong exits with (roadmap M3.42); 1 is hardware or a record
that could not be read, and 2 a usage error. Each dimension below the
recommended level alone is a finding of the catalogue's
`below-recommended-*`, which holds the installer until the machine's file
acknowledges it, and is said grey with its reason where the configuration
acknowledged it, as the build's record carries both -- as the installer says
it ([findings](warnings/README.md)).

| Option | Meaning |
| --- | --- |
| `--for <build\|test\|target>` | One role alone: a build machine, a test machine, or a target; every one where none is named |
| `--cache <dir>` | The cache whose file system and sandbox the build role judges; the user cache by default |
| `--image <uki>` | The finished build's UKI, `<machine>.efi`, its record `<machine>.manifest.json` beside it, as `atomos install --image` takes it: the machine held to it as a target alone, with no `--for` |
| `--json` | Each role asked as JSON on standard output, in the one envelope of every answer (roadmap M3.19): `{"result": {"build": [{"id": ..., "runs": ..., "failing": ..., "state": ..., "found": ...}], "test": [...], "target": {"machine": {..., "secure_boot": "on"}, "requirements": {"minimum": {...}, "recommended": {...}}, "shortfalls": [{"dimension": ..., "bound": ..., "needed": ..., "found": ...}]}}, "findings": [{"id": ..., "kind": ..., "severity": ..., "text": ..., "because": ...}]}`; a role not asked is absent, a row's `state` is `held`, `tight`, `short`, `not-asked`, `unreached` (with the probe's `step` it stopped at) or `reserved` (with the roadmap `row` that builds it), the rows `build.sandbox` and `build.subordinate-ids` carry `"refused": {"step": ..., "errno": ..., "causes": [...]}` where the probe failed at a step of theirs -- the step's name, the kernel's answer by its name, each cause by its id -- a row that warns is a finding of the catalogue's `build-machine-short` too, `requirements` is `null` without `--image`, `severity` is there only where the risk analysis weighed the finding, and `because` only where the configuration acknowledged it, its reason |

## `atomos cache <verb>`

Says where the build machine's cache stands, prunes it now, empties it, or
keeps a record moved elsewhere ([the cache](build/cache.md#it-does-not-grow-without-bound),
[decision 0091](decisions/0091-the-cache-kept-by-reachability.md)). Every
build already collects it at its end, so none of these needs running for the
cache to stay in its bounds: `show` is for looking, `prune` for a cap
tighter than the builds' own, `clean` for handing the disk back, and `keep`
for a record or a scan's report that is somewhere else now.

| Verb | |
| --- | --- |
| `show` | What each place of the cache holds -- kept because a root reaches it, used within the last hour, or what the next collection takes -- every root with whether its anchor still holds what it held, how many entries it reaches, how many of them it alone reaches and what they take, and whose project it is; and how many builds are running in it. Changes nothing |
| `prune` | Takes away what no root reaches and nothing used within the hour, then, under `--cache-size` or `ATOMOS_CACHE_SIZE`, what was least lately used until the whole cache is under it, never what a running build holds. The recipes' sources are retained outside the cap: never taken by it, counted apart. Says what it freed, what it kept and what it retained -- with `-n`/`--dry-run`, what it would free, and takes nothing |
| `clean` | Takes away everything no running build holds, roots and the recipes' retained sources and all: the next build fetches and builds everything again |
| `keep <file>` | Registers a record moved, copied or archived -- `<name>.manifest.json` -- as a root, by the root of a record of the same bytes, which it finds where the record was written; or a report `atomos scan --json` wrote, by the feeds it names. Kept for as long as the file holds what it holds. Refused, naming the cache, for a file no root has the bytes of that is no report |

```
$ atomos cache prune --cache-size 20GiB
┌─ Cache pruned ───────────────────────────────────────────────────────────────────────────────────┐
│ Cache   /home/builder/.cache/atomos                                                              │
│ Pruned  9.4 GiB freed: 212 entries nothing uses, 31 entries over the build machine's cap; 19.8   │
│         GiB kept, under the build machine's cap of 20.0 GiB                                      │
└──────────────────────────────────────────────────────────────────────────────────────────────────┘
```

A record moved to an archive keeps what it was built from where `keep` is
told where it is now -- before the next build collects the cache, as the
root of the record where it was dies with the move:

```
$ atomos cache keep archive/gw.manifest.json
┌─ Kept ───────────────────────────────────────────────────────────────────────────────────────────┐
│ Cache    /home/builder/.cache/atomos                                                             │
│ File     archive/gw.manifest.json                                                                │
│ Reaches  412 entries, kept for as long as the file holds what it holds                           │
└──────────────────────────────────────────────────────────────────────────────────────────────────┘
```

A collection that finds another running in the same cache leaves it to that
one, and says so. Each verb takes the build's `--cache`, and `prune` its
`--cache-size`. Each refuses a cache on a filesystem whose locks are not the
kernel's own `flock(2)` -- NFS, FUSE, SMB -- or one another account owns, with
what to do instead.

| Option | |
| --- | --- |
| `--cache` | The cache, as `build`'s |
| `--cache-size <size>` | For `prune`: the build machine's cap it prunes down to, as `build`'s; without it and `ATOMOS_CACHE_SIZE`, reachability alone decides. A project's `cache.size` bounds what its own builds alone use, at each of its builds |
## `atomos journal verify [config]`

Says whether a machine's journal was changed after it was written -- which
nothing can tell yet. journald seals nothing on any machine (`Seal=no`,
[`journal`](modules/journal.md#not-sealed-not-tamper-evident), Q-439 as
amended 2026-12-22), and atomos's own sealer is not built (roadmap M4.123):
until it is, a journal kept on a pool is not tamper-evident. The command
assembles the machine, as `atomos build` takes it, and says of one that
keeps its journal on a pool what every other command says of it, the
warning [`unbuilt-journal-sealing`](warnings/unbuilt-journal-sealing.md) --
with the copy the project's receiver holds where the machine ships its
journal ([decision 0122](decisions/0122-the-journal-shipped-by-atomos-node.md))
-- and of one that keeps it in memory that it lasts one boot. It exits
with 3 either way: no verdict, as `atomos scan` exits where it holds none
([decision 0075](decisions/0075-the-vulnerability-scan.md)).

Until 2026-12-22 the command verified a copy of a journal journald had
sealed, with a verification key escrowed to the project's administrators;
both went with journald's sealing (decisions
[0093](decisions/0093-journal-verification-off-the-machine.md) and
[0095](decisions/0095-journal-verification-in-rust.md), amended).

```console
$ atomos journal verify gw.atomos.yaml
warning[unbuilt-journal-sealing]: the journal's seal is not built yet: journald seals nothing, and atomos's own sealer is not built (M4.123) -- until then a journal kept on a pool is not tamper-evident: whoever becomes root on the machine can change or remove an entry without a trace, and no copy of it is kept anywhere else
$ atomos journal verify db.atomos.yaml
note: the journal of db is kept in memory and lasts one boot: it is not sealed, so nothing about it can be verified
```

The transcript is the integration test's
(`crates/atomos-cli/tests/journal.rs`), run 2026-12-22: `gw` keeps its
journal on a pool and ships none, `db` has no pool; the command exited
with 3 both times.

## How it speaks

Every command takes the same two options, and no others for the same purpose
([§6b](../CONTRIBUTING.md)):

| | |
| --- | --- |
| `-v`, `--verbose` | Everything: every line every part of atomos logs — each key, each command the sandbox runs, each request to a registry, what each part took — laid out between the steps. Without it, the steps, the warnings and the summary. A switch, not a count: `-vv` is refused |
| `-y`, `--yes[=<NAME>]` | Nobody is there: every confirmation counts as given, and every answer comes from an argument, a file or standard input. What a run without a person would lack is said before the first step, naming every answer missing. Writing over a device, which a person confirms by typing its name, takes that name as the value, `--yes=sdb`, with `=`: given for another disk, or not given, nothing is written. Any other command refuses a name it would not read |

With `--verbose`, a logged line is its time since the command started, how loud
it is, which part of atomos said it, and what:

```
 ✓ [5/6] Gather the files and values the build reads                                           0.0 s
       0.003 debug engine::plan     planned 1: apt -- "Lay the root filesystem: Debian's essential and required packages", 61d2d863…
       0.003 info  engine::plan     the plan: 29 step(s), 17 of them running a program
 ✓ [6/6] Derive build plan                                                                     0.0 s
```

What a command answers — its summary, a listing, a script — is the same with
and without it. **Without a terminal** a command behaves as under `--yes`,
except that it gives no confirmation of its own accord: a question it would
have asked refuses it before its first step. Colour is used only on a terminal,
never as the only carrier of meaning, and not at all with `NO_COLOR` set.

### Its timeline

`ATOMOS_TIMINGS=<file>` has any command write its **timeline** into that file,
made anew, as it goes: every step of every route, begun when and over after how
long, how it ended -- `ran`, `cached`, `failed` -- and the phase of the work it
is, and every span a part of atomos times, named by what it does -- `resolve`,
the resolver's; `recipe`, a recipe built or taken from the cache; `sign`, a
signature made -- inside the steps they are part of. The file
is the [Trace Event Format](https://docs.google.com/document/d/1CvAClvFfyA5R-PhYUmn5OOQtYMH4h6I0nSsKchNAySU)
that Perfetto, Chromium's tracing and Bazel's `--profile` read -- a JSON array
of complete events, `"ph": "X"`, their times in microseconds since the command
started, a route a track named after its title -- opened by its first event,
so that a command that timed nothing leaves the file empty, and its closing
bracket is left off, as the format allows, so that a command stopped halfway
leaves every event that ended before in place. A build's steps are named by phase in `cat`:
`check`, `fetch`, `plan`, `step` (with the `module` that does it), `assemble`,
`pack`, `boot` (the initramfs and the unified kernel image), `output`,
`record`, `keys`, `cache`, and `other` for a step no phase names; a test's,
`prober` (the prober started), `start` (the machine under test started),
`asked-inside` and `asked-outside` (its claims asked from inside and by the
prober), `operator-tests`, `floods`, `broken`, `disturbed` and, in a coverage
run, `measured` (its services stopped and their coverage read). It is what
[`cargo xtask bench`](ci.md#the-performance-gate-bench) measures phases by;
nothing is written without it, and a file that cannot be made stops the command
before its first step. The output on the terminal is the same with and without
it. A build keeps its steps' times in [its record](build/manifest.md) all the
same, `durations`: the times its lines said, so that a step grown slower is
seen by name in any two records, a timeline asked for or not.

```
$ ATOMOS_TIMINGS=gw.trace.json atomos build gw.atomos.yaml
```

### Its machines' consoles

`ATOMOS_TEST_CONSOLES=<directory>` has `atomos test` keep its machines'
consoles there: every serial log of a run -- the machine under test's, the
prober's, a neighbour's under `beside/` -- copied into `<directory>/<run>` at
its path in the run, passed or failed, before a passed run's directory is
taken away. It is how a caller keeps what the machines said where the run
keeps nothing: the test harness names a directory of its workspace, and its
record of the test takes the consoles from there
([where a QEMU test's time went](ci.md#where-a-qemu-tests-time-went)). Without it nothing
is copied; an empty value names no directory, and a console that cannot be
copied fails the test.

## Which atomos it is

`atomos --version`, or `-V`, says the exact atomos it is: the workspace's
version, and in brackets the commit it was built from and the day that
commit was made, at UTC ([decision
0068](decisions/0068-every-program-names-its-commit.md)):

```
$ atomos --version
atomos [..] ([..] [..])
```

The three are shown as `[..]`, as each is true of one build alone: the
version, as `0.1.0`; the commit, its full 40-digit hash; the day, as
`2026-12-13`. The documentation check runs it and holds it to that shape
(§8). `-dirty` right after the hash says the tree it was built from was not
shown to be that commit -- a change staged or not, a file removed, a file
added that the repository does not ignore, a conflict -- and `(unknown)` in
place of both that no revision was stated to the build. The build reads no
repository: `ATOMOS_COMMIT` and `ATOMOS_COMMIT_DATE`, set together, state the
revision, which the pipeline and the release's scripts compute from the
checkout with Git itself (`ci/revision.py`) and refuse to take from anyone
else; a plain `cargo build` says `(unknown)`, and one of the two without the
other, or either not of its form, stops the build. A release says neither
marker: it is held to
`ci/release-identity.ere`, the one pattern a clean build's line matches. Every program beside it says
the same line under its own name to `--version` -- `atomos-testd`,
`atomos-keyring`, `atomos-dyndns`, `atomos-pools` --
and `atomos-init` as the first line it writes to the journal at boot. The
record of every build names the commit too ([the
manifest](build/manifest.md)).

## Completion

`atomos completion <shell>` prints the script a shell needs to complete every
command, option and value, for `bash`, `zsh`, `fish`, `elvish` and
`powershell`. It is made from the parser itself, so it never offers what the
parser would refuse. The release's package installs bash's, zsh's and fish's
where those shells look for them, and a manual page for every command
(`man atomos`, `man atomos-build`), made from the parser in the same way;
elsewhere:

| Shell | Where the script goes |
| --- | --- |
| bash | `atomos completion bash > ~/.local/share/bash-completion/completions/atomos` |
| zsh | `atomos completion zsh > ~/.zfunc/_atomos`, with `fpath+=~/.zfunc` before `compinit` |
| fish | `atomos completion fish > ~/.config/fish/completions/atomos.fish` |
| elvish | `atomos completion elvish >> ~/.config/elvish/rc.elv` |
| PowerShell | `atomos completion powershell >> $PROFILE` |

## What it notices but does not refuse

Some questions cannot be answered from the machine that builds. Whether a
resolver answers depends on the network the *target* will be on, and the build
machine is somewhere else — a different uplink, a different firewall, a
different country. A build that failed over that would be a build that refuses
to produce an image for a network it was never on.

So `validate` asks, says what it found as a note of the catalogue after its
summary -- `note[<id>]`, whose page is `docs/warnings/<id>.md` -- and
carries on:

```
note[resolver-silent-from-here]: 192.0.2.1 did not answer from this machine: the machine that
                                 boots this image is on a different network than the one that
                                 built it, so this is worth knowing and not worth stopping for.
                                 The image claims it can reach this resolver, and that claim is
                                 checked on the machine itself
                                 from dns.upstream:8
```

The exit code is unchanged. The same question is asked again as an expectation
on the machine that will use the resolver, where the answer means something.

### When it fails

A gateway whose locale has no codeset,
[docs/listings/refused/codeset](listings/refused/codeset/gw.atomos.yaml):

```
$ atomos validate docs/listings/refused/codeset/gw.atomos.yaml
? failed
Validate docs/listings/refused/codeset/gw.atomos.yaml · 6 steps
 ✓ [1/6] Read configuration and resolve variables                                             [..] s
   [2/6] Check schema and coherence                                               failed after [..] s
error[value-refused]: locale: missing the codeset
 --> docs/listings/refused/codeset/gw.atomos.yaml:4:9
  |
4 | locale: *****
  |         ^^^^^
  = expected: language_TERRITORY.UTF-8, such as de_DE.UTF-8, with an optional @modifier last, such as sr_RS.UTF-8@latin; or C.UTF-8
  = found:    "de_DE"
  = help: a codeset is required, and it must be UTF-8
error: refused: 1 refusal above
```

The step that failed says so in its place on the route, and the route stops
there. Then the error: its identifier in the catalogue, whose page
`docs/warnings/<id>.md` says more, and the field by the name you wrote it
under; file, line and column; the line with what is refused marked beneath
it; what was expected against what was found; and what to do. That shape is required of every
error in the project (CONTRIBUTING.md §6), and the exit code is non-zero.

A key misspelling is answered with the set of keys that would have worked
([docs/listings/refused/misspelled](listings/refused/misspelled/gw.atomos.yaml)):

```
$ atomos validate docs/listings/refused/misspelled/gw.atomos.yaml
? failed
Validate docs/listings/refused/misspelled/gw.atomos.yaml · 6 steps
 ✓ [1/6] Read configuration and resolve variables                                             [..] s
   [2/6] Check schema and coherence                                               failed after [..] s
error[schema-mismatch]: unknown field `keybord`, expected one of description, variables, keyboard, locale, sleep, packages, files, users, networks, bonds, hardware, dns, firewall, tests, kiosk, desktop, ssh, dyndns, services, vault, pools, mounts, file_cache, target, updates, acknowledge
 --> docs/listings/refused/misspelled/gw.atomos.yaml:3:1
  |
3 | keybord: ********
  | ^^^^^^^
  = help: did you mean `keyboard`?
error: refused: 1 refusal above
```

The refusal shows its line as a compiler does, with what is refused marked
beneath it and the nearest key as `help:` (D-20261225-0413-6; CONTRIBUTING §6,
"The line, every value masked"). Every value and comment in the line is
asterisks -- any of them could be a secret written where a `vault:` reference
belongs, and a refusal goes to terminals and CI logs -- and a value under a
field a secret is referred to in, or under a key its block does not take, is
the same number of asterisks whatever its length. Every refusal of the files
read is said, each once, and their count after the last.

A server the internet reaches is judged by what it speaks, never by a port
(Q-336; [the catalogue](schema/protocols.md)): its pages over HTTP, HTTPS
and HTTP/3 are an ordinary public service and are said nowhere, while its
web console, an administration interface on 9090, holds the build
until it is acknowledged
([docs/listings/refused/public](listings/refused/public/web.atomos.yaml)):

```
$ atomos validate docs/listings/refused/public/web.atomos.yaml
? failed
Validate docs/listings/refused/public/web.atomos.yaml · 6 steps
 ✓ [1/6] Read configuration and resolve variables                                             [..] s
   [2/6] Check schema and coherence                                               failed after [..] s
error[finding-not-acknowledged]: docs/listings/refused/public/web.atomos.yaml: warning[reached-from-the-internet] holds the build until it is acknowledged
                                   --> docs/listings/refused/public/web.atomos.yaml, line 20, services.speaks
                                    = the service "console" speaks to the internet what has no business there (services.speaks) -- administration/9090 on tcp/9090 (line 20): an administration interface, the first thing every scanner tries -- a WireGuard access keeps it off the internet altogether
                                    = severity: high -- what is at stake on the machine, against its project's scale
                                    = mend it -- docs/warnings/reached-from-the-internet.md says how -- or acknowledge it in the machine's file, with why it is right anyway:
                                        acknowledge:
                                          - warning: reached-from-the-internet
                                            subject: service console
                                            digest: 359151ade0142cf68cb33729245e29753610f0297aba0bf6357a2f58499758aa
                                            because: <why it is right anyway>
error: refused: 1 refusal above
```

## Not yet implemented

The installer's screens and the version management commands are named in
the [master prompt](planning/master-prompt.md) and arrive with their phases;
`atomos install` is their command-line path, built first.
