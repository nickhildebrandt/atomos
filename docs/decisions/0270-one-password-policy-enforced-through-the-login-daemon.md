# 0270 -- One password policy per project, and every password typed at a machine judged by the login daemon

**Date:** 2026-12-22 · **Status:** amended; accepted (the owner, by voice,
2026-12-22: "login 1" and "login 4", the project-wide password policy, and
console and graphical login equally strict; block passwordpolicy; in the owner's
register D-20261222-0359, 2026-12-22 03:59);
**amended 2026-12-23** (block tonightrecords): the way in when the daemon
is down and two administrator keys on record, the owner's evening item 9.1
(2026-12-22 ~20:47), and a second key of the same person counting (his
decision of 2026-12-23 02:48), decision point 3 and the amendment below;
**amended 2026-12-23** (block passwordlist): three lists, the extensive
one where passwords are set, and the forced change (the owner, 07:33 and
07:42), the administrator key's passphrase (the coordinator's ruling on
the review), and the password manager's use (the owner, 2026-12-24);
**amended 2026-12-24** (lane foldfleft): the FIDO2 token at the recovery
console struck, passkeys and second factors being atomos Identity's alone
(D-20261223-0733-2), and the stick's form stated as the coordinator
confirmed it, the amendment of that day below ·
**Amended by:** Q-645; [0316](0316-a-person-s-credentials.md); the owner's
decision D-20261226-1715 (2026-12-26 17:15: no text login on any console,
so no getty after the greeter's failures); D-20261223-0733-2 (the owner,
voice, 2026-12-23 07:33: second factors and passkeys belong to atomos
Identity alone); D-20261230-0009 (the owner,
2026-12-30: no machine has a start PIN) ·
**Paragraphs:** §3, §5, §6a, §7, §12 · roadmap M6.28, M6.29, M6.30,
M6.34, M22.16
· **Builds on:** [0059](0059-the-test-strategy.md),
[0074](0074-the-cryptography-crate.md),
[0154](0154-one-taxonomy-of-findings.md),
[0216](0216-a-peer-s-identity-by-its-pidfd.md) · **Amends:**
[0060](0060-the-administrators-keys.md)'s passphrase rule

**Amended 2026-12-23** ([decision
0325](0325-no-file-of-an-image-raises-a-privilege.md), block setidclear):
`passwd`, `su` and every other set-user-ID program are on no image, so the
table's `passwd` row has nothing left to refuse; `chpasswd`, which is not
set-ID and only root runs, is the one Debian program left for the password
stack to refuse (M6.29).

## Context

The owner decided on 2026-12-22:

1. one password policy per project, in the project's configuration,
   whether or not the project runs Identity or any service; its default
   the state of the art, NIST SP 800-63B-4 -- a minimum length of 15 where
   the password is the only factor and 8 with a second, at least 64
   characters allowed, all of Unicode with NFKC, no composition rules, no
   periodic expiry, a check against a local and offline list of
   compromised passwords shipped and updated with the image, a rate limit
   with a growing wait and never a permanent lock ("login 1"), a forced
   change only on evidence of compromise ("login 4"); a weaker setting an
   acknowledged weakening;
2. enforced everywhere through one implementation;
3. console and graphical login equally strict: one authentication path,
   one shared rate limit, so that nobody gains by changing the way they
   come; SSH stays keys-only (Q-178).

What existed (2026-12-22, develop `b653c876f`):

- No person sets a password anywhere: every account in `/etc/shadow` is
  `!` (`account`'s `LOCKED`), the `users` schema has no password field,
  the desktop logs its one person in automatically, and the greeter
  (M22.17) is not built.
- The login daemon (`atomos-login`, M22.16) judges a password through
  PAM for the greeter and a session's lock screen, with a **machine-wide**
  lockout of four failures an hour (storage design §7.6). It is not yet
  laid into an image.
- Debian's own programs keep their own PAM stacks: `getty@tty1` runs
  `/bin/login` (`common-auth`: `pam_unix nullok`); polkit's
  socket-activated helper (decision 0244) runs `polkit-1`; `passwd` and
  `chpasswd` run `common-password`.
- An administrator's key passphrase is held to twelve characters, more
  than three of them distinct (`atomos-cli`'s `vault::strong`, Q-223).

## Decision

1. **One crate, `atomos-password-policy`, is the policy.** Every place
   that sets or checks a person's password calls it; nothing else decides
   what a password must be.
   - **The normal form** is NFKC (UAX #15), applied before anything is
     judged, stored, handed to PAM or compared; the length is counted in
     code points of the normal form.
   - **A new password is taken** when it has at least the policy's
     minimum, at most **120** characters, no control character, is no word
     of its context made into a password (the account's name, the
     person's, the machine's or project's, `atomos`: alone, repeated, or
     with only digits and punctuation added), and is not on the list.
     Nothing else: no class of character, no expiry.
   - **The lists of compromised passwords** ship with every release,
     compiled into the crate: every password of the lists each is built
     from that a policy can take at all (8 to 120 characters, no control
     character), in its normal form, as a 48-bit fingerprint (the first 48
     bits of SHA-256). Every machine's login daemon carries the common
     list, 500,463 passwords of SecLists'
     `xato-net-10-million-passwords-1000000.txt` and
     `100k-most-used-passwords-NCSC.txt` (MIT; the NCSC's list is the most
     frequent 100,000 of Have I Been Pwned's corpus); Identity carries the
     extensive list of the amendment below, the `atomos` tool its
     passwords of 15 characters and more. The sources are pinned at a
     commit, each held to its SHA-256 (`data/sources.tsv`); stage 3's
     `mechanism` stage builds every list again from them -- each source
     taken from the person's cache on the machine that runs it where its
     SHA-256 is the one pinned and fetched again otherwise, a source that
     cannot be had failing the stage, never skipped -- by the crate's
     ignored test, which holds each shipped file to what its sources make,
     byte for byte (REQ-CI-607). No lookup ever leaves the machine.
   - **The throttle**: an account's first five failures in a row cost
     nothing; then each further attempt waits 30 s, doubling with every
     failure up to an hour; a success ends the run, and so does a day
     without a failure. Never a lock that lasts. Each attempt is counted
     on the disk before it is judged, refunded where it spent no guess,
     and kept in one file a line an account, so that a restart buys
     nothing and every way to the machine counts against the same line.
     *Amended 2026-12-31 (38-personwait; D-20261230-0939 and
     D-20261230-0240-6 as amended that day; REQ-VAULT-356):* the login
     daemon's tries at the TPM -- the password a sign-in took and every
     password before, each charged before the TPM is asked and given back
     where it opens -- stand on a second line of each account, with these
     same figures, in a file of their own beside the sign-ins' in the
     daemon's place of attempts (`atomos_config::state::ATTEMPTS`), which
     a sign-in's success never ends; and every such try goes to the TPM
     only while its count of failures stands below the machine's gate,
     the TPM's `maxTries` less four where its lockout authorization is
     set (28 of atomos's 32), four where it is clear. **The arithmetic**,
     the TPM forgiving one failure in each interval `I` it runs without
     one and beginning `I` again at each failure and each start: one
     account's tries come at the pace its wait lets them -- five at once,
     then after waits of 30, 60, 120, 240, 480, 960, 1920 and 3600 s, an
     hour from then on. A wait shorter than `I` lets the TPM forgive
     nothing; one of `I` or longer forgives at least one before the next
     try, which adds one. So the TPM's count from one account alone peaks
     at five and one for each wait shorter than `I` -- with atomos's `I`
     of 900 s, the five waits below it: **ten**, falling from there -- and
     stays below the gate wherever that peak does and `I` is at most an
     hour; with a longer `I` even an hour's wait forgives nothing and the
     count climbs. With atomos's figures 10 < 28: one person's wrong tries
     hold that person alone, at any pace (the property
     `one_person_s_tries_alone_never_bring_the_count_to_the_gate`). This
     holds while the TPM runs through the waits. The TPM forgives nothing
     while the machine is off and begins `I` again at each start, while
     the waits run on the wall clock: starts between one account's tries,
     or the machine off, bring that account alone to the gate after some
     17 hours of tries, and no figures of a wait on the wall clock bound
     that (38-personwait's report, for the coordinator). The worst case:
     each start loses what had run of the TPM's present interval, up to
     900 s of forgiveness, and each start after a cut counts a failure
     more; started before each try, the TPM forgives nothing, and one
     account's 28th wrong try comes 61,410 s after its first (3,810 s of
     waits for tries 6 to 12, then 16 an hour apart). **Until the
     follow-up lands** -- a line of each person's that only the TPM's own
     healing forgives, ruled on 2026-12-31 to land before the login
     screen ships (the coordinator's ruling of 2026-12-31 16:4x on
     38-personwait's review, decision 1 (b)) --, what holds is this:
     every try at the TPM is one the person's kept line lets go, across
     every start (the property
     `one_person_s_tries_at_the_tpm_are_those_her_kept_line_lets_go_across_starts`),
     and one person's wrong tries hold that person alone while the
     machine runs through the waits; across starts, or with the machine
     off between tries, they reach the gate and hold every person's store
     there. Where the lockout authorization is clear, the gate of four
     lies below the five free tries, and one person's wrong tries hold
     the others too; so do the reference implementation's figures as
     found -- three tries, 1000 s --, whose own lockout gives a gate of
     two. The figures here are not changed for it: no growing wait that
     never locks for good keeps one account's tries alone below a gate of
     four, nor bounds tries made across starts.
     *Amended 2026-12-31 (personledger; the coordinator's ruling 1 of
     2026-12-31 16:4x on 38-personwait's review, decision 1 (b), the
     coordinator's ruling on personledger's brief -- a fixed five, no
     setting --, and the coordinator's ruling 1 of 2026-12-31 23:3x on
     personledger's review, decisions 1 (a) and 2 (a); REQ-VAULT-356):* the
     follow-up is built, and holds within one start of the machine; across
     starts it holds only once the place of attempts outlives them, and
     until then what this paragraph says holds "until the follow-up lands"
     still holds across starts. Beside each account's line of tries at the
     TPM the same file keeps a ledger: every failure the account put into
     the TPM's count and has not yet seen it forgive, and the count as it
     was last read -- charged with the try and given back with it. A rise of
     the count the ledger did not charge -- a start after a cut, another
     system's tries -- is entered as nobody's, in its place among the
     others. Only the TPM's own healing forgives: a fall of its count since
     the last read forgives so many failures, the oldest first, whoever's
     they are, a cut's in its turn, so that the cuts' failures heal as the
     count heals and never stand behind an account's; no clock, start of the
     machine, success or quiet day forgives one. An account's try is held
     while five of its failures stand there -- its **share**, one constant
     beside the gate --, whatever its wait says. **The arithmetic** then
     holds across time off, and across starts wherever the file outlives
     them: one account's tries bring the TPM's count at most five above the
     cuts' failures it has not yet healed (the property
     `one_person_s_tries_alone_never_bring_the_count_to_the_gate`, over
     starts, time off and cuts), so one person's wrong tries hold that
     person alone on a laptop shut every evening as on a machine that runs;
     five accounts' shares together, 25, stay below the gate of 28, and a
     sixth's reaches it. Across starts this needs the place of attempts to
     outlive them, which the login daemon's own unit keeps (roadmap M22.16):
     until then every start begins with an empty file, as an older copy put
     back does, and the ledger holds within one start only. Its claim across
     reboots of the desktop image, M6.44, is built with 00-greeter2's block,
     and the login screen ships on no image before it. An older copy of the
     file put back buys an account its share back and nothing past the gate,
     which reads the TPM's count itself. Where the lockout authorization is
     clear, the gate of four lies below the share, and one account's wrong
     tries still hold the others there.
   - **Evidence of compromise**: a password that was right is looked up in
     the list again at every login -- the lists change when a source is
     adopted or a newer version of one is, so a password clean before may
     be listed then -- and a person whose password is on it changes it at
     that login, before the session starts (the amendment below).
2. **The project writes one field**, `passwords.minimum_length`, 8 to 64.
   A project that writes none has 15, and 15 written is the standard
   written, turned away (D6). Below 15 is the held finding
   `passwords-below-standard`, acknowledged in the project's file with its
   reason (a second factor at every login). Nothing else is written: the
   list, the throttle and the absence of composition rules and of expiry
   are the standard, and a weaker one would be no policy atomos keeps.
3. **The login daemon is the one judge of a password typed at a machine.**
   The greeter and the lock screen ask it, as before; every other program
   of the machine's that asks a person's password -- `/bin/login` on the
   recovery console, polkit's helper -- asks it too, through PAM:
   `pam_exec` runs `atomos-login verify --socket ...` with the password on
   its standard input (`expose_authtok`, and `seteuid`, so that it runs
   with the effective user of the program that loaded the stack -- on
   atomos always root, as nothing is set-user-ID, Q-364) and the account in
   `PAM_USER`,
   and the program asks the daemon as **root** -- a third caller beside
   the greeter and a session's leader, answered for any person, starting
   no session -- and ends with 0 only where the person is authenticated.
   So the console, the greeter, the lock screen and polkit share one
   normal form, one list, one code path and one throttle, and a test
   proves it with a real Linux-PAM transaction through `pam_exec`. The
   daemon's own PAM stack (`atomos-login`) never includes the delegation.
   **Amended 2026-12-27** (nologinserial; the owner's D-20261226-1715, no
   text login on any console, a machine administered by SSH): no getty
   starts after the greeter's failures, so the recovery console below is
   none; whether that ends option (c) at the console too, and with it
   M6.32's two forms, is put to the owner (the lane's report), and until he
   answers nothing is built at a console. The old text, kept:
   **The recovery console needs the daemon too**: DQ-18's getty, started
   after the greeter failed three times, asks it like every other way in,
   and where the daemon itself does not run -- its state directory not
   writable, say -- `verify` answers `Unavailable` and that console lets
   no password in. **Then only an administrator gets in, "by a personal
   hardware key, at the machine or remotely", and there is no second,
   weaker way** (the owner, voice, 2026-12-22 ~20:47, evening item 9.1,
   its options (a) and (c); [Q-645](../QUESTIONS.md#settled)): `verify`
   never judges in its own process. Option (a) is the way in over SSH by
   the administrator's key (Q-178). Option (c) is the administrator's key
   at the console, which the recovery console asks for in place of a
   password, in ~~two forms, both~~ one form (amended 2026-12-24, below)
   to be built by roadmap M6.32: ~~a FIDO2 token signing the console's
   challenge, or, for an administrator who holds only the passphrase key
   of Q-349, that key's~~ the personal key's (Q-349) signature over the
   ~~same~~ console's challenge, made on the administrator's own computer
   and carried to the machine on a stick -- one named file on it, the
   stick's file system opened by the kernel (D-20261223-0640-5), nothing
   else of the stick read (the coordinator, 2026-12-23, on the block's
   review: the owner's rule of 2026-12-22 ~22:41 that isolation never
   leaves a dead end, and the same credential as SSH). The private key
   never enters the machine: one whose daemon has failed may be
   compromised, and the key also opens the project's vault and signs its
   publications ([0057](0057-the-administrators-trust-model.md)); only a
   signature over one exact act travels, as the signed act on a stick
   the study diskreplace proposes for atomos Setup, and one function
   verifies both. The coordinator reads "hardware key" so (since
   2026-12-24 as the personal key whose signature the stick carries,
   below), the token not
   required for being an administrator, and Q-349 and 0057's personal key
   under a passphrase stand (archreview-r18 R18-5, which read the
   coordinator's evening item N4 back to them). **Until M6.32 is built,
   a machine whose administrators' shell is off** -- one that serves
   nothing, a laptop, say (Q-473) -- **and whose daemon has failed has no
   way in at the console**: a gap stated here, not accepted. atomos Setup,
   in every machine's boot menu
   ([0260](0260-atomos-setup-the-uki-s-second-profile.md)), asks for an
   administrator's or technician's key first (evening item 16.1) and
   acts on the machine's disks; it is the administrator's way too, never
   a weaker one, and opens no session. The installer stick installs anew
   and is no way into an installed system; booting it is Setup's way
   (the owner, 2026-12-23 07:51). So that losing a key locks nobody
   out, **at least two administrator keys are always on record**, a second
   key of the same person counting (the owner, voice, 2026-12-23 02:48),
   and `validate` refuses a project with fewer (roadmap M18.49). That one
   person holds every key is a finding only where the risk analysis finds
   it in proportion, for a large infrastructure, never by a fixed rule
   (the owner, the same words; built with the findings model).
4. **Passwords are set only where the policy judges them.** No Debian
   program sets a person's password on an atomos machine: once M6.27 is
   built, the TPM-bound wrap of the person's key is the verifier and a
   change rewraps it, which `passwd` writing `/etc/shadow` would leave
   behind; the image's password stack refuses (M6.29). The paths that set
   one -- atomos Setup's first person, Settings' change, Identity --
   call `Policy::judge`.
5. **An administrator's key passphrase** is held to the standard,
   whatever a project writes for its persons -- the key is the person's
   for every project, and its file can be attacked offline -- and must be
   typed in its normal form: OpenSSH reads the same PKCS #8 file and
   compares the bytes typed. This replaces 0060's twelve characters, more
   than three distinct.

## Each service, in harmony with the policy

| Where a password is | How it meets the policy |
| --- | --- |
| Greeter, lock screen | The daemon, directly |
| Console `login`, polkit's helper | `pam_exec` → `atomos-login verify` → the daemon (one counter, one normal form) |
| `sudo`, `su`, anything set-user-ID | None on any atomos machine: elevation is `run0` and polkit (Q-364), so polkit's helper is the one way a password elevates |
| SSH | Keys or certificates only (Q-178): no password at all |
| `passwd`, `chpasswd` | Refused by the image's password stack (M6.29); changes go through the daemon |
| PAM's own limits | `pam_unix` takes at most 512 bytes and polkit's helper 510 without a line break: 120 characters are at most 480 bytes, and a control character is refused |
| An administrator's key (OpenSSH) | The standard, and the normal form required at creation |
| Identity (written new, M6.5--M6.24; Q-346 as changed 2026-12-22) | Its password checks call this crate: no score or bad list of its own, as Kanidm's zxcvbn score and list were, its account policy's minimum is the project's, its soft lock is this throttle -- obligations its roadmap rows carry (M6.5, M6.6) |
| The keyring (Secret Service) | Never the person's password: its store key is the one the daemon is to hand over at session start, S, unwrapped from a blob of its own beside the person's key K, never escrowed and never derived from K *(amended 2026-12-24 by [decision 0316](0316-a-person-s-credentials.md), point 4)*, never the password ([decision 0242](0242-atomos-s-own-secret-service.md), its fifth point); its stand-in key file until then takes no password either -- an obligation its roadmap row carries (M12.4) |
| Web services' admin accounts, databases | No person's password reaches a service: persons sign in through Identity's OIDC, databases by certificate (Q-264); a service's own secret is generated (`atomos vault generate`) |
| A machine's start | No PIN to judge: no machine has a start PIN (D-20261230-0009, the owner, 2026-12-30; decision 0080 as amended) |
| Wi-Fi, PPPoE, DynDNS | The network's or the provider's credentials, not a person's: their floors are `secret_floor`'s |

## Alternatives

- **`pam_pwquality`, configured from the policy**: it counts bytes, not
  characters, normalises nothing, and its cracklib check refuses passwords
  "based on a dictionary word" -- a rule of composition by another name;
  a second source of truth beside the crate.
- **`pam_faillock`**: a fixed unlock time, no growing wait, its tally on a
  `tmpfs` by default; and a counter of its own beside the daemon's.
- **An atomos PAM module in Rust** in place of `pam_exec`: no process per
  attempt, but it exports C entry points and reads PAM's pointers -- a
  fifth `unsafe` exception (§3). Not sought: a process per attempt costs
  nothing a person notices, and `pam_exec` and a program are the same one
  implementation without any `unsafe`.
- **Have I Been Pwned's range API**: a network lookup, excluded. Its whole
  corpus offline is about a thousand million SHA-1 hashes, far beyond an
  image, and a top slice of it would be looked up by SHA-1, which the
  cryptography standard does not admit; the extensive list of the
  amendment below comes from a corpus published in plain text instead.
- **A per-machine lockout** (storage design §7.6, as built until now): four
  typing errors locked every person out for an hour -- the denial of
  service "login 1" ended.

## Consequences

- The daemon's machine-wide lockout is gone; its file is
  `--attempts`, a line an account. *Amended 2026-12-31 (38-personwait):*
  the tries at the TPM have a file of their own, `--offline`, a line an
  account, beside it.
- NIST SP 800-63B-4 (3.2.2) limits consecutive failures on an account to
  100; atomos never locks an account for good (the owner), so it limits
  their rate instead: after the first hour at most one guess an hour,
  twenty-four a day, against a password of fifteen characters that is on
  no list.
- One count for every way in has its price: whoever can reach a screen, a
  console or a polkit prompt can make an account wait by typing wrong
  passwords for it -- an hour at most at a time, never for good. A count per way in
  would give a guesser one budget per way, which the owner's "equally
  strict" rules out.
- The daemon settles a counted answer only when its transaction ends: a
  prompt that follows an answer -- a module that judged it, and a later
  one that asks again -- keeps it counted, so that cancelling there makes
  no guess free. The image's stacks never prompt after judging (M6.29).
- The TPM's dictionary-attack budget, which M6.27 meant to keep with the
  machine-wide four an hour, is no longer kept by the throttle across
  accounts: M6.27 keeps it in its own step (Identity verifies first;
  offline, the TPM's counter itself is the bound). *Amended 2026-12-31
  (38-personwait):* the throttle keeps each account's tries at the TPM on
  a line of their own, as the throttle's point above says, and the TPM's
  counter, read before each, is the machine's bound.
- Rows: M6.28 (this), M6.29 (the image's PAM stacks and the QEMU claims,
  built as M22.16's acceptance with its login wiring), M6.30 (the
  extensive list, amended below). Until M6.29, a project's written
  `passwords` block changes nothing on a machine, and says so as the held
  finding `unbuilt-password-policy`. The brief asked for the QEMU claims
  with the policy; they wait for the wiring -- a departure the coordinator
  reported to the owner (2026-12-22).

## Amendment (2026-12-23, block tonightrecords): the way in when the daemon is down

Decision point 3 said that whether recovery keeps another way in -- an
administrator's SSH key, or `verify` judging in its own process -- was the
owner's risk call, open, and that meanwhile a machine without an SSH key
was reached by its installer stick. The owner answered on 2026-12-22 at
about 20:47 (evening item 9.1, options (a) and (c)): only an administrator,
by their personal key, at the machine or remotely; no second, weaker way;
at least two administrator keys always on record, so that losing one locks
nobody out. On 2026-12-23 at 02:48 he added that a second key of the
same person counts, and that one person holding every key is judged by
proportion, a finding only for a large infrastructure. Point 3 now says
so ([Q-645](../QUESTIONS.md#settled)); "hardware key" is read there as the
coordinator read it (archreview-r18 R18-5), a reading the owner can still
narrow. On 2026-12-23 the coordinator decided, on the block's review, that
the console also takes the passphrase key's signature over its challenge,
made on the administrator's own computer and carried on a stick, so that
no machine is left without a way in (the owner's ~22:41 rule). What it
leaves to build: the recovery console's question for an administrator's
~~token or~~ signed challenge (M6.32; the token struck 2026-12-24, the
amendment below), the refusal of fewer than two keys
(M18.49, carried by the block adminseed with the key set's type), and the
proportionate finding (the block findingsmodel).

## Amendment (2026-12-23, block passwordlist): the extensive list, where passwords are set, and the forced change

The owner decided on 2026-12-23 (07:33) that the large list of compromised
passwords belongs where passwords are set -- in Identity and in the vault --
not in every image, stored as compactly as possible; and (07:42) that a
password found later on a list has to be changed at the next login, before
anything else. Measured in [measurement 0239](../measurements/0239-the-list-of-compromised-passwords.md).

1. **Three lists, one format, one reader** (`atomos-password-policy`'s
   `blocklist`), each a function over a file of its own, so that the linker
   puts into a program only the list it calls:
   - `Blocklist::common()` -- the list above, every machine's login daemon:
     500,463 passwords in 1.9 MB (2.2 MB before);
   - `Blocklist::extensive()` -- Identity's: Pwdb-Public's ten million most
     frequent passwords of a thousand million leaked credentials (MIT, as
     SecLists carries it, `Pwdb_top-10000000.txt`) with the common list's
     sources, of 8 characters and more: 7,177,785 passwords in 24.2 MB,
     where the ten million at 6 bytes each were the owner's 60 MB and the
     former format would have taken 40.3 MB (29.0 MB for the same 7,177,785);
   - `Blocklist::extensive_standard()` -- the `atomos` tool's, for an
     administrator's key passphrase (§5), which the standard's 15
     characters always bind: the extensive list's passwords of 15
     characters and more, 133,836 in 0.55 MB. NIST SP 800-63B-4's appendix
     A: the list "only needs to include entries that meet" the minimum
     length. The common list holds 11,157 such passwords.
   A list records the fewest characters it holds, and `Policy::judge`
   takes no password shorter than the list it is given can judge
   (`Refusal::Unjudged`), so that a list of the standard never passes a
   shorter password unjudged.
2. **The format**: the fingerprints sorted and written by their gaps in a
   Golomb-Rice code, in 2^b buckets of 128 to 256 by their first bits, the
   whole sealed by its own SHA-256 and decoded whole when it is read: a list
   changed anywhere is refused before any lookup, and a program that cannot
   read its list does not start (the daemon) or makes nothing (the tool).
   A lookup decodes one bucket, about a microsecond. The fingerprint is
   unchanged, 48 bits of SHA-256, so a false match stays a chance of the
   list's size over 2^48: about 1 in 560 million for the common list, 1 in
   40 million for the extensive one -- a person whose password is refused
   as listed though nobody ever chose it is that rare; and as a fingerprint
   depends on the password alone, a password judged clean is matched later
   only by a password the list newly gains, never by the list being built
   again. A listed password is always found.
3. **No SHA-1**: Have I Been Pwned publishes its corpus as SHA-1 and NTLM
   only. Pwdb-Public publishes its ranked list in plain text, so every list
   is looked up by SHA-256, as before; M6.30's question of SHA-1 as a
   lookup key falls away.
4. **The forced change** (answering what M6.29 left open): a password that
   was right and is on the machine's list -- the common list, or
   Identity's for an Identity account -- is changed at that login before
   the session starts: the daemon answers the right password with the
   demand for a new one, judged by `Policy::judge` against the same list,
   and starts the session only once it is set. The change is offered only
   after the right password, so a list that grows locks nobody out, the
   machine's owner included; until the change is made the person has no
   session, but loses nothing they had. Built with M6.29's change path.

   An administrator's key passphrase (§5) is held alike, as it is used
   wherever the key is opened: after a right opening, `atomos` judges the
   passphrase by `Policy::judge` against the list the tool carries, and
   where it is on it asks for a new one before the command goes on, and
   writes the key under it through the writer `atomos admin renew` writes
   a key with -- beside itself and renamed, the key before put back where
   the writing fails. As with a login, only a right passphrase is ever
   asked to change, so nobody loses their key to a list that grew
   (roadmap M6.34; the coordinator's ruling of 2026-12-23 on the
   passwordlist review, finding 2). Until M6.34 is built, `atomos admin
   renew` carries a passphrase into the renewed key without judging it
   again.
5. **The password manager** (the owner, 2026-12-24) refuses to store a
   password on a list for a person's own new entry -- such a password is
   not to be stored at all -- through the same reader: a password
   normalised, then `Blocklist::contains`, which asks nothing of the
   login daemon. What it does with an imported password is the password
   manager's own study's to settle: refusing one would lose a person's
   access.

## Amendment (2026-12-24, lane foldfleft): no FIDO2 token at the recovery console, and the stick read narrowly

Decision point 3 gave the recovery console two forms of an
administrator's key: a FIDO2 token signing the console's challenge, or
the personal key's signature over it carried on a stick. The token's
reason was the owner's words "by a personal hardware key" (evening item
9.1, 2026-12-22 ~20:47), which the coordinator read as a token or the
passphrase key alike (archreview-r18 R18-5). On 2026-12-23 at 07:33 the
owner decided that "second factor and passkeys belong to atomos Identity:
passkeys (WebAuthn), and alternatively one-time codes from a phone app.
Nowhere else in atomos, no second factor at a machine's own login"
(D-20261223-0733-2). A FIDO2 token answering a machine's challenge is a
passkey's authenticator (FIDO2: WebAuthn and CTAP2) used outside
Identity, so the coordinator, disposing
of fold f's open item 5 (2026-12-23, recorded 14:25), struck the token
form: "the FIDO2 form at the recovery console goes, because passkeys
belong to Identity alone". Point 3's words for it are struck, not
removed, so that the old reason stays readable; "hardware key" is read
now as the personal key whose signature the stick carries, and Q-349 and
0057's key under a passphrase stand as before.

The same disposition confirmed the narrow reading of the stick. The
console shows its challenge -- the machine, its device key, a fresh value
and a term (M6.32); the administrator signs it on their own computer with
the personal key; and the console reads exactly one named file of the
stick, that signature, and nothing else of it. How the challenge reaches
the administrator's computer is M6.32's design. The stick's file system
is opened by the kernel, as every foreign stick and disk is (the owner,
2026-12-23 06:40, D-20261223-0640-5): no confined program of the
console's reads the device. The private key never enters the machine, for point 3's reason:
a machine whose daemon failed may be compromised, and the key also opens
the project's vault and signs its publications (0057).

Open with the owner: on 2026-12-23 at 06:24 he decided that, locked, new
hardware gets no driver, with listed exceptions -- charging, displays,
keyboard and mouse for the password field alone, what was plugged in at
the lock, an older Thunderbolt dock released before (D-20261223-0624).
The recovery console runs with no session open, and a stick plugged in
there is none of those exceptions as written; whether the console's
stick is one is the owner's to decide, and this record does not decide
it. M6.32 carries the question.

Also open with the owner (the coordinator takes it to him, 2026-12-25):
whether the recovery key may also be typed at the console. The recovery
key exists (0060, Q-384: Bech32m, typed or read from a file), but on the
administrator's own computer; typed at the console it would enter a
machine whose daemon failed and which may be compromised, which point 3
rules out. Until the owner decides, the console takes the stick's
signature alone, for point 3's reason. M6.32 and Q-645 carry the
question.
