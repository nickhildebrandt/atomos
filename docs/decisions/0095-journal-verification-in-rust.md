# 0095 — A sealed journal verified by atomos itself, with no journalctl

**Date:** 2026-12-16 · **Status:** superseded; accepted (the owner's
decision by voice, 2026-12-16); supersedes the journalctl half of
[0093](0093-journal-verification-off-the-machine.md); amended the same day
after its review: every file verified to its last seal, the entries after it
said apart; amended again the same day by the coordinator: a file not proved
to its end leaves the verification incomplete, with an exit code of its own;
**superseded 2026-12-22** (the owner, by voice): journald's sealing is
switched off on every machine, and the FSPRG port, the verifier and its
exception EX-5's port are removed with it -- see the amendment at the end ·
**Paragraphs:** §3, §4 (its one exception for an audited port), §7, §15.14 ·
**Supersedes in part:** [0093](0093-journal-verification-off-the-machine.md)
(its journalctl half) · **Superseded by:** Q-439 as amended (the owner,
2026-12-22: journald's sealing switched off)

> **Reopened 2026-12-23** (Nick, voice, 07:20, D-20261223-0720-4): whether
> the newest systemd's own sealing seals the journal well enough is tested
> first (the block systemd263); atomos's own sealer is built only if it
> does not, and then in the most elegant form. Where this record says that
> atomos seals the journal itself (roadmap M4.123), that holds only on
> that condition.

## Context

`atomos journal verify` (M4.46, decision 0093) proved a machine's sealed
journal off the machine by running journalctl: the machine's own version,
from a root laid from the lock list in the build sandbox, granted as the
fourteenth exception (§15.14). It worked, and it cost: an exception to §3,
a second user of the sandbox that only it needed (a program *heard*, not run
as a step), a root laid anew from Debian's packages at every run, the cache
kept reachable for an air-gapped computer, and the verification key on
journalctl's command line -- readable in `/proc` by every account on the
computer for as long as journalctl ran, since journalctl 257 takes it no
other way.

0093 rejected a verifier of atomos's own as cryptography of its own (§4).
The owner decided on 2026-12-16 that atomos verifies the journal itself:
the seal is a published construction, OpenSSL is the one library that does
arithmetic and hashing for it (Q-363), and what is ported is systemd's own
code, held to systemd's own answers.

## Decision

**atomos verifies every file of a sealed journal itself, as systemd
257.13's `journalctl --verify` verifies it, and runs no program.**

- **The key of every epoch: FSPRG, ported**
  (`atomos_cryptography::fsprg`, removed 2026-12-22:
  `crates/atomos-cryptography/src/fsprg.rs` at develop's `73472ece6`).
  systemd's `src/libsystemd/sd-journal/fsprg.c` (Poettering 2012,
  LGPL-2.1-or-later; Marson and Poettering, *Seekable Sequential Key
  Generators*, ESORICS 2013, IACR ePrint 2013/397), function by function,
  onto OpenSSL's `BIGNUM` in place of libgcrypt's MPIs: the master key from
  the seed (two primes, 3 modulo 4, by the deterministic search
  `det_randomize` drives), the first state, the evolution by squaring, the
  seek by the Chinese remainder theorem, and an epoch's key as SHA-256 in
  counter mode over the state. Secrets are the crate's `secret` types,
  wiped and never printed; every secret number is on OpenSSL's secure heap
  and flagged `BN_FLG_CONSTTIME`, so that the exponentiation, the inverse
  and the division take OpenSSL's constant-time paths, as for an RSA key;
  what is written down of a state is written once into a buffer of its
  final length and wiped. CONTRIBUTING §4 names this port as the one
  exception to "the cryptography itself never is [written here]". It is held bit for bit to a sealing key file
  journald evolved (the state at its epoch, from the seed alone and from the
  first state squared epoch by epoch) and, by a property test, seek to
  evolution at every epoch. It is cryptography of the standing exception
  **EX-5** -- a format whose peer dictates: the modulus is journald's 1536
  bits, the MAC HMAC-SHA-256, pinned as `policy::JOURNAL_SEAL` so that no
  change of the policy's own MAC reaches it.
- **The file, read as systemd reads it**
  (`atomos_vault::sealing::file`, removed 2026-12-22:
  `crates/atomos-vault/src/sealing/file.rs` at develop's `73472ece6`).
  `journal-def.h` and `JOURNAL_FILE_FORMAT.md`: the header and the checks
  `journal_file_open` makes of it before it reads anything else, and every
  object's checks (`check_object_header`, `check_object`), compact and wide
  alike. Every byte is untrusted -- whoever was root on the machine wrote
  it -- so every offset and length is checked against the file before
  anything is read at it; nothing panics, nothing is unsafe.
- **The verification, ported check by check**
  (`atomos_vault::sealing::verification`, removed 2026-12-22:
  `crates/atomos-vault/src/sealing/verification.rs` at develop's `73472ece6`).
  `journal_file_verify` of `journal-verify.c`: the walk over every object
  in the order of the file -- the counts the header keeps, the entries'
  sequence numbers and times, every tag's sequence number, its epoch
  following the one before where the file says it was sealed continuously,
  the entries since the tag before inside the tag's epoch -- and every
  tag's HMAC-SHA-256 under its epoch's key over the header's sealed fields
  and every object since the tag before, each over the fields journald
  never changes (`journal-authenticate.c`); then the main entry array and
  the data hash table, and everything each reaches.
- **Every file is verified, whatever its name and state, up to its last
  seal** (amended after review). What a file proves is said by its entries:
  those its seals cover and those after its last seal, each by count,
  first and last sequence number and time. `Sealed` is a file sealed
  continuously with no entry after its last seal; `Empty` one with no
  entry; `Active` the file journald still writes, under its stream's own
  name and not put away, whose entries after the last seal are said apart
  and do not fail the command; `Unsealed` any other file with entries after
  its last seal -- what journald leaves where `journal_file_write_final_tag`
  fails, which is best-effort (`journal-file-util.c`: a file at
  `SystemMaxFileSize`, a pool at `SystemKeepFree`), and what an intruder who
  cut seals away leaves -- not proved to its end, on a row of its own, which
  leaves the verification incomplete. A file that is no journal file
  systemd 257 reads, one that carries no seal, one not sealed continuously
  and one whose verification fails are each said why, each on a row of
  its own, and fail the command. 0093's excuse of a file by its active name is gone: a file's
  name and state are outside its seal and decide only how its unsealed
  entries are said.
- **A file journald was still writing** -- any state but `ARCHIVED` -- is
  held to its seals as any other, without what journald changes in place as
  it writes: the header's counts and tail entry, and every link at or beyond
  the end of the last object the header names. journald only appends to a
  chain, in the order of the file, so a link beyond is to an object newer
  than the header, which a copy taken while journald appends catches. Every
  link below it is held, every sealed entry must be in the main entry
  array -- the first of its items, in the order of the file, none left out
  for a newer entry, since the array's items are outside the seal (review
  2026-12-16) -- and every data object of an entry there must link it
  back, so no sealed entry is hidden from a reader.
- **What the command exits with** (amended 2026-12-16). Each file comes
  to a conclusion, and the copy to that of its worst file, ordered:
  *proved* (0) -- sealed to its end, empty, or still written and proved to
  its last seal; *incomplete* (3) -- every seal holds and a file journald
  no longer writes holds entries after its last seal (its final tag
  missed, a crash, a file set aside as `.journal~`), or no entry of the
  copy was proved at all; *not read* (1) -- a file that could not be read,
  of which nothing is known; *failed* (4) -- a seal, an object or a header
  that is not as journald writes one. Incomplete is never 0, since nothing
  proves the tail, and never 1 or 4, since nothing shows it changed or the
  command unable to work: a caller that gathers verifications files 0
  away, looks at 3 and acts on 4. The codes are the ones `atomos scan`
  gives the same outcomes (decision 0075): 3 no verdict, 4 a subject that
  is wrong -- the code roadmap M3.42 gives every command for it -- 1 a
  command that could not do its work, 2 a misuse.
- **Gaps across files.** journald numbers the entries of every file it
  writes in one sequence (`seqnum_id`); the summary names every run of
  numbers between the first and the last of the copy that no file holds.
  A file cut back to an earlier seal leaves one before the next file, as
  does a file journald vacuumed or one left out of the copy: a gap is said,
  and does not fail the command, since nothing in the copy tells which.
- **The copy is untrusted.** A file is read only as a regular file, never
  through a link, and never above 4 GiB, all that journald's compact format
  addresses; the escrow never above 1 MiB.
- **What the command no longer does.** No sandbox, no root, no lock list,
  no cache, no `--cache` option, no network; the key is derived inside the
  process and never leaves it -- the residual exposure 0093 stated (the key
  on journalctl's command line) is gone with journalctl.
- **Gone with it:** exception 14 (withdrawn, its number kept), the contract
  check `check_journal_verification`, the sandbox's hearing
  (`Hearing::heard_whole`), `atomos_engine::environment`,
  `atomos_modules::apt::root_with`, the supply chain's laying by name
  (`supply::Wanted::Named`), and the engine's archive fixtures of systemd
  and libgcrypt. Kept: the sandbox's commands on its parts' standard input
  and on no command line of its own -- a hardening of every run, which a
  command carrying a secret needs whoever runs it.

### Where it departs from systemd: stricter, and bounded in time

- **A data or field object's hash is not computed again** from its
  payload, so nothing is decompressed and no hash function of the format
  (Jenkins `lookup3`, SipHash-2-4 keyed with the file ID) is written here.
  The seal covers the hash and the payload of every object up to the last
  tag, so a payload changed there fails the tag. After the last tag nothing
  is proved either way, and the verdict says so; journalctl would fail a
  payload changed there that atomos lists as unproved.
- **A file journald was still writing is held to its seals, not to its
  bookkeeping** (above): journalctl fails such a file where its header's
  counts or tail entry, or a link past its tail object, are out of step,
  and atomos fails it only once it is put away. The oracle names each such
  file and holds it to that: the same file with its state set to `ARCHIVED`
  fails in atomos.
- **The walk is linear in the file.** systemd asks, for every item of
  every entry, whether the data object is in the hash table and links the
  entry back, and answers each time by walking the object's bucket chain
  and its chain of entry arrays from the start
  (`data_object_in_hash_table`, `journal_file_move_to_entry_by_offset_for_data`).
  A forged file of long chains makes that quadratic -- hours for a file of
  some hundred megabytes -- and a bucket chain that loops back makes it
  endless. atomos walks the data hash table once, before the main entry
  array, and answers each item from what that walk found. Each data object
  is reached by one bucket alone, as a chain ends at the first object of
  another bucket.
- **An entry array belongs to one data object.** journald gives each data
  object a chain of its own; atomos refuses an array that a second data
  object's chain reaches ("entry array ... of more than one data object"),
  where systemd walks it again for each.
- **A tag's key costs no more than its sealing did.** Where a tag's epoch is
  at most 256 ahead of the last one asked in the same file, the state is
  evolved, one squaring each; further ahead it is sought from the seed, two
  exponentiations modulo the 768-bit primes. Nothing is kept from one file
  for the next, so a file's verdict never depends on which was verified
  before it.
  journalctl seeks for any epoch other than the next, so a forged file of
  many tags, each a few epochs on, costs it a seek per tag.
- **A tag's epoch is held to the times a journal holds.** systemd
  computes an epoch's start as `fss_start_usec + epoch * fss_interval_usec`
  in 64-bit arithmetic that wraps, and holds the epoch only below 2^55. An
  intruder who holds the current sealing state can evolve it to any later
  epoch -- one squaring each; at journald's interval of a minute some 3e11
  squarings, days of one core -- and seal a forged file in an epoch whose
  start wraps round to the past, which its entries' times then fit. atomos
  refuses a tag whose epoch's start or end overflows, or ends after the
  latest time an entry can carry (`VALID_REALTIME`, 2^55 microseconds).
  Found by review on 2026-12-16; systemd's own `journalctl --verify` has
  it, which is for upstream.
- **A second hash table of a kind is refused as such**, where systemd lets
  it through to the check of its offset.
- **Checks that cannot fail here are not written**: a second main entry
  array, an entry array chain that jumps back (reading an array already
  refuses a next array at or before it), an entry missing from the main
  array (the walk counted every entry, and the main array was found to hold
  each one), and a MAC OpenSSL would not compute -- refused as a tag that
  does not hold.

### Held to journalctl, which the product never runs

- **Journald's own files**, sealed for the tests in a namespace of their
  own (`atomos-testkit/data/journal/make-fixtures.sh`): one put away over
  several epochs with a compressed field, the active one, one of 64-bit
  offsets (`SYSTEMD_JOURNAL_COMPACT=0`), one never sealed -- each judged as
  journalctl judges it.
- **Every check behind the seal**, by files forged from them: a field
  changed where the seal does not reach, or changed and sealed again with
  the tests' key, so that each check of the header, the walk, the tags, the
  entry arrays and the hash table is reached by a file whose seals hold.
- **The oracle**, `journalctl_agrees_with_atomos_on_every_file_journald_sealed_and_every_change_to_one`
  (the mechanism stage), against `journalctl --verify` of systemd
  257.13-1~deb13u1 -- the test refuses any other version. journald seals
  three journals in a namespace of their own: epochs of one and two
  seconds, files put away by rotation and at the end and the active one,
  compact and wide, hashes keyed and unkeyed, data compressed. Every file
  as journald left it and without its final seals, with its key, a key of
  another seed and keys of other epochs; then every file changed -- a bit
  of every byte of the header and of a byte every 97 after it, every
  object's type, compression flags and size, the header's flags, size,
  tail object, main entry array and state, cut at five lengths, two words
  of every object swapped, every tag's epoch one on, far ahead and where it
  wraps -- and every change sealed again under the journal's key by the
  tests' own resealer (`atomos_testkit::sealed::Resealer`, which reads what
  a tag covers apart from the verifier and reproduces journald's own tags),
  so that a change reaches the checks behind the seal. The two must agree
  on what they prove: whether the file fails, and at which tag where a seal
  fails; whether it carries a seal; from which entry's second to which the
  seals cover it, and whether entries follow. Where they part as this
  record says -- a payload held by its seal and not by its hash, an entry
  array of two data objects, a tag's epoch beyond any time, a file being
  written held to its seals alone -- the test names the departure and
  counts it; any other parting fails it, and the files are kept for
  whoever reads the failure. It compares more than 8,000 files a run,
  which it asserts: on 2026-12-16, 10,320 files, none disagreeing, 972
  parting at a payload's hash, 46 at a file being written and 5 at a
  tag's epoch.
- **Fuzzed**: `read_journal_file` (the header) and `judge_journal_file`
  (the whole verification, under the tests' key, seeded with journald's
  files cut to their last object, each input judged as it is and sealed
  again by the resealer).

### A finding of systemd's, on the way

**systemd 257 can write a sealed file its own journalctl fails.** The first
tag of a new file seals the header's `seqnum_id`; the first entry appended
then overwrites it with the sequence number ID journald kept in
`/run/systemd/journal/seqnum` where the two differ and the file holds no
entry yet (`journal_file_append_entry_internal`, `journal-file.c`). A
journald started again in the same `/run` writes such a file: nobody
changed it, and `journalctl --verify` fails it with "Tag failed
verification" -- and so does atomos, as it must (the fixture
`restarted.journal`). A change an intruder made in a file's first epoch
fails the same way; nothing in the file tells the two apart, and the
manual says to treat such a failure as a change until something outside
the file says otherwise. Still in systemd's main branch on 2026-12-16. Whether
a machine's first file on its pool after a journald restart -- at the flush
from `/run` to the pool -- meets it is for stage 3 and for upstream.

## Alternatives

| | What it would have cost |
| --- | --- |
| **journalctl in the sandbox** (0093) | An exception to §3, a root laid from Debian's packages at every run, a cache kept for air-gapped computers, the sandbox's hearing, and the key on journalctl's command line while it runs |
| **libsystemd through FFI** | `unsafe` outside `atomos-init`, libgcrypt beside OpenSSL, and a C parser of untrusted files in the administrator's process |
| **A verifier of the tags alone** | A file whose structure is not checked can hold what the tags do not cover -- the entry arrays and hash tables a reader follows -- shaped to show other entries than the sealed ones |

## Consequences

**The verifier follows systemd's format, pinned to 257.13.** A later
systemd that changes the format or the seal (systemd 255 corrected how
seals are checked, IACR ePrint 2023/867) is a change here, made with the
oracle, which runs against journalctl 257.13 alone and fails on any other.
A runner of the mechanism stage without journalctl reports a skip, and a
release, which runs with `--strict`, fails on it (CONTRIBUTING §10).

**Residual risks, stated.**

- **The modulus is 1536 bits**, below the policy's classical floor,
  because journald's is: EX-5, ended only by systemd. Forward security
  rests on factoring that modulus.
- **The seed is 96 bits** (`FSPRG_RECOMMENDED_SEEDLEN`), below the
  policy's 128-bit floor for a secret, because journald draws so many: a
  search of the seeds costs a prime search of 768 bits for each of 2^96.
- **The primes are found by OpenSSL's Miller-Rabin test** after trial
  division, at OpenSSL's rounds for their size, where systemd asks
  libgcrypt's `gcry_prime_check`: both find the first prime of the same
  progression, unless either takes a composite for a prime, with a
  probability below 2^-128.
- **Side channels.** Every secret number takes OpenSSL's constant-time
  paths (above). What stays variable in time is what `fsprg.c` has
  variable too: the doubling modulo `p - 1` that raises two to an epoch,
  whose one comparison depends on the prime, and the length of a number's
  top word. The process is an administrator's, off the machine, for one
  verification; who can time it closely enough to learn a prime could
  reseal every epoch.
- **A hostile copy** cannot make the command read through a link or more
  than 4 GiB of a file; a file is read whole, so a journal needs the memory
  of its largest file -- 128 MiB at the most where journald sizes its files
  itself.

**What a verification costs**
([measurement 0098](../measurements/0098-what-a-journal-s-verification-costs.md)):
an epoch, sealed or not, costs one squaring modulo the 1536-bit `n`, its key
and a MAC; a file, the walk and the HMAC of every byte under a seal.

**Cost of dropping it:** the port (`fsprg`, `sealing::file`,
`sealing::verification`), its tests and fuzz targets; verification would
need journalctl again, and 0093's exception with it.

## Amendments

### 2026-12-22: superseded -- journald seals nothing

The owner decided by voice on the evening of 2026-12-22 that journald's
Forward Secure Sealing is switched off on every machine (`Seal=no`) until
atomos seals the journal itself, as checkpoints of its one log engine
(atomos-ledger; roadmap M4.123, a condition of 1.0), with no interim
sealing of atomos's own, and that this is said openly. journald's sealing
broke by itself -- a file sealed before journald restarted failed its
first tag at the next start, and a clock set wrong or stepped back failed
it on the order of its entries ("Older entry after newer tag") -- so that
effects turned red at random, and what it proved a root intruder could
undo within the epoch they arrived in. Q-439 is amended to say so.

With nothing sealed, nothing here has a file to judge: the port
(`atomos_cryptography::fsprg`) and the policy's `JOURNAL_SEAL` MAC, the
verifier (`atomos_vault::sealing`), the escrow, the sealing key, its unit
and its dataset are removed, and with them this decision's one exception
to §4, the audited port of a construction a peer dictates. Nothing else
used them. `atomos journal verify` stays and says, of the machine named,
that its journal is not sealed and that nothing about it can be verified,
and exits with 3, no verdict either way (decision 0075). The reader of the
format, `atomos_journal::file`, stays: the shipper reads journald's files
through it (decision 0122).

The cases its tests held a tampered or incomplete journal to stay, by
name, as cases for atomos's own sealer (roadmap M4.123), which writes a
verifier of its own over its own format: the code is at develop's
`73472ece6`, where 03-sealer reads it --

- `crates/atomos-vault/tests/journal.rs`:
  `journalctl_agrees_with_atomos_on_every_file_journald_sealed_and_every_change_to_one`
  (every file journald sealed and every change to one, held to journalctl)
  and `what_an_epoch_and_a_file_cost_the_verifier`;
- `crates/atomos-vault/src/sealing/verification.rs`:
  `a_sealed_file_is_sealed_from_its_header_to_its_last_object`,
  `tags_follow_one_another_in_their_sequence_and_their_epochs`,
  `every_entry_lies_in_the_epoch_of_the_tag_that_seals_it`,
  `the_entries_after_the_last_seal_are_proved_by_none_and_said_apart`,
  `a_file_journald_was_writing_is_verified_up_to_its_last_seal`,
  `the_header_outside_the_seal_is_held_to_what_the_walk_found`,
  `every_object_is_held_to_its_kind_as_the_walk_reaches_it`,
  `the_main_entry_array_holds_every_entry_in_the_order_of_the_file`,
  `the_data_hash_table_chains_every_data_object_to_entries_of_the_file`,
  `every_data_object_of_an_entry_is_found_by_its_hash_and_links_the_entry_back`
  and `journald_s_own_files_verify_compact_and_wide_and_a_restarted_one_does_not`;
- `crates/atomos-vault/src/sealing/mod.rs`:
  `every_file_is_verified_whatever_its_name_and_its_state_say`,
  `only_the_name_journald_writes_a_stream_under_is_an_active_file`,
  `the_numbers_no_file_holds_are_found_in_each_sequence` and
  `an_escrow_other_than_the_one_recorded_is_refused_before_it_is_opened`;
- `crates/atomos-cli/tests/journal.rs`:
  `a_copy_of_sealed_files_passes_and_the_file_still_written_is_proved_to_its_last_seal`,
  `a_file_that_fails_is_said_as_why_and_fails_the_command_above_all_else`,
  `a_file_whose_last_entries_no_seal_covers_leaves_the_verification_incomplete`
  and `an_escrow_other_than_the_one_the_console_said_is_refused`;
- `crates/atomos-keyring/tests/escrow.rs`:
  `journalctl_and_atomos_verify_a_journal_sealed_with_the_escrowed_key_and_fail_a_changed_one`;
- `crates/atomos-cli/tests/acceptance/pooled.rs`,
  `seals_its_journal_against_a_changed_file` (the QEMU test
  `a_machine_with_a_pool_seals_its_journal_and_a_changed_file_fails_its_verification`):
  a booted machine's file, an entry's time a microsecond off, failed at
  its tag; another pair's key; a changed copy renamed and set `ONLINE`.

The fuzz targets `read_journal_file` and `judge_journal_file` went with
the verifier and `read_verification_key` with the key's reader; journald's
files are still fuzzed as the shipper reads them (`read_journal_entries`).
