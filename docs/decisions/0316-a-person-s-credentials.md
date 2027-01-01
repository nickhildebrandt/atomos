# 0316 — A person's credentials: one product, one store, classes that a click cannot cross

**Date:** 2026-12-24 · **Status:** amended; accepted (2026-12-24, the owner's D-20261224-0557-2; study personalsecrets, from the owner's D-20261224-0120-3,
-0120-4, -0120-5, D-20261224-0125, D-20261224-0138 and -0138-2 -- the answers relayed 2026-12-24
~01:40 --, D-20261223-0742-7, -0742-8 and D-20261222-2227; mended after two rounds of two reviews; the
study's three questions to the owner not yet answered, built on their recommendations and marked so;
question 1 fell 2026-12-29, D-20261229-1816, -1822) ·
**Amends:** [0242](0242-atomos-s-own-secret-service.md) (points 1, 3, 4, 5, 6, 10),
[0274](0274-one-permission-model-one-store-two-ways-to-grant.md) (its `secrets` row: no project grant),
[0245](0245-a-person-s-network-profiles.md) (point 2; with
[0243](0243-wi-fi-personal-over-wpa-supplicant.md), the word "keyring" for a person's secrets),
[0060](0060-the-administrators-keys.md) (the recovery key's written form),
[0270](0270-one-password-policy-enforced-through-the-login-daemon.md) (the Secret Service's row), decided.md "### Chromium" (trap 2; the operator's file) and its line that person
certificates are gone · roadmap M6.27, M10.16, M12.4, M22.232, M22.233 (closed), M22.235, M22.236,
M22.266, M22.268, M22.270, M22.272, M22.273, M22.275, M22.277, M22.279, M22.281, M6.33 and the new rows
section "Rows" lists · decisions [0230](0230-the-database-standards.md), [0216](0216-a-peer-s-identity-by-its-pidfd.md),
[0311](0311-no-plugins-and-no-webassembly.md); 0280, 0285, 0291, 0297 and 0300 (not yet on develop
when this record was written) · [Q-087](../QUESTIONS.md#settled), Q-349, Q-384, Q-392, Q-489,
Q-575, Q-577 · **Amended by:** D-20261229-1822 and D-20261229-1816 (the owner, 2026-12-29: no browser
extension and no web app for the password manager, before or after 1.0, and other devices reached by
atomos running on them; the amendment of 2026-12-29 below); D-20261225-0833, -0837 and -0844-2 (the
owner, 2026-12-25: synchronised through the control plane alone; point 6, amended 2026-12-31); the block 03-ledgergeneration, 2026-12-31
(attack-r21-3: the persons' records held to an anchor in the TPM; point 4's amendment of that day)

## Context

The owner, 2026-12-24 01:20 (voice): a password manager goes together with the keyring and the vault;
a person's own passwords, certificates, tokens, WebAuthn, FIDO2 and everything belonging to it, usable
on several atomos devices, synchronised and the same everywhere; "unfassbar sicher" as a whole, no
standard loosened, not even for secrets the person adds; "ein Produkt aus einem Guss", no division into
offline and online keys; some things are never given out, to protect the person from themselves;
security keys, second factors, a generator; on OpenSSL and atomos's present libraries. Before 1.0 the
API and a command-line tool; after 1.0 a web app and a browser extension on the same API, also for
phones; everything else settled before 1.0. **Amended 2026-12-29** (the owner, D-20261229-1822 and
D-20261229-1816): that after-1.0 part is withdrawn; the password manager has no web app and no browser
extension, before or after 1.0, and other devices are reached by atomos running on them. C1
(D-20261224-0120-4): nobody but the person reads their passwords, an administrator neither. C4
(D-20261224-0120-5): Chromium's policies fully settable through
its module, with strong defaults. Relayed ~01:40 (D-20261224-0138, -0138-2, D-20261224-0125): the
recovery code is required from the first stored password, made by one engine for every recovery code
and key of atomos; a project cannot switch the password protection off nor force an extension that
reads passwords, weakenings acknowledged, some settings refused, the start arguments atomos's; the
leaked-password list applies, an existing password is not lost.

Before: passwordmanagerdesign (2026-12-23) designed a credential store beside the Secret Service's
application secrets, synchronised end to end through Identity (its chain, keys per device and to a
recovery key, commit-then-reveal enrolment, rollback and fork detection); the Secret Service (0242)
keeps applications' secrets in one sealed file whose key was to derive from K (M6.27), and K is
escrowed to the project (M10.16).

## Decision

1. **One product, one store.** Every secret of a person is an **item** of the person's store: logins,
   one-time-code seeds, passkeys, notes, tokens, SSH keys (in the store or as a security key's handle),
   certificates issued by the project's CA or brought along, network secrets with their profiles, the
   Secret Service's application secrets and keys, and the register of the person's security keys. The
   person sees one product, **Passwords and Keys**. One key holder, `atomos-credentials-store@<uid>`,
   under an account of its own, parses nothing a foreign peer dictates; the Secret Service, the
   authenticator relay, the SSH agent, the security keys' client, the sync transport, the importer, the
   command-line tool `credentials` and the app are front ends without keys. A request to the store
   names its purpose by its method and its caller by the transport: the caller is never a parameter,
   but read from the connection's pidfd (0216). A front end that tells the store who asks passes the
   caller's pidfd and is a trusted deputy for that, named in its contract. The store is Q-489's first
   place, "people", not a second vault: it holds nothing of the project's, and the vault nothing of a
   person's.
2. **Release classes, fixed by the kind:** *used* (only a result leaves: a signature, a code), *owner*
   (only to its one owner, never to another program), *asked* (to another program, after the person's
   grant in the protected dialog), *never* (to nobody). They are types: no function releases a used, owner or never
   item for a dialog's grant. An owner is a unit's main process or an app identity installed under
   `/usr`, never a terminal program and never an id read from the home. Chromium's Safe Storage key is an
   owner item of Chromium's app unit, never given to another program (C5 read so: a literal "never" would
   lock Chromium out of its own cookies). **Leaving the store** is the person's export, never a plain
   file: a copy for oneself sealed to the recovery key, or a file for another manager under a generated
   10-word passphrase; used items in it only after 72 hours announced on every device and by mail, or at
   once with the recovery code; owner and never items (network passphrases included) never leave.
   **No project grant, in any form** (C1; the coordinator's ruling of 2026-12-24 04:10): 0274's
   `secrets` resource is the person's consent alone on every machine; the project's table holds no line
   naming it for any subject, a service of the image included, and a project that writes one is refused
   at its build, as 0274 refuses a sensor. **An asked item's grant lasts until withdrawn** (the owner's
   D-20261224-0557-2): another program's read of an *asked* item is granted once, by the person in the
   protected dialog, and the grant lasts for that item and that app's identity until the person
   withdraws it, with "only this time" offered beside it; it falls when the app's identity changes.
   Used, owner and never items are never granted. Every grant is shown, and withdrawn, under Privacy &
   Security in Settings.
3. **Synchronised or bound, by reason.** Every item is synchronised unless its kind is bound to the
   device for a stated reason: a key the project's CA issues per device, a WireGuard key, an
   application's per-installation secrets (unless the person marks one item for all devices), an
   application's encryption key, open networks, the store's own keys. Bound items are kept in the
   machine's local collection, in the same chain format, never sent to Identity. Each collection names
   the device kinds it admits; the person's **keys collection** (passkeys, SSH keys, certificates,
   networks, one-time-code seeds) admits only atomos machines, fixed by its type. **Amended
   2026-12-29** (D-20261229-1822, D-20261229-1816; the coordinator's answers to coretech-r59's web
   cut, recorded 2026-12-29 18:54): a roster knows one device kind, an atomos machine
   (`atomos-machine`), and an enrolment naming any other is refused; so the one kind a collection
   admits is an atomos machine, and a rule that keeps items from other kinds meets none. A roster entry
   still names its kind (point 6).
4. **Keys.** C1 holds by construction: the store key S is the person's alone (random per person and machine until
   the amendment of 2026-12-30 below), unwrapped by
   the login daemon beside K from a blob of its own (Argon2id over the password and a TPM secret under
   dictionary-attack protection, 0270's wait applied first), never escrowed, dropped at suspend and
   when the person's last session on the machine ends;
   nothing of the store derives from K. *Amended 2026-12-30* (D-20261230-0108-4, block storekey):
   one record per person and machine, R -- 32 random bytes made at the person's first sign-in on
   their first machine and carried on import to a new one, where it gets new wraps (until the import
   is built, each machine makes its own at the first sign-in), wrapped by Argon2id over the password
   and the TPM secret under dictionary-attack protection, as above --,
   from which S and K both derive, each by HKDF-SHA256 through `atomos_cryptography::derive` under a
   label of its own, `atomos person store key` for S and `atomos person home key` for K
   (`atomos_tpm::person::STORE_KEY`, `HOME_KEY`): neither is computed from the other, and R is wiped
   once they are derived. Every unlock after a sleep opens the record again. "Nothing of the store
   derives from K" fell with its reason, K's escrow, which D-20261225-0846 withdrew; never two
   records of one person. The record's form names each wrap of R by a line of its own, so that a
   second -- the recovery code's -- follows the password's once it is built. The records lie side by
   side in `/var/lib/atomos-persons`: the state pool's dataset `atomos-persons` where the machine has
   one, the same path on the machine's own disk where it has none (D-20261230-0009-3: a store sealed
   under its own key inside a dataset is no second storage layer). Each is named by HMAC-SHA-256 of
   the person's user id under the machine's naming key, 32 random bytes sealed once by this TPM with
   an empty authorization value, which never fails and so is never counted, so that the names tell
   nobody without this TPM whose they are. The records lie in a kept state place, which no backup sends
   (D-20261230-0806-14), and none opens on another machine -- each needs this TPM --; after a lost
   machine the person's way back is their recovery code, through the record's second wrap. A naming key whose file is gone or
   does not open while records lie beside it is said, and nothing is touched: the daemon never makes a
   new naming key beside records it would name none of; one this TPM says is another's is set aside
   with every record, never deleted. Every guess at the password nothing online vetted goes to the TPM
   only while the TPM's own count of failures stands below four, read and tried under one lock --
   one count, the TPM's own (D-20261230-0240-6 as D-20261230-0939 rules it, REQ-VAULT-356). *Amended
   2026-12-31* (38-personwait; D-20261230-0939 and D-20261230-0240-6 as amended that day): the naming
   key is sealed under `noDA` -- its empty authorization never fails, and so it opens while the TPM is
   in lockout -- with a sealing and an object check of its own, and a naming key of the earlier sealing
   is not accepted; every try at the TPM, the password PAM took as well as one before, is charged
   first to the person's own line of 0270's throttle (amended the same day) and goes to the TPM only
   while its count of failures stands below the machine's gate -- its `maxTries` less four where its
   lockout authorization is set, four where it is clear --; a person held is let in and told when
   their passwords and keys open.
   *Amended 2026-12-31* (03-ledgergeneration, attack-r21-3; REQ-VAULT-363): the records are held to an anchor
   in the TPM, a monotonic counter at `0x01A70010` and the record of its begin at `0x01A70011`
   ([0094](0094-one-state-model.md)'s table), so that a record put back after a password change does
   not open with the password before. A manifest beside them, `manifest`, lists each record by the
   SHA-256 of its text -- one state, or two while a change is under way -- and the count its anchor
   was asked to reach as it was written, under HMAC-SHA-256 with the persons' records' key: derived
   from the machine's unlock key K under its own label (`atomos persons' records`) by the keyring,
   which opens K, and handed to the login daemon alone. Each change lists the record's state before
   and after it, raises the anchor, writes the record, lists the state after alone and raises the
   anchor again: cut off anywhere, the manifest takes what the files are. A record in no state the
   manifest lists is refused before any password is tried with it; a manifest behind its anchor,
   carrying a count while the anchor was never begun, or carrying the begin itself -- the first
   manifest is written after the begin, one count above it, as anyone who reaches the TPM can write
   the begin's record --, is refused; neither is repaired. A record gone
   is no copy put back, and a new one is made as before. The naming key lies outside the manifest:
   its file put back names the records it named, and every record is held by the manifest. Collection keys are wrapped to every current device of every
   member and to every member's recovery key, each wrap naming its recipient's suite from a closed list
   (today HPKE ML-KEM-1024 + P-384, HKDF-SHA-384, AES-256-GCM); synchronised entries are sealed with
   AES-256-GCM under a key derived once per entry with a fresh salt drawn inside the seal; signatures
   are RFC 10073's composite. No algorithm is negotiated.
5. **Identity never receives the login password.** It verifies it by SCRAM-SHA-256 (RFC 5802, RFC 7677)
   with `tls-exporter` channel binding (RFC 9266), the verifiers made by the client. OPAQUE would also
   stop offline guessing from a transcript, but needs a construction OpenSSL lacks; a port of it is the
   owner's decision (CONTRIBUTING §4), not taken here.
6. **Synchronisation, devices and recovery** as passwordmanagerdesign designed them (the chain kept by
   Identity without reading it, rollback refused, forks proved, acknowledgements, roles, enrolment from
   an enrolled device by commit-then-reveal), with: roster entries that name their device kind, an
   atomos machine bound to its device key (0291); a machine the project revokes (00-revocationway's one
   revocation) leaving every person's roster by itself, a revocation never adding; a new device
   receiving items 24 hours after its approval, or at once with the recovery code; re-rooting without
   the old code at once when two devices that are not revoked confirm and every recent revocation was
   signed by one of them, otherwise after a 30-day quiet period and a 7-day announced wait; a revoked
   device delaying a re-root at most once; no collection key ever wrapped to a replaced root; every live
   record sealed again after a re-root or a loss; and **starting over** (a new empty root after 30 days
   announced, opening nothing old) for a person with neither code nor device. When two parties both
   hold a device and the password, the paper code is the only tiebreak. **Amended 2026-12-31** (the
   owner, voice, 2026-12-25: D-20261225-0833, -0837 and -0844-2; block credentialsync): passwords are
   never synchronised from device to device -- no direct exchange between devices and no post box --;
   the synchronising goes through the control plane and Identity alone, a service chosen in addition,
   and a device changes items offline, merged through the server later. The chain is a crate of its own,
   `atomos-collection`, generic over what its records hold and without input or output: the person's
   credentials its first user, the settings' synchronisation its second, and no code of either in it. A
   collection's chain is a log of atomos-ledger (0307): each batch one entry of it, the order, a
   rollback and a fork the ledger's checkpoints and proofs, the checkpoint signed by the device that
   appends, a pruning statement carried out by the ledger's pruning; the chain keeps no hash chain of
   its own. Review H3's "headers kept for good, payloads pruned" is held by the ledger's tree and the
   checkpoints the devices pin: a pruning takes whole batches away, headers with them, through the
   ledger's pruning (`Log::prune`, as brief item 10 names it), and what stood below its minimum stays
   proven by the tree's hashes every later checkpoint signs and by the checkpoints each device holds,
   not by headers kept.
7. **One recovery engine** (`atomos-recovery`) makes, words, shows, confirms, prints, enters, verifies,
   replaces and records every recovery code atomos has: the project's recovery key, a person's recovery
   code, the release root. One format: a header naming kind, version and language, 24 words of 11 bits
   and 3 Reed-Solomon check words over GF(2048) bound to the header, from BIP-39's English or dys2p's
   German list; the kind and the scope bound into the check and the derivation, so a code opens only its
   own thing; printing only as a secret job held in memory (a person's code never on a network printer),
   else a blank sheet filled in by hand. A person's recovery code is required from the first item the
   person stores: every save opens the ceremony until it exists, and nothing synchronises before it.
   Nobody and no window asks for a code; the person opens recovery themselves.
8. **The command line first.** `credentials`, a program of the person's own on 0285's grammar, writes
   the person's own data through the store (OWN-3 concerns machine state, which the project writes; a
   person's secrets the project must never write). Secrets reach programs by a descriptor handed to a
   named child, a credentials directory, the protocol helpers of git, Docker, kubectl and AWS, or an
   agent; never by argv, an environment value, a pipe or a plaintext file. The tool is setgid to an
   empty group so the store can tell it from a program that only bears its name. One release, one
   dialog; no time window per terminal, app or unit; none under `--yes`, none to a remote session.
9. **Leaked passwords.** A value chosen through atomos (the generator, a change of password, after 1.0 a
   form before it is sent) is judged by atomos-password-policy and refused when listed; a value that
   already exists elsewhere is taken in, marked leaked, shown at every use with the site's change address
   until it changes.
10. **Chromium.** Every policy settable through its module's managed policy file, never by changed code;
    refused outright: its own password manager, passkeys and card autofill, remote debugging, other
    native-messaging hosts (atomos has none, before or after 1.0: 2026-12-29, D-20261229-1822), a
    forced extension with any access to pages or a permission off the allow
    list, clipboard reading for sites, remote-desktop WebAuthn origins, the Enterprise Connectors,
    atomos's own extension switched off (struck 2026-12-29: there is no such extension, D-20261229-1822);
    a project root only with name constraints (recommended, not yet answered: the study's question 3);
    every other weakening acknowledged; the start arguments
    atomos's own; each new Chromium version's policies classified before its build passes. The table
    is below. Passkeys through the virtual security key (M22.235, M22.236) before 1.0; passwords by the
    extension after 1.0, by the dialog's one-paste copy (a key-press paste into the focused window) until
    then; the Safe Storage key from the store. **Amended 2026-12-29** (D-20261229-1822; the owner's
    D-20261227-0926-3 before it): no extension ever carries passwords; the browser fills, saves and
    updates logins from the store by itself, and the dialog's one-paste copy serves the other programs.
11. **Hardware keys.** Real security keys and smart-card readers are given to Chromium's app unit and the
    store's token client, not to every program of the session; the person grants a key in the dialog to
    one program until the screen locks or the key is unplugged, or to the session for ten minutes. The
    store uses them for SSH `sk` keys and as presence in the dialog; PIV through an own CCID reader after
    1.0. A security key does not unlock the store (dropped 2026-12-18, unchanged).
12. **After 1.0.** No code that handles keys is served by Identity; the web app is the signed extension's
    own pages; phones by a native app (recommended, not yet answered: the study's question 1)
    (**amended 2026-12-29**, D-20261229-1822 and D-20261229-1816: neither is built, before or after 1.0;
    the study's question 1 has nothing left to answer); image
    projects synchronise and share through any store the person names, which reads nothing
    (recommended, not yet answered: the study's question 2); the clients' signing key is a release key
    apart from Identity's, each release logged publicly (**amended 2026-12-29**: with no extension and
    no phone app, it has no client left to sign). Also after 1.0, as the study proposes them: an
    own CCID reader for PIV and OpenPGP cards (point 11), real security keys reaching Chromium through
    the dialog instead of directly, the protected dialog at a text console, and a PKCS #11 module through
    which foreign programs use the store's keys without receiving them.
13. **Second factors.** Identity is the verifier and relying party (D-20261223-0733-2); the person's store
    is the authenticator for sites, Identity's included.
14. **Stated residuals.** An administrator who changes Identity's or the image's code captures the
    password, and with the device opens the store. Whoever holds Identity's database guesses the password
    offline at PBKDF2's cost; the TPM still guards the store. Everything at the command line is a hurdle
    against another program of the person's (Q-575). One-paste has no origin binding before the
    extension (**amended 2026-12-29**, D-20261229-1822: one-paste binds no origin at all, since no
    extension comes; filling bound to an origin is the browser's own, D-20261227-0926-3). A locked
    running machine holds S.

## Chromium's table

The module's refused keys are a closed type (a key it names cannot be written by a project), held by a
partition test; every policy of a new Chromium version is classified before its build passes.

| Policy or switch | Verdict | Reason |
| --- | --- | --- |
| `PasswordManagerEnabled`, `PasswordManagerPasskeysEnabled`, `AutofillCreditCardEnabled` true | **refused** | a second store of the person's secrets |
| `RemoteDebuggingAllowed` true | **refused** | a debugging port reads every page and every password typed |
| `NativeMessagingUserLevelHosts` true; any native-messaging host but atomos's (atomos has none, before or after 1.0: 2026-12-29, D-20261229-1822) | **refused** | another host reaches an extension's messages |
| `ClipboardAllowedForUrls`; a `DefaultClipboardSetting` that allows | **refused** | sites reading the clipboard read a pasted password |
| `WebAuthenticationRemoteDesktopAllowedOrigins` | **refused** | a remote party asserts passkeys |
| the Enterprise Connectors, where compiled in | **refused** | page and file content to a third party |
| a forced or `normal_installed` extension with any permission off the allow list (host access, content scripts, `clipboardRead`, `webAuthenticationProxy`, `desktopCapture`, `tabCapture`, `debugger`, `nativeMessaging`, `scripting`, `webRequest*`, `declarativeNetRequestWithHostAccess`) | **refused** | it reads what is typed and filled; a forced extension only as a CRX file in the project whose manifest the build reads |
| atomos's own extension blocked or unforced (after 1.0) | struck 2026-12-29 (D-20261229-1822) | there is no extension of atomos's own, before or after 1.0; the browser fills logins from the store itself |
| `CACertificates` and project roots without name constraints | **refused if the owner answers the study's question 3 "yes"** (recommended, not yet answered), in Chromium and in the system store | an unconstrained root intercepts every site |
| developer tools, Google sign-in or sync, Safe Browsing's level, TLS or CT relaxations, third-party cookies, a sensitive permission | **acknowledged weakening** | the project's choice, said at its line and at every build until acknowledged |
| `--password-store`, `--load-extension`, `--remote-debugging-*`, every start argument | **atomos's own** | no field writes them |
| a policy new in a Chromium version | **classified before its build passes** | refused, acknowledged or free |

## Rows

New, at 0 % (before 1.0 unless marked): M4.166 recoverycode, M6.36 storekey, M6.37
identitypasswordproof, M21.49 networkitems, M22.329 credentialcli, M22.330 credentialagent, M22.331
securitykeys, M22.332 issuedcertificates, M22.333 onepaste, M22.334 credentialsapp, M22.335
secretprint; after 1.0: M22.336 webextension, M22.337 phoneapps, M22.338 ccidpiv, M22.339 ctapproxy,
M22.340 consoledialog, M22.341 pkcs11module, M6.38 synctransport. **Amended 2026-12-29:** M22.336 and
M22.337 are dropped (D-20261229-1822, D-20261229-1816).

Amended where they stand (dated 2026-12-24): M6.27 (S, a second blob beside K, never escrowed; a
password changed elsewhere asks once for the previous one), M10.16 (K's escrow never reaches the
store), M12.4 (the Secret Service a front end without keys of the person's store).

Rows not yet on develop when this record was written take these amendments where they stand once they
are (dated 2026-12-24): M22.232 as the block keyringaccount writes it, the others as the roadmap's
reconciliation of 2026-12-23 (plancurrent) wrote them. Days are the briefs' estimates; "as written"
keeps the row's own. The carrier is the block that amends the row in place: each builder's brief for its
own row, the addenda of keyringaccount, passkeystore and passkeydevice for theirs; M22.233 and M22.273
have no builder before 1.0, so the fold that lands plancurrent's rows on develop (foldh, 2026-12-24) applies
these two.

| Row | Carrier | Days | Now |
| --- | --- | --- | --- |
| M22.266 | credentialmodel | 5 | every kind of a person's secret, its release class as a type, collections with admitted device kinds, origins, the generator, one-time codes and leaked marks, as a pure crate |
| M22.268 | credentialstore (was credentialservice; with M12.4) | 8 | the one key holder, `atomos-credentials-store@<uid>` under its own account: items in chains, release classes, the dialog's forms, the record of uses, and the Secret Service as a front end without keys |
| M22.270 | credentialsync | 8 | the collection chain: device-signed entries sealed under single-use keys, wraps naming their suite, admitted device kinds, rollback and forks detected, commit-then-reveal enrolment, roles, acknowledgements, recovery, re-rooting and starting over, as a pure crate |
| M6.33 | identitycredentials | 5 | Identity keeps persons' chains, rosters, roots and enrolments without reading them, releases a new device's wraps after their time, and binds a start-over root |
| M22.272 | credentialdevices | 7 | synchronisation on the desktop: the transport without keys, adding a computer, recovery, re-rooting, starting over, revocation by the person and by the project, Settings' page |
| M22.273 | foldh, landing plancurrent's rows (browserbridge is held until 1.0) | 0 (after 1.0) | **after 1.0** (D-20261224-0120-3): the atomos extension and the native messaging host; dropped 2026-12-27 (D-20261227-0926-2, D-20261227-0926-3), and after 1.0 too: D-20261229-1822 |
| M22.275 | safestorage | 2 | Chromium's Safe Storage key from the person's store, an owner item of Chromium's unit; `--password-store=basic` gone |
| M22.277 | credentialexchange | 5 | import and export: CXF 1.0, CSV, KDBX 4, PKCS #12, OpenSSH private keys, one importer parsed outside the store, two export forms (point 2) |
| M22.279 | credentialsharing | 4 | collections shared between persons: managers, members, roots pinned and verified, new keys on removal; no used or owner item in a collection admitting other device kinds, no network shared |
| M22.281 | credentialhealth | 1.5 | leaked, reused and weak passwords and the address to change each |
| M22.232 | keyringaccount (its addendum) | as written | the person's store and its front end under accounts of their own, by one unit template |
| M22.235 | passkeystore (its addendum) | as written | a passkey is a `used` item of the keys collection: the signing call takes the dialog's grant and returns an assertion, and no function returns the key |
| M22.236 | passkeydevice (its addendum) | as written | real security keys follow M22.331's rule: only Chromium's unit and the store's token client reach them |
| M22.233 | foldh, landing plancurrent's rows (keyringconsent withdrawn) | closed | folded into M22.268 (consent for another owner's item) and M22.277 (export and import); its restore "with the person's key" contradicted C1 and becomes a restore test with the recovery code |

**Amended 2026-12-29** (D-20261229-1822, D-20261229-1816; point 3): with one device kind, the device
kinds M22.266's collections and M22.270's chain admit are an atomos machine alone, and M22.279's rule for
a collection admitting other device kinds meets no such collection; the kind stays a field of the
enrolment and of the roster entry.

## Consequences

- 0274 amended (dated): its `secrets` row takes no project grant, on any machine (point 2).
- 0242 amended (dated): point 3 (no project grant of a person's secrets), point 1 (the store a system unit under its own account; the Secret Service a
  front end), point 4 (the store's format is the chain; items carry kind, owner, class), point 5 (S, not
  derived from K, never escrowed; *amended 2026-12-30*, D-20261230-0108-4: S and K both derived from
  the person's one record R, neither from the other; S never escrowed), point 6 (an owner receives its own item without asking; a release to
  any other program goes through the dialog, only where the item's class allows it; nothing to "unlock"
  beyond the login), point 10 (network secrets are items owned by the Network Manager).
- 0245 point 2 amended (dated): a person's Wi-Fi passphrase or 802.1X credential is a synchronised
  `network` item with its profile fields, a `WireGuard` key a bound `network key` item, open networks
  bound; each machine's Network Manager derives the profile from a synchronised item after that machine
  confirms it once. 0243's and 0245's "keyring" for a person's secrets reads "the person's store".
- 0060 amended (dated): the project's recovery key is written in the engine's words; its reasons against
  BIP-39 are answered (licences on the allow list, a guaranteed check of three words, completion after
  four letters).
- 0270's row of the Secret Service amended (dated): its store key is S (point 4).
- M6.27 amended (dated): a second wrapped blob, S, unwrapped beside K and never escrowed. M10.16 amended
  (dated): K's escrow never reaches the store. *Amended 2026-12-30* (D-20261230-0108-4): no second
  blob -- one record R per person and machine, S and K derived from it (point 4).
- decided.md "### Chromium" amended (dated): trap (2) is the Safe Storage key from the store; "a policy
  file of the operator's own ... overrides everything" becomes the module's typed policies with the
  table above. decided.md's line that person certificates are gone: issued certificates per device
  return as items.
- Identity's password verification changes to SCRAM (row M6.37).
- The dropped row "FIDO2 wrapping of persons' data" stays.
- 0285 gains the verb rows `status`, `generate`, `run`, `import`, `export` and a widened `restore`, and
  owncli's OWN-3 its note (point 8): neither text was on develop when this record was written, so the
  block that lands it, or else M22.329 (credentialcli), writes them.
- 01-secondvault: "people's keys" never means persons' secrets in the vault.

## Alternatives considered

- **Application secrets local and credentials synchronised as two things** (passwordmanagerdesign): the
  division Nick refused.
- **The store key derived from K:** K's escrow would open the store, against C1. *Amended 2026-12-30*
  (D-20261230-0108-4): the reason fell with K's escrow (D-20261225-0846); S is still not derived
  from K, but S and K side by side from one record R. A record of S alone beside K's -- the form the
  block storekey first built -- was dropped: two records of one person, each to seal anew at every
  change of password and to recover apart.
- **A dialog that may release anything once confirmed:** a careless "Allow" hands over a Safe Storage key
  or a passkey's private key; classes as types make it impossible.
- **A consent window per terminal until lock** (sudo's, 1Password's): every program started in that
  terminal, and any program that asks the terminal to open a tab, would sign without the person.
- **Plain web vault served by Identity:** whoever holds the server reads every password at the next
  unlock (the vendors' own words); refused.
- **OPAQUE for Identity's password check:** stronger against a recorded transcript, but a port of a
  construction OpenSSL lacks; the owner's to grant.
- **AES-256-GCM-SIV in the synchronised chain:** no browser has it and none plans it; a single-use key
  makes nonce misuse impossible, so GCM costs nothing.
- **BIP-39 as it stands** (8-bit checksum, language in the seed) and **Bech32m for everyone** (no error
  location, no words to read aloud): the engine's format answers both.
- **Environment variables for secrets** (`op run`, `bws run`): inherited by every child and readable for
  the process's life; refused.
- **A security key unlocking the store:** dropped by the owner on 2026-12-18.
