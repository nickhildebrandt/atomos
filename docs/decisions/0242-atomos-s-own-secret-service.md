# 0242 — atomos's own Secret Service

**Date:** 2026-12-21 · **Status:** proposed (block secretservice,
2026-12-21: M12.4's first slice) · **Paragraphs:** §3, §5, §7 · rulebook
R22.35, R22.58 · roadmap M12.4, M21.31, M22.2, M6.27 · desktop-quality
SE-34 · decisions [0032](0032-networkmanager-asks-the-keyring.md),
[0150](0150-atomos-dbus.md), [0216](0216-a-peer-s-identity-by-its-pidfd.md),
[0228](0228-the-d-bus-broker-s-core.md) · **Amended by:** [0316](0316-a-person-s-credentials.md),
[0156](0156-simplification-audit-first-measured-cuts.md) (2026-12-27),
D-20261229-0227 (the owner, 2026-12-29: no form of GNOME's or Debian's for
its own sake; 2026-12-31: point 10's interface with NetworkManager's
attributes superseded, below)

> **Amended 2026-12-31** (block nmformsout; the owner's principle
> D-20261229-0227: no form of GNOME's or Debian's for its own sake, where
> neither Chromium's engine nor a published standard that foreign programs
> need asks for it): **point 10's interface is superseded whole** by the
> item that 0316's amendment below makes of a network secret, and
> REQ-SECRETS-28, which required the interface, with it. The interface --
> the desktop's network agent storing a person's network secret through
> the API on the provider's socket, with NetworkManager's attributes
> (`xdg:schema` = `org.freedesktop.NetworkManager.Connection`,
> `connection-uuid`, `setting-name`, `setting-key`) -- kept a secret
> findable by NetworkManager's own secret agents and libnm's clients. No
> such agent ships (neither GNOME Shell's nor nm-applet), no program atomos
> ships stores or reads a network secret through the Secret Service, and
> no network agent of the person's is built (12-networksecrets: the
> Network Manager asks the protected dialog). A person's network secret
> has one form, the one [decision 0316](0316-a-person-s-credentials.md)
> gives point 10 (its points 1 and 3): an item of the person's store that
> the Network Manager owns -- a Wi-Fi passphrase or an 802.1X credential a
> synchronised `network` item, a `WireGuard` key a bound `network key`
> item --, asked for by 12-networksecrets and kept by 37-networkitems
> (roadmap M21.49). REQ-SECRETS-50, the Secret Service holding a person's
> Wi-Fi secrets for the network agent, is superseded with REQ-SECRETS-28,
> and so is REQ-NET-712, the Network Manager asking that agent for a
> secret from the Secret Service.
>
> **Amended 2026-12-24** by [decision 0316](0316-a-person-s-credentials.md)
> (accepted; the design of the study personalsecrets, following the
> owner's orders D-20261224-0120-3, D-20261224-0120-4 and
> D-20261224-0138 of 01:20 and 01:38): the Secret Service becomes one
> front end of the person's store, which keeps every secret of a person.
> - **Point 1:** the keys and the store are held by
>   `atomos-credentials-store@<uid>`, a system unit under an account of
>   its own that parses nothing a foreign peer dictates; the Secret
>   Service is a front end without keys under an account of its own, a
>   trusted deputy that passes each caller's pidfd to the store.
> - **Point 3:** no project grant reaches a person's secrets, in any form:
>   0274's `secrets` resource is the person's consent alone on every
>   machine, and the project's table holds no line naming it (C1; 0316
>   point 2). An asked item's grant to another program is the person's, given
>   once in the protected dialog and lasting for that item and that app's
>   identity until withdrawn, "only this time" beside it; it falls when the
>   app's identity changes, and used, owner and never items are never granted
>   (0316 point 2, D-20261224-0557-2).
> - **Point 4:** the store's format is the chain of 0316 (points 3 and 6), the
>   same for synchronised and bound items; an item carries its kind, its
>   owner and its release class.
> - **Point 5:** the store's key is S, random per person and machine,
>   unwrapped by the login daemon from a blob of its own beside K and never
>   escrowed; nothing of the store derives from K (C1: nobody but the
>   person reads their passwords, an administrator neither). Changed
>   where it stands.
> - **Point 6:** an item's owner receives its own item without asking; a
>   release to any other program goes through the protected dialog, and
>   only where the item's release class allows it; there is nothing to
>   unlock beyond the login.
> - **Point 10:** a person's network secrets are items of the store owned
>   by the Network Manager and never given to another program: a Wi-Fi
>   passphrase or 802.1X credential a synchronised `network` item, a
>   `WireGuard` key a bound `network key` item (roadmap M21.49).

## Context

A desktop's programs keep their passwords, tokens and keys through the
freedesktop Secret Service API: libsecret, which nearly every GNOME program
and many others link, calls `org.freedesktop.secrets` on the session bus.
GNOME Keyring has been that provider. The owner chose a provider of
atomos's own (Q-366, 2026-12-18): in atomos-keyring's family of crates but
a process of its own for each person, unlocked with the session, the root
keyring kept apart, and secrets never on the session bus, which any
unconfined process of the person can monitor (R22.58, SE-34). The desktop's
network agent keeps a person's Wi-Fi secrets in it (M21.31).

Three facts shape the design:

- **The session bus is readable.** Any process of the person can become a
  monitor (`BecomeMonitor`, `dbus-monitor`, Bustle) and read every message
  on it, and logs of such captures end up in bug reports. A secret in a
  message is a secret in those logs.
- **libsecret speaks the bus and nothing else.** It opens a session with
  the provider -- `dh-ietf1024-sha256-aes128-cbc-pkcs7` first, `plain` if
  that is refused -- and reads secrets through it. A program confined by a
  portal reads its own secret through the Secret portal instead
  (`org.freedesktop.portal.Secret`), which hands it one key for its own
  local file and is the portal front end's to serve.
- **gnome-keyring is the specification in practice.** The specification
  leaves much open -- what a locked item answers, what an alias to nothing
  is, which public values a session takes. Clients are written against
  gnome-keyring. Its answers were recorded (gnome-keyring 48, every call of
  `tests/fixtures/gnome-keyring/make-fixtures.py`) and the provider is held
  to them, departing only where this decision says.

## Decision

1. **One program, `atomos-secret-service`,** a service of the person's own
   service manager, started for the bus name `org.freedesktop.secrets` by
   D-Bus activation. It is one thread: its session-bus connection, its own
   socket and each peer of the socket are waited on by one `poll(2)` and
   answered in order. The bus is spoken through `atomos-dbus` (decision
   0150); no libdbus, no zbus.

2. **Two ways in, one object model.** The same objects and methods -- the
   Service, its collections and aliases, items, sessions -- are served on
   two transports:
   - **the session bus**, for every libsecret client, where a secret is
     carried only encrypted to its caller's session (point 3);
   - **the provider's own socket**, `atomos-secret-service/socket` in the
     person's runtime directory, a D-Bus connection to a peer with no bus
     between (`atomos_dbus::peer_to_peer`: the EXTERNAL authentication, no
     `Hello`, no routing). The directory is `0700`, and the kernel's word
     on the peer (`SO_PEERCRED`) must be the person's, or the connection is
     refused. No monitor of the bus sees a message on it, so `plain` is
     spoken there. A client of the socket first makes sure the provider
     runs by calling it on the bus (`org.freedesktop.DBus.Peer.Ping` on
     `org.freedesktop.secrets`): the bus starts it, and the call is
     answered only once the socket listens.

3. **Which transfer is offered, and why.**

   | Algorithm | On the bus | On the socket | Why |
   | --- | --- | --- | --- |
   | `plain` | refused, `NotSupported` | offered | On the bus every monitor would read the secret: the specification lets a provider refuse an algorithm it does not support, and libsecret then tries the next. On the socket, the kernel's socket between two processes of the person is the confidentiality: the encryption would add nothing. |
   | `dh-ietf1024-sha256-aes128-cbc-pkcs7` | offered | offered | The one encrypted algorithm the specification defines and every client speaks. Diffie-Hellman in RFC 2409's 1024-bit group, HKDF-SHA-256 over the 128-byte shared secret (no salt, no info), AES-128-CBC with PKCS #7 and a fresh IV per secret. A standing exception of the cryptography policy (EX-5, a protocol whose peer dictates). |

   What the encrypted transfer protects against is a **reader** of the bus:
   a monitor sees both public values and the ciphertext, and would need a
   discrete logarithm in a 1024-bit group. It has no integrity (CBC is
   malleable) and no authentication; a **writer** cannot step between the
   two, as the bus routes by unique names nobody chooses. A peer's public
   value outside `2..=p-2` is refused: 0, 1 and `p-1` give a shared secret
   anyone knows (gnome-keyring 48 takes 0 and 1). The shared secret is
   derived from all 128 bytes, leading zeros kept; the known answers in
   `atomos_cryptography::secret_service` were computed independently of
   OpenSSL (appendix) and caught that the `openssl` crate's
   `Dh::compute_key` hands a shorter secret on with zeros after it, which
   would have made one session in 256 disagree with every client -- the
   key is derived through OpenSSL's `EVP_PKEY_derive` instead, asked for
   the group's full length (`EVP_PKEY_CTX_set_dh_pad`). Since decision
   0261 the group and the cipher are reached through
   `atomos_openssl::secret_service` alone, which takes no group and no
   cipher of a caller's.

   **How R22.58 holds: the owner's decision (c), 2026-12-22.** The
   boundary is the bus broker's policy -- no process of the person
   monitors the session bus -- plus access per app: each app sees only
   its own secrets, and an app reaching another's is asked of the person
   through the one consent dialog of every sensitive resource, the same
   as for camera and microphone, decided in the one permission store
   (queued as 12-permissions; no second store here). Apps are told by
   their sandbox, a service of the image by its unit, and a person's own
   unit or process gets consent only, as that model decides; point 9
   tells every caller by its unit now. The encrypted transfer stays
   because the standard's clients negotiate it; it stops a passive
   reader of the bus -- the breaker (point 9) proves that and no more --
   and is not the boundary. Confined apps reach neither the bus's
   provider nor its socket, and read their own key through the Secret
   portal (point 8). **Built so far, and the threat still open:** the
   access per app waits for the permission store and is the next commit
   after it; until then nothing is locked and nothing prompts (point 6),
   and any unconfined process of the person can call `GetSecrets` and
   read every secret, as with gnome-keyring once it is unlocked.

4. **Kept sealed, the root keyring apart.** The store is one file,
   `atomos-secret-service/secrets` in the person's data directory, sealed
   with `atomos_cryptography::seal` (AES-256-GCM-SIV) and bound to its
   magic line `atomos secret store, each secret sealed\n`. Inside it is the provider's own
   format: little-endian counts and length-prefixed fields, every map in
   order and nothing twice, so that each store has one writing and a
   store read is written again as the very same bytes (the fuzz target
   `read_secret_store` holds it). Each secret inside is sealed on its own
   with the same key, bound to `atomos secret store: a secret\n`, held so
   in memory, and opened into secret memory only while an answer takes it;
   the magic line says that form, with no number (Q-535), so a file of
   the earlier one, its secrets in the clear inside the seal, is refused as no store
   *(amended 2026-12-27, decision 0156, item 4)*. It is written whole beside the old
   file -- by atomos's one replacement since 2026-12-24
   (`atomos_syscall_process::replacement::replace`, CONTRIBUTING §5d rule 52; once
   `secrets.new`) -- synced, renamed over the old file, and the directory
   synced -- within
   the call, before its answer is made, so that a change its caller is
   told of is on disk. A change that cannot be kept is undone, the store
   in memory again the bytes last kept, and the call is answered `Failed`
   with nothing signalled. Its bounds:

   | Bound | Value |
   | --- | --- |
   | A secret | 64 KiB |
   | A text (label, attribute, content type) | 4096 bytes |
   | Attributes of an item | 64 |
   | Items in every collection | 10,000 |
   | Collections, and aliases | 64 |
   | Confined apps' secrets | 4096 |
   | Sessions of one caller, and in all | 64, 1024 |
   | Secret bytes in one answer | 1 MiB |
   | Connections to the socket | 64 |

   The machine's root keyring (`atomos-keyring`, its vault) shares
   nothing with it: another process, another user, another file and
   another key. The crate does not depend on the vault.

5. **Unlocked with the session.** The store's key is to be handed over by
   the login daemon at login: S, a key of its own unwrapped beside the
   person's key K and never escrowed, nothing of it derived from K
   *(amended 2026-12-24, decision 0316, point 4)*, never the login password (the login research rejected unlocking with
   it). The login daemon exists (M22.16) but hands over no key yet; until
   it does, a stand-in sits behind the same function (`unlock::kept`): a
   random 32-byte key in the file `key` beside the store, `0600`, made at
   the first start -- written whole to `key.new`, synced, linked as `key`
   (never replacing one) and the directory synced, so that no start leaves
   a key file short of a key. **The stand-in protects the store only as
   far as the disk beneath it is encrypted**: anyone who reads the
   person's files reads the key with the store.

6. **Nothing is ever locked, and nothing prompts.** A session is unlocked
   from its start; `Locked` is always false, `Lock` answers that nothing
   was locked, `Unlock` that every object named that is there is
   unlocked, and every prompt path is `/`. A provider that unlocks with
   the session has nothing to ask the person.
   The departures from gnome-keyring this makes, each held in the oracle
   test: an item of a collection gnome-keyring had locked still answers;
   an alias is set and taken away, and one naming no collection is refused
   with `NoSuchObject`; an item is deleted without a prompt.

7. **Sessions are their opener's.** A session answers only the
   connection that opened it, and closes when it leaves (the bus's
   `NameOwnerChanged`, or the socket's peer hanging up). Another caller
   naming it is answered `NoSession`. A session's number is the next no
   open session holds: once the numbers wrapped, none replaces another's.

8. **The Secret portal's back end.** The provider serves
   `org.freedesktop.impl.portal.Secret.RetrieveSecret` on
   `/org/freedesktop/portal/desktop`, and answers it only to the portal's
   front end: a caller told (point 9) to be the person's process in
   `session.slice/atomos-portal.service`. Each confined app's secret is 64
   random bytes, kept in the store beside the items but never one of them
   -- no client of the API lists or reads it -- and written into the
   descriptor the front end passes, never into a message; a secret made is
   kept on disk before it is written there, as an app keeps its own
   secrets under it.

9. **Who asked, told by its process; the breaker.** Every caller is told
   by the unit of the person's service manager its process runs in, read
   from a pidfd: the bus's (`GetConnectionCredentials`' `ProcessFD`) for a
   sender, the kernel's (`SO_PEERPIDFD`) for a peer of the socket, placed
   by `atomos_peer::unit::placed` and still alive once read (decision
   0216). No new system call is used: the bus and the socket hand the
   pidfd over, and atomos-peer reads `/proc/self/fdinfo` and the process's
   `cgroup` file, as it does for the portal's front end (decision 0227). A
   sender is told at its first call and remembered until its name leaves
   the bus (at most 4096 at once); a peer when it connects. A process the
   bus hands no pidfd of, or that runs as another user, is told as such --
   never by a process number -- and what could not be told is not
   remembered: the next call asks again. *(Since 2026-12-29: a sender of
   another user, and one whose user the bus did not say -- it handed no
   pidfd, or did not answer `GetConnectionCredentials` within the
   provider's patience --, is refused every call with `AccessDenied` and
   said in the journal as `secret-service-caller-refused`, the person's-user
   bound of [0216](0216-a-peer-s-identity-by-its-pidfd.md) as amended that
   day; the socket admits the person's user alone by the same bound.
   Neither is remembered: the next call asks again.)* A caller refused the portal's
   back end is said in the journal too. Every secret handed out or kept is said in
   the journal by its label, its collection and to which program by its
   unit and connection -- never the secret. The test
   `a_secret_stored_on_the_socket_and_read_on_the_bus_never_crosses_the_bus_unencrypted`
   is the breaker of R22.58: a monitor of a real bus (`BecomeMonitor`)
   records everything while a secret is stored on the socket and read on
   the bus, and finds the secret in none of it -- and finds the item's
   attribute, the control that it saw the traffic.

10. **The network agent's interface (M21.31).** *(superseded 2026-12-31,
    D-20261229-0227, by the item decision 0316 makes of a network secret:
    the amendment at the head.)* The desktop's network agent (lane `wifi`)
    keeps a person's network secrets in the provider through the standard
    API on the provider's socket, as point 2 says:
    - `OpenSession("plain", "")` on `/org/freedesktop/secrets`;
    - to store: `CreateItem` on `/org/freedesktop/secrets/aliases/default`
      with the label the person reads, the attributes `xdg:schema` =
      `org.freedesktop.NetworkManager.Connection`, `connection-uuid`,
      `setting-name` (as `802-11-wireless-security`) and `setting-key` (as
      `psk`), the secret, content type `text/plain`, and `replace` true;
    - to read: `SearchItems` with `connection-uuid` and `setting-name`,
      then `GetSecrets` of the items found;
    - to forget a connection: `SearchItems` with `connection-uuid`, then
      `Delete` on each item.

    These are the attributes NetworkManager's own agents and libnm write,
    so that a secret kept by one is found by the other.

## Alternatives

- **gnome-keyring**: it speaks `plain` on the bus to whoever asks for it,
  its prompts are GNOME Shell's, and it unlocks with the login password
  through PAM -- each against a decision of the owner's.
- **Sharing code with atomos-keyring**: the keyring serves the machine's
  vault to root's services; its storage, key, callers and NetworkManager
  agent (being removed, M21.25) are none of a person's. What the two share
  -- sealing, random bytes, D-Bus -- is already shared, in
  `atomos-cryptography` and `atomos-dbus`. Nothing of the keyring was moved
  or changed.
- **Refusing every secret on the bus**: point 3.
- **The encrypted transfer on the socket alone**: it would add nothing
  there, and on the bus it is what clients speak.
- **One file per collection, or SQLite**: one sealed file is written whole
  in a few milliseconds at the bounds above, and has no partial state.

## Consequences

- Programs confined by a portal read their own key through the portal;
  unconfined programs read their secrets on the bus, encrypted, and the
  journal says which program read which secret.
- The stand-in key is the provider's weakest point until the login
  daemon's hand-over (M6.27, M22.16; M6.36 since 2026-12-24, decision
  0316).
- Until access per app is built on the permission store (point 3), any
  unconfined process of the person reads every secret through the API,
  as with gnome-keyring once it is unlocked: the journal names it by its
  unit, and nothing refuses it.
- **The portal's judgment is a hurdle against the person's own
  unconfined processes, not a boundary** (as decision 0216 says of every
  judgment within one user): the person's service manager delegates its
  control groups to the person, so such a process can write itself into
  the front end's group and then, through a connection it opens there,
  read any confined app's portal secret. A confined app cannot. Pinning
  the front end's program (its executable, read through the pidfd) is a
  row of its own.
- A change is undone to the bytes last kept, which the provider holds in
  memory, wiped when replaced: at the bounds above a second copy of the
  store's size. And a change whose file was renamed into place but whose
  directory could not be synced is answered `Failed`, though it may be on
  disk: after a crash before the next change is kept, it can come back.
  Of telling a caller a change was kept that a crash then loses, and
  telling it one failed that a crash may bring back, the second is chosen.
- A caller is told once a connection: a process that moves itself into
  another unit afterwards keeps what it was told for that connection.
  Moving grants nothing a process of the person's could not take with a
  new connection (the hurdle above), and telling each call would cost a
  question to the bus every time.
- A caller on the socket that never finishes authenticating holds the
  provider's one thread for up to two seconds, and one that never reads an
  answer for up to 25 seconds; a person's own process can also open
  sessions until the bound of all is reached, and a store as large as the
  bounds allow is several gigabytes, rewritten whole on each change. A
  person's own process can slow or starve the person's provider, which it
  could also simply stop; queued, non-blocking answers and a bound on the
  store's whole size are left as rows.

## Appendix: the known answers

Computed with Python's own integers, `hmac` and the `cryptography`
package's AES, independently of OpenSSL's Diffie-Hellman:

```python
import hashlib, hmac
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives import padding
P = int("FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD129024E088A67CC74"
        "020BBEA63B139B22514A08798E3404DDEF9519B3CD3A431B302B0A6DF25F1437"
        "4FE1356D6D51C245E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7ED"
        "EE386BFB5A899FA5AE9F24117C4B1FE649286651ECE65381FFFFFFFFFFFFFFFF", 16)
def private(label):
    return int.from_bytes(hashlib.sha256(label).digest() * 4, "big") % P
def key(shared):
    prk = hmac.new(b"\0" * 32, shared.to_bytes(128, "big"), hashlib.sha256).digest()
    return hmac.new(prk, b"\x01", hashlib.sha256).digest()[:16]
a = private(b"atomos secret service, the provider's private key")
b = private(b"atomos secret service, the client's private key")
A, B = pow(2, a, P), pow(2, b, P)
k = key(pow(B, a, P))
padder = padding.PKCS7(128).padder()
plain = padder.update(b"correct horse battery staple") + padder.finalize()
encryptor = Cipher(algorithms.AES(k), modes.CBC(bytes(range(16)))).encryptor()
sealed = encryptor.update(plain) + encryptor.finalize()
# A client's value whose shared secret has a leading zero byte.
for i in range(2000):
    B2 = pow(2, int.from_bytes(hashlib.sha256(b"lead %d" % i).digest(), "big"), P)
    if pow(B2, a, P) < 1 << (127 * 8):
        k2 = key(pow(B2, a, P))
        break
```
