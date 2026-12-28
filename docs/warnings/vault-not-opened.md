# vault-not-opened

**The machine's vault did not open: it runs without its secrets.**
· Category: security · Kind: [operational](README.md#four-kinds) -- said on
the machine and recorded in its journal, never acknowledged: it is what the
machine met at this start, not a state its configuration describes.

## What it says

`atomos-keyring` could not open the vault the image carries at this start,
and says why, at the critical priority, on the machine's console and in its
journal -- `warning[vault-not-opened]: ...` -- with the cause:

- **another Secure Boot state**: the seal is this image's, made for this
  machine under another PCR 7 -- a firmware update, a certificate enrolled
  in `db` or `dbx`, Secure Boot turned off -- told apart by the PCR 7 the
  seal records, its policy the proof; the line names both values;
- **the TPM opened nothing** for any other cause, said as it stands: no ESP
  keeps a seal that reads, a seal refused as not this moment's (another
  image's key, another TPM, one planted on the ESP), the image's PCR key or
  signature unfit, a TPM that did not answer, or a secret that is no unlock
  key;
- **the device's own key not whole on its ESP**, where a passphrase opens
  the vault: the passphrase is the image's, and no key wrap the boot set
  keeps opens with it to the device's key its master wrap opens with
  (D-20261224-0120) -- an installation cut short, or its files changed;
- **no key wrap opens with the image's key**, where a passphrase opens the
  vault: the passphrase is the image's, and none of the key wraps on the
  device's ESPs opens with it. Two causes look alike here, and the line
  names both, each with its way back: the vault was made anew since the
  device was installed -- the version before opens it, and a version on
  trial falls back to it -- or the key wraps on its ESPs were changed (the
  review of 2026-12-28, decision 0258);
- **a credential that does not open it**, a hypervisor's credential missing,
  nobody to ask, or a vault the image carries damaged.

The early unit, on a machine whose first pool is encrypted, says the same
of the early key that opens the device vault's and the journal's datasets
(Q-399): then the device vault is kept in memory and the journal in `/run`,
so the line is on the console and in the volatile journal of this start.

It is said at every start until the vault opens again. It stays on the
machine: the shipper of the journal is given its certificate by the
keyring, so it does not start while the vault is shut, and the line is read
on the console or in the journal there.

## Why it warns

Q-499 (the owner, 2026-12-16): failure is local -- a vault or a TPM that
does not open never takes the whole machine down. The verified image keeps
running **without secrets**: the LAN, DHCP, DNS, routing and the firewall
serve as ever; whatever takes a secret from the keyring -- WireGuard, a
credentialed PPPoE, an encrypted pool's datasets, the updater's receiver,
the services given a certificate of the internal CA -- does not start.
Exactly those units require `atomos-vault-opened.service` and start only
where the keyring's socket that gives secrets is there; nothing else does. So does the SSH host key's
agent, and with it SSH: **only the console reaches the machine** while it
runs so. The updater's receiver does not start either, so no update is
pushed to it and no report read from it, and the journal's shipper sends
nothing (above): each proves the machine to others with a key the vault
holds, and none is served without it (the coordinator's ruling of
2026-12-24 on Q-499). The time service keeps the clock: its NTS
servers' time is asked as ever. **The NTS key exchange it serves the networks
is closed** -- the keyring issues its certificate -- so it serves them plain
NTP alone, and the time they are given is **not authenticated**; the alarm
says so. A client that asks it for NTS is refused the key exchange, and a
request with a cookie is answered with the negative acknowledgement alone
(RFC 8915 section 5.7), which carries no time a client may take: nothing it
sends makes a client of NTS fall back to plain. A
router pair member's Kea, which wants its failover certificates and does
not require them, serves alone where it is the pair's primary and not at
all where it is the standby (decision 0128).

The machine is less safe than it looks while it runs so: a seal that no
longer opens may be a firmware update, or somebody who changed what the
machine boots. It is never worked around on the machine -- where the TPM
opens the vault, its passphrase is never asked for there (Q-484); where a
person types it, the console asks again at the next start.

On a version on trial (decision 0067) the cause decides. Another Secure
Boot state is the machine's, never the version's doing: the gate ends with
69, which its unit declares its success, what needs the vault is skipped by
its condition, no unit fails, and the version is marked good where
everything else holds -- atomos Setup, which recovers the vault, is reached
from it (decisions 0067, 0283). Every other cause may be the version's, or
not shared by the version before: the gate fails, which
`systemd-boot-check-no-failures` counts, and the version before is started
again -- it may well open the vault, and while the vault is shut only the
console reaches the machine (the coordinator's ruling of 2026-12-24 05:35).
Not told apart yet: a version signed under another `db` certificate than
the one the seal was made under moves PCR 7 too, and passes as the
machine's change (roadmap M7.34, open).

`atomos-vault-opened.service` gives its verdict once a boot: a keyring
started again by hand that opens the vault starts nothing that waits for it
until `systemctl reset-failed atomos-vault-opened.service` and a new start
of it -- or the next boot.

## What to do

Find the cause in the line, and in `journalctl -b -u atomos-keyring.service
-u atomos-vault-opened.service`; the line ends with the way back its cause
has.
Where the passphrase was missing or wrong -- a hypervisor's credential, or
one typed -- start the machine again with the right one. Where the
device's own key is not whole on its ESP, install the machine again with
atomos Setup, or recover its key from the escrow beside it. Where no key
wrap opens with the image's key, start the version before where the vault
was made anew -- this version's vault reaches the device by installing it
again with atomos Setup (D-20261224-0123) -- and otherwise, its key wraps
changed, install it again or recover its key from the escrow. Where it was a
firmware or Secure Boot change
you made, recover the vault through atomos Setup's `atomos machine
recover-vault`, from the escrow ([roadmap M8.24](../planning/roadmap.md)),
which seals it again to the machine as it boots now. Where nobody changed
the machine, treat it as tampering: take it off the network and look at what
it boots before you recover it.
