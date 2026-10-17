# 0040 — NetworkManager: who may drive it, before and after the cut

**Date:** 2026-10-17
**Question:** Cutting NetworkManager to atomos (§12e) sets `auth-polkit` to
`root-only`, `hostname-mode` to `none`, and leaves Wi-Fi alone where no network
is a WLAN. What may an account that is not root make NetworkManager do before
and after, and does anything else move?
**Answer:** **Before, every permission an ordinary account asked about was
`unknown`, and its requests were refused — because polkit is not on the
machine, not because anything said so. After, every one is a plain `no`.** The
request that matters most, turning the network off, is refused either way.
`systemd-analyze security` scores `NetworkManager.service` 3.1 under atomos's
drop-in either way, the daemon holds 19.5 MB either way, and the machine's name
stays the one its configuration gives it.

---

## Input

The configuration of measurement 0037, `sshbench` — one network joined by DHCP,
no WLAN — built `before` the cut and `after` it. NetworkManager as Debian 13
ships it, Linux 6.12.113+deb13-amd64.

## Hardware

As measurement 0037: two virtual processors (`-cpu host`, KVM), 2 GiB, QEMU's
user network, on an AMD Ryzen 7 PRO 8700G host with nothing else running.

## Method

A script on the host (`measure-nm.sh`) boots the disk as a snapshot, logs in as
the configuration's one account, and asks: `nmcli general permissions`;
`nmcli networking off`; whether `polkitd` exists; `systemd-analyze security
NetworkManager.service`; the daemon's `VmRSS`; `hostname` and `nmcli general
hostname`.

## Raw numbers

```
before  nmcli general permissions: 17 permissions, every one "unknown"
before  nmcli networking off: Error: ... Not authorized to enable/disable networking (exit 1)
before  polkitd: not on the machine; polkit.service inactive
before  NetworkManager.service exposure 3.1 OK; VmRSS 19544 kB; hostname sshbench

after   nmcli general permissions: 17 permissions, every one "no"
after   nmcli networking off: Error: ... Not authorized to enable/disable networking (exit 1)
after   polkitd: not on the machine; polkit.service inactive
after   NetworkManager.service exposure 3.1 OK; VmRSS 19540 kB; hostname sshbench
```

## What the numbers say

The refusal was already there, and for a reason nobody had written down: with
`auth-polkit=true`, NetworkManager asks polkit about every request that is not
root's, and with no polkit to answer, it refuses. A package that brought polkit
along — a desktop, a management agent — would have brought its rules too, and
some of those let a logged-in user change the network. `root-only` says the
same as before, by rule, whatever is installed.

## Conclusion

- **`auth-polkit=root-only`**: an `unknown` becomes a `no`.
- **`hostname-mode=none`**: no name taken from DHCP and no reverse lookup for
  one; nothing to measure on a machine whose name was never in doubt.
- **Wi-Fi unmanaged where no network is a WLAN** (CIS 3.1.2): this machine has
  no radio to show it on.
