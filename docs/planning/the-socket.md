# The socket — how it is built

What is decided ([Q-143](decided.md#q-143--the-socket-interface), master
prompt §28): a local Unix socket, never TCP, through which a running machine
is given **additions** — a WireGuard peer, a firewall group's client — that
are **kept on the first pool** and **never over what the YAML declares**; a
name the YAML declares cannot be written, and one written that a later image's
YAML declares too **stops the keyring at boot**, as a name in both vault halves
does. `atomos` exports what was added as YAML, to fold back into the file. A
machine without a pool refuses writes and says why. It speaks **Varlink**,
systemd's interface description over a Unix socket; **root and the group
`atomos-admin`** may use it. A management interface that speaks to it later is
not part of atomos.

Two things are open: how an addition takes effect on the running machine
(Q-173), and what an addition says (Q-174).

## What is there to build on

- **The keyring** (`atomos-keyring`) is root, runs before NetworkManager, already
  speaks NetworkManager's D-Bus (its secret agent, decision 0032), and keeps
  the machine's runtime vault on the first pool (decision 0033) — the place
  additions are kept — and already stops at boot over a name in both halves.
  Its unit grants it no capability and local sockets alone
  (`hardening:confined/atomos-keyring.service`, 0.9).
- **A WireGuard access** is a NetworkManager profile with a section per peer
  ([wireguard](../modules/wireguard.md)). NetworkManager takes a profile
  changed over D-Bus (`Update2`), in memory — such a profile lives under
  `/run` — and the device the profile is active on takes the change when it
  is asked to (`Reapply`), not before (NetworkManager's release notes).
- **A firewall group** is a named set in the ruleset, `group.<name>`, and
  `group.<name>.bound` for clients bound to their hardware
  ([firewall](../modules/firewall.md)). The ruleset is one file,
  `/etc/nftables.conf`, loaded by `nftables.service` before any network
  exists — before any pool is mounted. `nft` takes an `include` with a
  wildcard that matches no file as no error (nft(8), "Include files").
- **A bound client's address** is a DHCP reservation in dnsmasq's
  configuration. dnsmasq reads a `--dhcp-hostsdir` directory's new and
  changed files as they appear, without a signal; a record taken away stays
  until it is reloaded (dnsmasq(8)).
- **systemd 257** brings `varlinkctl`, its own client: what the interface is
  held to — introspected, called, its errors read — as `nsupdate` holds the
  DNS update (§7).

## The order it is built in

1. **The interface**: `io.atomos.Additions` — list what was added, add a
   peer, add a client, take an addition back, and export them as YAML — its
   description in Varlink's own language, served by the keyring on
   `/run/atomos-keyring/additions`, `0660`, group `atomos-admin`; who asks is
   believed only as the kernel says (`SO_PEERCRED`), as the keyring already
   believes who asks for a credential. Held to `varlinkctl`.
2. **Kept**: in the keyring's subvolume on the first pool, beside the runtime
   vault; read at boot, before NetworkManager, and refused — the keyring
   stopping, saying which names — where the image's YAML declares one too.
3. **Taking effect** — as Q-173 answers.
4. **The group**: `atomos-admin`, a system group the build makes when an
   account names it in `groups`.
5. **The claims**: the socket is there, the group's and root's alone; a name
   the YAML declares is refused; an addition is there after a reboot; the
   prober asks that an added peer is answered for and an added client is let
   through (L4).

## Not here

What the YAML declares is never changed: no removal of a declared peer, no
change of a declared rule. A network, a route or a service is not an addition.
