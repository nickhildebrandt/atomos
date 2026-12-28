---
type: overview
---

# What atomos offers

atomos offers a fixed set of services, sorted into areas: what every
machine has, the atomos Management Plane, the base each site builds on,
the router, the services you choose one by one, the desktop and backup.
This page lists every service, what it needs and why, and which of
atomos's programs and units carry it. A service runs only where your
configuration writes it, and what a choice brings along comes with its
reason.
The division is the owner's, recorded as decision 0401; this page is its
table.

A service's name in a *Needs* column is another row of this page. A
service that needs nothing runs on any machine, alone.

## On every machine

Every machine has these. None of them can be deselected.

| Service | What it is | Needs, and why | Programs | Units |
| --- | --- | --- | --- | --- |
| `base` | The image's own system: its first process, its message bus, its links to the networks, its journal and its first start | nothing | `atomos-init`, `atomos-bus`, `atomos-bus-launch`, `atomos-network-manager` | `base.slice`, `workload.slice`, `atomos-setup.target`, `var-log-journal.mount`, `var-lib-systemd-timers.mount`, `debug-shell.service`, `dbus-fi.w1.wpa_supplicant1.service`, `dbus-org.freedesktop.nm-dispatcher.service`, `NetworkManager.service`, `wpa_supplicant.service`, `console-setup.service`, `keyboard-setup.service`, `getty@.service`, `serial-getty@.service`, `console-getty.service`, `container-getty@.service`, `emergency.service`, `boot-complete.target`, `systemd-boot-check-no-failures.service` |
| `firewall` | The firewall, closed from the start and opened only for what the configuration writes | nothing | none | `nftables.service` |
| `updates` | Updates with a way back: a newer version written into the free system slot, and the machine falling back when it does not start | nothing | `atomos-update`, `atomos-trial-generator` | `atomos-update-*` |
| `time` | The exact time, kept over NTS from servers of independent operators | nothing | `atomos-time` | `atomos-time.service`, `atomos-time-steer.*`, `atomos-time-wait.service`, `atomos-time-synchronised.*`, `atomos-time-retain-journal.*`, `var-lib-systemd-timesync.mount` |
| `vault` | The machine's share of the project's vault: the secrets this machine needs, sealed in its image and opened at its start | nothing | `atomos-keyring`, `atomos-device-signer` | `atomos-vault-*`, `atomos-early-key.service`, `atomos-early-unlock.service`, `atomos-keyring.service`, `atomos-ask-password-serial.service`, `var-lib-atomos\x2dkeyring-vault.mount` |
| `health` | The state of the hardware: disks, memory and temperature, watched and reported | nothing | none | `atomos-memory-errors.*`, `atomos-device-errors-*`, `atomos-sensors.service`, `smartd.service`, `smartmontools.service` |
| `zfs` | ZFS on every data disk, with its pools created at the first start, scrubbed and trimmed | nothing | `atomos-pools` | `atomos-pool-*`, `atomos-scrub-*`, `atomos-trim-*`, `atomos-zfs-arc.service`, `zed.service`, `zfs-zed.service`, `zfs.target`, `srv.mount` |
| `sleep` | The machine's power: its power profiles, a low battery's hold of power-saver and an empty battery's power-off on every machine, and whether it may go to sleep, which a machine that provides nothing may be allowed; a machine of hardware that may sleep also holds in memory every file the way to sleep and back reads, so that no step of it waits for a disk that sleeps | nothing | `atomos-power`, `atomos-resident` | `atomos-power.service`, `atomos-power.socket`, `atomos-resident.service` |

## The atomos Management Plane

The plane is offered whole or not at all, and it is the same at every
site: a small site runs all of it too, on a machine of 16 GB of memory.
Once your project has it, it runs at every site, and the sites keep its
state alike through PostgreSQL, with one writer. You write it in the
project's file; nothing switches it on by itself. A project needs it as
soon as a machine offers something to others: a network, a service, a
site link or a backup hub. So does a team of several administrators.

| Service | What it is | Needs, and why | Programs | Units |
| --- | --- | --- | --- | --- |
| `plane` | The atomos Management Plane as a whole, written once in the project's file | `k3s`: its parts run in the site's cluster; `postgresql`: they keep their state there; `zfs`: their data is kept on the site's pools | none | none |
| `node` | The plane's agent on each machine of the project: what the machine logs, sent to the plane's monitoring | `monitoring`: it receives what the agent sends | `atomos-node` | `atomos-node-journal.service` |
| `identity` | atomos Identity: persons, groups, sign-in and passkeys, and the directory of devices | `postgresql`: every instance writes through its one primary; `certificates`: sign-in is over TLS | none | none |
| `certificates` | The project's own certificate authority, and its RADIUS server | `plane` | none | none |
| `build` | Building and testing the project's images every night, and handing out updates in waves | `ledger`: every version built and published is recorded there | none | none |
| `fleet` | Device and fleet management: what the project has, its state, and locking or wiping a device | `certificates`: a device is known by the certificate it was issued | none | none |
| `ledger` | The project store and its ledger: who changed what, and when | `plane` | none | none |
| `monitoring` | Monitoring and alarms: what the machines measure and log, and the views of it | `plane` | none | none |
| `mail` | Mail sent by the plane, which runs only with a mail provider written | `plane` | none | none |

## The base of a site

These come by themselves at a site where something needs them. Every
site has a cluster of its own; none is stretched over several sites.

| Service | What it is | Needs, and why | Programs | Units |
| --- | --- | --- | --- | --- |
| `k3s` | The site's own cluster of containers, each pod held to a bound on its processes | `zfs`: the cluster keeps its data on the site's pools | none | `k3s.service`, `atomos-k3s-authorities.service`, `atomos-pod-tasks.service`, `var-lib-rancher-k3s.mount` |
| `postgresql` | PostgreSQL, with a connection pooler of atomos's own | `k3s`: its instances run in the site's cluster | none | none |
| `web-entry` | The way in from the web: atomos's own reverse proxy, which inspects web traffic for attacks and protects against them | `k3s`: it routes to what runs in the site's cluster | none | none |
| `image-store` | A store of container images at the site, for its own machines and as a cache, never reachable by people. atomos's own images come with atomos as files | `k3s`: the cluster's pods take their images from it; `zfs`: the images are kept on the site's pools | none | none |

## The router

The router is a block of its own, on a machine that serves a network to
others. Its parts can be switched off or replaced, each with a warning
that fits it: static addresses without DHCP, or a DNS server you already
have instead of atomos's own. The router needs the
atomos Management Plane of its own site, for the certificates of the
devices it admits and for its alarms; its routing goes on without the
plane.

| Service | What it is | Needs, and why | Programs | Units |
| --- | --- | --- | --- | --- |
| `routing` | Networks kept apart and joined: routes, rules, one network for each purpose | `firewall`: it forwards only what the firewall lets through | `atomos-connection-table` | `atomos-connection-table.service` |
| `dhcp` | Addresses handed out by DHCP, or every address written down instead, and the names of the leases | `routing`: it serves the networks the router provides | none | `atomos-kea@*`, `atomos-lease-names.service`, `var-lib-kea.mount` |
| `dns` | Names answered, by atomos's own resolver or by a DNS server you already have | `routing`: it answers on the networks the router provides | none | `unbound.service` |
| `threat-lists` | Dangerous addresses blocked, from maintained lists | `dns`: names on the lists are refused where they are asked; `firewall`: addresses on them are dropped | `atomos-feeds` | `atomos-feeds*`, `var-lib-atomos\x2dfeeds.mount` |
| `intrusion-detection` | Attacks recognised in the traffic the router forwards, with Suricata | `routing`: it reads what the router forwards; `monitoring`: its alarms go there | none | none |
| `port-security` | Every port of a network on its own, its clients counted and limited in front of the network stack | `routing`: it guards the ports of the networks the router provides | `atomos-ingress` | `atomos-ingress*`, `run-atomos\x2dingress-bpf.mount` |
| `admission` | Only known devices let into the wired networks and Wi-Fi | `routing`: it admits to the networks the router provides; `certificates`: the devices' certificates come from the plane, and the check sits at the router, so it works while the plane is away | none | none |
| `time-handed-on` | The exact time handed on to every device of the router's networks, printers and cameras without the internet among them | `routing`, and `time`: it hands on the time the router keeps | none | `atomos-time-serve.*` |
| `discovery` | Announcements of printers and other devices carried from one network into another, only where the firewall allows | `routing` and `firewall` | `atomos-reflect` | `atomos-reflect@*` |

## Chosen with the router

| Service | What it is | Needs, and why | Programs | Units |
| --- | --- | --- | --- | --- |
| `vpn` | Access for devices on the road, over WireGuard | `routing`: the devices join the networks the router provides | none | none |
| `site-link` | Sites joined, encrypted, with a second path | `routing`: it carries the traffic between the sites' networks | none | none |
| `dyndns` | One name kept for an address that changes | nothing | `atomos-dyndns` | `atomos-dyndns.service` |

## Chosen one by one

Each of these offers something to others, so each needs the atomos
Management Plane in the project.

| Service | What it is | Needs, and why | Programs | Units |
| --- | --- | --- | --- | --- |
| `applications` | Your own web sites and programs, each a finished container image, each with its own database | `k3s`: they run in the site's cluster; `web-entry`: people reach them there; `postgresql`: each gets a database of its own; `image-store`: their images come from it | none | none |
| `static-sites` | Static web sites, put in and published, part of the image of every machine that serves them | `web-entry`: people reach them there | none | none |
| `database` | A database by itself, for a program that atomos does not run | `postgresql` | none | none |
| `s3` | Storage for programs, atomos's own S3 | `k3s`: it runs in the site's cluster; `zfs`: it keeps its objects on the site's pools | none | none |
| `virtual-machines` | Virtual machines, through KubeVirt | `k3s`: they run in the site's cluster | none | none |
| `password-sync` | Passwords kept alike on all of a person's devices, encrypted | `identity`: a person signs in to it; `k3s`: it runs in the site's cluster | none | none |
| `printing` | Central printing, one print service at each site: printer groups, and a job held until it is released where the project asks for that | `k3s`: it runs in the site's cluster; `identity`: it knows who prints | none | none |
| `native-services` | A program of yours run directly on the machine, with no container | `plane`, as soon as it offers something to others | none | the units your project names |

## The desktop

The desktop needs no atomos Management Plane. A project of desktop
images alone, at several places, has none.

| Service | What it is | Needs, and why | Programs | Units |
| --- | --- | --- | --- | --- |
| `desktop` | The atomos Desktop, with the keyring, the machine's password store, printers and scanners on USB and Chromium with its profile. You choose its apps and set its presets: the background picture and the policies | nothing | `atomos-archive-manager`, `atomos-archive-reader`, `atomos-calculator`, `atomos-camera`, `atomos-clocks`, `atomos-clocks-alarms`, `atomos-compositor`, `atomos-console`, `atomos-console-host`, `atomos-document-scanner`, `atomos-files`, `atomos-files-thumbnailer`, `atomos-forecasts`, `atomos-greeter`, `atomos-hotplug`, `atomos-location`, `atomos-login`, `atomos-notifications`, `atomos-picture-loader`, `atomos-polkit-agent`, `atomos-portal`, `atomos-power`, `atomos-printd`, `atomos-realtime`, `atomos-scand`, `atomos-search`, `atomos-search-feed`, `atomos-secret-service`, `atomos-session-manager`, `atomos-settingsd`, `atomos-shell`, `atomos-sound-recorder`, `atomos-system-monitor`, `atomos-system-settings`, `atomos-text-editor`, `atomos-wake`, `atomos-weather` | `atomos-desktop.service`, `atomos-desktop.target`, `atomos-drawing.service`, `atomos-consoles.service`, `atomos-session-manager.service`, `atomos-shell-*`, `atomos-realtime.service`, `atomos-wake.*`, `atomos-search.service`, `atomos-search-feed*`, `atomos-secret-service.service`, `atomos-clocks-alarms.service`, `app-de.ts13.atomos.*`, `pipewire*`, `wireplumber.service` |
| `development` | Development environments, each with its own tools and kept apart, switched on for a machine | nothing | none | none |
| `kiosk` | One web page or one program on a screen | nothing | none | `atomos-kiosk*`, `var-lib-atomos\x2dkiosk.mount` |

## Backup

Backup is set up once, in one way, for everything atomos knows: what
atomos runs backs itself up, and you choose what is kept, where, how and
how much. Single parts can be restored, and `atomos test` plays a restore
through. Nothing is backed up that the configuration does not write.
Where no backup target is written, atomos says what to set up and
recommends S3 outside the house, or the backup role on a pool, and you
acknowledge it if you want no backup. Several sites back up to each
other.

| Service | What it is | Needs, and why | Programs | Units |
| --- | --- | --- | --- | --- |
| `backup` | Backups taken in, one place for them at each site, holding no key to them | `zfs`: the backups are kept on a pool; `plane`: a backup hub serves the other machines | none | `atomos-backup-*`, `atomos-restore-*` |

## Administration and testing

| Service | What it is | Needs, and why | Programs | Units |
| --- | --- | --- | --- | --- |
| `ssh` | Administration over SSH, with host certificates from the project's vault | nothing | none | `ssh.service`, `sshd.service`, `atomos-ssh-host-key-agent.service` |
| `testing` | What `atomos test` puts into a test image to ask the machine its claims, never into another image | nothing | `atomos-testd` | none |

## What is built

This page is the division atomos is built to, and much of it is still to
come: the atomos Management Plane does not run yet, and neither do most
of the services chosen one by one. [Feature status](feature-status.md)
says what this release does.
