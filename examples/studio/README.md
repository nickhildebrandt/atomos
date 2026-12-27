# studio: how a project's machines refer to each other

An architecture studio of four in Hamburg: a router that runs four networks
and dials the line, a file server and an intranet on a network of their
own, and a class of desks that names none of them. Every reference is a
name, said once; what one machine needs of another -- addresses, routes,
the backups the intranet pulls -- `atomos validate` derives and prints with
the line it follows from. It shows a router's routes between networks,
WireGuard access for two laptops, a site's backup hub, a database cluster
and a bucket for a wiki, and a test one machine asks of another.

Read [`atomos.project.yaml`](atomos.project.yaml) first, then
[`router.atomos.yaml`](router.atomos.yaml),
[`files.atomos.yaml`](files.atomos.yaml),
[`intranet.atomos.yaml`](intranet.atomos.yaml) and
[`desk.atomos.yaml`](desk.atomos.yaml).

## From a checkout to its images

The router keeps the line's login and the DynDNS password in a vault of its
own, made from the project's, which a checkout does not hold: the project's
first administrator makes it. In this directory, you admit yourself -- with
your own name and mail address in place of ada's:

```console
$ atomos admin init ada --mail ada@example.org
```

A project an administrator pushes versions to says, for each of its
machines on a network, where those versions may arrive from: `atomos
validate` now asks for it. The studio's choices, each at the end of the
machine's file -- the router from the desks', the servers' and the
laptops' networks, each server from the servers':

At the end of `router.atomos.yaml`:

```yaml
updates: { reachable_from: [staff, servers, remote] }
```

At the end of `files.atomos.yaml`:

```yaml
updates: { reachable_from: [servers] }
```

At the end of `intranet.atomos.yaml`:

```yaml
updates: { reachable_from: [servers] }
```

The same round of `atomos validate` asks for the line's login and the
DynDNS password, which go into the vault. For the example, drawn secrets
stand in; with a real line, `atomos vault set uplink-login` and `atomos
vault set dyndns-password` ask for the provider's.

```console
$ atomos vault set uplink-login --generate
$ atomos vault set dyndns-password --generate
```

With every choice written, `atomos validate` says what the desks do not
run: they are a class, many devices of one image, which runs no receiver of
pushed versions; its finding is acknowledged at the end of its file.

At the end of `desk.atomos.yaml`:

```yaml
acknowledge:
  - warning: unbuilt-receiver
    digest: 09dd58eb91c34c8b5e52a45ee170d294ecfa0fae7229a865075a34551a67576b
    because: the operator pushes the class no version
```

`atomos validate` is content now; a build of the desks says what only it
asks. A desk's image keeps no state, so its network is bound to a socket
where it is built. The example binds it by the slot of a virtual machine's
first network card -- a class is bound so only where every device of it
has the same hardware; real desks are bound by the settings each is
installed with.

In place of the `- network: staff` line of `desk.atomos.yaml`:

```yaml
  - network: staff
    socket: pci-0000:00:03.0
    tagged: false
```

Then each machine is given its keys, which a checkout does not hold: its PCR
policy key, and the project's one Secure Boot db key, made for the first
machine and copied for every other. Then the project is checked and built;
the build asks the passphrase of your administrator key, and makes the keys
the project derives -- the laptops' WireGuard access, the backup's -- in the
vault.

```console
$ atomos key create pcr-policy --machine router
$ atomos key create secure-boot-db --machine router
$ atomos key create pcr-policy --machine files
$ cp atomos.project.keys/router/secure-boot-db.key atomos.project.keys/router/secure-boot-db.crt atomos.project.keys/files/
$ atomos key create pcr-policy --machine intranet
$ cp atomos.project.keys/router/secure-boot-db.key atomos.project.keys/router/secure-boot-db.crt atomos.project.keys/intranet/
$ atomos key create pcr-policy --machine desk
$ cp atomos.project.keys/router/secure-boot-db.key atomos.project.keys/router/secure-boot-db.crt atomos.project.keys/desk/
$ atomos validate
$ atomos build
```
