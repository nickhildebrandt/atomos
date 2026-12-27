# company: three sites, their gateways and a file server

Meridian Instruments, a company of three countries: its head office in
Berlin and branches in Vienna and Zurich, each with a gateway that runs the
site's network and goes out over the site's line, WireGuard links from each
branch's gateway to the head office's, a file server at the head office and
a class of engineers' laptops. It shows the layout of a project: what holds
for every machine -- the domain, the sites, the networks, the links, the
time servers, the threat feeds -- stands once in the project's file, and
what one image is stands in its own.

Read [`atomos.project.yaml`](atomos.project.yaml) first, then
[`gw-berlin.atomos.yaml`](gw-berlin.atomos.yaml),
[`files.atomos.yaml`](files.atomos.yaml) and
[`laptop.atomos.yaml`](laptop.atomos.yaml); the other two gateways are
Berlin's with their own site's networks, line, keyboard and language.

## From a checkout to its images

Each gateway keeps its ends of the links' keys in a vault of its own, made
from the project's, which a checkout does not hold: the project's first
administrator makes it. In this directory, you admit yourself -- with your
own name and mail address in place of ada's:

```console
$ atomos admin init ada --mail ada@example.org
```

A project an administrator pushes versions to says, for each of its
machines on a network, where those versions may arrive from: `atomos
validate` now asks for it, and recommends none, as each site's network
hands an address to any device that asks. The company's choice, each at the
end of the machine's file: each machine from the office network of its own
site, where the site's administrator sits; the receiver admits an
administrator's certificate alone.

At the end of `gw-berlin.atomos.yaml`:

```yaml
updates: { reachable_from: [berlin-office] }
```

At the end of `gw-vienna.atomos.yaml`:

```yaml
updates: { reachable_from: [vienna-office] }
```

At the end of `gw-zurich.atomos.yaml`:

```yaml
updates: { reachable_from: [zurich-office] }
```

At the end of `files.atomos.yaml`:

```yaml
updates: { reachable_from: [berlin-office] }
```

No version is pushed to the file server yet, as the receiver of pushed
versions needs a vault of its own on the machine, which `files` has not;
its finding is acknowledged as the first of its `acknowledge:` list.

In place of the `acknowledge:` line of `files.atomos.yaml`:

```yaml
acknowledge:
  - warning: unbuilt-receiver
    digest: 0f889928ee61906d388d8e4dd7b074e5b256199a89329e9352409d8bba06c179
    because: the operator pushes the machine no version
```

The laptops are a class, many devices of one image, which runs no receiver
of pushed versions; its finding is acknowledged at the end of its file.

At the end of `laptop.atomos.yaml`:

```yaml
acknowledge:
  - warning: unbuilt-receiver
    digest: 09dd58eb91c34c8b5e52a45ee170d294ecfa0fae7229a865075a34551a67576b
    because: the operator pushes the class no version
```

A laptop's image keeps no state, so its network is bound to a socket where
it is built. The example binds it by the slot of a virtual machine's first
network card -- a class is bound so only where every device of it has the
same hardware; real laptops are bound by the settings each is installed
with.

In place of the `- network: berlin-office` line of `laptop.atomos.yaml`:

```yaml
  - network: berlin-office
    socket: pci-0000:00:03.0
    tagged: false
```

Then each machine is given its keys, which a checkout does not hold: its PCR
policy key, and the project's one Secure Boot db key, made for the first
machine and copied for every other. Then the project is checked and built;
the build asks the passphrase of your administrator key, and makes each
end's key of each link in the vault.

```console
$ atomos key create pcr-policy --machine gw-berlin
$ atomos key create secure-boot-db --machine gw-berlin
$ atomos key create pcr-policy --machine gw-vienna
$ cp atomos.project.keys/gw-berlin/secure-boot-db.key atomos.project.keys/gw-berlin/secure-boot-db.crt atomos.project.keys/gw-vienna/
$ atomos key create pcr-policy --machine gw-zurich
$ cp atomos.project.keys/gw-berlin/secure-boot-db.key atomos.project.keys/gw-berlin/secure-boot-db.crt atomos.project.keys/gw-zurich/
$ atomos key create pcr-policy --machine files
$ cp atomos.project.keys/gw-berlin/secure-boot-db.key atomos.project.keys/gw-berlin/secure-boot-db.crt atomos.project.keys/files/
$ atomos key create pcr-policy --machine laptop
$ cp atomos.project.keys/gw-berlin/secure-boot-db.key atomos.project.keys/gw-berlin/secure-boot-db.crt atomos.project.keys/laptop/
$ atomos validate
$ atomos build
```
