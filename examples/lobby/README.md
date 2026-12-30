# lobby: a kiosk in an entrance hall

One display, `kiosk01`, installed on its own disk, which shows one page and
keeps nothing: no pool, no SSH, one network it does not run. Every start is
its first. It shows the other end of the range from the office's gateway: a
machine whose image keeps no state, installed by nobody who could bind its
network later, so its file names the network's socket itself.

Read [`atomos.project.yaml`](atomos.project.yaml) first, then
[`kiosk01.atomos.yaml`](kiosk01.atomos.yaml).

## From a checkout to its image

The kiosk's file binds the network `office` to the display's network card
by its PCI slot -- `pci-0000:00:03.0`, a virtual machine's first card; a
real display's is its own card's slot -- so the settings it is built with
say its name alone, as the installer writes it: a network bound in both is
refused. In this directory, beside the project, as `kiosk01.settings.yaml`:

```yaml
hostname: kiosk01
```

Then you are admitted as the project's first administrator, which makes
its vault; the machine is given its keys, which a checkout does not hold
-- its PCR policy key, and the project's Secure Boot key set, whose PK and
KEK the vault keeps, making it asking the passphrase of your administrator
key -- and the project is checked, and the kiosk built with its settings.

```console
$ atomos admin init ada --mail ada@example.org
$ atomos key create pcr-policy --machine kiosk01
$ atomos key create secure-boot --machine kiosk01
$ atomos validate
$ atomos build kiosk01.atomos.yaml --settings kiosk01.settings.yaml
```
