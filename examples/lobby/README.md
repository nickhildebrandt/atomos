# lobby: a kiosk in an entrance hall

One display, `kiosk01`, installed on its own disk, which shows one page and
keeps nothing: no pool, no SSH, one network it does not run. Every start is
its first. It shows the other end of the range from the office's gateway: a
machine whose image keeps no state, whose network is bound to its socket by
the settings it is built with rather than by its file.

Read [`atomos.project.yaml`](atomos.project.yaml) first, then
[`kiosk01.atomos.yaml`](kiosk01.atomos.yaml).

## From a checkout to its image

The settings bind the network `office` to the display's network card, by
its hardware address. In this directory, beside the project, as
`kiosk01.settings.yaml`:

```yaml
hostname: kiosk01
networks:
  - network: office
    socket: 52:54:00:00:10:01
    tagged: false
```

The address above is a virtual machine's; a real display's is its card's
own. Then the machine is given its keys, which a checkout does not hold --
its PCR policy key, and the project's Secure Boot db key -- and the project
is checked, and the kiosk built with its settings.

```console
$ atomos key create pcr-policy --machine kiosk01
$ atomos key create secure-boot-db --machine kiosk01
$ atomos validate
$ atomos build kiosk01.atomos.yaml --settings kiosk01.settings.yaml
```
