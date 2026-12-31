# ci: a virtual machine with a pool for work

One virtual machine, `runner`: the base system and a dataset for work on a
pool of its own, the ground a pipeline's runner would stand on. No runner is
in its image. It shows a machine whose `target` is `vm`: its pool is a
partition of the disk the installer writes, the one raw image every
hypervisor imports.

Read [`atomos.project.yaml`](atomos.project.yaml) first, then
[`runner.atomos.yaml`](runner.atomos.yaml).

## From a checkout to its image

In this directory, the project is given its keys, which a checkout does not
hold: its Secure Boot db key, in its keys, and the machine's two PCR policy
keys. Then the project is checked and built.

```console
$ atomos key create secure-boot-db
$ atomos key create pcr-policy --machine runner
$ atomos validate
$ atomos build
```

`atomos installer write runner.img runner.atomos.yaml` then writes the
machine's disk.
