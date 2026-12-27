# ci: a virtual machine with a pool for work

One virtual machine, `runner`: the base system and a dataset for work on a
pool of its own, the ground a pipeline's runner would stand on. No runner is
in its image. It shows a machine whose `target` is `vm`: its pool is a
partition of the disk the installer writes, the one raw image every
hypervisor imports.

Read [`atomos.project.yaml`](atomos.project.yaml) first, then
[`runner.atomos.yaml`](runner.atomos.yaml).

## From a checkout to its image

In this directory, each machine is given its keys, which a checkout does not
hold: its PCR policy key, and the project's Secure Boot db key. Then the
project is checked and built.

```console
$ atomos key create pcr-policy --machine runner
$ atomos key create secure-boot-db --machine runner
$ atomos validate
$ atomos build
```

`atomos installer write runner.img runner.atomos.yaml` then writes the
machine's disk.
