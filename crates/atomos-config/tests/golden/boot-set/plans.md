## 1 disk: a single boot disk, its pool on it

```yaml
boot:
  disks: 1
pools:
  - name: data
    disks: 1
    datasets:
      - name: data
        path: /srv/data
```

boot set: 1 disk(s), a single boot disk
pool data: 1 disk(s), laid out as one disk, survives 0; the standard by medium: rotational disks: one disk, survives 0; solid-state disks: one disk, survives 0
disks needed, largest first: 20.9 GB
storage findings: single-disk-machine

## 1 disk: a single boot disk, no pool

```yaml
boot:
  disks: 1
```

boot set: 1 disk(s), a single boot disk
disks needed, largest first: 20.0 GB
storage findings: single-disk-machine

## 2 disks: the standard, a mirror on both

```yaml
pools:
  - name: data
    disks: 2
    datasets:
      - name: data
        path: /srv/data
```

boot set: 2 disk(s), mirrored boot
pool data: 2 disk(s), laid out as a 2-way mirror, survives 1; the standard by medium: rotational disks: a mirror, survives 1; solid-state disks: a mirror, survives 1
disks needed, largest first: 20.9 GB, 20.9 GB
storage findings: none

## 3 disks: three-way mirrored boot, a three-way mirror

```yaml
boot:
  disks: 3
pools:
  - name: data
    disks: 3
    datasets:
      - name: data
        path: /srv/data
```

boot set: 3 disk(s), three-way mirrored boot
pool data: 3 disk(s), laid out as a 3-way mirror, survives 2; the standard by medium: rotational disks: a three-way mirror, survives 2; solid-state disks: a three-way mirror, survives 2
disks needed, largest first: 20.9 GB, 20.9 GB, 20.9 GB
storage findings: none

## 4 disks: the standard, two data-only disks

```yaml
pools:
  - name: data
    disks: 4
    datasets:
      - name: data
        path: /srv/data
```

boot set: 2 disk(s), mirrored boot
pool data: 4 disk(s), laid out as RAIDZ2 of 4, survives 2; the standard by medium: rotational disks: RAIDZ2, survives 2; solid-state disks: two mirrors, survives 1
disks needed, largest first: 20.9 GB, 20.9 GB, 2.1 GB, 2.1 GB
storage findings: none

## 6 disks: three-way mirrored boot, three data-only disks

```yaml
boot:
  disks: 3
pools:
  - name: data
    disks: 6
    datasets:
      - name: data
        path: /srv/data
```

boot set: 3 disk(s), three-way mirrored boot
pool data: 6 disk(s), laid out as RAIDZ2 of 6, survives 2; the standard by medium: rotational disks: RAIDZ2, survives 2; solid-state disks: RAIDZ2, survives 2
disks needed, largest first: 20.9 GB, 20.9 GB, 20.9 GB, 2.1 GB, 2.1 GB, 2.1 GB
storage findings: none

## 24 disks: the standard, three pools of eight, twenty-two data-only disks

```yaml
pools:
  - name: data
    disks: 8
    datasets:
      - name: data
        path: /srv/data
  - name: media
    disks: 8
    datasets:
      - name: media
        path: /srv/media
  - name: archive
    disks: 8
    datasets:
      - name: archive
        path: /srv/archive
```

boot set: 2 disk(s), mirrored boot
pool data: 8 disk(s), laid out as RAIDZ2 of 8, survives 2; the standard by medium: rotational disks: RAIDZ2, survives 2; solid-state disks: RAIDZ2, survives 2
pool media: 8 disk(s), laid out as RAIDZ2 of 8, survives 2; the standard by medium: rotational disks: RAIDZ2, survives 2; solid-state disks: RAIDZ2, survives 2
pool archive: 8 disk(s), laid out as RAIDZ2 of 8, survives 2; the standard by medium: rotational disks: RAIDZ2, survives 2; solid-state disks: RAIDZ2, survives 2
disks needed, largest first: 20.9 GB, 20.9 GB, 2.1 GB, 2.1 GB, 2.1 GB, 2.1 GB, 2.1 GB, 2.1 GB, 2.1 GB, 2.1 GB, 2.1 GB, 2.1 GB, 2.1 GB, 2.1 GB, 2.1 GB, 2.1 GB, 2.1 GB, 2.1 GB, 2.1 GB, 2.1 GB, 2.1 GB, 2.1 GB, 2.1 GB, 2.1 GB
storage findings: none

## mixed media: a pool of four whose standard differs by medium, three of its disks the boot set

```yaml
boot:
  disks: 3
pools:
  - name: data
    disks: 4
    datasets:
      - name: data
        path: /srv/data
```

boot set: 3 disk(s), three-way mirrored boot
pool data: 4 disk(s), laid out as RAIDZ2 of 4, survives 2; the standard by medium: rotational disks: RAIDZ2, survives 2; solid-state disks: two mirrors, survives 1
disks needed, largest first: 20.9 GB, 20.9 GB, 20.9 GB, 2.1 GB
storage findings: none

## a developer's machine: a mirrored pool and a second pool of one disk

```yaml
pools:
  - name: data
    disks: 2
    datasets:
      - name: data
        path: /srv/data
  - name: scratch
    disks: 1
    datasets:
      - name: scratch
        path: /srv/scratch
```

boot set: 2 disk(s), mirrored boot
pool data: 2 disk(s), laid out as a 2-way mirror, survives 1; the standard by medium: rotational disks: a mirror, survives 1; solid-state disks: a mirror, survives 1
pool scratch: 1 disk(s), laid out as one disk, survives 0; the standard by medium: rotational disks: one disk, survives 0; solid-state disks: one disk, survives 0
disks needed, largest first: 20.9 GB, 20.9 GB, 2.1 GB
storage findings: none
