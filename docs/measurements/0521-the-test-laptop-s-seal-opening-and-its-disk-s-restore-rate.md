# 0521 — The test laptop's seal opening and its disk's restore rate

**Date:** 2026-12-29
**Question:** Before the test laptop leaves on 2027-01-02, and before
atomos can lay its disk with pools (roadmap M8.30, M8.31; M0.617): how often
does a start of real hardware open what the TPM seals more than once,
because a PCR was measured while the policy session was open
(`TPM_RC_PCR_CHANGED`, which swtpm answered at one opening in two of a
Secure Boot guest), and how long does one opening take? And how fast does
the laptop's one disk take a stream and give it back from the medium,
the floor under a restore and a received stream (the coordinator,
2026-12-29)?
**Answer:** **With Secure Boot off, the laptop's start opened its sealed
SSH host key at the first attempt: 0 sessions started again, the opening
3,153 ms, IMA measuring no kernel module** (its one measurement the boot
aggregate) -- nothing moves a PCR while the modules load, so no session is
refused. Each later start's figure joins the trend. **The SanDisk wrote
12,750 MiB of incompressible bytes at 218 MiB/s, synced, and read them
back past the cache at 256 MiB/s** (4,679 ms and 3,991 ms a gibibyte),
through its btrfs work disk, with the block's final build; two runs of
earlier builds at the same start measured 216 to 224 MiB/s writing and 256
to 257 MiB/s reading. How often a start under Secure Boot opens again is
not measured on this laptop: turning Secure Boot on changes PCR 7, which
the release test key and Windows' BitLocker are sealed to.

---

## Input and hardware

- **The machine:** the test laptop, an HP EliteBook 650 G10:
  - CPU: a 13th Gen Intel Core i5-1345U, one socket, 10 cores (2
    performance cores of two threads each, 8 efficient cores of one), 12
    threads;
  - memory: 32,494,712 kB (`MemTotal`);
  - TPM: its Nuvoton TPM 2.0 on `tpm_tis`, reached through the kernel's
    resource manager; Secure Boot off;
  - storage: its atomos disk, a SanDisk Portable SSD of 931.5 GiB on USB
    3.2 at 5,000 Mbit/s (`uas`), not rotational; `/srv/work` on it is
    btrfs;
  - kernel: `6.12.122+deb13-amd64` (`#1 SMP PREEMPT_DYNAMIC Debian
    6.12.122-1 (2026-12-15)`);
  - systemd 257 (`257.13-1~deb13u1`), tpm2-tss 4.1.3 (`libtss2-esys-3.0.2-0t64`
    `4.1.3-1.2`).
- **The image:** the desktop round's version `20261228T2118Z`, all runs at
  one boot, `b6a3c2fd-de0f-4907-b4ac-bedaeee75ada` (up 8 h 51 min at the
  first run, nothing else running).
- **The program:** the hardware harness of block laptopzfs (roadmap M0.617),
  release builds of base `b5f235b086f` and the block's staged tree, each
  `cargo build --locked --release -p atomos-hardware-harness` on a build VM:
  - the first, sha256
    `222dde14df1af04b5e2499bb657f8c7630e3bf66bf224fe443c92450864126d3`;
  - the second, sha256
    `aea7c9b980c6a02e2052be118fb2492ed7fb5d4b0a9b47397edc58f0079a7e74`;
  - the final one, the block's code as it lands, sha256
    `07b7362c52b927e471a3395e814582269245d952b51b21a5640abd39ca7f6ea9`.

## Method

- **`seal-opening`** ([decision 0263](../decisions/0263-the-hardware-test-harness.md)):
  this boot's journal read by the shipper's reader, nothing asked of the
  TPM. The span of `atomos-ssh-host-key-open.service` from systemd's message
  that it is starting to the one that its start job is done; the TPM
  Software Stack's lines `ErrorCode (0x00000128)` of its process until its
  next start, one for each session the TPM refused; IMA's runtime list; the
  `SecureBoot` variable. The vault's openers are not read: the keyring's
  start is no word that the vault opened, and a passphrase waits on a
  person.
- **`restore-rate`:** one scratch file in `/srv/work`, made new, written a
  mebibyte at a time for 30 s (the default `--seconds`, below the default
  `--samples` of 16,384 MiB), never past what leaves a fifth of the file
  system free, synced (`fsync`), then read back whole with `O_DIRECT` (no
  page cache answers it) and removed by its name.
- **The three builds:**
  - The first drew its bytes from the kernel's generator, and its opening
    claim read the keyring's opener beside the host key's and counted a
    start job's end whatever its result. Only the host key's opener ran,
    and its job was done, so its `seal-opening` figures are the final
    build's to the millisecond.
  - The second writes one mebibyte of `SplitMix64` drawn once, each of its
    pages numbered, so that neither compression nor deduplication spares
    the medium a byte and the drawing costs the timed writing nothing; it
    reads the host key's opener alone and counts its start only where
    systemd's job is done.
  - The final one times to the nanosecond rather than the millisecond, and
    reads the file back through the descriptor that wrote it rather than
    opening it again by its name. At these lengths -- seconds a run -- the
    rounding moved no figure by a millisecond a gibibyte.

  All three write bytes no compression makes smaller, and btrfs
  deduplicates nothing as it writes, so the runs measure one thing.

### The commands

QA ran each claim from its workstation over SSH, as root on the laptop, no
environment variable set but the login's own (`<laptop>` stands for the
laptop's address, `<label>` for the claim's word and the time it started,
`<sha256>` for the build's):

```sh
# The program, checked here, copied, checked there, put in place:
sha256sum < atomos-hardware-harness
timeout 60 ssh -o BatchMode=yes -o ConnectTimeout=15 root@<laptop> 'mkdir -p /run/atomos-hardware-harness'
timeout 120 scp -q -o BatchMode=yes atomos-hardware-harness root@<laptop>:/run/atomos-hardware-harness/atomos-hardware-harness.new
timeout 60 ssh -o BatchMode=yes -o ConnectTimeout=15 root@<laptop> "cd /run/atomos-hardware-harness && [ \"\$(sha256sum < atomos-hardware-harness.new | cut -d' ' -f1)\" = <sha256> ] && chmod 0755 atomos-hardware-harness.new && mv atomos-hardware-harness.new atomos-hardware-harness"

# The release test key's listing, before and after, compared by its hash,
# never its content:
timeout 60 ssh -o BatchMode=yes -o ConnectTimeout=15 root@<laptop> 'ls -l --time-style=full-iso /srv/work/release-key-*.cred | md5sum'

# Each claim, with no argument beyond its word:
timeout 60 ssh -o BatchMode=yes -o ConnectTimeout=15 root@<laptop> "systemd-run --quiet --unit=atomos-hardware-harness-<label> --property=RemainAfterExit=yes --property=StandardOutput=file:/run/atomos-hardware-harness/<label>.out --property=StandardError=file:/run/atomos-hardware-harness/<label>.err /run/atomos-hardware-harness/atomos-hardware-harness <claim>"

# Its end, asked every 5 s, at most 300 s for seal-opening and 1,800 s for
# restore-rate:
timeout 60 ssh -o BatchMode=yes -o ConnectTimeout=15 root@<laptop> "systemctl show -p ActiveState -p SubState -p ExecMainCode -p ExecMainStatus atomos-hardware-harness-<label> | sort | tr '\n' ' '"

# The record, its standard error and its unit's journal brought home:
timeout 60 scp -q -o BatchMode=yes root@<laptop>:/run/atomos-hardware-harness/<label>.out <label>.json
timeout 60 scp -q -o BatchMode=yes root@<laptop>:/run/atomos-hardware-harness/<label>.err <label>.err
timeout 60 ssh -o BatchMode=yes -o ConnectTimeout=15 root@<laptop> "journalctl -b -u atomos-hardware-harness-<label> --no-pager -o short-iso" > <label>.journal

# After each run: the scratch file gone, and the room left.
timeout 60 ssh -o BatchMode=yes -o ConnectTimeout=15 root@<laptop> 'ls -la /srv/work/.atomos-hardware-harness-restore-rate 2>&1 | head -1; df -BG --output=avail /srv/work | tail -1'
```

The first run's waiting read the unit's state in the wrong order and
missed its end; its record was brought home by the same `scp` lines.

## Results

| Run (build) | Measure | Value |
| --- | --- | --- |
| `seal-opening` 10:56:45 (final) | sessions started again (`restarts`) | 0 |
| | attempts | 1 |
| | the opening, starting to done | 3,153 ms (4,881 to 8,035 ms after the kernel began) |
| | IMA's measurements, of them kernel modules | 1, 0 |
| | Secure Boot | off |
| `seal-opening` 10:47:48 (second), 08:34:20 (first) | every measure | as the final run's |
| `restore-rate` 10:56:55 (final) | written and synced | 12,750 MiB at 218 MiB/s, 4,679 ms a GiB |
| | read back past the cache | 256 MiB/s, 3,991 ms a GiB |
| | free before, of the file system | 780,651 MiB of 916,491 MiB |
| `restore-rate` 09:13:38 (second) | written and synced | 12,918 MiB at 224 MiB/s, 4,561 ms a GiB |
| | read back past the cache | 256 MiB/s, 3,991 ms a GiB |
| | free before, of the file system | 780,650 MiB of 916,491 MiB |
| `restore-rate` 08:39:34 (first) | written and synced | 12,613 MiB at 216 MiB/s, 4,719 ms a GiB |
| | read back past the cache | 257 MiB/s, 3,973 ms a GiB |
| | free before, of the file system | 780,651 MiB of 916,491 MiB |

After each run the scratch file was gone (751, 750 and 750 GiB free by
`df`, in the order they ran), and the listing of the release test key's two sealed files
unchanged (QA). Every unit's standard error was empty.

### The records, as the harness wrote them

```json
{"claim":"seal-opening","requirements":["0065","M8.30","M20.4","0263"],"verdict":"recorded","measures":[{"name":"restarts","value":0,"unit":"count"},{"name":"attempts","value":1,"unit":"count"},{"name":"opening-longest","value":3153,"unit":"milliseconds"},{"name":"ima-measurements","value":1,"unit":"count"},{"name":"ima-modules","value":0,"unit":"count"},{"name":"secure-boot","value":0,"unit":"count"}],"evidence":["atomos-ssh-host-key-open.service: started at 4881 ms, ended at 8035 ms; 0 session(s) started again for a PCR measured while it was open","IMA measured 1 file(s) into PCR 10 since the start, 0 of them kernel modules","Secure Boot is off"]}
{"claim":"restore-rate","requirements":["0054","M19.4","0263"],"verdict":"recorded","measures":[{"name":"read-per-gibibyte","value":3973,"unit":"milliseconds"},{"name":"bytes","value":13225689088,"unit":"bytes"},{"name":"write-per-gibibyte","value":4719,"unit":"milliseconds"}],"evidence":["/srv/work: 780651 MiB free of 916491 MiB; 20 % is kept free","12613 MiB written and synced at 216 MiB/s, read back past the cache at 257 MiB/s"]}
{"claim":"restore-rate","requirements":["0054","M19.4","0263"],"verdict":"recorded","measures":[{"name":"read-per-gibibyte","value":3991,"unit":"milliseconds"},{"name":"bytes","value":13545504768,"unit":"bytes"},{"name":"write-per-gibibyte","value":4561,"unit":"milliseconds"}],"evidence":["/srv/work: 780650 MiB free of 916491 MiB; 20 % is kept free","12918 MiB written and synced at 224 MiB/s, read back past the cache at 256 MiB/s"]}
{"claim":"seal-opening","requirements":["0065","M8.30","M20.4","0263"],"verdict":"recorded","measures":[{"name":"restarts","value":0,"unit":"count"},{"name":"attempts","value":1,"unit":"count"},{"name":"opening-longest","value":3153,"unit":"milliseconds"},{"name":"ima-measurements","value":1,"unit":"count"},{"name":"ima-modules","value":0,"unit":"count"},{"name":"secure-boot","value":0,"unit":"count"}],"evidence":["atomos-ssh-host-key-open.service: started at 4881 ms, ended at 8035 ms; 0 session(s) started again for a PCR measured while it was open","IMA measured 1 file(s) since the start, 0 of them kernel modules","Secure Boot is off"]}
{"claim":"seal-opening","requirements":["0065","M8.30","M20.4","0263"],"verdict":"recorded","measures":[{"name":"restarts","value":0,"unit":"count"},{"name":"attempts","value":1,"unit":"count"},{"name":"opening-longest","value":3153,"unit":"milliseconds"},{"name":"ima-measurements","value":1,"unit":"count"},{"name":"ima-modules","value":0,"unit":"count"},{"name":"secure-boot","value":0,"unit":"count"}],"evidence":["atomos-ssh-host-key-open.service: started at 4881 ms, ended at 8035 ms; 0 session(s) started again for a PCR measured while it was open","IMA measured 1 file(s) since the start, 0 of them kernel modules","Secure Boot is off"]}
{"claim":"restore-rate","requirements":["0054","M19.4","0263"],"verdict":"recorded","measures":[{"name":"read-per-gibibyte","value":3991,"unit":"milliseconds"},{"name":"bytes","value":13369344000,"unit":"bytes"},{"name":"write-per-gibibyte","value":4679,"unit":"milliseconds"}],"evidence":["/srv/work: 780651 MiB free of 916491 MiB; 20 % is kept free","12750 MiB written and synced at 218 MiB/s, read back past the cache at 256 MiB/s"]}
```

In the order they ran: 08:34:20, 08:39:34, 09:13:38, 10:47:48, 10:56:45 and
10:56:55. The first build's evidence still said IMA measured "into PCR 10",
which its list's first field was not read to show.

## Interpretation

- **Why no restart:** a policy session fails only where a PCR is extended
  between its first `TPM2_PolicyPCR` and its unseal. Under Secure Boot the
  kernel's IMA architecture policy measures every module into PCR 10, and
  modules load during the opening; with Secure Boot off the policy is
  absent ("ima: No architecture policies found", the policysession study),
  and IMA measured nothing but the boot aggregate. So 0 is this laptop's
  expected figure at every start, and a later start that shows more names
  another measurer.
- **The opening's 3,153 ms** is the whole unit, through the resource
  manager, whose context swaps the policysession study measured as most of
  it (about 40 ms a context a command on this chip). It is the figure the
  key born in the TPM that 04-hostkeytpm1 brings and the binding's own
  session discipline are to lower.
- **The rate** is of the USB disk through btrfs today, below what its link
  carries: 5,000 Mbit/s, of which the 8b/10b coding of USB 3.2 Gen 1 leaves
  500 MB/s (477 MiB/s). A pool on the same disk would
  read through ZFS's own path, which this record does not measure: the
  laptop leaves before atomos lays it with pools.

## Limits

- One start: `seal-opening` ran three times and `restore-rate` three times
  at it, the writing 216 to 224 MiB/s (3.7 % apart) and the reading 256 to
  257 MiB/s, which is one start's spread and not another day's; the trend
  of later starts (QA runs `seal-opening` after each round's restart until
  2027-01-02) is the figure's spread.
- Secure Boot on is not measured, for the reasons in the answer.
- The device vault sealed and opened on this TPM by atomos's own code was
  not measured: the harness links no TPM stack a machine under test may
  lack (00-testbench carries it).
