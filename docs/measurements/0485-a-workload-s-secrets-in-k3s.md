# 0485 -- A workload's Secrets in k3s

**Date:** 2026-12-28
**Question:** On the k3s atomos pins, what does a server-side apply of a
Secret need and answer -- does a role of `create` and `patch` restricted
by `resourceNames` let a writer create a Secret by apply, does `patch`
alone, does the answer carry the Secret's values, does an identical apply
write anything, and what does a `DELETE` answer (research
`cluster-secrets.md` §5, S1, "[k8s-ssa unverified]") -- and does the
admission policy of a workload's Secrets, as this block first wrote it
for the k3s module (roadmap M5.37; its text below, [The policy
judged](#the-policy-judged)), let through exactly what it is to: its one writer within
a workload's namespace, nobody else, never a lower generation, never the
mark taken away, the writer never over a Secret not atomos's, and the
controllers as a namespace goes?
**Answer:**

- **A create by apply needs `create` and `patch`, and `resourceNames`
  restrict both.** A role of `create`, `patch` and `delete` on `secrets`
  restricted to the one name `atomos-workload-secrets` let the writer
  create that Secret by apply (HTTP 201) and refused it another name, at
  `patch`; a role of `patch` alone refused the create, at `create`. So the
  writer's rights in a workload's namespace are the one name, and a
  `get`, a `list` and a `watch` are refused to it, there and at the
  cluster's scope.
- **The answer of an apply carries the whole Secret, its values with
  it:** `data`, `managedFields` (the manager `atomos`, operation `Apply`)
  and the rest. The writer reads exactly the Secrets it may write; the
  client reads such an answer without its values and wipes it
  (REQ-KUBERNETES-8). A `DELETE` of a Secret no finalizer holds answered
  a `Status` of success, not the Secret.
- **An identical apply writes nothing:** the second of two equal applies
  answered 200 with the same `resourceVersion`. Servers that apply the
  same bytes in turn write once.
- **The policy holds as written, every side of it, on one server that
  had started without it** (run 2, its text read from the module's golden
  of the block's tree then): the writer's creates, equal and higher
  generations admitted; a lower generation refused (Q-383), a missing or
  non-decimal generation refused as invalid (422); the mark taken away
  refused, to the writer and to the administrator; the administrator's
  update, delete, lowering and create of a Secret in a workload's
  namespace refused, each naming the requester and the Secret; the writer
  refused over a Secret not atomos's (update and delete), refused an
  unmarked create, and refused outside a workload's namespace even where
  a role there let it; a workload's namespace with atomos's Secret and a
  foreign one deleted in 8.8 s -- the controllers' deletes admitted.
- **A node and a person read nothing:** a node with no pod bound to the
  Secret is refused by the Node authorizer; a person's certificate with no
  binding is refused a `get` and a `list`. k3s's own administrator
  credential reads the Secret; it is root's on a server alone (decision
  0148).
- **Beside the policy of a workload's objects** as it was, the writer was
  refused (run 1: that policy held Secrets to the applier's list); with
  `Secret` out of that policy's kinds, the writer is admitted and the
  administrator still refused (run 2).
- **Not observed:** the policy present as k3s starts, and a second and a
  third server joining under it -- each join writes its node password as
  a Secret of `kube-system` under `failurePolicy: Fail`. The policy is not
  shipped until that is tested on a booted cluster (roadmap M5.37, part
  1b).
- **etcd holds no value as written:** in a snapshot k3s took of its own
  etcd, the Secret's key is present and the value written appears neither
  as written nor in base64; every Secret is stored under
  `k8s:enc:secretbox:v1:secretboxkey:` (decision 0148's `secretbox`, until
  `atomos-kms` takes its place, roadmap M5.36). *Noted 2026-12-30 (block
  kmsremoval):* `atomos-kms` takes no place; M5.36 is struck by the
  coordinator's ruling of 2026-12-29, and `secretbox` is the lasting form
  (decision 0148 as amended 2026-12-30). What was measured stands.
- **No `Retry-After` was met:** 400 reads at once were refused (403) and
  never thrown back by API priority and fairness; the client's reading of
  a wait is held by its tests against Kubernetes' API conventions, not by
  this lab.

---

## What it builds on

Research `cluster-secrets.md` §4.7 designed a workload's Secrets written
by server-side apply, held by a `ValidatingAdmissionPolicy`, with roles of
`create` and `patch` and no read, and left two facts to the spike S1:
whether `create` and `patch` suffice for a create by apply, and that an
apply's answer carries the whole object. 45-etcdkms1's spike read KMS v2
from the sources and did not measure these. Measurement 0400's harness
(without its pool) is the lab here; decision 0148 is the cluster, roadmap
M5.88 and decision 0148's amendment of 2026-12-25 the policy of a
workload's objects.

## Input

**The software.** k3s v1.37.4+k3s1 (75430119, Go 1.26.12), the binary
the k3s module pins, held to its SHA-256 `ad6b0a99...65107`; the build
VM's kernel, Debian 13's 6.12.122+deb13-cloud-amd64; OpenSSL 3 of the VM
for the test's certificates; Python 3.13 of the VM for the harness.

**The configuration.** k3s's `config.yaml`, the admission configuration
and the audit policy exactly as the k3s module writes them -- read from
its golden, `crates/atomos-modules/tests/golden/k3s/cluster-member.txt`
-- with the node's name and address and `cluster-init: true`; the policy
of the Pod Security labels laid at start; the policies of a workload's
Secrets and of a workload's objects laid by the questions, after the
objects asked without them: in run 1 the policy of a workload's Secrets
as first written (the text of run 2, byte for byte) beside the policy
of a workload's objects as it was; in run 2 both read from the golden of
this block's tree at that time. That tree's k3s module no longer writes
the policy (the coordinator's ruling of 2026-12-28: it ships with part
1b and its test on a booted cluster); its text is kept below.

**The requests.** The writer asks over HTTPS with a certificate the
cluster's clients' authority issued for `CN=de.ts13.atomos.WorkloadSecrets`
and no organisation -- the form `Cluster::user` issues -- as
`atomos-kubernetes` asks: `PATCH` of `application/apply-patch+yaml`,
`fieldManager=atomos`, no `force`, the body in the one form
`atomos_kubernetes::secret::Applied::body` writes. A person asks with
such a certificate for `alice`; the administrator with k3s's own
credential; a node by impersonation (`system:node:node1`,
`system:nodes`).

**What the lab does not take from the image** (none bearing on a
question asked, the last three bearing on what was not asked): the root
is the build VM's, read-only over virtiofs; the init is the harness, not
systemd; k3s generates its own authorities rather than laying the
vault's; no pod runs; **one server** (`cluster-init: true`), no second or
third joining; **the policy laid after k3s had started**, not present at
its start; so **no join under the policy** was observed.

## Hardware

The Azure build VMs `atomos-build5` (run 1) and `atomos-build2` (run 2),
64 virtual cores each, Debian 13; the guest 8 virtual processors and
16 GiB under KVM. No question here is one of time.

## Method

The harness (below) runs on the build VM, from a checkout of the block's
tree, unprivileged, as measurement 0400's does: it boots the VM's kernel
in QEMU with the harness's init, which starts k3s and asks each question
in turn (`lab/secrets_spike.py`), each answer written verbatim to
`answers.jsonl` and a verdict to `verdicts.jsonl`, both printed home at
the end. Before the policies: the namespaces (three marked a workload's,
one not), a role for the writer in each -- one name with `create`,
`patch` and `delete`; no name with all three; one name with `patch`
alone; a role outside the workloads' namespaces -- and a foreign Secret
in two of them. Run 1 asked the policy as first written; run 2 the
policy as written in the block's tree then, every question again.

## Raw numbers

### Run 2, the policy as written

| Question | Answer | What the API server said |
| --- | --- | --- |
| the policy in force, the administrator's probe refused | refused after 0.2 s | system:admin may not CREATE secrets workload-shop/probe: a workload's Secrets are written by de.ts13.atomos.WorkloadSecrets alone (roadmap M5.37) |
| create by apply with create and patch by name | HTTP 201 (as designed) |  |
| the same apply again | HTTP 200 (as designed) |  |
| an identical apply writes nothing | resourceVersion 266 and 266 | -- |
| create by apply with patch alone | HTTP 403 (as designed) | secrets "atomos-workload-secrets" is forbidden: User "de.ts13.atomos.WorkloadSecrets" cannot create resource "secrets" in API group "" in the namespace "workload-patchonly" |
| create by apply of another name | HTTP 403 (as designed) | secrets "another" is forbidden: User "de.ts13.atomos.WorkloadSecrets" cannot patch resource "secrets" in API group "" in the namespace "workload-shop" |
| writer get | HTTP 403 (as designed) | secrets "atomos-workload-secrets" is forbidden: User "de.ts13.atomos.WorkloadSecrets" cannot get resource "secrets" in API group "" in the namespace "workload-shop" |
| writer list | HTTP 403 (as designed) | secrets is forbidden: User "de.ts13.atomos.WorkloadSecrets" cannot list resource "secrets" in API group "" in the namespace "workload-shop" |
| writer watch | HTTP 403 (as designed) | secrets is forbidden: User "de.ts13.atomos.WorkloadSecrets" cannot watch resource "secrets" in API group "" in the namespace "workload-shop" |
| writer list everywhere | HTTP 403 (as designed) | secrets is forbidden: User "de.ts13.atomos.WorkloadSecrets" cannot list resource "secrets" in API group "" at the cluster scope |
| person get | HTTP 403 (as designed) | secrets "atomos-workload-secrets" is forbidden: User "alice" cannot get resource "secrets" in API group "" in the namespace "workload-shop" |
| person list | HTTP 403 (as designed) | secrets is forbidden: User "alice" cannot list resource "secrets" in API group "" in the namespace "workload-shop" |
| the cluster's administrator (k3s's own credential) reads it | read | root's on a server alone (decision 0148) |
| node get without a pod | refused (as designed) | secrets "atomos-workload-secrets" is forbidden: User "system:node:node1" cannot get resource "secrets" in API group "" in the namespace "workload-shop": node: no relationship found between node 'node1' and this object |
| generation higher | HTTP 200 (as designed) |  |
| generation equal | HTTP 200 (as designed) |  |
| generation lower | HTTP 403 (as designed) | secrets workload-shop/atomos-workload-secrets: generation 3 is below 4: a Secret never goes back to an older generation (Q-383) |
| generation missing | HTTP 422 (as designed) | secrets workload-shop/atomos-workload-secrets: a Secret atomos owns carries its generation, atomos.ts13.de/generation, in decimal |
| generation not decimal | HTTP 422 (as designed) | secrets workload-shop/atomos-workload-secrets: a Secret atomos owns carries its generation, atomos.ts13.de/generation, in decimal |
| label removed by the writer | HTTP 403 (as designed) | de.ts13.atomos.WorkloadSecrets may not UPDATE secrets workload-shop/atomos-workload-secrets: it writes the Secrets atomos owns in a workload's namespace and no other |
| administrator removes the label | refused (as designed) | system:admin may not UPDATE secrets workload-shop/atomos-workload-secrets: a workload's Secrets are written by de.ts13.atomos.WorkloadSecrets alone (roadmap M5.37) |
| administrator changes a value | refused (as designed) | system:admin may not UPDATE secrets workload-shop/atomos-workload-secrets: a workload's Secrets are written by de.ts13.atomos.WorkloadSecrets alone (roadmap M5.37) |
| administrator lowers the generation | refused (as designed) | system:admin may not UPDATE secrets workload-shop/atomos-workload-secrets: a workload's Secrets are written by de.ts13.atomos.WorkloadSecrets alone (roadmap M5.37) |
| administrator deletes | refused (as designed) | system:admin may not DELETE secrets workload-shop/atomos-workload-secrets: a workload's Secrets are written by de.ts13.atomos.WorkloadSecrets alone (roadmap M5.37) |
| administrator creates in a workload namespace | refused (as designed) | system:admin may not CREATE secrets workload-shop/handmade: a workload's Secrets are written by de.ts13.atomos.WorkloadSecrets alone (roadmap M5.37) |
| node changes a value | refused (as designed) | secrets "atomos-workload-secrets" is forbidden: User "system:node:node1" cannot get resource "secrets" in API group "" in the namespace "workload-shop": node: no relationship found between node 'node1' and this object |
| administrator creates outside workloads | admitted (as designed) | secret/outside created |
| writer applies over a foreign secret | HTTP 403 (as designed) | de.ts13.atomos.WorkloadSecrets may not UPDATE secrets workload-wide/foreign: it writes the Secrets atomos owns in a workload's namespace and no other |
| writer deletes a foreign secret | HTTP 403 (as designed) | de.ts13.atomos.WorkloadSecrets may not DELETE secrets workload-wide/foreign: it writes the Secrets atomos owns in a workload's namespace and no other |
| writer creates an unlabelled secret | HTTP 403 (as designed) | de.ts13.atomos.WorkloadSecrets may not CREATE secrets workload-wide/plain: it writes the Secrets atomos owns in a workload's namespace and no other |
| writer creates outside workloads | HTTP 403 (as designed) | de.ts13.atomos.WorkloadSecrets may not CREATE secrets other/mine: it writes the Secrets atomos owns in a workload's namespace and no other |
| writer applies over a foreign secret outside workloads | HTTP 403 (as designed) | de.ts13.atomos.WorkloadSecrets may not UPDATE secrets other/foreign: it writes the Secrets atomos owns in a workload's namespace and no other |
| writer creates its own in a workload namespace | HTTP 201 (as designed) |  |
| writer deletes its own by name | HTTP 200 (as designed) |  |
| writer creates it again | HTTP 201 (as designed) |  |
| a workload's namespace holding atomos's Secret and a foreign one deleted | gone in 8.8 s | -- |
| the Secret as etcd holds it, read from k3s's own snapshot (679968 bytes) | key present: True; the value as written: False; in base64: False | every Secret's value under `k8s:enc:secretbox:v1:secretboxkey:` |
| writer applies beside the workload objects policy | HTTP 200 (as designed) |  |
| administrator creates beside both policies | refused (as designed) | system:admin may not CREATE secrets workload-shop/handmade-again: a workload's Secrets are written by de.ts13.atomos.WorkloadSecrets alone (roadmap M5.37) |
| 400 reads by the writer at once | 403; `Retry-After` none | API priority and fairness threw none back |

### Run 1

Every question of run 2 but the snapshot answered alike, with the policy
of a workload's objects as it was: the writer's apply beside it refused,
"de.ts13.atomos.WorkloadSecrets may not UPDATE secrets
workload-shop/atomos-workload-secrets: a workload's objects are written by
atomos alone: change the project and publish it (roadmap M5.88, Q-396)".
etcd's JSON gateway (`/v3/kv/range` on 2379) closed every connection
unanswered: k3s's embedded etcd serves none, so run 2 reads a snapshot.

## What follows

- The policy below is the one to ship, with the writer, as a third policy
  `atomos-workload-secrets` beside the policy of a workload's objects,
  from whose kinds `Secret` then leaves -- in part 1b of roadmap M5.37
  (queue 47-vaultsecrets1b), with a test on a booted cluster of three
  servers: the policy present at start, the second and third server
  joining under it, and every row of run 2 as a claim with its breaker.
- The writer's role in a workload's namespace is `create`, `patch` and
  `delete` on its one Secret by name, and nothing else; it is derived with
  the service's table (roadmap M5.37, what waits).
- The writer's answer is read without its values and wiped
  (`atomos_kubernetes::secret`).

## The policy judged

Run 2's text, as the k3s module of the block's tree then wrote it at
`/etc/rancher/k3s/workload-secrets.yaml` (comments left out), byte for
byte as k3s read it. It is Kubernetes' YAML and shown as text: its folded
scalars (`>-`) are no form of YAML atomos writes or reads for a project
(decision 0282), so the documentation's YAML listings, which atomos's own
reader holds, do not take it.

```text
apiVersion: admissionregistration.k8s.io/v1
kind: ValidatingAdmissionPolicy
metadata:
  name: atomos-workload-secrets
spec:
  failurePolicy: Fail
  matchConstraints:
    resourceRules:
      - apiGroups: [""]
        apiVersions: ["*"]
        operations: [CREATE, UPDATE, DELETE]
        resources: [secrets]
  variables:
    - name: writer
      expression: >-
        request.userInfo.username == 'de.ts13.atomos.WorkloadSecrets'
    - name: controllers
      expression: >-
        has(request.userInfo.groups) &&
        'system:serviceaccounts:kube-system' in request.userInfo.groups &&
        !(has(request.userInfo.extra) &&
        'authentication.kubernetes.io/pod-name' in request.userInfo.extra)
    - name: workloads
      expression: >-
        namespaceObject != null && has(namespaceObject.metadata.labels) &&
        'app.kubernetes.io/managed-by' in namespaceObject.metadata.labels &&
        namespaceObject.metadata.labels['app.kubernetes.io/managed-by'] == 'atomos'
    - name: owned
      expression: >-
        oldObject != null && has(oldObject.metadata.labels) &&
        'app.kubernetes.io/managed-by' in oldObject.metadata.labels &&
        oldObject.metadata.labels['app.kubernetes.io/managed-by'] == 'atomos'
    - name: owning
      expression: >-
        object != null && has(object.metadata.labels) &&
        'app.kubernetes.io/managed-by' in object.metadata.labels &&
        object.metadata.labels['app.kubernetes.io/managed-by'] == 'atomos'
    - name: counted
      expression: >-
        object != null && has(object.metadata.annotations) &&
        'atomos.ts13.de/generation' in object.metadata.annotations &&
        object.metadata.annotations['atomos.ts13.de/generation'].matches('^(0|[1-9][0-9]{0,17})$')
  validations:
    - expression: >-
        variables.writer ||
        !(variables.workloads || variables.owned || variables.owning) ||
        (request.operation == 'DELETE' && variables.controllers)
      messageExpression: >-
        request.userInfo.username + ' may not ' + request.operation + ' secrets ' +
        request.namespace + '/' + request.name +
        ': a workload\'s Secrets are written by de.ts13.atomos.WorkloadSecrets alone (roadmap M5.37)'
      reason: Forbidden
    - expression: >-
        !variables.writer ||
        (variables.workloads &&
        (request.operation == 'CREATE' ? variables.owning :
        request.operation == 'DELETE' ? variables.owned :
        variables.owned && variables.owning))
      messageExpression: >-
        'de.ts13.atomos.WorkloadSecrets may not ' + request.operation + ' secrets ' +
        request.namespace + '/' + request.name +
        ': it writes the Secrets atomos owns in a workload\'s namespace and no other'
      reason: Forbidden
    - expression: >-
        !variables.owning || variables.counted
      messageExpression: >-
        'secrets ' + request.namespace + '/' + request.name +
        ': a Secret atomos owns carries its generation, atomos.ts13.de/generation, in decimal'
      reason: Invalid
    - expression: >-
        request.operation != 'UPDATE' || !variables.owned || !variables.owning ||
        !variables.counted ||
        !(has(oldObject.metadata.annotations) &&
        'atomos.ts13.de/generation' in oldObject.metadata.annotations) ||
        int(object.metadata.annotations['atomos.ts13.de/generation']) >=
        int(oldObject.metadata.annotations['atomos.ts13.de/generation'])
      messageExpression: >-
        'secrets ' + request.namespace + '/' + request.name + ': generation ' +
        object.metadata.annotations['atomos.ts13.de/generation'] + ' is below ' +
        oldObject.metadata.annotations['atomos.ts13.de/generation'] +
        ': a Secret never goes back to an older generation (Q-383)'
      reason: Forbidden
---
apiVersion: admissionregistration.k8s.io/v1
kind: ValidatingAdmissionPolicyBinding
metadata:
  name: atomos-workload-secrets
spec:
  policyName: atomos-workload-secrets
  validationActions: [Deny]
```

## The harness

The three files ran from `lab/` in the block's directory on the VM; they
are kept here, and nowhere in the tree.

### `lab/run.py`

What it does: outside the guest: the pinned k3s and QEMU. Run as
`python3 -I lab/run.py <label>` from the block's directory.

```python
"""The vaultsecrets1 measurement's harness, outside: run on a build VM as
`python3 -I lab/run.py <label>` from the block's directory.

Measurement 0400's harness without its pool: it fetches the k3s release
atomos pins (held to the module's SHA-256) and boots the VM's own kernel in
a QEMU guest whose root is the VM's own, read-only over virtiofs, with a
second, writable share for the results. The guest's init is lab/guest.py,
its questions lab/secrets_spike.py. Everything it writes is under
target/secretslab. Unprivileged: a user and mount namespace of its own,
QEMU's user network.
"""

import hashlib
import os
import pathlib
import shutil
import subprocess
import sys
import time

BLOCK = pathlib.Path.cwd()
WORK = BLOCK / "target" / "secretslab"
CACHE = WORK / "cache"
LAB = BLOCK / "lab"
KERNEL_RELEASE = os.uname().release
K3S_VERSION = "v1.37.4+k3s1"
K3S_SHA256 = "ad6b0a993104a25431e33689048daa021c446e0dbe084da22ab3efe4cea65107"


def say(*words):
    print(time.strftime("%H:%M:%S"), *words, flush=True)


def sha256(path):
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for block in iter(lambda: handle.read(1 << 20), b""):
            digest.update(block)
    return digest.hexdigest()


def fetched(url, name, wanted):
    path = CACHE / name
    if not path.exists() or sha256(path) != wanted:
        CACHE.mkdir(parents=True, exist_ok=True)
        partial = path.with_suffix(".part")
        subprocess.run(["curl", "-fsSL", "--retry", "3", "-o", str(partial), url], check=True)
        got = sha256(partial)
        if got != wanted:
            raise SystemExit(f"{url}: sha256 {got}, pinned {wanted}")
        partial.rename(path)
    say("held to its pin:", name, wanted)
    return path


def main():
    label = sys.argv[1] if len(sys.argv) > 1 else "run"
    WORK.mkdir(parents=True, exist_ok=True)
    k3s = fetched(
        f"https://github.com/k3s-io/k3s/releases/download/{K3S_VERSION.replace('+', '%2B')}/k3s",
        "k3s",
        K3S_SHA256,
    )
    k3s.chmod(0o755)
    out = WORK / f"out-{label}-{time.strftime('%Y%m%dT%H%M%S')}"
    out.mkdir()
    # What the guest is told, as files on the writable share.
    (out / "lab.env").write_text(
        "\n".join(
            [
                f"K3S={k3s}",
                f"LAB={LAB}",
                f"BLOCK={BLOCK}",
                f"LABEL={label}",
            ]
        )
        + "\n"
    )
    sockets = out / "sockets"
    sockets.mkdir()
    inner = [
        sys.executable,
        "-I",
        str(LAB / "run.py"),
        "--inside",
        str(out),
    ]
    say("starting the guest; results in", out)
    status = subprocess.run(
        ["unshare", "--user", "--map-root-user", "--mount", "--"] + inner
    ).returncode
    console = out / "console.log"
    say("guest ended with", status, "; console", console)
    for name in ["verdicts.jsonl", "answers.jsonl", "policies.yaml", "guest.log"]:
        path = out / name
        print(f"=== {name}")
        print(path.read_text(errors="replace") if path.exists() else "<none>")
    print(f"RESULTS {out}")
    return status


def inside(out):
    out = pathlib.Path(out)
    sockets = out / "sockets"
    shares = []
    for tag, directory, extra in [("root", "/", ["--readonly"]), ("out", str(out), [])]:
        socket = sockets / f"{tag}.sock"
        shares.append(
            subprocess.Popen(
                [
                    "/usr/libexec/virtiofsd",
                    "--socket-path",
                    str(socket),
                    "--shared-dir",
                    directory,
                    "--sandbox",
                    "none",
                    "--cache",
                    "auto",
                ]
                + extra,
                stdout=subprocess.DEVNULL,
                stderr=open(out / f"virtiofsd-{tag}.log", "w"),
            )
        )
        for _ in range(100):
            if socket.exists():
                break
            time.sleep(0.1)
    memory = "16G"
    command = [
        "qemu-system-x86_64",
        "-machine", "q35,accel=kvm",
        "-cpu", "host",
        "-smp", "8",
        "-m", memory,
        "-object", f"memory-backend-memfd,id=mem,size={memory},share=on",
        "-numa", "node,memdev=mem",
        "-nographic",
        "-no-reboot",
        "-serial", f"file:{out / 'console.log'}",
        "-monitor", "none",
        "-kernel", f"/boot/vmlinuz-{KERNEL_RELEASE}",
        "-append",
        "console=ttyS0 root=root rootfstype=virtiofs ro panic=-1 "
        f"lab_out={out} init=/usr/bin/python3 -- -I {LAB / 'guest.py'}",
        "-chardev", f"socket,id=fs0,path={sockets / 'root.sock'}",
        "-device", "vhost-user-fs-pci,chardev=fs0,tag=root",
        "-chardev", f"socket,id=fs1,path={sockets / 'out.sock'}",
        "-device", "vhost-user-fs-pci,chardev=fs1,tag=out",
        "-netdev", "user,id=n0",
        "-device", "virtio-net-pci,netdev=n0",
        "-device", "virtio-rng-pci",
    ]
    status = subprocess.run(["timeout", "2400"] + command).returncode
    for share in shares:
        share.terminate()
        share.wait()
    return status


if __name__ == "__main__":
    if len(sys.argv) > 2 and sys.argv[1] == "--inside":
        sys.exit(inside(sys.argv[2]))
    sys.exit(main())
```

### `lab/guest.py`

What it does: the guest's init: mounts, network, the kernel's settings,
the control groups, and k3s started as the module configures it.

```python
"""The vaultsecrets1 measurement's harness, inside: the guest's init (PID 1).

Measurement 0400's init without its pool: mounts what a kernel needs,
starts the pinned k3s with atomos's configuration as the k3s module writes
it (its golden: crates/atomos-modules/tests/golden/k3s/cluster-member.txt),
k3s's data in memory, lays the policy of the Pod Security labels among its
manifests, and asks the questions (lab/secrets_spike.py), which lay the
policies of a workload's objects and Secrets themselves. Every answer is
written to the results share; the machine is powered off at the end.
"""

import ctypes
import json
import os
import pathlib
import subprocess
import sys
import time
import traceback

LIBC = ctypes.CDLL("libc.so.6", use_errno=True)
MS_RDONLY, MS_NOSUID, MS_NODEV, MS_NOEXEC, MS_BIND, MS_REC, MS_SHARED = 1, 2, 4, 8, 4096, 16384, 1 << 20


def mount(source, target, kind, flags=0, data=""):
    pathlib.Path(target).mkdir(parents=True, exist_ok=True)
    if LIBC.mount(source.encode(), target.encode(), kind.encode() if kind else None, flags,
                  data.encode() if data else None) != 0:
        error = ctypes.get_errno()
        raise OSError(error, f"mount {source} on {target} ({kind}): {os.strerror(error)}")


OUT = pathlib.Path("/mnt/out")
STARTED = time.monotonic()


def log(*words):
    line = f"[{time.monotonic() - STARTED:8.1f}] " + " ".join(str(word) for word in words)
    print(line, flush=True)
    with open(OUT / "guest.log", "a") as handle:
        handle.write(line + "\n")


def run(command, check=True, env=None, timeout=600, quiet=False, input=None):
    done = subprocess.run(command, capture_output=True, text=True, env=env, timeout=timeout, input=input)
    if not quiet:
        log("$", " ".join(command), "->", done.returncode)
        if done.stdout.strip():
            log(done.stdout.rstrip()[-4000:])
        if done.stderr.strip():
            log("stderr:", done.stderr.rstrip()[-4000:])
    if check and done.returncode != 0:
        raise RuntimeError(f"{command}: {done.returncode}: {done.stderr}")
    return done


def setup():
    mount("proc", "/proc", "proc", MS_NOSUID | MS_NODEV | MS_NOEXEC)
    mount("sysfs", "/sys", "sysfs", MS_NOSUID | MS_NODEV | MS_NOEXEC)
    mount("devtmpfs", "/dev", "devtmpfs", MS_NOSUID, "mode=0755")
    mount("devpts", "/dev/pts", "devpts", MS_NOSUID | MS_NOEXEC, "gid=5,mode=620,ptmxmode=666")
    mount("tmpfs", "/dev/shm", "tmpfs", MS_NOSUID | MS_NODEV)
    mount("cgroup2", "/sys/fs/cgroup", "cgroup2", MS_NOSUID | MS_NODEV | MS_NOEXEC, "nsdelegate")
    mount("securityfs", "/sys/kernel/security", "securityfs", MS_NOSUID | MS_NODEV | MS_NOEXEC)
    mount("bpf", "/sys/fs/bpf", "bpf", MS_NOSUID | MS_NODEV | MS_NOEXEC)
    # Where the root (read-only) has no directory, a tmpfs above holds one.
    for place in ["/run", "/tmp", "/var", "/root", "/mnt", "/opt"]:
        mount("tmpfs", place, "tmpfs", MS_NOSUID | MS_NODEV, "mode=0755")
    mount("out", str(OUT), "virtiofs")
    # /etc writable above the VM's own: k3s writes /etc/rancher.
    subprocess.run(["/usr/sbin/modprobe", "overlay"], check=True)
    for place in ["/run/lab/etc/upper", "/run/lab/etc/work"]:
        pathlib.Path(place).mkdir(parents=True, exist_ok=True)
    mount("overlay", "/etc", "overlay", 0,
          "lowerdir=/etc,upperdir=/run/lab/etc/upper,workdir=/run/lab/etc/work")
    # The kubelet and containerd propagate their mounts.
    if LIBC.mount(b"none", b"/", None, MS_REC | MS_SHARED, None) != 0:
        log("making / shared failed:", os.strerror(ctypes.get_errno()))
    for place in ["/var/lib/rancher/k3s", "/var/lib/kubelet", "/var/log", "/var/tmp", "/run/lab"]:
        pathlib.Path(place).mkdir(parents=True, exist_ok=True)
    pathlib.Path("/etc/resolv.conf").unlink(missing_ok=True)
    pathlib.Path("/etc/resolv.conf").write_text("nameserver 10.0.2.3\n")
    pathlib.Path("/etc/hosts").write_text("127.0.0.1 localhost\n10.0.2.15 node1\n")
    pathlib.Path("/etc/hostname").write_text("node1\n")
    name = b"node1"
    LIBC.sethostname(name, len(name))


def environment():
    values = {}
    for line in (OUT / "lab.env").read_text().splitlines():
        key, _, value = line.partition("=")
        values[key] = value
    return values


def network():
    for module in ["virtio_net", "virtio_blk", "overlay", "br_netfilter", "wireguard", "vxlan",
                   "nf_conntrack", "ip_tables", "iptable_nat", "iptable_filter", "iptable_mangle",
                   "ip6_tables", "xt_conntrack", "xt_comment", "xt_mark", "xt_multiport",
                   "xt_set", "ip_set", "ip_set_hash_ip", "ip_set_hash_net", "ip_set_hash_ipport",
                   "nf_tables", "nft_compat", "veth", "bridge", "xt_physdev", "xt_addrtype",
                   "xt_MASQUERADE", "xt_nat", "xt_tcpudp", "xt_limit", "xt_NFLOG", "nfnetlink_log"]:
        run(["/usr/sbin/modprobe", module], check=False, quiet=True)
    run(["/usr/sbin/ip", "link", "set", "lo", "up"])
    run(["/usr/sbin/ip", "link", "set", "eth0", "up"])
    run(["/usr/sbin/ip", "addr", "add", "10.0.2.15/24", "dev", "eth0"])
    run(["/usr/sbin/ip", "route", "add", "default", "via", "10.0.2.2"])


def kernel_settings():
    # The hardening module's and the cluster's (atomos_config::schema::Config::cluster_sysctls),
    # which `protect-kernel-defaults` holds the kubelet to.
    settings = {
        "vm.overcommit_memory": "1",
        "vm.panic_on_oom": "0",
        "kernel.panic_on_oops": "1",
        "kernel.panic": "10",
        "kernel.keys.root_maxkeys": "1000000",
        "kernel.keys.root_maxbytes": "25000000",
        "net.ipv4.ip_forward": "1",
        "kernel.yama.ptrace_scope": "2",
        "kernel.kptr_restrict": "2",
        "kernel.dmesg_restrict": "1",
        "kernel.unprivileged_bpf_disabled": "1",
        "vm.unprivileged_userfaultfd": "0",
        "fs.protected_fifos": "2",
        "fs.protected_regular": "2",
        "fs.protected_symlinks": "1",
        "fs.protected_hardlinks": "1",
        "net.ipv6.conf.all.disable_ipv6": "1",
        "net.ipv6.conf.default.disable_ipv6": "1",
    }
    for key, value in settings.items():
        path = pathlib.Path("/proc/sys") / key.replace(".", "/")
        try:
            path.write_text(value)
        except OSError as error:
            log("sysctl", key, "not written:", error)


def cgroups():
    root = pathlib.Path("/sys/fs/cgroup")
    init = root / "init"
    init.mkdir(exist_ok=True)
    (init / "cgroup.procs").write_text(str(os.getpid()))
    controllers = (root / "cgroup.controllers").read_text().split()
    log("cgroup controllers:", controllers)
    (root / "cgroup.subtree_control").write_text(" ".join(f"+{name}" for name in controllers))
    workload = root / "workload"
    workload.mkdir(exist_ok=True)
    (workload / "cgroup.subtree_control").write_text(
        " ".join(f"+{name}" for name in controllers if name in {"cpu", "cpuset", "memory", "pids", "hugetlb", "io"})
    )


def golden_files(block):
    """The files the k3s module writes, read from its golden."""
    text = (block / "crates/atomos-modules/tests/golden/k3s/cluster-member.txt").read_text()
    files, current, lines = {}, None, []
    for line in text.splitlines():
        if line.startswith("== "):
            if current:
                files[current] = "\n".join(lines) + "\n"
            header = line[3:]
            current = header.split("  ", 1)[0] if "  file," in header else None
            lines = []
        elif current:
            lines.append(line)
    if current:
        files[current] = "\n".join(lines) + "\n"
    return files


def k3s_start(values):
    block = pathlib.Path(values["BLOCK"])
    files = golden_files(block)
    log("files of the module's golden:", sorted(files))
    config = files["/etc/rancher/k3s/config.yaml"]
    lines = []
    for line in config.splitlines():
        if line.startswith("node-name:"):
            line = "node-name: node1"
        elif line.startswith("node-ip:"):
            line = "node-ip: 10.0.2.15"
        elif line.startswith("advertise-address:"):
            line = "advertise-address: 10.0.2.15"
        elif line.startswith("flannel-iface:"):
            line = "flannel-iface: eth0"
        elif line.startswith("disable-default-registry-endpoint:"):
            # The lab's one departure: the pods' images are pulled from their
            # publishers, which no member does (decision 0148).
            line = "disable-default-registry-endpoint: false"
        lines.append(line)
    lines.append("cluster-init: true")
    etc = pathlib.Path("/etc/rancher/k3s")
    etc.mkdir(parents=True, exist_ok=True)
    (etc / "config.yaml").write_text("\n".join(lines) + "\n")
    for name in ["admission.yaml", "audit-policy.yaml"]:
        (etc / name).write_text(files[f"/etc/rancher/k3s/{name}"])
    pathlib.Path("/run/atomos-k3s").mkdir(parents=True, exist_ok=True)
    pathlib.Path("/run/atomos-k3s/token").write_text(os.urandom(16).hex() + "\n")
    manifests = pathlib.Path("/var/lib/rancher/k3s/server/manifests")
    manifests.mkdir(parents=True, exist_ok=True)
    for name, text in files.items():
        # The policies of a workload's objects and Secrets are laid by the
        # questions themselves, after those asked without them.
        if name.startswith("/etc/rancher/k3s/") and "kind: ValidatingAdmissionPolicy\n" in text \
                and "atomos-workload-objects" not in text and "atomos-workload-secrets" not in text:
            target = manifests / ("atomos-" + pathlib.Path(name).name)
            target.write_text(text)
            log("laid", name, "at", target)
    log("k3s config:\n" + (etc / "config.yaml").read_text())
    if "noparser" in values.get("LABEL", ""):
        # As the image is today: no AppArmor userspace (47-apparmor1 brings
        # it). /sbin is /usr/sbin; a whiteout in an overlay above it takes
        # apparmor_parser away and leaves every other program.
        for place in ["/run/lab/sbin/upper", "/run/lab/sbin/work"]:
            pathlib.Path(place).mkdir(parents=True, exist_ok=True)
        os.mknod("/run/lab/sbin/upper/apparmor_parser", 0o600 | 0o020000, os.makedev(0, 0))
        mount("overlay", "/usr/sbin", "overlay", 0,
              "lowerdir=/usr/sbin,upperdir=/run/lab/sbin/upper,workdir=/run/lab/sbin/work")
        log("apparmor_parser present:", os.path.exists("/sbin/apparmor_parser"),
            os.path.exists("/usr/sbin/apparmor_parser"))
    k3s = values["K3S"]
    # mount and umount without their set-user-ID bit: over virtiofs in the
    # lab's user namespace the VM's root files are nobody's, and a
    # set-user-ID program runs as nobody (the kubelet mounts a local volume
    # with mount(8)).
    tools = pathlib.Path("/opt/bin")
    tools.mkdir(parents=True, exist_ok=True)
    for program in ["mount", "umount"]:
        target = tools / program
        target.write_bytes(pathlib.Path(f"/usr/bin/{program}").read_bytes())
        target.chmod(0o755)
    env = dict(os.environ, PATH="/opt/bin:/usr/sbin:/usr/bin:/sbin:/bin", HOME="/root")
    handle = open(OUT / "k3s.log", "w")
    process = subprocess.Popen([k3s, "server"], stdout=handle, stderr=subprocess.STDOUT, env=env,
                               cwd="/", start_new_session=True)
    log("k3s started, pid", process.pid)
    return process, env, files


def main():
    setup()
    values = environment()
    log("guest up; kernel", os.uname().release)
    network()
    kernel_settings()
    cgroups()
    process, env, files = k3s_start(values)
    sys.path.insert(0, values["LAB"])
    import secrets_spike  # noqa: E402

    secrets_spike.main(values, env, process, log, run, OUT, files)


if __name__ == "__main__":
    try:
        main()
    except BaseException:  # the machine is powered off whatever happened
        try:
            log("FAILED:\n" + traceback.format_exc())
        except BaseException:
            print(traceback.format_exc(), flush=True)
    finally:
        try:
            os.sync()
        finally:
            LIBC.reboot(0x4321FEDC)  # RB_POWER_OFF
```

### `lab/secrets_spike.py`

What it does: the questions, asked once k3s answers.

```python
"""The vaultsecrets1 measurement's questions, asked inside the guest once
k3s runs: what a server-side apply of a Secret needs and answers (research
cluster-secrets section 5, S1), and what the admission policy of a
workload's Secrets (lab/policy.yaml) and its roles let through, judged by
the pinned API server itself.

Each question is asked over HTTPS with a client certificate the cluster's
clients' authority issued -- as atomos-kubernetes asks: `PATCH` of the type
application/apply-patch+yaml, `fieldManager=atomos`, no `force` -- or by
k3s's own kubectl as the cluster's administrator, or impersonating a user
or a node. Each answer is written verbatim to answers.jsonl, and a line of
its verdict to verdicts.jsonl.
"""

import base64
import http.client
import json
import pathlib
import re
import ssl
import subprocess
import time
import traceback

WRITER = "de.ts13.atomos.WorkloadSecrets"
MANAGED_BY = "app.kubernetes.io/managed-by"
GENERATION = "atomos.ts13.de/generation"
SECRET = "atomos-workload-secrets"
VALUE = b"atomos-lab-value-7f3c9e"
TLS = pathlib.Path("/var/lib/rancher/k3s/server/tls")
S = {}


def log(*words):
    S["log"](*words)


def verdict(question, **fields):
    fields["question"] = question
    with open(S["out"] / "verdicts.jsonl", "a") as handle:
        handle.write(json.dumps(fields, sort_keys=True) + "\n")
    log("VERDICT", json.dumps(fields, sort_keys=True))


def answer_record(question, **fields):
    fields["question"] = question
    with open(S["out"] / "answers.jsonl", "a") as handle:
        handle.write(json.dumps(fields, sort_keys=True) + "\n")


def kubectl(*args, input=None, as_user=None, groups=()):
    command = [S["k3s"], "kubectl", "--request-timeout=60s"]
    if as_user:
        command += [f"--as={as_user}"] + [f"--as-group={group}" for group in groups]
    command += list(args)
    done = subprocess.run(command, capture_output=True, text=True, input=input, timeout=120,
                          env=S["env"])
    return done.returncode, (done.stdout + done.stderr).strip()


def openssl(*args):
    done = subprocess.run(["openssl", *args], capture_output=True, text=True, timeout=60)
    if done.returncode != 0:
        raise RuntimeError(f"openssl {args}: {done.stderr}")


def certificate(user, directory):
    """A client certificate of the cluster's clients' authority for `user`,
    its common name, and no organisation: Cluster::user's form."""
    directory.mkdir(parents=True, exist_ok=True)
    key, request, issued = directory / "key.pem", directory / "request.pem", directory / "cert.pem"
    openssl("ecparam", "-name", "secp384r1", "-genkey", "-noout", "-out", str(key))
    openssl("req", "-new", "-key", str(key), "-subj", f"/CN={user}", "-out", str(request))
    extensions = directory / "extensions.cnf"
    extensions.write_text("extendedKeyUsage=clientAuth\nkeyUsage=critical,digitalSignature\n")
    openssl("x509", "-req", "-in", str(request), "-CA", str(TLS / "client-ca.crt"),
            "-CAkey", str(TLS / "client-ca.key"), "-CAcreateserial", "-days", "1",
            "-extfile", str(extensions), "-out", str(issued))
    context = ssl.create_default_context(cafile=str(TLS / "server-ca.crt"))
    context.minimum_version = ssl.TLSVersion.TLSv1_3
    context.load_cert_chain(str(issued), str(key))
    return context


def ask(method, path, body=None, content_type=None, context=None):
    connection = http.client.HTTPSConnection("127.0.0.1", 6443, context=context or S["writer"],
                                             timeout=60)
    headers = {"Accept": "application/json"}
    if content_type:
        headers["Content-Type"] = content_type
    connection.request(method, path, body=body, headers=headers)
    response = connection.getresponse()
    text = response.read().decode(errors="replace")
    connection.close()
    try:
        parsed = json.loads(text)
    except ValueError:
        parsed = None
    return response.status, dict(response.getheaders()), text, parsed


def body(namespace, name, generation=None, labelled=True, data=None):
    """The apply's body in the form atomos_kubernetes::secret::Applied::body
    writes it."""
    labels = {MANAGED_BY: "atomos"} if labelled else {}
    annotations = {} if generation is None else {GENERATION: str(generation)}
    data = data if data is not None else {"token": VALUE}
    compact = {"separators": (",", ":"), "sort_keys": True}
    return (
        '{"apiVersion":"v1","kind":"Secret","metadata":{"name":' + json.dumps(name)
        + ',"namespace":' + json.dumps(namespace)
        + ',"labels":' + json.dumps(labels, **compact)
        + ',"annotations":' + json.dumps(annotations, **compact)
        + '},"type":"Opaque","data":'
        + json.dumps({key: base64.b64encode(value).decode() for key, value in data.items()},
                     **compact)
        + "}"
    ).encode()


def apply(namespace, name, generation=None, labelled=True, data=None, context=None,
          query="fieldManager=atomos"):
    return ask("PATCH", f"/api/v1/namespaces/{namespace}/secrets/{name}?{query}",
               body(namespace, name, generation, labelled, data),
               "application/apply-patch+yaml", context)


def said(question, answered, expected):
    status, headers, text, parsed = answered
    message = parsed.get("message") if isinstance(parsed, dict) and parsed.get("kind") == "Status" \
        else None
    keys = sorted(parsed.get("data", {})) if isinstance(parsed, dict) and parsed.get("kind") == "Secret" \
        else None
    values_answered = bool(keys) and all(parsed["data"][key] for key in keys)
    answer_record(question, status=status, message=message, data_keys=keys,
                  values_answered=values_answered,
                  version=(parsed or {}).get("metadata", {}).get("resourceVersion")
                  if isinstance(parsed, dict) else None,
                  retry_after=headers.get("Retry-After"), body=text[:3000])
    verdict(question, status=status, expected=expected, held=status in expected,
            message=message)
    return answered


def question(function):
    def wrapped(*args, **kwargs):
        name = function.__name__
        log("== question", name)
        try:
            return function(*args, **kwargs)
        except BaseException:
            text = traceback.format_exc()
            log(f"question {name} failed:\n{text}")
            verdict(name, failed=text[-2000:])
            return None
    return wrapped


def namespace(name, workload):
    labels = {MANAGED_BY: "atomos"} if workload else {}
    return {"apiVersion": "v1", "kind": "Namespace", "metadata": {"name": name, "labels": labels}}


def role(namespace_name, verbs, names=None):
    rule = {"apiGroups": [""], "resources": ["secrets"], "verbs": verbs}
    if names:
        rule["resourceNames"] = names
    return [
        {"apiVersion": "rbac.authorization.k8s.io/v1", "kind": "Role",
         "metadata": {"name": WRITER, "namespace": namespace_name}, "rules": [rule]},
        {"apiVersion": "rbac.authorization.k8s.io/v1", "kind": "RoleBinding",
         "metadata": {"name": WRITER, "namespace": namespace_name},
         "roleRef": {"apiGroup": "rbac.authorization.k8s.io", "kind": "Role", "name": WRITER},
         "subjects": [{"apiGroup": "rbac.authorization.k8s.io", "kind": "User", "name": WRITER}]},
    ]


def lay(objects):
    text = "\n---\n".join(json.dumps(obj) for obj in objects)
    status, text = kubectl("apply", "-f", "-", input=text)
    log("laid:", status, text)
    if status != 0:
        raise RuntimeError(text)


@question
def ready():
    deadline = time.monotonic() + 600
    while time.monotonic() < deadline:
        if kubectl("get", "--raw=/readyz")[0] == 0:
            break
        if S["process"].poll() is not None:
            raise RuntimeError(f"k3s ended with {S['process'].returncode}")
        time.sleep(2)
    status, text = kubectl("version", "-o", "json")
    verdict("ready", status=status, version=text[-600:])
    S["writer"] = certificate(WRITER, pathlib.Path("/run/lab/writer"))
    S["alice"] = certificate("alice", pathlib.Path("/run/lab/alice"))


@question
def objects_before_the_policy():
    lay([namespace("workload-shop", True), namespace("workload-wide", True),
         namespace("workload-patchonly", True), namespace("other", False)])
    lay(role("workload-shop", ["create", "patch", "delete"], [SECRET])
        + role("workload-wide", ["create", "patch", "delete"])
        + role("workload-patchonly", ["patch"], [SECRET])
        + role("other", ["create", "patch", "delete"]))
    for ns in ["workload-wide", "other"]:
        status, text = kubectl("create", "secret", "generic", "foreign", "-n", ns,
                               "--from-literal=password=foreign-value")
        log("foreign secret in", ns, status, text)


@question
def the_policy_laid():
    status, text = kubectl("apply", "-f", "-", input=S["files"]["/etc/rancher/k3s/workload-secrets.yaml"])
    verdict("policy_laid", status=status, said=text)
    probe = json.dumps({"apiVersion": "v1", "kind": "Secret",
                        "metadata": {"name": "probe", "namespace": "workload-shop"}})
    deadline = time.monotonic() + 120
    while time.monotonic() < deadline:
        status, text = kubectl("create", "--dry-run=server", "-f", "-", input=probe)
        if status != 0 and "written by" in text:
            verdict("policy_in_force", seconds=round(120 - (deadline - time.monotonic()), 1),
                    said=text)
            return
        time.sleep(1)
    raise RuntimeError("the policy did not refuse the administrator's probe within 120 s")


@question
def apply_create_and_answer():
    created = said("create_by_apply_with_create_and_patch_by_name",
                   apply("workload-shop", SECRET, 3), [200, 201])
    same = said("the_same_apply_again", apply("workload-shop", SECRET, 3), [200])
    versions = [answered[3]["metadata"]["resourceVersion"] for answered in [created, same]
                if isinstance(answered[3], dict) and "metadata" in answered[3]]
    verdict("an_identical_apply_writes_nothing", versions=versions,
            held=len(versions) == 2 and versions[0] == versions[1])
    said("create_by_apply_with_patch_alone", apply("workload-patchonly", SECRET, 3), [403])
    said("create_by_apply_of_another_name", apply("workload-shop", "another", 3), [403])


@question
def reads():
    base = "/api/v1/namespaces/workload-shop/secrets"
    said("writer_get", ask("GET", f"{base}/{SECRET}"), [403])
    said("writer_list", ask("GET", base), [403])
    said("writer_watch", ask("GET", f"{base}?watch=1&timeoutSeconds=1"), [403])
    said("writer_list_everywhere", ask("GET", "/api/v1/secrets"), [403])
    said("person_get", ask("GET", f"{base}/{SECRET}", context=S["alice"]), [403])
    said("person_list", ask("GET", base, context=S["alice"]), [403])
    status, text = kubectl("auth", "can-i", "--list", "-n", "workload-shop", as_user=WRITER)
    answer_record("writer_rights", status=status, said=text)
    status, text = kubectl("get", "secret", SECRET, "-n", "workload-shop", "-o",
                           "jsonpath={.metadata.name}")
    verdict("administrator_get", status=status, said=text,
            note="k3s's administrator credential reads; it is root's on a server alone")
    status, text = kubectl("get", "secret", SECRET, "-n", "workload-shop", as_user="system:node:node1",
                           groups=["system:nodes"])
    verdict("node_get_without_a_pod", status=status, said=text, held=status != 0)


@question
def generations():
    said("generation_higher", apply("workload-shop", SECRET, 4), [200])
    said("generation_equal", apply("workload-shop", SECRET, 4), [200])
    said("generation_lower", apply("workload-shop", SECRET, 3), [403])
    said("generation_missing", apply("workload-shop", SECRET, None), [403, 422])
    said("generation_not_decimal", apply("workload-shop", SECRET, "04"), [403, 422])
    said("label_removed_by_the_writer", apply("workload-shop", SECRET, 5, labelled=False),
         [403])


@question
def others_write():
    for name, args in [
        ("administrator_removes_the_label", ["label", "secret", SECRET, "-n", "workload-shop",
                                             f"{MANAGED_BY}-"]),
        ("administrator_changes_a_value", ["patch", "secret", SECRET, "-n", "workload-shop",
                                           "--type=merge", "-p", '{"data":{"token":"eA=="}}']),
        ("administrator_lowers_the_generation", ["annotate", "--overwrite", "secret", SECRET,
                                                 "-n", "workload-shop", f"{GENERATION}=1"]),
        ("administrator_deletes", ["delete", "secret", SECRET, "-n", "workload-shop"]),
        ("administrator_creates_in_a_workload_namespace",
         ["create", "secret", "generic", "handmade", "-n", "workload-shop",
          "--from-literal=a=b"]),
    ]:
        status, text = kubectl(*args)
        verdict(name, status=status, said=text, held=status != 0)
    status, text = kubectl("patch", "secret", SECRET, "-n", "workload-shop", "--type=merge", "-p",
                           '{"data":{"token":"eA=="}}', as_user="system:node:node1",
                           groups=["system:nodes"])
    verdict("node_changes_a_value", status=status, said=text, held=status != 0)
    status, text = kubectl("create", "secret", "generic", "outside", "-n", "other",
                           "--from-literal=a=b")
    verdict("administrator_creates_outside_workloads", status=status, said=text,
            held=status == 0)


@question
def foreign():
    said("writer_applies_over_a_foreign_secret", apply("workload-wide", "foreign", 1), [403])
    said("writer_deletes_a_foreign_secret",
         ask("DELETE", "/api/v1/namespaces/workload-wide/secrets/foreign"), [403])
    said("writer_creates_an_unlabelled_secret",
         apply("workload-wide", "plain", 1, labelled=False), [403])
    said("writer_creates_outside_workloads", apply("other", "mine", 1), [403])
    said("writer_applies_over_a_foreign_secret_outside_workloads", apply("other", "foreign", 1),
         [403])
    said("writer_creates_its_own_in_a_workload_namespace", apply("workload-wide", "own", 1),
         [200, 201])


@question
def deletion():
    said("writer_deletes_its_own_by_name",
         ask("DELETE", f"/api/v1/namespaces/workload-shop/secrets/{SECRET}"), [200])
    said("writer_creates_it_again", apply("workload-shop", SECRET, 6), [200, 201])
    status, text = kubectl("delete", "namespace", "workload-wide", "--wait=false")
    log("namespace deleted:", status, text)
    deadline = time.monotonic() + 180
    gone = False
    while time.monotonic() < deadline:
        status, text = kubectl("get", "namespace", "workload-wide")
        if status != 0 and "NotFound" in text:
            gone = True
            break
        time.sleep(2)
    status, text = kubectl("get", "namespace", "workload-wide", "-o", "json")
    verdict("a_workload_namespace_with_its_secrets_goes", held=gone,
            seconds=round(180 - (deadline - time.monotonic()), 1), said=text[-1500:])


@question
def stored():
    """What etcd holds of the Secrets, read from a snapshot k3s takes of its
    own etcd: whether the value written is anywhere in it as written, and
    the prefix every Secret's value is stored under."""
    directory = pathlib.Path("/run/lab/snapshots")
    directory.mkdir(parents=True, exist_ok=True)
    done = subprocess.run([S["k3s"], "etcd-snapshot", "save", "--name", "lab", "--dir",
                           str(directory)], capture_output=True, text=True, timeout=300,
                          env=S["env"])
    log("snapshot:", done.returncode, (done.stdout + done.stderr)[-1500:])
    snapshots = sorted(directory.glob("lab*"))
    data = snapshots[-1].read_bytes() if snapshots else b""
    key = f"/registry/secrets/workload-shop/{SECRET}".encode()
    prefixes = sorted({match.group(0).decode(errors="replace")
                       for match in re.finditer(rb"k8s:enc:[a-z0-9]+:v[0-9]+:[A-Za-z0-9_-]*:?", data)})
    verdict("stored_encrypted", held=bool(data) and VALUE not in data
            and base64.b64encode(VALUE) not in data,
            snapshot_bytes=len(data), key_present=key in data, prefixes=prefixes[:6],
            value_as_written=VALUE in data, value_in_base64=base64.b64encode(VALUE) in data)


@question
def with_the_workload_objects_policy():
    text = S["files"]["/etc/rancher/k3s/workload-objects.yaml"]
    status, said_text = kubectl("apply", "-f", "-", input=text)
    log("workload objects' policy laid:", status, said_text)
    time.sleep(15)
    said("writer_applies_beside_the_workload_objects_policy",
         apply("workload-shop", SECRET, 7), [200])
    status, text = kubectl("create", "secret", "generic", "handmade-again", "-n", "workload-shop",
                           "--from-literal=a=b")
    verdict("administrator_creates_beside_both_policies", status=status, said=text,
            held=status != 0)


@question
def throttled():
    """Whether the API server says a wait (Retry-After) when it refuses too
    many requests: asked by a burst of the writer's reads, which it may
    only refuse."""
    answered = []
    for _ in range(400):
        status, headers, _, _ = ask("GET", f"/api/v1/namespaces/workload-shop/secrets/{SECRET}")
        answered.append((status, headers.get("Retry-After")))
    verdict("a_burst", statuses=sorted({status for status, _ in answered}),
            retry_after=sorted({str(wait) for _, wait in answered if wait}))


def main(values, env, process, log_, run, out, files):
    S.update(values=values, env=env, process=process, log=log_, run=run, out=out, files=files,
             k3s=values["K3S"])
    ready()
    if "writer" not in S:
        log("k3s is not ready; nothing to ask")
        return
    objects_before_the_policy()
    the_policy_laid()
    apply_create_and_answer()
    reads()
    generations()
    others_write()
    foreign()
    deletion()
    stored()
    with_the_workload_objects_policy()
    throttled()
    status, text = kubectl("get", "validatingadmissionpolicy", "-o", "yaml")
    (out / "policies.yaml").write_text(text)
```
