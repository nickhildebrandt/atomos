---
type: explanation
---

# Declarative configuration

A machine set up by hand, one command after another, ends up in a state
nobody wrote down, and two machines set up the same way by two people end up
different. Declarative configuration replaces the commands with a
description of the state wanted, from which a tool produces that state. This
page explains the difference between saying how and saying what, the three
ways tools have made a description true -- convergence, replacement and
reconciliation -- and what a description has to be for the approach to keep
its promise.

This page builds on
[Distributions and packages](distributions-and-packages.md) and
[Services and systemd](services-and-systemd.md).

## Saying how, and saying what

An **imperative** configuration is a sequence of steps: install this
package, edit that line, restart the service. Its result depends on the
state the machine was in when the steps ran, on the order they ran in, and
on everything anyone did since. A step that fails halfway leaves a state
the script never describes.

A **declarative** configuration says what the result is: this machine runs a
web server on port 443 for these names, reachable from this network, and
nothing else. It says nothing of the commands that make it so. A tool reads
the description and works out the steps, and the description stays the one
place where the machine is defined.

The difference is the one between a recipe and a picture of the dish. Only
the picture can be compared with what is on the table, and only a
description can be checked -- for contradictions before anything is built,
and against the running machine afterwards.

## Three ways to make a description true

{{#diagram declarative-configuration}}

### Convergence

The first tools, CFEngine from 1993 and later Puppet, Chef and Ansible,
apply a description to a running machine again and again. Each run compares
the machine with the description and changes what differs, so that the
machine *converges* on the description. Their key property is
*idempotence*: applying the same description twice changes nothing the
second time.

Convergence works on what the description mentions. What it does not
mention -- a package someone installed by hand, a file a service wrote, a
setting changed in a hurry -- stays, and machines drift apart where the
description is silent. This is *configuration drift*.

### Replacement

The second way builds a whole new system from the description and replaces
the running one, instead of changing it in place. A machine is then never
modified, only exchanged: *immutable infrastructure*. Eelco Dolstra's Nix,
from 2006, treats a system as the value of a function of its description:
every package is built in isolation from exactly its declared inputs and
stored under a hash of them, and a system is a set of such packages and
files, switched to as a whole and switched back from as a whole.
Image-based systems go one step further and build the whole system into one
image that boots read-only.

Replacement removes drift by construction: nothing survives that the
description did not produce, apart from the data the system is explicitly
allowed to keep.

### Reconciliation

The third way runs a loop inside the system. A **controller** watches the
description, observes the actual state, and acts to move the actual towards
the wanted, over and over. Kubernetes is built entirely of such loops: a
description says three copies of a service should run, and the controller
starts one whenever it finds two. Reconciliation suits state that changes on
its own -- a node fails, a link goes down -- and that no build can fix in
advance.

## What makes a description good

A description keeps its promise only if it has certain properties.

- **It says what is meant, not how a program does it.** A field such as
  "reachable from the office network" stays true when the firewall program
  beneath it changes; a field that copies a program's option does not.
- **It is complete for what it covers.** A field left out has to mean
  nothing at all, not whatever some program's default is today. Otherwise the result
  depends on knowledge that is not in the description.
- **It is checked before it is applied.** A schema and rules across the whole
  description catch a contradiction -- two machines with one address, a
  service reachable from a network that does not exist -- at the line that
  causes it, before any machine changes.
- **Its result is reproducible.** The same description and the same inputs,
  pinned by hash, give the same result, bit for bit, wherever and whenever it
  is built. Only then is the description really all there is to know.
- **What the tool decided is visible.** A description is short because a
  tool derives most of the details. The person who wrote it has to be able
  to read what was derived, and why.
- **It is tested against reality.** A description is a claim about the
  machine. A test that asks the running machine whether each claim holds,
  and shows that the test fails when the claim is broken, closes the loop
  between what was written and what is.

## Caveats

- **The description becomes the attack surface.** Whoever can change the
  description can change every machine built from it. It needs the same
  protection as the machines: review, signatures and a record of who changed
  what.
- **Abstraction hides cost.** A field that says what is meant hides the
  mechanism, and with it its limits. A good tool says what it derived, and a
  reader still has to look.
- **Not everything is declarable.** Data, the state of a database or what a
  person typed into a program, is not described, only kept. A
  declarative system has to say clearly what it keeps and what it rebuilds.
- **Rebuilding costs time and bandwidth.** Replacing a whole system for a
  one-line change is slower than editing the line, unless the build reuses
  what did not change.
- **Reconciliation can fight people.** A controller that undoes every manual
  change also undoes a change made in an emergency, which is right only if
  the emergency path is the description too.

## Where atomos uses it

- An atomos project is a description of machines: a few files that say what
  each machine is, in fields that name what is meant, with one spelling for
  each thing and absence meaning nothing, as
  [The configuration language](../../concepts/the-configuration-language.md)
  explains.
- atomos replaces rather than converges: a build makes a whole signed image,
  and a machine runs exactly that image read-only until the next one
  replaces it, as [Image-based and stateless](../../concepts/image-based-and-stateless.md)
  explains.
- `atomos validate` checks the whole project before anything is built and
  refuses a contradiction at its line, and every build prints what atomos
  derived and from which line.
  [Read what atomos derived](../../guides/projects/read-what-atomos-derived.md)
  is the guide to it.
- A build takes its packages from a lock list, pinned by hash. The project's
  vault and the keys directory are inputs as well: what the keys sign, and
  the vault of the machine's own that the image carries, which the
  project's vault keeps, are in the image's bytes
  ([Trust and keys](../../concepts/trust-and-keys.md#the-machines-vault)).
  So the same project, with the same vault and keys directory, builds the
  same image, bit for bit.
  [Build reproducibly](../../guides/building/build-reproducibly.md) is the
  guide to it.
- Every declaration becomes claims that `atomos test` asks a running machine,
  each with a breaker that shows the claim can fail.
  [Expectations and claims](../../concepts/expectations-and-claims.md) is
  the page on them.
- The atomos network manager, planned, is a reconciler: it holds a machine's
  links, addresses and routes to a typed plan and corrects what changes on
  its own. [The network manager](../../concepts/the-network-manager.md) is
  the page on it.

## Specifications

- M. Burgess,
  [*A Site Configuration Engine*](https://www.usenix.org/legacy/publications/compsystems/1995/sum_burgess.pdf),
  Computing Systems 8(3), USENIX, 1995, the paper that introduced CFEngine
  and convergence
- E. Dolstra,
  [*The Purely Functional Software Deployment Model*](https://edolstra.github.io/pubs/phd-thesis.pdf),
  PhD thesis, Utrecht University, 2006
- [Reproducible Builds, definition](https://reproducible-builds.org/docs/definition/)
- [Kubernetes controllers](https://kubernetes.io/docs/concepts/architecture/controller/),
  the reconciliation loop
- [YAML 1.2.2](https://yaml.org/spec/1.2.2/), the language atomos's
  configuration files are written in

## Related

- [Distributions and packages](distributions-and-packages.md), what a
  description is built from
- [A/B updates and boot counting](../boot/ab-updates.md), how a replaced
  system is tried and kept
- [Containers and Kubernetes](../availability/containers-and-kubernetes.md),
  reconciliation at scale
- [Hashes and hash trees](../cryptography/hashes-and-hash-trees.md), how
  inputs are pinned
