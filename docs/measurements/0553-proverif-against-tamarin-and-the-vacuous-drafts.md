# 0553 -- ProVerif against Tamarin, and the drafts the executability caught

**Date:** 2026-12-24 (the spike and the drafts); 2026-12-30 (the models
job through the CI's driver)
**Question:** Which prover holds the formal models of the link attestation
(CONTRIBUTING §7, "Formal models of the protocols atomos composes"; the
owner's D-20261224-1337): does ProVerif or Tamarin prove the composition
reduced to its core, and find the relay attack once the exporter is out of
the quote, and at what cost? Does the executability of each model -- a
query its honest run reaches -- catch a model that proves everything
because it runs nothing? And what do the models take once the CI's driver
runs them as written and without each guard?
**Answer:** Both provers agree: each proves the agreement on the reduced
composition and finds the attack without the exporter. **ProVerif 2.05:
0.05 s and 16 MiB to prove, 0.22 s and 33.9 MiB to find the attack;
Tamarin 1.12.0 with Maude 3.5.1: 2.42 s and 294 MiB to prove, 4.43 s,
20.8 s of the processor and 385 MiB to find it** -- ProVerif 20 to 48
times faster on the clock, about 100 times on the processor, in an
eleventh to an eighteenth of the memory. The executability
caught **two drafts that proved every property and ran nothing**: a draft
of the dual signature (21:02 UTC) whose judge never accepted, and a draft
of the composition (21:12 UTC) whose ends never entered the link. Through
the driver on 2026-12-30, the four models took **31 runs of ProVerif in
406.8 s**, the composition as written 152.8 s and its run without the
confirmation 176.6 s, the slowest; on 2026-12-24, run by hand, the same
two took 160.3 s and 262.3 s of the processor, 2.1 GiB and 4.0 GiB.

## Input

The reduced composition, written for the spike in both tools' languages:
TLS 1.3 `psk_dhe_ke` whose pre-shared key the attacker holds, one
exporter, the starting device's quote by its LAK over `q = H(n, exporter,
H(e))`, and the answering device's judgement. ProVerif's model
(`reduced.pv`), as run -- the hash of a group element `hg` beside `h`:

```text
type key.
type skey.
type pkey.

free c: channel.

type G.
type exponent.
const g: G [data].
fun exp(G, exponent): G.
equation forall x: exponent, y: exponent; exp(exp(g, x), y) = exp(exp(g, y), x).

fun pk(skey): pkey.
fun sign(bitstring, skey): bitstring.
reduc forall m: bitstring, k: skey; getmess(sign(m, k)) = m.
reduc forall m: bitstring, k: skey; checksign(sign(m, k), pk(k)) = m.

fun h(bitstring): bitstring.
fun hg(G): bitstring.
fun kdf(bitstring, G, bitstring): key.
fun exporter(key, bitstring): bitstring.
fun senc(bitstring, key): bitstring.
reduc forall m: bitstring, k: key; sdec(senc(m, k), k) = m.

const psk: bitstring.
const label_ev: bitstring.
const label_tk: bitstring.
fun tk(key): key.

fun lak(bitstring): skey [private].
fun e(bitstring): G.
const A, B: bitstring.

event Proved(bitstring, G, bitstring).
event Accepted(bitstring, bitstring, G, bitstring).

query d: bitstring, w: G, x: bitstring, j: bitstring;
  inj-event(Accepted(j, d, w, x)) ==> inj-event(Proved(d, w, x)).

let starter(d: bitstring) =
  new x: exponent; new nc: bitstring;
  out(c, (nc, exp(g, x)));
  in(c, (ns: bitstring, gy: G));
  let k = kdf(psk, exp(gy, x), h((nc, exp(g, x), ns, gy))) in
  let ev = exporter(k, label_ev) in
  in(c, m: bitstring);
  let n = sdec(m, tk(k)) in
  event Proved(d, e(d), ev);
  out(c, senc((d, e(d), sign(h((n, ev, hg(e(d)))), lak(d))), tk(k))).

let answerer(j: bitstring) =
  in(c, (nc: bitstring, gx: G));
  new y: exponent; new ns: bitstring;
  out(c, (ns, exp(g, y)));
  let k = kdf(psk, exp(gx, y), h((nc, gx, ns, exp(g, y)))) in
  let ev = exporter(k, label_ev) in
  new n: bitstring;
  out(c, senc(n, tk(k)));
  in(c, m: bitstring);
  let (d: bitstring, w: G, s: bitstring) = sdec(m, tk(k)) in
  if d = A || d = B then
  if checksign(s, pk(lak(d))) = h((n, ev, hg(w))) then
  event Accepted(j, d, w, ev).

process
  out(c, pk(lak(A))); out(c, pk(lak(B)));
  ( !starter(A) | !starter(B) | !answerer(A) | !answerer(B) )
```

Tamarin's (`reduced.spthy`):

```text
theory Reduced
begin

builtins: diffie-hellman, signing, hashing, symmetric-encryption

functions: kdf/3, exporter/2, tk/1

rule Lak:
  [ Fr(~sk) ] --[ Device($D) ]-> [ !Lak($D, ~sk), Out(pk(~sk)) ]

rule Starter_1:
  [ Fr(~x), Fr(~nc), !Lak($D, sk) ]
  -->
  [ St1($D, ~x, ~nc), Out(<~nc, 'g'^~x>) ]

rule Starter_2:
  let k = kdf('psk', Y^~x, h(<nc, 'g'^~x, ns, Y>))
      ev = exporter(k, 'ev')
  in
  [ St1(D, ~x, nc), In(<ns, Y>), In(senc(n, tk(k))), !Lak(D, sk) ]
  --[ Proved(D, h(<'e', D>), ev) ]->
  [ Out(senc(<D, h(<'e', D>), sign(h(<n, ev, h(h(<'e', D>))>), sk)>, tk(k))) ]

rule Answerer_1:
  let k = kdf('psk', X^~y, h(<nc, X, ~ns, 'g'^~y>))
      ev = exporter(k, 'ev')
  in
  [ In(<nc, X>), Fr(~y), Fr(~ns), Fr(~n) ]
  -->
  [ An1($J, ev, k, ~n), Out(<~ns, 'g'^~y>), Out(senc(~n, tk(k))) ]

rule Answerer_2:
  [ An1(J, ev, k, n), In(senc(<D, w, s>, tk(k))), !Lak(D, sk) ]
  --[ Eq(verify(s, h(<n, ev, h(w)>), pk(sk)), true),
      Accepted(J, D, w, ev) ]->
  [ ]

restriction Equality:
  "All x y #i. Eq(x, y) @ i ==> x = y"

lemma executable:
  exists-trace "Ex J D w ev #i. Accepted(J, D, w, ev) @ i"

lemma injective_agreement:
  "All J D w ev #i. Accepted(J, D, w, ev) @ i ==>
     (Ex #j. Proved(D, w, ev) @ j & j < i
       & not (Ex J2 #i2. Accepted(J2, D, w, ev) @ i2 & not (#i2 = #i)))"

end
```

Each model's breaker (`reduced-breaker.pv`, `reduced-breaker.spthy`) is
the same model with the exporter `ev` taken out of the signed hash, on
both the starter's and the answerer's line:

```sh
sed 's/h((n, ev, hg(e(d))))/h((n, hg(e(d))))/; s/= h((n, ev, hg(w)))/= h((n, hg(w)))/' \
    reduced.pv > reduced-breaker.pv
sed "s/h(<n, ev, h(h(<'e', D>))>)/h(<n, h(h(<'e', D>))>)/; s/h(<n, ev, h(w)>)/h(<n, h(w)>)/" \
    reduced.spthy > reduced-breaker.spthy
```

The drafts the executability caught are the block linkmodels' own
`models/link/signature.pv` and `models/link/composition.pv` as they stood
at 21:02 and 21:12 UTC on 2026-12-24, before the block's commit; their
fixes are in the models as committed. The cause, as the block's report
gives it, was the same in both: the acts were not public, so the attacker
could not hand a party the act it judges. The runs of 2026-12-30 are the
four models of the block linkmodels2's staged tree, moved onto decision
0379, before its self-review's mends of the admission model.

## Hardware

The build VM atomos-build14: an Azure VM of 64 logical processors, Debian
13. The load at the lane's first run on it that evening, 19:20 UTC, was
0.73 a core; the load of the spike's own runs, and of the driver's run of
2026-12-30, was not recorded.

## Command lines

The tools, fetched on atomos-build14 into a directory of the run's own,
each archive's SHA-256 as `sha256sum` read it:

```sh
curl -fsSL -o proverif2.05.tar.gz https://bblanche.gitlabpages.inria.fr/proverif/proverif2.05.tar.gz
curl -fsSL -o tamarin.tar.gz https://github.com/tamarin-prover/tamarin-prover/releases/download/1.12.0/tamarin-prover-1.12.0-linux64-ubuntu.tar.gz
curl -fsSL -o maude.zip https://github.com/maude-lang/Maude/releases/download/Maude3.5.1/Maude-3.5.1-linux-x86_64.zip
sha256sum proverif2.05.tar.gz tamarin.tar.gz maude.zip
# 4871f53c32ab4a04669a060c4886ba5d9080496963fb980a9a62d2c429ceabc4  proverif2.05.tar.gz
# 201be06f469e47cff554df6ca93db8366fc2c69d70c61fcbd1370a1074b469c6  tamarin.tar.gz
# 72ed1ca87e3b3d0dfc6ee1436baf154bf04c45ff97d521bec040c5e8dfc8f92c  maude.zip
```

ProVerif was built with Debian 13's OCaml, its packages unpacked into
the run's directory (`apt-get download ocaml ocaml-interp libstdlib-ocaml
libzstd-dev`, each `dpkg-deb -x`), by `./build -nointeract` with
`PATH`, `OCAMLLIB`, `C_INCLUDE_PATH` and `LIBRARY_PATH` naming that tree.
Each run, by GNU time:

```sh
pv() { /usr/bin/time -f "TIME proverif $1: %e s wall, %U s user, %M KiB" \
    timeout ${2:-3600} proverif $1 > $1.out 2>&1; }
tm() { /usr/bin/time -f "TIME tamarin $1: %e s wall, %U s user, %M KiB" \
    timeout ${2:-3600} tamarin-prover --prove $1 > $1.out 2>&1; }
pv reduced.pv; pv reduced-breaker.pv
tm reduced.spthy; tm reduced-breaker.spthy
```

The drafts, the same `pv` over each model (600 s each, the composition
1,200 s), the verdicts read from ProVerif's "Verification summary". The
models job of 2026-12-30, from the block's directory on atomos-build14,
with the ProVerif `ci/host-setup.sh` built into `/usr/local/bin`:

```sh
export PATH=/usr/local/bin:$PATH
/usr/bin/time -v -o target/job.time nice -n 19 timeout 3000 \
    cargo --locked xtask ci models > target/job.log 2>&1
```

## Raw numbers

The spike, 2026-12-24 from 20:24 UTC:

| Run | Verdict | Clock | Processor (user) | Largest resident set |
| --- | --- | --- | --- | --- |
| ProVerif `reduced.pv` | `inj-event(Accepted(...)) ==> inj-event(Proved(...))` is true | 0.05 s | 0.04 s | 16,396 KiB |
| ProVerif `reduced-breaker.pv` | the same is false, and the non-injective one too | 0.22 s | 0.21 s | 33,880 KiB |
| Tamarin `reduced.spthy` | `executable` verified (11 steps), `injective_agreement` verified (32 steps); processing time 2.20 s | 2.42 s | 4.10 s | 294,464 KiB |
| Tamarin `reduced-breaker.spthy` | `executable` verified (11 steps), `injective_agreement` falsified, trace found (18 steps); processing time 4.23 s | 4.43 s | 20.82 s | 384,668 KiB |

Tamarin's first two runs (0.24 s and 0.17 s) ended at once: the Maude
unpacked from the archive was not executable ("Maude is not installed"),
and are no measurement; the runs above followed `chmod +x` on it.

The drafts, 2026-12-24:

| Draft | Properties | Executability | Run |
| --- | --- | --- | --- |
| `signature.pv`, 21:02 UTC | `event(Accepted(e,p,q)) ==> event(Signed(e,p,q))` true; `event(RotationAccepted(e,p)) ==> event(Rotated(e,p,o))` true | `not event(Accepted(e,p,q))` **true**: no judge ever accepts | 0.02 s, 12,396 KiB |
| `composition.pv`, 21:12 UTC | every correspondence true: both agreements and their injective forms, the rerouting, the entry against the link agent and the derived key, the order, the selfie | `not event(Entry(exp(g,wgsk(B)),pk(eksk(A)),...))` and `not event(Entry(exp(g,wgsk(A)),pk(eksk(B)),...))` **true**: neither end ever enters | 92.27 s, 90.69 s, 1,814,180 KiB |

The signature's draft read so again at 21:04 and 21:08 UTC. Fixed, the
composition's executability came out false (each end enters) at 22:19 UTC:
`not event(Entry(...))` is false, both ways.

The composition, run by hand as the block linkmodels committed it, at
22:36 and 22:38 UTC: as written 169.10 s of the clock, 160.27 s of the
processor and 2,252,856 KiB; without its guard `confirmation` 276.18 s,
262.30 s and 4,239,468 KiB.

The models job through the driver, 2026-12-30 (`models/proverif`, its log
lines in full):

```text
models/link/admission.pv as written: 4 verdict(s), each as expected, in 0.6 s
models/link/admission.pv without its guard namespace: 1 verdict(s), each as expected, in 0.3 s
models/link/admission.pv without its guard signer: 1 verdict(s), each as expected, in 0.3 s
models/link/admission.pv without its guard project: 1 verdict(s), each as expected, in 0.3 s
models/link/admission.pv without its guard majority: 1 verdict(s), each as expected, in 0.1 s
models/link/admission.pv without its guard endorsement: 1 verdict(s), each as expected, in 0.3 s
models/link/admission.pv without its guard named: 1 verdict(s), each as expected, in 0.2 s
models/link/admission.pv without its guard restricted: 1 verdict(s), each as expected, in 0.3 s
models/link/admission.pv without its guard activation: 1 verdict(s), each as expected, in 0.3 s
models/link/composition.pv as written: 14 verdict(s), each as expected, in 152.8 s
models/link/composition.pv without its guard binding: 2 verdict(s), each as expected, in 26.9 s
models/link/composition.pv without its guard rerouting: 1 verdict(s), each as expected, in 2.7 s
models/link/composition.pv without its guard selfie: 1 verdict(s), each as expected, in 3.1 s
models/link/composition.pv without its guard confirmation: 2 verdict(s), each as expected, in 176.6 s
models/link/composition.pv without its guard diffie-hellman: 1 verdict(s), each as expected, in 16.8 s
models/link/composition.pv without its guard start-freshness: 1 verdict(s), each as expected, in 7.9 s
models/link/composition.pv without its guard answer-freshness: 1 verdict(s), each as expected, in 11.4 s
models/link/composition.pv without its guard order: 2 verdict(s), each as expected, in 5.2 s
models/link/initial.pv as written: 8 verdict(s), each as expected, in 0.2 s
models/link/initial.pv without its guard step-zero: 1 verdict(s), each as expected, in 0.0 s
models/link/initial.pv without its guard version: 2 verdict(s), each as expected, in 0.1 s
models/link/initial.pv without its guard negotiation: 1 verdict(s), each as expected, in 0.0 s
models/link/initial.pv without its guard open: 2 verdict(s), each as expected, in 0.1 s
models/link/initial.pv without its guard token: 1 verdict(s), each as expected, in 0.1 s
models/link/initial.pv without its guard retry-key: 1 verdict(s), each as expected, in 0.1 s
models/link/initial.pv without its guard reset: 1 verdict(s), each as expected, in 0.1 s
models/link/signature.pv as written: 4 verdict(s), each as expected, in 0.1 s
models/link/signature.pv without its guard composite-act: 1 verdict(s), each as expected, in 0.1 s
models/link/signature.pv without its guard domain: 2 verdict(s), each as expected, in 0.0 s
models/link/signature.pv without its guard pq-check: 1 verdict(s), each as expected, in 0.0 s
models/link/signature.pv without its guard chain: 2 verdict(s), each as expected, in 0.0 s
4 model(s), 31 run(s) of ProVerif in 406.8 s, each within 600 s of the processor and 1200 s of the clock: 0 finding(s)
```

The driver said the job took 6 min 46 s of the clock and 6 min 44 s of
the processor; GNU time over the whole command -- the build of the driver
included -- 9:41.20 of the clock, 1,221.08 s of user time, and a largest
resident set of any one process of 3,497,664 KiB. The same job over the
tree after the review's mends of the models (cdb2af6773c9), later that
morning under more load: 31 runs in 485.6 s, the composition 174.2 s,
without its confirmation 216.9 s, the largest resident set 3,499,304
KiB. And once more at 10:24 UTC, over the tree whose executability
queries are announced `reached` -- the same queries, the same verdicts --
at a load of 152.10 over 64 processors at the start and 140.92 at the
end (`/proc/loadavg`): 31 runs in 447.6 s, 0 findings, the composition
151.5 s, without its confirmation 211.2 s; GNU time 8:49.90 of the clock,
813.11 s of user time, the largest resident set 3,496,036 KiB.

## Conclusion

ProVerif proves the models: it reaches the same verdicts as Tamarin on the
reduced composition one to two orders of magnitude sooner and in a
tenth of the memory or less, and the four models' properties need nothing ProVerif cannot
state. The executability query is what tells a model that proves from one
that runs nothing: both vacuous drafts gave every property true, and only
the reachability of the honest end said otherwise. Every model therefore
announces one such query, `reached` (CONTRIBUTING §7), and the CI fails a
model without one in stage 1. The whole job takes minutes, so it is stage
3's; its bounds -- 600 s of the processor and 8 GiB of address space a run
(`crates/atomos-ci/src/protocol_models.rs`) -- are about twice the slowest
run measured here, 262.3 s and 4.0 GiB.
