#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Freezes the base's build graph and the model's makespans as the oracle of
atomos-graph's plan (tests/schedule.rs).

The model is the study basebuildplan's, kept beside this file in model/ with
everything it reads (README.md there): basegraph.py and scenarios2.py, the
measurements measured-v3.tsv, and the recipe list it was run on, recipes.tsv,
its columns those the model reads. 197 recipes, of which the cold base with
its environment cached is 167, each with its processor time, its serial
part, the most jobs it runs at once and its peak memory, and the model's
makespan of that set on 16, 32 and 64 threads -- one job server, the
longest path first, memory growing with the tokens -- and the same with
every running recipe keeping its own token, which a job server's client
never gives back (`kept`).

Run: python3 -I make-fixtures.py -- it reads model/ and writes cold-base.tsv,
both beside it.
"""
import csv
import importlib.util
import os

MACHINES = ((16, 64), (32, 128), (64, 251))


def kept(model, nodes, order, users, todo, threads, mem_gib, costs):
    """The model's simulation with one change: every running recipe keeps
    one token, the one a job server's client counts as its own, and only
    the tokens no recipe holds go to the most urgent first. The rest --
    admission, memory, the longest path first -- is the model's own."""
    graph = model.bg
    mem_at = model.mem_at
    todo = set(todo)
    bl = {}
    for v in reversed(order):
        w = graph.wall_at(costs[v], threads) if v in todo else 0.0
        bl[v] = w + max((bl[u] for u in users[v] if u in todo), default=0.0)
    waiting = {v: sum(1 for d in nodes[v]["deps"] if d in todo) for v in todo}
    ready = [v for v in todo if waiting[v] == 0]
    running, t = {}, 0.0
    done = set()
    while len(done) < len(todo):
        used = sum(mem_at(costs[v], 1) for v in running)
        for v in sorted(ready, key=lambda v: -bl[v]):
            if len(running) >= threads:
                break
            if used + mem_at(costs[v], 1) > mem_gib and running:
                continue
            c = costs[v]
            running[v] = [c[1], max(c[0] - c[1], 0.0)]
            used += mem_at(c, 1)
            ready.remove(v)
        alloc, free = {}, threads - len(running)
        used = sum(mem_at(costs[v], 1) for v in running)
        for v in sorted(running, key=lambda v: -bl[v]):
            sl, _ = running[v]
            want = 1 if sl > 1e-9 else min(costs[v][2], threads)
            g = 1 + min(want - 1, free)
            while g > 1 and used - mem_at(costs[v], 1) + mem_at(costs[v], g) > mem_gib:
                g -= 1
            alloc[v] = g
            free -= g - 1
            used += mem_at(costs[v], g) - mem_at(costs[v], 1)
        dt = min(running[v][0] if running[v][0] > 1e-9 else running[v][1] / g for v, g in alloc.items())
        t += dt
        for v, g in list(alloc.items()):
            sl, pl = running[v]
            if sl > 1e-9:
                running[v][0] = max(0.0, sl - dt)
            else:
                running[v][1] = max(0.0, pl - dt * g)
            if running[v][0] <= 1e-9 and running[v][1] <= 1e-6:
                del running[v]
                done.add(v)
                for u in users[v]:
                    if u in todo:
                        waiting[u] -= 1
                        if waiting[u] == 0:
                            ready.append(u)
    return t


def main():
    here = os.path.dirname(os.path.abspath(__file__))
    study = os.path.join(here, "model")
    recipes = os.path.join(study, "recipes.tsv")
    output = os.path.join(here, "cold-base.tsv")
    spec = importlib.util.spec_from_file_location("scenarios2", os.path.join(study, "scenarios2.py"))
    model = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(model)
    graph = model.bg
    with open(os.path.join(study, "measured-v3.tsv"), encoding="utf-8") as measured:
        for row in csv.DictReader(measured, delimiter="\t"):
            graph.COST[row["id"]] = (float(row["cpu_s"]), float(row["serial_s"]), int(row["pmax"]),
                                     float(row["mem_gib"]), row["source"])
    graph.G1COST = graph.g1_cost()
    nodes, _ = graph.build_graph(graph.load(recipes))
    # The model's own corrections (scenarios2.main).
    nodes["linux"]["deps"].discard("llvm-lib")
    nodes["zlib-rs"]["deps"] |= {"rust-official"}
    nodes["spirv-llvm-translator"]["deps"].discard("llvm-lib")
    nodes["chromium"]["deps"].discard("gtk4")
    order, users = graph.topo(nodes)
    costs = {recipe: graph.cost_of(nodes, recipe) for recipe in nodes}
    environment = set(graph.STDENV + graph.GEN2_DECLARED)
    left_out = {"seed", "g1", "stdenv", "atomos-programs", "clang-official", "rust-official"}
    cold = sorted({recipe for recipe in nodes if recipe not in environment and recipe not in left_out}
                  | {"clang-official", "rust-official"})
    with open(output, "w", encoding="utf-8") as out:
        out.write("# The base's cold build, its environment cached (basebuildplan, scenarios2.py,\n")
        out.write("# measured-v3.tsv): written by make-fixtures.py, never by hand.\n")
        for threads, memory in MACHINES:
            makespan, _, _ = model.simulate(nodes, order, users, cold, threads, memory, costs)
            out.write(f"# makespan\t{threads}\t{memory}\t{round(makespan)}\n")
        for threads, memory in MACHINES:
            makespan = kept(model, nodes, order, users, cold, threads, memory, costs)
            out.write(f"# kept\t{threads}\t{memory}\t{round(makespan)}\n")
        out.write("# recipe\tprocessor seconds\tserial seconds\tjobs at most\tpeak MiB\tdepends on\n")
        for recipe in cold:
            cpu, serial, width, memory, _ = costs[recipe]
            depends = sorted(dependency for dependency in nodes[recipe]["deps"] if dependency in cold)
            out.write(f"{recipe}\t{round(cpu)}\t{round(serial)}\t{width}\t{round(memory * 1024)}\t"
                      f"{','.join(depends)}\n")


if __name__ == "__main__":
    main()
