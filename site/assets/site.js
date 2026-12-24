// The atomos website's one script (CONTRIBUTING §8b). It loads nothing,
// stores nothing and sends nothing: it makes the start page answer a
// reader. Every page reads whole without it, every claim and console
// standing one under the other and every visual finished.
//
// - The hero turns its claims over one at a time, each beside the console
//   that proves it: the command typed, then what the program said, line by
//   line, as quickly as it is read. Once the
//   console has played and a reader has had time to read it, the next
//   claim follows. It waits while a pointer rests on it or it holds the
//   focus; its tabs, its arrows and the keyboard step through the claims,
//   and its middle control stops the turning. Out of view it stops, and
//   coming back plays the claim from the start.
// - Every other console plays whenever it comes into view, and stops and
//   clears once it is out of view, so that coming back plays it from the
//   start. It plays again on asking, and is stepped by the keyboard: Space
//   or Enter shows the next line, End all of it, Home plays it again.
// - The hash tree builds itself as it comes into view, with the browser's
//   own SHA-256: each block's hash, then each pair's hashes hashed again,
//   level by level, to the root the kernel's signature holds. Changing a
//   byte of a block computes the path from it to the root again, the same
//   way.
// - The checks of the security strip are ticked one after the other from
//   the top down, each once it is in view; out of view they clear.
// - The two slots play an update, a good one or one that fails to start;
//   the first time they are seen, one that fails, so the way back is shown.
// - The counted numbers count up to themselves once in view.
// - A pair of gateways plays a stopped router and a cut line, at the
//   times measured on a pair, shown faster.
// - The ground's atoms move on their own, bounce off one another as hard
//   spheres of their own masses, and fall towards a hovering pointer as
//   towards a mass, keeping whatever path it bent them onto. Behind the
//   page's text they recede, dimmed and without their shells. They rest
//   while the page is hidden, and stand still with reduced motion asked
//   for.
// With reduced motion asked for, every result is shown at once and nothing
// plays by itself.

"use strict";

(() => {
    const still = window.matchMedia("(prefers-reduced-motion: reduce)").matches;
    const pause = (milliseconds) =>
        new Promise((resolve) => setTimeout(resolve, still ? 0 : milliseconds));

    // Whether the elements are watched: a browser without
    // IntersectionObserver watches nothing, and is told so.
    const watched = (elements, options, seen) => {
        if (!("IntersectionObserver" in window)) {
            return false;
        }
        const observer = new IntersectionObserver((entries) => {
            for (const entry of entries) {
                seen(entry, observer);
            }
        }, options);
        elements.forEach((element) => observer.observe(element));
        return true;
    };

    // An element's classes set at once, without the transitions the style
    // sheet gives them, so that what is reset does not animate back.
    const instantly = (element, change) => {
        element.classList.add("is-instant");
        change();
        void element.getBoundingClientRect();
        element.classList.remove("is-instant");
    };

    // The terminals.
    const player = (figure) => {
        const screen = figure.querySelector(".term__screen");
        const lines = [...figure.querySelectorAll(".term__line")];
        const replay = figure.querySelector("[data-replay]");
        // A command is typed by uncovering it, a character at a time, with
        // the cursor moved beside it: the line is as wide from the start as
        // at its end, so that typing moves nothing on the page.
        const commands = new Map(lines
            .filter((line) => line.classList.contains("term__line--command"))
            .map((line) => {
                const text = line.querySelector(".term__text");
                const typed = document.createElement("span");
                const cursor = document.createElement("span");
                typed.className = "term__typed";
                typed.textContent = text.textContent;
                cursor.className = "term__cursor";
                text.replaceChildren(typed, cursor);
                return [line, typed.textContent];
            }));
        let turn = 0;
        let next = 0;
        const show = (line) => {
            line.classList.add("is-shown");
            screen.scrollTop = screen.scrollHeight;
        };
        const whole = () => {
            turn += 1;
            lines.forEach((line) => line.classList.add("is-shown"));
            commands.forEach((command, line) => {
                line.querySelector(".term__text").classList.remove("is-typing");
            });
            figure.classList.remove("is-playing");
            figure.classList.add("is-done");
            next = lines.length;
        };
        // How long a line holds the screen: a box's line as quickly as a box
        // is drawn, every other as quickly as it is read. No line is held
        // as long as a step took: the site shows no step's time.
        const held = (line) =>
            line.classList.contains("term__line--box") ? 16 : 55;
        const typed = async (line, mine) => {
            const text = line.querySelector(".term__text");
            const command = commands.get(line);
            text.style.setProperty("--typed", "0");
            text.classList.add("is-typing");
            show(line);
            for (let at = 1; at <= command.length; at += 1) {
                if (mine !== turn) {
                    text.classList.remove("is-typing");
                    return;
                }
                text.style.setProperty("--typed", String(at));
                await pause(at < 3 ? 90 : 18 + (at % 5) * 7);
            }
            await pause(420);
            text.classList.remove("is-typing");
        };
        // Played from the start; `told` hears how many lines are shown, of
        // how many. Settles once the whole transcript is shown, or once
        // anything else is asked of the terminal.
        const play = async (told) => {
            turn += 1;
            const mine = turn;
            next = 0;
            lines.forEach((line) => line.classList.remove("is-shown"));
            figure.classList.remove("is-done");
            figure.classList.add("is-playing");
            while (next < lines.length) {
                if (mine !== turn) {
                    return;
                }
                const line = lines[next];
                next += 1;
                if (line.classList.contains("term__line--command")) {
                    await typed(line, mine);
                } else {
                    show(line);
                    await pause(held(line));
                }
                if (told) {
                    told(next, lines.length);
                }
            }
            if (mine === turn) {
                whole();
            }
        };
        // Stopped and cleared, ready to play from the start.
        const reset = () => {
            turn += 1;
            next = 0;
            lines.forEach((line) => line.classList.remove("is-shown"));
            commands.forEach((command, line) => {
                line.querySelector(".term__text").classList.remove("is-typing");
            });
            figure.classList.remove("is-done");
            figure.classList.add("is-playing");
        };
        const step = () => {
            turn += 1;
            figure.classList.add("is-playing");
            if (next < lines.length) {
                show(lines[next]);
                next += 1;
            }
            if (next >= lines.length) {
                whole();
            }
        };
        screen.addEventListener("keydown", (event) => {
            const keys = { " ": step, Enter: step, End: whole, Home: () => play() };
            if (keys[event.key]) {
                event.preventDefault();
                keys[event.key]();
            }
        });
        if (!still) {
            replay.hidden = false;
            replay.addEventListener("click", () => play());
        }
        return { play, reset, whole };
    };

    const terminals = [...document.querySelectorAll("[data-terminal]")];
    terminals.forEach((terminal) => {
        terminal.querySelector(".term__screen").style.setProperty("--columns", terminal.dataset.columns);
    });

    // The hero's claims. A claim's time on the screen: its console played
    // through, then as long again as a reader needs to take its result in.
    const hero = document.querySelector("[data-claims]");
    if (hero) {
        const slides = [...hero.querySelectorAll("[data-slide]")];
        const screens = [...hero.querySelectorAll("[data-screen]")];
        const tabs = [...hero.querySelectorAll("[data-tab]")];
        const controls = hero.querySelector("[data-controls]");
        const rotation = hero.querySelector("[data-rotation]");
        const players = screens.map((screen) => player(screen.querySelector("[data-terminal]")));
        const reading = 6000;
        let current = 0;
        let turn = 0;
        let stopped = still;
        let resting = false;
        let focused = false;
        let shown = false;
        const progress = (share) => {
            tabs[current].style.setProperty("--progress", share.toFixed(3));
        };
        const select = (index) => {
            slides.forEach((slide, at) => slide.classList.toggle("is-current", at === index));
            screens.forEach((screen, at) => screen.classList.toggle("is-current", at === index));
            tabs.forEach((tab, at) => {
                tab.setAttribute("aria-selected", String(at === index));
                tab.tabIndex = at === index ? 0 : -1;
            });
        };
        const waiting = () => stopped || resting || focused || document.hidden || !shown;
        const run = async (index) => {
            turn += 1;
            const mine = turn;
            players[current].reset();
            progress(0);
            current = index;
            select(index);
            if (still) {
                players[index].whole();
                return;
            }
            progress(0);
            await players[index].play((at, of) => {
                if (mine === turn) {
                    progress((at / of) * 0.6);
                }
            });
            let read = 0;
            while (read < reading) {
                await pause(100);
                if (mine !== turn) {
                    return;
                }
                if (!waiting()) {
                    read += 100;
                    progress(0.6 + (read / reading) * 0.4);
                }
            }
            run((index + 1) % slides.length);
        };
        controls.hidden = false;
        if (still) {
            rotation.hidden = true;
        } else {
            players.forEach((each) => each.reset());
        }
        tabs.forEach((tab, index) => {
            tab.addEventListener("click", () => run(index));
            tab.addEventListener("keydown", (event) => {
                const moves = {
                    ArrowLeft: current - 1,
                    ArrowRight: current + 1,
                    Home: 0,
                    End: tabs.length - 1,
                };
                if (event.key in moves) {
                    event.preventDefault();
                    const to = (moves[event.key] + tabs.length) % tabs.length;
                    run(to);
                    tabs[to].focus();
                }
            });
        });
        hero.querySelectorAll("[data-step]").forEach((button) => {
            button.addEventListener("click", () => {
                run((current + Number(button.dataset.step) + slides.length) % slides.length);
            });
        });
        rotation.addEventListener("click", () => {
            stopped = !stopped;
            rotation.classList.toggle("is-stopped", stopped);
            rotation.setAttribute("aria-label", stopped ? "Turn the claims again" : "Stop turning the claims");
        });
        hero.addEventListener("pointerenter", () => { resting = true; });
        hero.addEventListener("pointerleave", () => { resting = false; });
        hero.addEventListener("focusin", () => { focused = true; });
        hero.addEventListener("focusout", (event) => {
            focused = hero.contains(event.relatedTarget);
        });
        if (still) {
            run(0);
        } else if (!watched([hero], { threshold: [0, 0.3] }, (entry) => {
            if (!entry.isIntersecting) {
                if (shown) {
                    shown = false;
                    turn += 1;
                    players[current].reset();
                    progress(0);
                }
                return;
            }
            if (!shown && entry.intersectionRatio >= 0.3) {
                shown = true;
                run(current);
            }
        })) {
            shown = true;
            run(0);
        }
    }

    // Every other terminal: hidden only where it is watched, so that a
    // browser that cannot watch it shows it whole. Played from the start
    // each time a third of it comes into view; stopped and cleared each
    // time it is wholly out of view.
    for (const terminal of terminals.filter((each) => !each.closest("[data-claims]"))) {
        const { play, reset } = player(terminal);
        if (still) {
            continue;
        }
        let seen = false;
        const playing = watched([terminal], { threshold: [0, 0.3] }, (entry) => {
            if (!entry.isIntersecting) {
                seen = false;
                reset();
                return;
            }
            if (seen || entry.intersectionRatio < 0.3) {
                return;
            }
            seen = true;
            play();
        });
        if (playing) {
            terminal.classList.add("is-playing");
        }
    }

    // The hash tree: eight blocks, each the SHA-256 of "atomos block <n>",
    // and above each pair the SHA-256 of their two digests -- the tree the
    // build drew, which the browser computes again. A changed block is the
    // same text with one byte changed, "atomos Block <n>".
    const tree = document.querySelector("[data-verity]");
    if (tree) {
        const status = tree.querySelector("[data-verity-status]");
        const nodes = [...tree.querySelectorAll("[data-node]")];
        const at = (level, position) =>
            nodes.find((node) => node.dataset.level === String(level)
                && node.dataset.position === String(position));
        const levels = Math.max(...nodes.map((node) => Number(node.dataset.level))) + 1;
        const blocks = nodes.filter((node) => node.dataset.level === "0");
        const edge = (level, position) => tree.querySelector(`[data-edge="${level}-${position}"]`);
        const signed = [tree.querySelector(".verity__edge--signed"), tree.querySelector(".verity__signed")];
        const changed = new Set();
        const subtle = window.crypto && window.crypto.subtle;
        const encoder = new TextEncoder();
        const hex = (bytes) => [...bytes].map((byte) => byte.toString(16).padStart(2, "0")).join("");
        const digest = async (bytes) => new Uint8Array(await subtle.digest("SHA-256", bytes));
        const shown = new Map();
        let turn = 0;

        // Every level's values, from the blocks up: digests where the
        // browser has its cryptography, and otherwise (a page not served
        // over HTTPS) the build's own digests, a changed block's path
        // marked without them.
        const computed = async () => {
            let below = [];
            for (const node of blocks) {
                const position = Number(node.dataset.position);
                below.push(subtle
                    ? hex(await digest(encoder.encode(`atomos ${changed.has(position) ? "Block" : "block"} ${position}`)))
                    : (changed.has(position) ? "changed" : node.dataset.hash));
            }
            const values = [below];
            for (let level = 1; level < levels; level += 1) {
                const above = [];
                for (let position = 0; position < below.length; position += 2) {
                    if (subtle) {
                        const joined = new Uint8Array(64);
                        joined.set(below[position].match(/../g).map((pair) => parseInt(pair, 16)), 0);
                        joined.set(below[position + 1].match(/../g).map((pair) => parseInt(pair, 16)), 32);
                        above.push(hex(await digest(joined)));
                    } else {
                        const marked = below[position] === "changed" || below[position + 1] === "changed";
                        above.push(marked ? "changed" : at(level, position / 2).dataset.hash);
                    }
                }
                values.push(above);
                below = above;
            }
            return values;
        };
        // A node's hash written in, a character at a time, as a terminal
        // writes it; lit while it is computed.
        const written = async (node, value, mine) => {
            const text = node.querySelector(".verity__hash");
            const length = node.dataset.level === String(levels - 1) ? 16 : 8;
            const differs = value !== node.dataset.hash;
            const visible = value === "changed" ? value : value.slice(0, length);
            shown.set(node, value);
            node.classList.remove("is-hidden");
            node.classList.add("is-computing");
            node.classList.toggle("is-changed", differs);
            for (let count = 1; count <= visible.length; count += 1) {
                if (mine !== turn) {
                    break;
                }
                text.textContent = visible.slice(0, count);
                await pause(18);
            }
            text.textContent = visible;
            await pause(160);
            node.classList.remove("is-computing");
        };
        const said = () => {
            const refused = changed.size > 0;
            tree.classList.toggle("is-refused", refused);
            status.textContent = refused
                ? `Refused. ${changed.size === 1 ? "The changed block no longer leads" : "The changed blocks no longer lead"} to the root Secure Boot signed: the machine repairs a changed block from parity where it can, and refuses to read it where it cannot.`
                : "Verified. The root matches the signed one: every block reads as it was built.";
        };
        // The tree from its blocks up, or, once built, the path a change
        // takes: only what differs from what is shown is computed again,
        // its edges drawn anew and its node written in.
        const built = async (whole) => {
            turn += 1;
            const mine = turn;
            const values = await computed();
            if (mine !== turn) {
                return;
            }
            if (whole) {
                instantly(tree, () => {
                    nodes.forEach((node) => {
                        node.classList.add("is-hidden");
                        node.classList.remove("is-changed", "is-computing");
                        node.querySelector(".verity__hash").textContent = "";
                    });
                    tree.querySelectorAll(".verity__edge").forEach((line) => {
                        line.classList.add("is-hidden");
                        line.classList.remove("is-changed");
                    });
                    signed.forEach((element) => element.classList.add("is-hidden"));
                    tree.classList.remove("is-refused");
                });
                shown.clear();
            }
            const writing = [];
            const rewritten = new Set();
            for (let level = 0; level < levels; level += 1) {
                let any = false;
                for (let position = 0; position < values[level].length; position += 1) {
                    const node = at(level, position);
                    const value = values[level][position];
                    if (shown.get(node) === value) {
                        continue;
                    }
                    any = true;
                    if (level > 0) {
                        for (const child of [2 * position, 2 * position + 1]) {
                            const below = at(level - 1, child);
                            const line = edge(level - 1, child);
                            if (!rewritten.has(below) && !line.classList.contains("is-hidden")) {
                                continue;
                            }
                            instantly(tree, () => line.classList.add("is-hidden"));
                            line.classList.toggle("is-changed", values[level - 1][child] !== below.dataset.hash);
                            line.classList.remove("is-hidden");
                        }
                        await pause(whole ? 300 : 380);
                        if (mine !== turn) {
                            return;
                        }
                    }
                    rewritten.add(node);
                    writing.push(written(node, value, mine));
                    await pause(whole && level === 0 ? 110 : 70);
                    if (mine !== turn) {
                        return;
                    }
                }
                if (any) {
                    await pause(whole ? 260 : 120);
                }
            }
            await Promise.all(writing);
            if (mine !== turn) {
                return;
            }
            signed.forEach((element) => element.classList.remove("is-hidden"));
            said();
        };

        for (const node of blocks) {
            const toggle = () => {
                const position = Number(node.dataset.position);
                if (changed.has(position)) {
                    changed.delete(position);
                } else {
                    changed.add(position);
                }
                node.setAttribute("aria-pressed", String(changed.has(position)));
                node.setAttribute("aria-label", `Block ${position + 1}: ${changed.has(position) ? "changed; change it back" : "change one byte of it"}`);
                built(shown.size === 0);
            };
            node.addEventListener("click", toggle);
        }
        // Built each time it comes into view, a change undone; wholly out of
        // view, cleared for the next time. With reduced motion asked for, or
        // where nothing is watched, it stands finished.
        if (!still) {
            let seen = false;
            watched([tree], { threshold: [0, 0.4] }, (entry) => {
                if (!entry.isIntersecting) {
                    seen = false;
                    return;
                }
                if (seen || entry.intersectionRatio < 0.4) {
                    return;
                }
                seen = true;
                changed.clear();
                blocks.forEach((node) => {
                    node.setAttribute("aria-pressed", "false");
                    node.setAttribute("aria-label", `Block ${Number(node.dataset.position) + 1}: change one byte of it`);
                });
                built(true);
            });
        }
    }

    // The security strip's checks: muted, then ticked one after the other
    // from the top of the screen down, each once it is in view; all cleared
    // once the strip is wholly out of view.
    const secure = document.querySelector("[data-ticks]");
    if (secure && !still && "IntersectionObserver" in window) {
        const ticks = [...secure.querySelectorAll(".tick")];
        const reached = new Set();
        let wake = () => {};
        let turn = 0;
        let ticking = false;
        const tick = async () => {
            turn += 1;
            const mine = turn;
            ticking = true;
            const order = ticks.slice().sort((one, other) => {
                const a = one.getBoundingClientRect();
                const b = other.getBoundingClientRect();
                return Math.round(a.top - b.top) || a.left - b.left;
            });
            for (const item of order) {
                while (!reached.has(item)) {
                    await new Promise((resolve) => { wake = resolve; });
                    if (mine !== turn) {
                        return;
                    }
                }
                await pause(150);
                if (mine !== turn) {
                    return;
                }
                item.classList.add("is-ticked");
            }
            ticking = false;
        };
        watched(ticks, { rootMargin: "0px 0px -10% 0px" }, (entry) => {
            if (entry.isIntersecting) {
                reached.add(entry.target);
            } else {
                reached.delete(entry.target);
            }
            wake();
        });
        watched([secure], { threshold: 0 }, (entry) => {
            if (entry.isIntersecting) {
                if (!ticking) {
                    tick();
                }
                return;
            }
            turn += 1;
            ticking = false;
            wake();
            instantly(secure, () => ticks.forEach((item) => item.classList.remove("is-ticked")));
        });
        secure.classList.add("is-armed");
    }

    // The two slots.
    const slots = document.querySelector("[data-slots]");
    if (slots) {
        const slot = (name) => slots.querySelector(`[data-slot="${name}"]`);
        const log = slots.querySelector("[data-slot-log]");
        const tries = [...slots.querySelectorAll("[data-slot-tries] li")];
        const buttons = [...slots.querySelectorAll("[data-push]")];
        // A version is the moment its image was built, UTC to the minute
        // (`20261216T0900Z`, Q-325); the next build comes a week and some
        // hours after the last.
        const later = (version) => {
            const [, year, month, day, hour, minute] = /^(\d{4})(\d{2})(\d{2})T(\d{2})(\d{2})Z$/.exec(version).map(Number);
            const built = new Date(Date.UTC(year, month - 1, day + 7, hour + 8, minute + 15));
            return `${built.toISOString().slice(0, 16).replace(/[-:]/g, "")}Z`;
        };
        const state = { running: "a", versions: { a: "20261216T0900Z", b: "20261209T0130Z" }, next: "20261223T1715Z", busy: false };
        const say = (element, version, text, kind) => {
            element.querySelector("[data-slot-version]").textContent = version;
            element.querySelector("[data-slot-state]").textContent = text;
            element.classList.remove("is-booted", "is-writing", "is-failing");
            if (kind) {
                element.classList.add(kind);
            }
        };
        const show = () => {
            const other = state.running === "a" ? "b" : "a";
            say(slot(state.running), state.versions[state.running], "booted, good", "is-booted");
            say(slot(other), state.versions[other], "kept, the version before", null);
            buttons.find((button) => button.dataset.push === "good").textContent = `Push version ${state.next}`;
        };
        const push = async (good) => {
            if (state.busy) {
                return;
            }
            state.busy = true;
            buttons.forEach((button) => { button.disabled = true; });
            tries.forEach((dot) => dot.classList.remove("is-spent", "is-good"));
            const from = state.running;
            const into = from === "a" ? "b" : "a";
            const version = state.next;
            say(slot(into), version, "written and verified, block by block", "is-writing");
            log.textContent = `Version ${version} is written into the free slot, ${into.toUpperCase()}, while version ${state.versions[from]} keeps running.`;
            await pause(1400);
            let booted = false;
            for (let attempt = 0; attempt < tries.length; attempt += 1) {
                say(slot(into), version, `booting, attempt ${attempt + 1} of ${tries.length}`, "is-writing");
                log.textContent = `The machine restarts into version ${version}: attempt ${attempt + 1} of ${tries.length}.`;
                await pause(900);
                if (good) {
                    tries[attempt].classList.add("is-good");
                    booted = true;
                    break;
                }
                tries[attempt].classList.add("is-spent");
                say(slot(into), version, "did not prove itself", "is-failing");
                await pause(600);
            }
            if (booted) {
                state.versions[into] = version;
                state.running = into;
                state.next = later(version);
                show();
                log.textContent = `Version ${version} proved itself and is kept. Version ${state.versions[from]} stays in slot ${from.toUpperCase()}, the way back.`;
            } else {
                say(slot(from), state.versions[from], "booted, good", "is-booted");
                say(slot(into), version, `refused after ${tries.length} attempts`, "is-failing");
                log.textContent = `Version ${version} never proved itself. The machine went back to version ${state.versions[from]} by itself, and runs as before.`;
            }
            buttons.forEach((button) => { button.disabled = false; });
            state.busy = false;
        };
        for (const button of buttons) {
            button.addEventListener("click", () => push(button.dataset.push === "good"));
        }
        if (!still) {
            watched([slots], { threshold: 0.6 }, (entry, observer) => {
                if (entry.isIntersecting) {
                    observer.disconnect();
                    push(false);
                }
            });
        }
    }

    // The counted numbers, counted up to themselves once, each kept as wide
    // as it ends so that nothing beside it moves, and as many decimals as
    // it has.
    if (!still) {
        const counts = [...document.querySelectorAll("[data-count]")];
        watched(counts, { threshold: 0.6 }, (entry, observer) => {
            if (!entry.isIntersecting) {
                return;
            }
            observer.unobserve(entry.target);
            const element = entry.target;
            const shown = element.textContent;
            const target = Number(shown.replace(/,/g, ""));
            if (!Number.isFinite(target) || target === 0) {
                return;
            }
            const decimals = (shown.split(".")[1] || "").length;
            element.style.minWidth = `${element.getBoundingClientRect().width}px`;
            const start = performance.now();
            const length = 1200;
            const step = (now) => {
                const done = Math.min(1, (now - start) / length);
                const eased = 1 - (1 - done) ** 3;
                element.textContent = done < 1
                    ? (target * eased).toLocaleString("en-GB", {
                        minimumFractionDigits: decimals,
                        maximumFractionDigits: decimals,
                    })
                    : shown;
                if (done < 1) {
                    requestAnimationFrame(step);
                }
            };
            requestAnimationFrame(step);
        });
    }

    // A pair of gateways: router A serves, router B stands by in step. A
    // stopped primary leaves the standby to take the leases over; a cut
    // line between two living routers leaves the primary to serve alone,
    // and never both at once.
    const pair = document.querySelector("[data-pair]");
    if (pair) {
        const routers = {
            a: pair.querySelector('[data-router="a"]'),
            b: pair.querySelector('[data-router="b"]'),
        };
        const link = pair.querySelector("[data-pair-link]");
        const log = pair.querySelector("[data-pair-log]");
        const buttons = [...pair.querySelectorAll("[data-fail]")];
        const { standby, alone } = pair.dataset;
        let played = 0;
        const set = (router, state, text) => {
            router.classList.remove("is-serving", "is-stopped");
            if (state) {
                router.classList.add(state);
            }
            router.querySelector("[data-router-state]").textContent = text;
        };
        const reset = () => {
            set(routers.a, "is-serving", "serving the leases");
            set(routers.b, "", "standing by, in step");
            link.classList.remove("is-cut");
            log.textContent = "Router A hands out the addresses; router B keeps every lease it gives.";
        };
        const fail = async (what) => {
            played += 1;
            const turn = played;
            reset();
            if (what === "none") {
                return;
            }
            if (what === "primary") {
                set(routers.a, "is-stopped", "stopped");
                log.textContent = "Router A has stopped. Router B misses its heartbeat and counts the clients nobody answers.";
                await pause(2600);
                if (turn !== played) {
                    return;
                }
                set(routers.b, "is-serving", "serving the leases");
                log.textContent = `Router B serves new clients ${standby} after the stop, with every lease router A gave.`;
            } else {
                link.classList.add("is-cut");
                log.textContent = "The line between them is cut, and both routers still run. Which one serves?";
                await pause(1400);
                if (turn !== played) {
                    return;
                }
                set(routers.b, "", "standing by, unsure");
                log.textContent = `Router A serves alone after ${alone}; router B never takes over, so no address is given twice.`;
            }
        };
        for (const button of buttons) {
            button.addEventListener("click", () => fail(button.dataset.fail));
        }
    }

    // The ground's atoms, drawn on one canvas: three kinds, a light one, a
    // middle one in a shell and a heavy one in two, each of its own mass.
    // Every atom keeps its momentum; two that meet bounce off each other's
    // shells as hard spheres do, elastically, by their masses; a hovering
    // pointer is a mass they fall towards, swinging round it and flung on,
    // and the path it bends an atom onto stays bent. A slight drag takes
    // back what a fling gave beyond the field's own pace, and a gentle push
    // keeps the slowest moving, so that the field neither dies down nor
    // runs away. The edges wrap round. As many atoms as the screen is large,
    // fewer on a weak device; still while the page is hidden; drawn once,
    // still, with reduced motion asked for.
    const canvas = document.querySelector("[data-field]");
    const context = canvas && canvas.getContext("2d");
    if (context) {
        const hovering = !still && window.matchMedia("(hover: hover) and (pointer: fine)").matches;
        const weak = (navigator.hardwareConcurrency || 8) <= 4 || (navigator.deviceMemory || 8) <= 4;
        // A kind: how many of every hundred atoms, its mass, its nucleus,
        // its shells -- the outermost its size in a collision -- and how
        // bright its nucleus and its shells are drawn.
        const kinds = [
            { share: 0.56, mass: 1, nucleus: 1.3, shells: [], size: 2.6, bright: 0.46, faint: 0 },
            { share: 0.3, mass: 4, nucleus: 2, shells: [5.5], size: 5.5, bright: 0.56, faint: 0.2 },
            { share: 0.14, mass: 12, nucleus: 2.7, shells: [7, 11.5], size: 11.5, bright: 0.62, faint: 0.16 },
        ];
        const pace = { least: 0.35, most: 1.2, limit: 7 };
        const pointer = { x: 0, y: 0, here: false };
        const edge = 14;
        let width = 0;
        let height = 0;
        let atoms = [];
        let cells = new Map();
        // A number from 0 to 1, the same at every visit: the field is laid
        // out alike each time.
        let seed = 7;
        const next = () => {
            seed = (seed * 16807) % 2147483647;
            return seed / 2147483647;
        };
        const size = () => {
            const ratio = 1;
            width = window.innerWidth;
            height = window.innerHeight;
            canvas.width = Math.round(width * ratio);
            canvas.height = Math.round(height * ratio);
            context.setTransform(ratio, 0, 0, ratio, 0, 0);
            const count = Math.round(Math.min(170, Math.max(30, (width * height) / 9500)) * (weak ? 0.6 : 1));
            seed = 7;
            atoms = Array.from({ length: count }, () => {
                const pick = next();
                const kind = pick < kinds[0].share ? kinds[0]
                    : pick < kinds[0].share + kinds[1].share ? kinds[1] : kinds[2];
                const angle = next() * Math.PI * 2;
                const speed = 0.45 + next() * 0.6;
                return {
                    kind,
                    x: next() * width,
                    y: next() * height,
                    vx: Math.cos(angle) * speed,
                    vy: Math.sin(angle) * speed,
                };
            });
        };
        // One step of `step` 60ths of a second: the pointer's pull, the
        // drag and the push, the move, the wrap, and the collisions, found
        // through a grid of cells as wide as the largest atom.
        const cell = 2 * kinds[2].size;
        const moved = (step) => {
            for (const atom of atoms) {
                let pulled = false;
                if (pointer.here) {
                    const dx = pointer.x - atom.x;
                    const dy = pointer.y - atom.y;
                    const near = dx * dx + dy * dy;
                    if (near < 340 * 340) {
                        const reach = 1 - Math.sqrt(near) / 340;
                        const pull = (2200 * reach * reach) / ((near + 1600) * Math.sqrt(near + 1600));
                        atom.vx += dx * pull * step;
                        atom.vy += dy * pull * step;
                        pulled = true;
                    }
                }
                const speed = Math.hypot(atom.vx, atom.vy);
                if (speed > pace.most && !pulled) {
                    const kept = Math.max(pace.most / speed, 1 - 0.007 * step);
                    atom.vx *= kept;
                    atom.vy *= kept;
                } else if (speed < pace.least) {
                    const lifted = speed > 0.01 ? 1 + ((pace.least / speed) - 1) * Math.min(1, 0.03 * step) : 1;
                    atom.vx = speed > 0.01 ? atom.vx * lifted : pace.least;
                    atom.vy *= lifted;
                }
                const capped = Math.hypot(atom.vx, atom.vy);
                if (capped > pace.limit) {
                    atom.vx *= pace.limit / capped;
                    atom.vy *= pace.limit / capped;
                }
                atom.x += atom.vx * step;
                atom.y += atom.vy * step;
                if (atom.x < -edge) {
                    atom.x += width + 2 * edge;
                } else if (atom.x > width + edge) {
                    atom.x -= width + 2 * edge;
                }
                if (atom.y < -edge) {
                    atom.y += height + 2 * edge;
                } else if (atom.y > height + edge) {
                    atom.y -= height + 2 * edge;
                }
            }
            cells = new Map();
            atoms.forEach((atom, index) => {
                const key = Math.floor(atom.x / cell) * 4096 + Math.floor(atom.y / cell);
                const held = cells.get(key);
                if (held) {
                    held.push(index);
                } else {
                    cells.set(key, [index]);
                }
            });
            atoms.forEach((atom, index) => {
                const column = Math.floor(atom.x / cell);
                const row = Math.floor(atom.y / cell);
                for (let across = -1; across <= 1; across += 1) {
                    for (let down = -1; down <= 1; down += 1) {
                        for (const other of cells.get((column + across) * 4096 + row + down) || []) {
                            if (other > index) {
                                collided(atom, atoms[other]);
                            }
                        }
                    }
                }
            });
        };
        // Two atoms that overlap: moved apart by their masses, and, where
        // they close on each other, their velocities along the line between
        // their centres exchanged as an elastic collision exchanges them.
        const collided = (one, other) => {
            const dx = other.x - one.x;
            const dy = other.y - one.y;
            const reach = one.kind.size + other.kind.size;
            const near = dx * dx + dy * dy;
            if (near >= reach * reach || near === 0) {
                return;
            }
            const distance = Math.sqrt(near);
            const nx = dx / distance;
            const ny = dy / distance;
            const total = one.kind.mass + other.kind.mass;
            const overlap = reach - distance;
            one.x -= nx * overlap * (other.kind.mass / total);
            one.y -= ny * overlap * (other.kind.mass / total);
            other.x += nx * overlap * (one.kind.mass / total);
            other.y += ny * overlap * (one.kind.mass / total);
            const closing = (one.vx - other.vx) * nx + (one.vy - other.vy) * ny;
            if (closing <= 0) {
                return;
            }
            const impulse = (2 * closing) / (1 / one.kind.mass + 1 / other.kind.mass);
            one.vx -= (impulse / one.kind.mass) * nx;
            one.vy -= (impulse / one.kind.mass) * ny;
            other.vx += (impulse / other.kind.mass) * nx;
            other.vy += (impulse / other.kind.mass) * ny;
        };
        // Where the page's text stands, in the page's coordinates: every
        // heading, paragraph, item and caption outside the consoles, which
        // are opaque. Measured again whenever the layout may have moved.
        // Within a block's bounds an atom recedes -- its nucleus dimmed, its
        // shells gone -- easing back to itself over `feather` pixels beyond
        // them, so that the text stands clear and the margins stay alive.
        const feather = 28;
        let blocks = [];
        const measured = () => {
            const top = window.scrollY;
            blocks = [...document.querySelectorAll("main :is(h1, h2, h3, p, li, dt, dd, figcaption)")]
                .filter((element) => !element.closest(".console, .term"))
                .map((element) => element.getBoundingClientRect())
                .filter((rect) => rect.width > 0 && rect.height > 0)
                .map((rect) => [rect.left, rect.top + top, rect.right, rect.bottom + top]);
        };
        // How far an atom stands in the open, from 0 within a block to 1 at
        // `feather` pixels beyond every block.
        const open = (atom, near) => {
            let nearest = feather;
            for (const [left, top, right, bottom] of near) {
                const dx = Math.max(left - atom.x, 0, atom.x - right);
                const dy = Math.max(top - atom.y, 0, atom.y - bottom);
                if (dx === 0 && dy === 0) {
                    return 0;
                }
                nearest = Math.min(nearest, Math.hypot(dx, dy));
            }
            return nearest / feather;
        };
        // Each kind's nuclei in one path and each of its shells in another,
        // at three depths -- within the text, at its edge, in the open:
        // at most eighteen strokes and fills a frame, however many atoms.
        const depths = [
            { nucleus: 0.28, shells: 0 },
            { nucleus: 0.6, shells: 0.35 },
            { nucleus: 1, shells: 1 },
        ];
        const draw = () => {
            const scrolled = window.scrollY;
            const near = blocks
                .filter(([, top, , bottom]) => bottom - scrolled > -feather && top - scrolled < height + feather)
                .map(([left, top, right, bottom]) => [left, top - scrolled, right, bottom - scrolled]);
            context.clearRect(0, 0, width, height);
            context.fillStyle = "rgb(170 206 255)";
            context.strokeStyle = "rgb(170 206 255)";
            context.lineWidth = 1;
            const placed = atoms.map((atom) => Math.min(2, Math.floor(open(atom, near) * 3)));
            for (const kind of kinds) {
                depths.forEach((depth, at) => {
                    const mine = atoms.filter((atom, index) => atom.kind === kind && placed[index] === at);
                    if (mine.length === 0) {
                        return;
                    }
                    context.globalAlpha = kind.bright * depth.nucleus;
                    context.beginPath();
                    for (const atom of mine) {
                        context.moveTo(atom.x + kind.nucleus, atom.y);
                        context.arc(atom.x, atom.y, kind.nucleus, 0, Math.PI * 2);
                    }
                    context.fill();
                    if (depth.shells === 0) {
                        return;
                    }
                    kind.shells.forEach((radius, layer) => {
                        context.globalAlpha = (kind.faint / (layer + 1)) * depth.shells;
                        context.beginPath();
                        for (const atom of mine) {
                            context.moveTo(atom.x + radius, atom.y);
                            context.arc(atom.x, atom.y, radius, 0, Math.PI * 2);
                        }
                        context.stroke();
                    });
                });
            }
            context.globalAlpha = 1;
        };
        let frame = 0;
        let last = 0;
        // `step` is the frame's length in 60ths of a second, so that the
        // field moves alike at any refresh rate; a long frame is taken in
        // steps of one, so that no atom passes through another.
        const run = (time) => {
            let step = last ? Math.min((time - last) / (1000 / 60), 4) : 1;
            last = time;
            while (step > 0) {
                moved(Math.min(step, 1));
                step -= 1;
            }
            draw();
            frame = requestAnimationFrame(run);
        };
        size();
        measured();
        // The blocks move once the faces are in, and with every resize.
        document.fonts.ready.then(measured);
        window.addEventListener("load", measured);
        if (still) {
            draw();
            window.addEventListener("resize", () => {
                size();
                measured();
                draw();
            });
            // Still, the atoms stay put; the text moving over them is drawn
            // past again.
            let pending = false;
            window.addEventListener("scroll", () => {
                if (!pending) {
                    pending = true;
                    requestAnimationFrame(() => {
                        pending = false;
                        draw();
                    });
                }
            }, { passive: true });
        } else {
            window.addEventListener("resize", () => {
                size();
                measured();
            });
            frame = requestAnimationFrame(run);
            document.addEventListener("visibilitychange", () => {
                cancelAnimationFrame(frame);
                last = 0;
                if (!document.hidden) {
                    frame = requestAnimationFrame(run);
                }
            });
        }
        if (hovering) {
            document.addEventListener("pointermove", (event) => {
                pointer.x = event.clientX;
                pointer.y = event.clientY;
                pointer.here = true;
            }, { passive: true });
            document.documentElement.addEventListener("pointerleave", () => {
                pointer.here = false;
            });
        }
    }
})();
