"use strict";
/* The release document's one script (decision 0314 section 5). Without
   it every part of the page is shown and read; it only adds: the views,
   filters of the one document; the search over headings and rows; the
   tables' filters; the light and dark switch; and the contents' "you are
   here". Its controls are in the page, hidden, and shown by it. It reads
   nothing from anywhere and writes nothing anywhere. */
(function () {
    var body = document.body;
    var root = document.documentElement;
    var each = function (selector, act) {
        Array.prototype.forEach.call(document.querySelectorAll(selector), act);
    };
    each(".scripted", function (control) { control.hidden = false; });

    /* The contents' entries, each with the part it leads to. */
    var entries = [];
    each(".contents a", function (link) {
        var part = document.getElementById(link.getAttribute("href").slice(1));
        if (part) { entries.push({ link: link, part: part }); }
    });

    /* Views: filters of the one document, never documents of their own.
       An element is in the view chosen where every part around it with a
       list of views names it; the technical view names every part. */
    var inView = function (element) {
        var view = body.getAttribute("data-view");
        for (var at = element; view && at && at !== body; at = at.parentElement) {
            var views = at.getAttribute("data-views");
            if (views !== null && views.split(" ").indexOf(view) < 0) { return false; }
        }
        return true;
    };
    var choose = function (view) {
        body.setAttribute("data-view", view);
        each(".views button", function (button) {
            button.setAttribute("aria-pressed", String(button.getAttribute("data-view") === view));
        });
        entries.forEach(function (entry) { entry.link.parentNode.hidden = !inView(entry.part); });
    };
    each(".views button", function (button) {
        button.addEventListener("click", function () { choose(button.getAttribute("data-view")); });
    });
    /* A link to a part the view hides shows the whole document first. */
    document.addEventListener("click", function (event) {
        var link = event.target.closest ? event.target.closest("a[href^='#']") : null;
        var target = link ? document.getElementById(link.getAttribute("href").slice(1)) : null;
        if (target && !inView(target)) { choose("technical"); }
    });

    /* The switch: the system's colours until the reader chooses. */
    var theme = document.querySelector(".theme");
    var dark = function () {
        var chosen = root.getAttribute("data-theme");
        return chosen ? chosen === "dark" : window.matchMedia("(prefers-color-scheme: dark)").matches;
    };
    theme.setAttribute("aria-pressed", String(dark()));
    theme.addEventListener("click", function () {
        var next = dark() ? "light" : "dark";
        root.setAttribute("data-theme", next);
        theme.setAttribute("aria-pressed", String(next === "dark"));
    });

    /* Search: the headings and the rows, by every word typed, in what
       the view shows; a row or heading without an anchor of its own leads
       to the nearest part around it that has one. */
    var index = [];
    var said = function (element) { return element.textContent.replace(/\s+/g, " ").trim(); };
    each("main section", function (part) {
        var heading = part.querySelector("h2, h1");
        var where = heading ? said(heading) : "";
        index.push({ target: part, text: where, where: "" });
        Array.prototype.forEach.call(part.querySelectorAll("h3, tbody tr"), function (found) {
            var target = found.id ? found : found.parentElement.closest("[id]");
            if (target) { index.push({ target: target, text: said(found).slice(0, 160), where: where }); }
        });
    });
    var field = document.getElementById("search");
    var results = document.getElementById("results");
    field.addEventListener("input", function () {
        var words = field.value.toLowerCase().split(/\s+/).filter(Boolean);
        results.textContent = "";
        var shown = 0;
        index.forEach(function (entry) {
            var text = (entry.text + " " + entry.where).toLowerCase();
            if (shown < 30 && words.length && inView(entry.target) && words.every(function (word) { return text.indexOf(word) >= 0; })) {
                var item = document.createElement("li");
                var link = document.createElement("a");
                link.href = "#" + entry.target.id;
                link.textContent = entry.text;
                var place = document.createElement("small");
                place.textContent = entry.where;
                link.appendChild(place);
                item.appendChild(link);
                results.appendChild(item);
                shown += 1;
            }
        });
        results.hidden = shown === 0;
    });
    results.addEventListener("click", function () { results.hidden = true; });
    document.addEventListener("keydown", function (event) {
        if (event.key === "Escape") { results.hidden = true; }
    });

    /* The tables' filters: a row stays where it has every value chosen. */
    each(".filters", function (filters) {
        var table = document.getElementById(filters.getAttribute("aria-controls"));
        filters.addEventListener("change", function () {
            var chosen = [];
            Array.prototype.forEach.call(filters.querySelectorAll("select"), function (select) {
                if (select.value) { chosen.push([Number(select.getAttribute("data-column")), select.value]); }
            });
            Array.prototype.forEach.call(table.tBodies[0].rows, function (row) {
                var kept = chosen.every(function (pair) {
                    return row.cells[pair[0]].getAttribute("data-filter") === pair[1];
                });
                row.classList.toggle("filtered", !kept);
            });
        });
    });

    /* The contents show where the reader is. */
    var watcher = new IntersectionObserver(function (seen) {
        seen.forEach(function (sight) {
            if (sight.isIntersecting) {
                entries.forEach(function (entry) {
                    entry.link.classList.toggle("here", entry.part === sight.target);
                });
            }
        });
    }, { rootMargin: "-10% 0px -80% 0px" });
    entries.forEach(function (entry) { watcher.observe(entry.part); });
}());
