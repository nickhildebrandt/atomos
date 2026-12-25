// A reading service's handler, for the fixture of V8's coverage.
const readings = { latest: "ok" };

function answer(path) {
  if (path === "/readings/latest") {
    return readings.latest;
  } else {
    return "unknown";
  }
}

module.exports = { answer, ["\u00e9t\u00e9"]: () => "\u{1F600}" };
