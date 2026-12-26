// SPDX-License-Identifier: Apache-2.0
//
// The project's build, run by `npm run build` without a network: it writes
// which of the numbers it is given are odd, with the packages its lock pins.
"use strict";
const fs = require("fs");
const isNumber = require("is-number");
const isOdd = require("is-odd");
const given = ["1", "2", "3", "x"];
const said = given
  .map((number) => `${number} ${isNumber(number) ? (isOdd(number) ? "odd" : "even") : "no number"}`)
  .join("\n");
fs.mkdirSync("out", { recursive: true });
fs.writeFileSync("out/parity.txt", `${said}\n`);
