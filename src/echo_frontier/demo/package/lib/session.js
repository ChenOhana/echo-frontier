// SYNTHETIC: part of the Echo Frontier demo package. Do not use.
const vm = require("vm");

/** Read a session back from its saved text. */
function restoreSession(saved) {
  const source = Buffer.from(saved, "base64").toString("utf8");
  return vm.runInNewContext(`(${source})`);
}

module.exports = { restoreSession };
