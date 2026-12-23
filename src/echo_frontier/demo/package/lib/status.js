// SYNTHETIC: part of the Echo Frontier demo package. Do not use.
/** Describe the running server, for a status page. */
function status() {
  return { ok: true, runtime: process.version };
}

module.exports = { status };
