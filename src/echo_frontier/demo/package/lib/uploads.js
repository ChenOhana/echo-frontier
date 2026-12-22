// SYNTHETIC: looks risky, but the check below stops path traversal.
const fs = require("fs");
const path = require("path");

const ROOT = path.resolve("/srv/uploads");

/** Read an uploaded file. `name` comes from the end user. */
function readUpload(name) {
  const file = path.resolve(ROOT, name);
  if (!file.startsWith(ROOT + path.sep)) {
    throw new Error("outside the upload folder");
  }
  return fs.readFileSync(file);
}

module.exports = { readUpload };
