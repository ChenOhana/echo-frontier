// SYNTHETIC: part of the Echo Frontier demo package. Do not use.
const { exec } = require("child_process");

/** Compress a project folder. `name` is the project name chosen by the end user. */
function createBackup(name, callback) {
  const target = `/var/backups/${name}.tar.gz`;
  exec(`tar -czf ${target} projects/${name}`, callback);
}

module.exports = { createBackup };
