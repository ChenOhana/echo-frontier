// SYNTHETIC: part of the Echo Frontier demo package. Do not use.
const { allowed } = require("./hosts");

/** Download a profile picture. `address` comes from the end user. */
async function fetchAvatar(address) {
  const url = new URL(address);
  if (!allowed(url)) {
    throw new Error("host not allowed");
  }
  return fetch(url);
}

module.exports = { fetchAvatar };
