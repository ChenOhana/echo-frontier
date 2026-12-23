// SYNTHETIC: part of the Echo Frontier demo package. Do not use.
const HOSTS = new Set(["images.example"]);

function allowed(url) {
  return url.protocol === "https:" && HOSTS.has(url.hostname);
}

module.exports = { allowed };
