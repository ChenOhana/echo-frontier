// SYNTHETIC: part of the Echo Frontier demo package. Do not use.
/** Merge the settings that a user sent into the defaults. */
function mergeSettings(target, sent) {
  for (const key of Object.keys(sent)) {
    if (sent[key] && typeof sent[key] === "object") {
      target[key] = mergeSettings(target[key] || {}, sent[key]);
    } else {
      target[key] = sent[key];
    }
  }
  return target;
}

module.exports = { mergeSettings };
