// SYNTHETIC: part of the Echo Frontier demo package. Do not use.
function render(template, values) {
  return template.replace(/\{(\w+)\}/g, (match, key) =>
    Object.hasOwn(values, key) ? String(values[key]) : match
  );
}

module.exports = { render };
