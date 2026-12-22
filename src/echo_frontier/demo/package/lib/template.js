// SYNTHETIC: harmless. The mock model invents a quote about this file.
function render(template, values) {
  return template.replace(/\{(\w+)\}/g, (match, key) =>
    Object.hasOwn(values, key) ? String(values[key]) : match
  );
}

module.exports = { render };
