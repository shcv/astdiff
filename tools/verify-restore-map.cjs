#!/usr/bin/env node
// Check real exported coordinates with Node's independent SourceMap consumer.
const fs = require('node:fs');
const assert = require('node:assert/strict');
const { SourceMap } = require('node:module');
const crypto = require('node:crypto');

const [sourcePath, mapPath] = process.argv.slice(2);
if (!sourcePath || !mapPath) throw new Error('usage: verify-restore-map.cjs INPUT.js INPUT.js.map');
const source = fs.readFileSync(sourcePath);
const payload = JSON.parse(fs.readFileSync(mapPath, 'utf8'));
assert.equal(payload.version, 3);
assert.equal(crypto.createHash('sha256').update(source).digest('hex'), payload.x_astdiff.source_sha256);
const consumer = new SourceMap(payload);
const lines = payload.sourcesContent[0].split('\n');
let checked = 0;
for (const binding of payload.x_astdiff.bindings) {
  if (!binding.active || !binding.label || binding.render_block) continue;
  const prefix = source.subarray(0, binding.declaration[0]).toString('utf8').split('\n');
  const entry = consumer.findEntry(prefix.length - 1, prefix.at(-1).length);
  assert.equal(entry.generatedLine, prefix.length - 1);
  assert.equal(entry.generatedColumn, prefix.at(-1).length);
  assert.equal(entry.originalSource, payload.sources[0]);
  assert.equal(entry.name, binding.label.name);
  const text = lines[entry.originalLine].slice(entry.originalColumn);
  assert.equal(text.slice(0, entry.name.length), entry.name);
  assert(!/[\p{ID_Continue}$]/u.test(text.charAt(entry.name.length)), 'mapping stops inside a longer identifier');
  checked += 1;
}
console.log(JSON.stringify({ consumer: 'node:module.SourceMap', named_declarations_checked: checked }));
