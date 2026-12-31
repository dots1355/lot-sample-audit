// Independent, dependency-free Node implementation of the published draw protocol.
import { createHash, createHmac } from 'node:crypto';
import { readFileSync } from 'node:fs';
import assert from 'node:assert/strict';

function canonical(x) {
  if (Array.isArray(x)) return '[' + x.map(canonical).join(',') + ']';
  if (x !== null && typeof x === 'object') {
    return '{' + Object.keys(x).sort().map(k => JSON.stringify(k)+':'+canonical(x[k])).join(',') + '}';
  }
  return JSON.stringify(x);
}
const digest = x => createHash('sha256').update(canonical(x)).digest('hex');
const envelope = JSON.parse(readFileSync(process.argv[2], 'utf8'));
const published = JSON.parse(readFileSync(process.argv[3], 'utf8'));
const p = envelope.plan;
assert.equal(digest(p),envelope.plan_sha256);
assert.equal(p.schema,'lot-sample-audit/v1');
const seed = published.draw.seed;
const domain = Buffer.concat([Buffer.from('lot-sample-audit/v1\0'),Buffer.from(envelope.plan_sha256,'hex')]);
let cursor = 0n;
let remaining = p.units.slice();
const sample = [];
const space=2n**256n;
for (let i=0; i<p.sample_size; i++) {
  const m=BigInt(remaining.length);
  let word;
  do {
    const counter=Buffer.from(cursor.toString(16).padStart(32,'0'),'hex');
    cursor++;
    const hex=createHmac('sha256',Buffer.from(seed,'hex')).update(domain).update(counter).digest('hex');
    word=BigInt('0x'+hex);
  } while (word >= space-space%m);
  const j=Number(word%m);
  sample.push(remaining[j]);
  remaining[j]=remaining[0];
  remaining.shift();
}
const reconstructed={schema:p.schema,plan_sha256:envelope.plan_sha256,seed,sample};
assert.deepEqual(reconstructed,published.draw);
assert.equal(digest(reconstructed),published.draw_sha256);
console.log(JSON.stringify({matched:sample.length,population:p.units.length,draw_sha256:published.draw_sha256}));
