// Pass the package.json of a checkout with the pinned noble dependency installed.
import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import { createRequire } from 'node:module';
import { resolve } from 'node:path';
import { pathToFileURL } from 'node:url';

const require = createRequire(resolve(process.argv[2] ?? 'package.json'));
const { slh_dsa_sha2_128s: slh } = await import(pathToFileURL(require.resolve('@noble/post-quantum/slh-dsa.js')));
const path = new URL('../x/pqcauth/crypto/testdata/slh-pqcauth-sign-doc.json', import.meta.url);
const v = JSON.parse(await readFile(path, 'utf8'));
const decode = value => Buffer.from(value, 'hex');
const hex = data => Buffer.from(data).toString('hex');
const domain = Buffer.from(v.domain);
const message = Buffer.concat([Buffer.from([0, domain.length]), domain, decode(v.message)]);
const { publicKey, secretKey } = slh.keygen(decode(v.seed));
assert.equal(hex(publicKey), v.pk);
assert.equal(hex(secretKey), v.sk);
assert.equal(hex(slh.sign(message, secretKey, { extraEntropy: decode(v.random) })), v.signature);
assert.equal(hex(slh.sign(message, secretKey, { extraEntropy: false })), v.deterministic);
assert.ok(slh.verify(decode(v.go_signature), message, publicKey));
