import assert from 'node:assert/strict';
import { createHash, createPrivateKey, createPublicKey, sign } from 'node:crypto';
import test from 'node:test';
import { emitMutations, verifyMutations, verifyWitness } from '../../factoryline/mutation_proof.mjs';

const entries = [
  ['a'.repeat(64), 'b'.repeat(64), 'CAUGHT'],
  ['c'.repeat(64), 'd'.repeat(64), 'SURVIVED'],
];
const pin = '2e411b9e8e4e0effb0cde2c7cd345f9883fd3fb313e55a5d8d02181566a637b7';
const hash = bytes => createHash('sha256').update(bytes).digest('hex');
const encode = value => new TextEncoder().encode(JSON.stringify(value));
const canonical = emitMutations(entries);
const summary = { caught: 1, total: 2 };

function testKey(seed) {
  return createPrivateKey({ key: Buffer.concat([
    Buffer.from('302e020100300506032b657004220420', 'hex'), Buffer.alloc(32, seed),
  ]), format: 'der', type: 'pkcs8' });
}
const rawPublicKey = key => createPublicKey(key).export({ format: 'der', type: 'spki' }).subarray(-32);

test('canonical cross-runtime vector sorts trial rows and reproduces the digest', async () => {
  assert.throws(() => emitMutations(Array(1)));
  assert.deepEqual(canonical, encode({ entries, schema: 'factory.mutation-set.v1' }));
  assert.deepEqual(emitMutations([...entries].reverse()), canonical);
  assert.equal(hash(canonical), pin);
  assert.deepEqual(await verifyMutations(canonical, pin), summary);
});

test('mutated bytes, wrong pin, and noncanonical bytes cannot be treated as verified', async () => {
  const altered = emitMutations([entries[0], [...entries[1].slice(0, 2), 'CAUGHT']]);
  await assert.rejects(verifyMutations(altered, pin), /Digest mismatch/);
  await assert.rejects(verifyMutations(canonical, '0'.repeat(64)), /Digest mismatch/);
  const noncanonical = encode({ schema: 'factory.mutation-set.v1', entries });
  await assert.rejects(verifyMutations(noncanonical, hash(noncanonical)), /Noncanonical bytes/);
  const duplicate = encode({ entries: [entries[0], entries[0]], schema: 'factory.mutation-set.v1' });
  await assert.rejects(verifyMutations(duplicate, hash(duplicate)), /duplicate proof/);
});

test('duplicate trials and receipts, empty inputs and oversized inputs fail closed', async () => {
  assert.throws(() => emitMutations([entries[0], [entries[0][0], entries[1][1], 'SURVIVED']]), /duplicate proof/);
  assert.throws(() => emitMutations([entries[0], [entries[1][0], entries[0][1], 'SURVIVED']]), /duplicate proof/);
  assert.throws(() => emitMutations([]), /Invalid trial count/);
  assert.throws(() => emitMutations(Array.from({ length: 1001 }, (_, i) => [
    i.toString(16).padStart(64, '0'), (i + 1001).toString(16).padStart(64, '0'), 'CAUGHT',
  ])), /Invalid trial count/);
  const oversized = new Uint8Array(160001);
  await assert.rejects(verifyMutations(oversized, hash(oversized)), /Invalid input or pin/);
});

test('external Ed25519 witness verifies the vector and rejects the wrong signer and signature', async () => {
  const key = testKey(1);
  const message = Buffer.from(`factory.mutation-witness.v1\n${pin}`);
  const publicKey = rawPublicKey(key);
  const signature = sign(null, message, key);
  assert.equal(publicKey.toString('hex'), '8a88e3dd7409f195fd52db2d3cba5d72ca6709bf1d94121bf3748801b40f6f5c');
  assert.equal(signature.toString('hex'), '0bc4e87eb73c722937c557045f08deb9ce0d306db29fcf528493bac8538887121504883c2d3c69599e37290322a0334c3c21220a593e1c790ed6505b8e226c02');
  assert.deepEqual(await verifyWitness(canonical, pin, publicKey, signature), summary);
  await assert.rejects(verifyWitness(canonical, pin, rawPublicKey(testKey(2)), signature), /Witness mismatch/);
  const changed = Buffer.from(signature);
  changed[0] ^= 1;
  await assert.rejects(verifyWitness(canonical, pin, publicKey, changed), /Witness mismatch/);
  await assert.rejects(verifyWitness(canonical, '0'.repeat(64), publicKey, signature), /Digest mismatch/);
});
