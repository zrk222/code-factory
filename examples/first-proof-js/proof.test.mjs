import assert from 'node:assert/strict';
import test from 'node:test';
import { shippingFee } from './pricing.mjs';

test('shippingFee is free at the exact threshold', () => {
  assert.equal(shippingFee(50), 0);
});
