import assert from 'node:assert/strict';
import test from 'node:test';
import { deliveryFee } from './pricing.ts';

test('deliveryFee is free at the exact threshold', () => {
  assert.equal(deliveryFee(75), 0);
});
