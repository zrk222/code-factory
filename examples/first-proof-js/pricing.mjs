export function shippingFee(total) {
  return total >= 50 ? 0 : 5;
}
