export function deliveryFee(total: number): number {
  return total >= 75 ? 0 : 6;
}
