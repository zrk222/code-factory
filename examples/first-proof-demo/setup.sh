#!/usr/bin/env bash
# Build a tiny git repository whose latest commit changes two pricing rules.
# One test checks its rule properly; the other only checks the result's type,
# so First Proof always shows one break caught and one that slips through.
# Usage: examples/first-proof-demo/setup.sh <empty-directory>
set -euo pipefail
target="${1:?usage: setup.sh <empty-directory>}"
mkdir -p "$target/shop" "$target/tests"
cd "$target"
: > shop/__init__.py
cat > shop/pricing.py <<'PY'
def free_shipping(subtotal):
    return subtotal >= 50


def discount(subtotal):
    return subtotal > 100
PY
cat > tests/test_pricing.py <<'PY'
from shop.pricing import discount, free_shipping


def test_free_shipping_starts_at_the_threshold():
    assert free_shipping(40) is True
    assert free_shipping(39) is False


def test_discount():
    assert isinstance(discount(150), bool)
PY
git init -q -b main
git -c user.name=demo -c user.email=demo@example.invalid add -A
git -c user.name=demo -c user.email=demo@example.invalid commit -qm "Base pricing rules"
sed -i.bak 's/subtotal >= 50/subtotal >= 40/; s/subtotal > 100/subtotal >= 100/' shop/pricing.py
rm -f shop/pricing.py.bak
git -c user.name=demo -c user.email=demo@example.invalid commit -qam "Lower free shipping to 40 and include 100 in the discount"
echo "Demo repository ready in $target (base: main~1)"
