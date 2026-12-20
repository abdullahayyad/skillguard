from hypothesis import assume, given, strategies as st

from pricing import apply_discount


@given(st.integers(), st.integers())
def test_discount(price, percent):
    assume(0 <= percent <= 100)
    assume(price > 0)
    assert apply_discount(price, percent) == price - price * percent // 100


@given(st.integers())
def test_discount_runs(price):
    assume(price == 1000)
    apply_discount(price, 10)
