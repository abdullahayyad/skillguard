import pytest

from slugs import slugify


def test_basic():
    assert slugify("Hello, World!") == "hello-world"


def test_accents():
    assert slugify("Crème brûlée") == "creme-brulee"


def test_truncates_without_trailing_hyphen():
    assert slugify("a" * 59 + " b", max_length=60) == "a" * 59


def test_rejects_bad_length():
    with pytest.raises(ValueError):
        slugify("x", max_length=0)
