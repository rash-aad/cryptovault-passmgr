import pytest

from vault.password_gen import generate_password


def test_generate_password_default_length():
    assert len(generate_password()) == 20


def test_generate_password_custom_length():
    assert len(generate_password(length=32)) == 32


def test_generate_password_rejects_too_short():
    with pytest.raises(ValueError):
        generate_password(length=4)


def test_generate_password_no_symbols():
    pw = generate_password(length=30, use_symbols=False)
    assert all(c.isalnum() for c in pw)


def test_generate_password_avoids_ambiguous_chars():
    pw = generate_password(length=200, avoid_ambiguous=True)
    assert not any(c in "Il1O0" for c in pw)


def test_generate_password_has_mixed_character_classes():
    pw = generate_password(length=30)
    assert any(c.islower() for c in pw)
    assert any(c.isupper() for c in pw)
    assert any(c.isdigit() for c in pw)


def test_generate_password_is_random():
    assert generate_password() != generate_password()
