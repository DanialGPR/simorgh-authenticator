import pytest

from simorgh.main import generate_totp, parse_otpauth_uri, validate_entry

SHA1_SECRET = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"


def test_sha1_vectors():
    cases = {59: "94287082", 1111111109: "07081804", 2000000000: "69279037"}
    for t, expected in cases.items():
        assert generate_totp(SHA1_SECRET, digits=8, at_time=t) == expected


def test_import_uses_default_period():
    entry = parse_otpauth_uri(f"otpauth://totp/Test:demo?secret={SHA1_SECRET}")
    validate_entry(entry)
    assert entry["period"] == 30


@pytest.mark.parametrize("field,value", [
    ("digits", 9), ("period", 0), ("algorithm", "UNKNOWN"), ("secret", ""),
])
def test_validate_entry_rejects_unsupported_values(field, value):
    entry = parse_otpauth_uri(f"otpauth://totp/Test:demo?secret={SHA1_SECRET}")
    entry[field] = value
    with pytest.raises(ValueError):
        validate_entry(entry)