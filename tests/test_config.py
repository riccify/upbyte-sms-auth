import pytest

from app.config import normalize_phone


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        ("+4915163391959", "+4915163391959"),
        ("4915163391959", "+4915163391959"),
        ("004915163391959", "+4915163391959"),
        ("+49 151 633 919 59", "+4915163391959"),
    ],
)
def test_normalize_phone_keeps_e164_shape(raw: str, expected: str) -> None:
    assert normalize_phone(raw) == expected
