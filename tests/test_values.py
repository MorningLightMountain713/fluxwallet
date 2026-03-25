from fluxwallet.values import Value, value_to_satoshi


def test_from_satoshi_round_trip():
    v = Value.from_satoshi(150000000, network="flux")
    assert v.value_sat == 150000000


def test_from_satoshi_one_sat():
    v = Value.from_satoshi(1, network="flux")
    assert v.value_sat == 1


def test_value_to_satoshi_string_1_5():
    result = value_to_satoshi("1.5")
    assert result == 150000000


def test_value_to_satoshi_smallest_unit():
    result = value_to_satoshi("0.00000001")
    assert result == 1


def test_value_to_satoshi_int_passthrough():
    result = value_to_satoshi(100)
    assert result == 100


def test_add_two_values():
    a = Value.from_satoshi(100000000, network="flux")
    b = Value.from_satoshi(50000000, network="flux")
    result = a + b
    assert result.value_sat == 150000000


def test_subtract_values():
    a = Value.from_satoshi(200000000, network="flux")
    b = Value.from_satoshi(50000000, network="flux")
    result = a - b
    assert result.value_sat == 150000000


def test_compare_values():
    a = Value.from_satoshi(100000000, network="flux")
    b = Value.from_satoshi(200000000, network="flux")
    assert a < b
    assert b > a
    assert a != b


def test_equal_values():
    a = Value.from_satoshi(100000000, network="flux")
    b = Value.from_satoshi(100000000, network="flux")
    assert a == b


def test_format_unit_contains_flux():
    v = Value.from_satoshi(150000000, network="flux")
    formatted = v.format_unit()
    assert "FLUX" in formatted


def test_format_unit_value():
    v = Value.from_satoshi(150000000, network="flux")
    formatted = v.format_unit()
    assert "1.5" in formatted


def test_zero_value():
    v = Value.from_satoshi(0, network="flux")
    assert v.value_sat == 0


def test_large_value():
    sats = 1000000 * 100000000  # 1,000,000 FLUX
    v = Value.from_satoshi(sats, network="flux")
    assert v.value_sat == sats
    formatted = v.format_unit()
    assert "FLUX" in formatted
