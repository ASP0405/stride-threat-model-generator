
import pytest

from threat_engine.risk import calculate_risk


def test_low_risk_score():
    result = calculate_risk(1, 2)

    assert result["score"] == 2
    assert result["level"] == "Low"


def test_medium_risk_score():
    result = calculate_risk(3, 3)

    assert result["score"] == 9
    assert result["level"] == "Medium"


def test_high_risk_score():
    result = calculate_risk(3, 4)

    assert result["score"] == 12
    assert result["level"] == "High"


def test_critical_risk_score():
    result = calculate_risk(5, 5)

    assert result["score"] == 25
    assert result["level"] == "Critical"


def test_invalid_likelihood_is_rejected():
    with pytest.raises(ValueError):
        calculate_risk(6, 3)


def test_invalid_impact_is_rejected():
    with pytest.raises(ValueError):
        calculate_risk(3, 0)


def test_non_integer_values_are_rejected():
    with pytest.raises(ValueError):
        calculate_risk(2.5, 3)
