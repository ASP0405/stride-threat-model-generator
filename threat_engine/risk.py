
"""Risk scoring utilities for STRIDE threat findings."""


def calculate_risk(likelihood, impact):
    """
    Calculate a threat's risk score.

    Both likelihood and impact must be integers between 1 and 5.
    """
    if isinstance(likelihood, bool) or not isinstance(likelihood, int):
        raise ValueError("Likelihood must be an integer.")

    if isinstance(impact, bool) or not isinstance(impact, int):
        raise ValueError("Impact must be an integer.")

    if not 1 <= likelihood <= 5:
        raise ValueError("Likelihood must be between 1 and 5.")

    if not 1 <= impact <= 5:
        raise ValueError("Impact must be between 1 and 5.")

    score = likelihood * impact

    if score <= 5:
        level = "Low"
    elif score <= 10:
        level = "Medium"
    elif score <= 15:
        level = "High"
    else:
        level = "Critical"

    return {
        "likelihood": likelihood,
        "impact": impact,
        "score": score,
        "level": level,
    }
