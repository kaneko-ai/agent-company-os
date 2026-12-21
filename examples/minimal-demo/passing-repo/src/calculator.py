"""Sample module inside example-project passing demo workspace."""

from __future__ import annotations


def clamp_value(value: float, lower: float, upper: float) -> float:
    """Clamp a numeric value into the closed interval [lower, upper]."""
    if lower > upper:
        raise ValueError("lower bound must not exceed upper bound")
    return max(lower, min(upper, value))
