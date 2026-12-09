"""Validation slots for numtheory."""

import pytest


@pytest.mark.skip(reason="numtheory algorithms are pending")
@pytest.mark.parametrize("method", ["V1", "V2", "V3", "V4"])
def test_validation(method):
    raise NotImplementedError(f"Implement {method} cases after the algorithm is ready")
