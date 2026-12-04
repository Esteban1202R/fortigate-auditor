from pathlib import Path

import pytest

DATOS = Path(__file__).parent / "datos"


@pytest.fixture
def datos() -> Path:
    return DATOS
