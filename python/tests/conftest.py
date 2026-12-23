import json
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
VECTORS = ROOT / "vectors" / "key.json"


@pytest.fixture(scope="session")
def vectors():
    return json.loads(VECTORS.read_text())["vectors"]


def keygen_available() -> bool:
    """An age-keygen that wct would use, and new enough for post-quantum keys."""
    from wct import agecli
    try:
        agecli.check_version(agecli.age_keygen())
        return True
    except agecli.AgeError:
        return False
