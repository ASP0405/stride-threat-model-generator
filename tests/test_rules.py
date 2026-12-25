
from threat_engine.rules import STRIDE_KNOWLEDGE_BASE


def test_knowledge_base_has_four_components():
    assert len(STRIDE_KNOWLEDGE_BASE) == 4


def test_knowledge_base_has_seven_threats():
    total = sum(
        len(threats)
        for threats in STRIDE_KNOWLEDGE_BASE.values()
    )

    assert total == 7
