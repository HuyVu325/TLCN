from __future__ import annotations

import pandas as pd
import pytest

from src.labels import (
    BENIGN_CATEGORY,
    UNKNOWN_CATEGORY,
    LabelError,
    LabelTaxonomy,
)


@pytest.fixture
def taxonomy():
    return LabelTaxonomy(
        benign_labels=("BENIGN",),
        attack_mapping={
            "DoS Hulk": "DoS",
            "Attempted": "Attempted",
            "FTP-Patator": "Brute Force",
        },
    )


def test_benign_is_case_and_space_insensitive(taxonomy):
    result = taxonomy.classify(pd.Series(["BENIGN", " benign "]))
    assert result["category"].tolist() == [BENIGN_CATEGORY, BENIGN_CATEGORY]
    assert result["is_benign"].tolist() == [True, True]


def test_attack_mapping_and_unknown(taxonomy):
    result = taxonomy.classify(pd.Series(["DoS Hulk", "Attempted", "FTP-Patator"]))
    assert result["category"].tolist() == ["DoS", "Attempted", "Brute Force"]
    assert result["is_benign"].tolist() == [False, False, False]


def test_unknown_label_raises_in_strict_mode(taxonomy):
    with pytest.raises(LabelError, match="unmapped label"):
        taxonomy.classify(pd.Series(["BENIGN", "Mystery Attack"]))


def test_unknown_label_can_be_kept_when_not_strict():
    taxonomy = LabelTaxonomy(("BENIGN",), {"DoS": "DoS"}, strict=False)
    result = taxonomy.classify(pd.Series(["BENIGN", "Mystery"]))
    assert result["category"].tolist() == [BENIGN_CATEGORY, UNKNOWN_CATEGORY]


def test_missing_and_empty_labels_are_unknown(taxonomy):
    with pytest.raises(LabelError, match="<MISSING>"):
        taxonomy.classify(pd.Series(["BENIGN", None, ""]))


def test_benign_cannot_also_be_attack():
    with pytest.raises(LabelError, match="both as benign"):
        LabelTaxonomy(("BENIGN",), {"benign": "DoS"})


def test_attack_category_cannot_be_benign():
    with pytest.raises(LabelError, match="cannot map to BENIGN"):
        LabelTaxonomy(("BENIGN",), {"X": "BENIGN"})


def test_empty_benign_list_rejected():
    with pytest.raises(LabelError, match="at least one"):
        LabelTaxonomy(tuple(), {})


def test_mapping_is_exposed_for_metadata(taxonomy):
    payload = taxonomy.to_dict()
    assert payload["benign_labels"] == ["BENIGN"]
    assert payload["attack_mapping"]["DoS Hulk"] == "DoS"
