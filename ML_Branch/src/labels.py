"""Label taxonomy for CICIDS2017 relabel data and testbed ground truth.

Labels are *never* model input.  They are used only to:

* select benign rows for unsupervised training,
* group evaluation metrics by attack category.

The relabelled CICIDS2017 dataset (Engelen et al., 2021) may contain values
that are neither ``BENIGN`` nor a known attack name (e.g. ``Attempted``).
Unknown labels are an error by default: the survey must be reviewed and
``dataset.attack_mapping`` completed first.  Nothing is guessed here.
"""

from __future__ import annotations

from collections import Counter
from dataclasses import dataclass
from typing import Any, Mapping

import pandas as pd


class LabelError(ValueError):
    """Labels are missing, unknown or ambiguously configured."""


BENIGN_CATEGORY = "BENIGN"
UNKNOWN_CATEGORY = "UNKNOWN"


@dataclass(frozen=True)
class LabelTaxonomy:
    benign_labels: tuple[str, ...]
    attack_mapping: Mapping[str, str]
    strict: bool = True

    def __post_init__(self) -> None:
        benign = tuple(label.strip() for label in self.benign_labels if label.strip())
        if not benign:
            raise LabelError("dataset.benign_labels must contain at least one label")
        if len({label.casefold() for label in benign}) != len(benign):
            raise LabelError("dataset.benign_labels contains duplicate values")

        cleaned: dict[str, str] = {}
        seen: dict[str, str] = {}
        for raw, category in self.attack_mapping.items():
            raw_text = str(raw).strip()
            category_text = str(category).strip()
            if not raw_text:
                raise LabelError("dataset.attack_mapping contains an empty label")
            if not category_text:
                raise LabelError(
                    f"dataset.attack_mapping[{raw_text!r}] has an empty category"
                )
            if category_text.casefold() == BENIGN_CATEGORY.casefold():
                raise LabelError(
                    f"dataset.attack_mapping[{raw_text!r}] cannot map to BENIGN; "
                    "put the label in dataset.benign_labels instead"
                )
            key = raw_text.casefold()
            if key in seen and seen[key] != category_text:
                raise LabelError(
                    f"dataset.attack_mapping maps {seen[key]!r} and "
                    f"{raw_text!r} to different categories"
                )
            seen[key] = category_text
            cleaned[raw_text] = category_text

        benign_keys = {label.casefold() for label in benign}
        overlap = benign_keys & set(seen)
        if overlap:
            overlap_labels = sorted(
                label for label in benign if label.casefold() in overlap
            )
            raise LabelError(
                "Label(s) configured both as benign and as attacks: "
                + ", ".join(overlap_labels)
            )

    @property
    def benign_lookup(self) -> dict[str, str]:
        return {label.casefold(): BENIGN_CATEGORY for label in self.benign_labels}

    @property
    def attack_lookup(self) -> dict[str, str]:
        return {
            str(raw).strip().casefold(): str(category).strip()
            for raw, category in self.attack_mapping.items()
        }

    def classify(self, values: pd.Series, *, source: str = "<memory>") -> pd.DataFrame:
        """Return per-row raw label, lookup key, category and benign flag."""
        s = pd.Series(values) if not isinstance(values, pd.Series) else values
        benign = self.benign_lookup
        attacks = self.attack_lookup

        raw_values: list[Any] = []
        keys: list[str] = []
        categories: list[str] = []
        unknown: Counter[str] = Counter()

        for value in s:
            if pd.isna(value):
                raw = pd.NA
                key = "<MISSING>"
            else:
                raw = str(value).strip()
                key = raw.casefold() if raw else "<MISSING>"

            raw_values.append(raw)
            keys.append(key)
            if key in benign:
                categories.append(BENIGN_CATEGORY)
            elif key in attacks:
                categories.append(attacks[key])
            else:
                unknown[key] += 1
                categories.append(UNKNOWN_CATEGORY)

        if unknown and self.strict:
            details = ", ".join(
                f"{label!r}: {count}" for label, count in sorted(unknown.items())
            )
            raise LabelError(
                f"{source}: unmapped label value(s): {details}. Run "
                f"scripts/survey_data.py and add a dataset.attack_mapping entry "
                f"(or dataset.benign_labels for benign variants) before training. "
                f"Ambiguous labels must be excluded explicitly, not guessed."
            )

        return pd.DataFrame(
            {
                "label_raw": pd.Series(raw_values, index=s.index, dtype="object"),
                "label_key": pd.Series(keys, index=s.index, dtype="object"),
                "category": pd.Series(categories, index=s.index, dtype="object"),
                "is_benign": pd.Series(
                    [category == BENIGN_CATEGORY for category in categories],
                    index=s.index,
                    dtype="bool",
                ),
            },
            index=s.index,
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "benign_labels": list(self.benign_labels),
            "attack_mapping": dict(self.attack_mapping),
            "strict": self.strict,
        }


def label_taxonomy_from_config(config: Any) -> LabelTaxonomy:
    """Build a taxonomy from ``dataset.*`` config keys."""
    benign = config.get("dataset.benign_labels", ("BENIGN",)) or ()
    mapping = config.get("dataset.attack_mapping", {}) or {}
    if not isinstance(mapping, Mapping):
        raise LabelError("dataset.attack_mapping must be a mapping")
    return LabelTaxonomy(
        benign_labels=tuple(str(v) for v in benign),
        attack_mapping={str(k): str(v) for k, v in mapping.items()},
        strict=bool(config.get("dataset.strict_labels", True)),
    )
