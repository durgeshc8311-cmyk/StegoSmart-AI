"""
Unit tests for Recommendation Engine (Rules, Scoring, Explanations, ML).
"""

import os
import pytest
from recommender import recommend_method
from recommender.rule_engine import RuleFilterEngine
from recommender.scoring import normalize_weights, calculate_method_scores
from recommender.ml_model import predict_with_ml

SAMPLE_IMG = os.path.join(os.path.dirname(__file__), "..", "uploads", "samples", "sample_natural_texture.png")


def test_rule_filtering_oversized_payload():
    metadata = {
        "width": 128,
        "height": 128,
        "format": "PNG",
        "is_lossless": True
    }
    # For 128x128 image, DCT raw capacity is (16*16*3)/8 = 96 bytes
    # Requesting 200 bytes should eliminate DCT
    eligible, excluded = RuleFilterEngine.filter_methods(
        metadata, payload_bytes=200, user_requirements={}
    )
    assert "dct" not in eligible
    assert any(e["method_code"] == "dct" for e in excluded)


def test_weight_normalization():
    weights = normalize_weights({
        "primary_priority": "detectability",
        "secondary_priority": "quality"
    })
    assert abs(sum(weights.values()) - 1.0) < 0.01
    assert weights["detectability"] > weights["speed"]
    assert weights["detectability"] > weights["capacity"]


def test_end_to_end_recommendation():
    req = {
        "primary_priority": "detectability",
        "secondary_priority": "quality"
    }
    rec = recommend_method(SAMPLE_IMG, payload_bytes=100, user_requirements=req)

    assert rec["top_recommendation"] is not None
    assert len(rec["ranked_methods"]) > 0
    assert "explanation" in rec
    assert "why_selected" in rec["explanation"]
    assert "ml_prediction" in rec
    assert rec["ml_prediction"]["ml_active"] is True
