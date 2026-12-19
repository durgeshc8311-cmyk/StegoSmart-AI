"""
StegoSmart AI - Recommender Package
Coordinates Rule Filtering, Weighted Multi-Criteria Ranking, Explainable AI, and ML Inference.
"""

from typing import Dict, Any, Optional

from recommender.rule_engine import RuleFilterEngine
from recommender.scoring import normalize_weights, calculate_method_scores
from recommender.explanations import RecommendationExplainer
from recommender.ml_model import predict_with_ml, train_and_save_model
from analysis.image_analyzer import ImageAnalyzer


def recommend_method(
    image_path: str,
    payload_bytes: int,
    user_requirements: Dict[str, Any],
    visuals_dir: Optional[str] = None
) -> Dict[str, Any]:
    """
    Full end-to-end recommendation workflow:
    1. Extract image characteristics and metadata.
    2. Stage 1: Rule-based exclusion filtering.
    3. Calculate normalized weights from user priorities.
    4. Stage 2: Multi-criteria weighted scoring and ranking.
    5. Generate evidence-based natural language explanations.
    6. Run ML inference for feature importance & independent prediction.
    """
    # 1. Analyze image
    analysis_results = ImageAnalyzer.analyze(image_path, output_visuals_dir=visuals_dir)
    metadata = analysis_results["metadata"]
    features = analysis_results["features"]
    capacities = analysis_results["capacities"]

    # 2. Stage 1 Filtering
    eligible_methods, excluded_methods = RuleFilterEngine.filter_methods(
        metadata, payload_bytes, user_requirements
    )

    # 3. Weights
    weights = normalize_weights(user_requirements)

    # 4. Stage 2 Scoring
    ranked_methods = calculate_method_scores(
        eligible_methods, features, payload_bytes, capacities, weights
    )

    # 5. Explainable Rationale
    explanation = RecommendationExplainer.generate_explanation(
        ranked_methods, excluded_methods, metadata, features, payload_bytes, user_requirements, weights
    )

    # 6. ML Inference
    ml_prediction = predict_with_ml(metadata, features, payload_bytes, weights)

    return {
        "image_metadata": metadata,
        "image_features": features,
        "capacities": capacities,
        "user_requirements": user_requirements,
        "weights": weights,
        "eligible_methods": eligible_methods,
        "excluded_methods": excluded_methods,
        "ranked_methods": ranked_methods,
        "top_recommendation": ranked_methods[0] if ranked_methods else None,
        "explanation": explanation,
        "ml_prediction": ml_prediction,
        "visual_paths": analysis_results["visual_paths"],
        "histogram_data": analysis_results["histogram_data"]
    }
