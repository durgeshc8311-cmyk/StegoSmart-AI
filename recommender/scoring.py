"""
StegoSmart AI - Stage 2: Multi-Criteria Ranking and Scoring Engine
Calculates normalized component scores (Capacity, Quality, Detectability, Robustness, Speed)
and dynamic composite recommendation scores based on user priorities and image characteristics.
"""

from typing import Dict, Any, List

# Baseline empirical performance characteristics (0 - 100 scale)
# Calibrated against benchmark experiments on natural 512x512 images
# Covers all 10 methods (M1-M10) as per the academic evaluation framework
BASELINE_METRICS = {
    "lsbr": {
        "capacity_raw": 100,
        "image_quality": 92,
        "detectability_resistance": 35,
        "robustness": 15,
        "speed": 98,
        "description": "Direct spatial LSB replacement across RGB channels."
    },
    "lsb": {
        "capacity_raw": 100,
        "image_quality": 92,
        "detectability_resistance": 35,
        "robustness": 15,
        "speed": 98,
        "description": "Direct spatial LSB replacement across RGB channels."
    },
    "lsbm": {
        "capacity_raw": 100,
        "image_quality": 92,
        "detectability_resistance": 62,  # Avoids PoV equalization
        "robustness": 15,
        "speed": 95,
        "description": "Spatial ±1 LSB matching preserving natural histogram PoV distributions."
    },
    "edge_lsb": {
        "capacity_raw": 60,
        "image_quality": 95,
        "detectability_resistance": 88,
        "robustness": 30,
        "speed": 62,
        "description": "MSB-invariant spatial gradient texture-guided embedding."
    },
    "adaptive": {
        "capacity_raw": 60,
        "image_quality": 95,
        "detectability_resistance": 88,
        "robustness": 30,
        "speed": 62,
        "description": "MSB-invariant spatial gradient texture-guided embedding."
    },
    "pvd": {
        "capacity_raw": 45,         # Variable: smooth ~3 bpp, edge ~7 bpp
        "image_quality": 86,        # Good HVS masking in edge regions
        "detectability_resistance": 55,  # Moderate; RSP test detects large diffs
        "robustness": 12,           # Spatial domain
        "speed": 72,
        "description": "Wu & Tsai pixel-pair difference range embedding with HVS masking."
    },
    "opap": {
        "capacity_raw": 85,         # 2 bits/channel = 6 bpp
        "image_quality": 94,        # ~40% MSE reduction vs standard 2-bit LSB
        "detectability_resistance": 42,  # Still spatial substitution
        "robustness": 15,
        "speed": 96,
        "description": "Chan & Chen optimal pixel adjustment process reducing MSE distortion."
    },
    "dct": {
        "capacity_raw": 30,
        "image_quality": 84,
        "detectability_resistance": 78,
        "robustness": 80,
        "speed": 68,
        "description": "8x8 Block 2D-DCT mid-frequency coefficient QIM."
    },
    "dwt": {
        "capacity_raw": 25,
        "image_quality": 88,
        "detectability_resistance": 82,
        "robustness": 75,
        "speed": 65,
        "description": "Haar 2D Discrete Wavelet Transform LH subband quantization."
    },
    "iwt": {
        "capacity_raw": 25,         # Same LH subband but integer-to-integer
        "image_quality": 90,        # No floating point rounding drift
        "detectability_resistance": 82,
        "robustness": 75,
        "speed": 70,
        "description": "Integer Wavelet Transform lifting scheme for exact lossless coefficient encoding."
    },
    "svd": {
        "capacity_raw": 15,         # 1 bit per 4x4 block
        "image_quality": 82,        # Block reconstruction artifacts
        "detectability_resistance": 75,
        "robustness": 82,           # Algebraic SVD values resist spatial noise
        "speed": 22,                # SVD per block is computationally expensive
        "description": "4x4 Block SVD QIM on primary singular value for algebraic stability."
    },
    "uniward": {
        "capacity_raw": 50,         # Top 50% lowest-distortion pixels
        "image_quality": 95,
        "detectability_resistance": 93,  # Best evasion of modern detectors
        "robustness": 20,
        "speed": 55,
        "description": "Directional filter residual cost model (S-UNIWARD) for minimal steganalysis detectability."
    },
    "wow": {
        "capacity_raw": 50,
        "image_quality": 95,
        "detectability_resistance": 93,
        "robustness": 20,
        "speed": 55,
        "description": "WOW content-adaptive embedding using wavelet obtained directional residual weights."
    },
}


def normalize_weights(user_priorities: Dict[str, Any]) -> Dict[str, float]:
    """
    Derive normalized weights [0.0, 1.0] from primary and secondary priorities,
    or explicit user-defined weight inputs.
    Supported priority keys: 'capacity', 'quality', 'detectability', 'robustness', 'speed'.
    """
    priority_keys = ["capacity", "quality", "detectability", "robustness", "speed"]

    # If explicit numeric weights are supplied
    if "custom_weights" in user_priorities and isinstance(user_priorities["custom_weights"], dict):
        raw_weights = {k: float(user_priorities["custom_weights"].get(k, 1.0)) for k in priority_keys}
        total = sum(raw_weights.values()) or 1.0
        return {k: round(v / total, 4) for k, v in raw_weights.items()}

    # Otherwise build from primary and secondary priority selections
    primary = user_priorities.get("primary_priority", "quality").lower()
    secondary = user_priorities.get("secondary_priority", "detectability").lower()

    weights = {k: 0.10 for k in priority_keys}  # Base baseline weight

    if primary in weights:
        weights[primary] += 0.40
    if secondary in weights and secondary != primary:
        weights[secondary] += 0.25

    total = sum(weights.values())
    return {k: round(v / total, 4) for k, v in weights.items()}


def calculate_method_scores(
    eligible_methods: List[str],
    image_features: Dict[str, Any],
    payload_bytes: int,
    capacities: Dict[str, Any],
    weights: Dict[str, float]
) -> List[Dict[str, Any]]:
    """
    Score and rank all eligible methods.
    Returns sorted list of method score dictionaries with component breakdowns.
    """
    edge_density = image_features.get("edge_density", 0.05)
    texture_variance = image_features.get("texture_variance", 200.0)
    overall_entropy = image_features.get("overall_entropy", 7.0)

    ranked_results = []

    for code in eligible_methods:
        base = BASELINE_METRICS[code]
        cap_info = capacities[code]
        usable_bytes = cap_info["usable_payload_bytes"]

        # 1. Capacity Score:
        # Measures how comfortably the message fits in this method's capacity
        headroom_ratio = min(1.0, max(0.01, (usable_bytes - payload_bytes) / max(1, usable_bytes)))
        # Scale between raw capacity and headroom
        capacity_score = min(100.0, base["capacity_raw"] * 0.4 + (headroom_ratio * 100.0) * 0.6)

        # 2. Quality Score:
        # Modulated by payload ratio (lower payload ratio = higher PSNR/visual fidelity)
        payload_ratio = min(1.0, payload_bytes / max(1, usable_bytes))
        quality_score = base["image_quality"] - (payload_ratio * 15.0)

        # Adaptive method bonus in high-texture images
        if code == "adaptive":
            if edge_density > 0.08 or texture_variance > 500:
                quality_score = min(99.0, quality_score + 5.0)
            elif edge_density < 0.02:
                quality_score = max(70.0, quality_score - 10.0)

        # 3. Detectability Resistance Score:
        detect_score = base["detectability_resistance"]
        if code == "adaptive":
            # Adaptive stego excels in high-edge/high-entropy images
            if edge_density > 0.08 and overall_entropy > 7.0:
                detect_score = min(98.0, detect_score + 8.0)
            elif edge_density < 0.03:
                detect_score = max(55.0, detect_score - 15.0)
        elif code == "lsb":
            # LSB is even worse in smooth low-texture images
            if edge_density < 0.03 or texture_variance < 100:
                detect_score = max(15.0, detect_score - 12.0)

        # 4. Robustness Score:
        robustness_score = base["robustness"]

        # 5. Speed Score:
        speed_score = base["speed"]

        # Composite Recommendation Score (0 - 100)
        composite_score = (
            capacity_score * weights["capacity"] +
            quality_score * weights["quality"] +
            detect_score * weights["detectability"] +
            robustness_score * weights["robustness"] +
            speed_score * weights["speed"]
        )

        # Get display name from stego registry
        from stego import STEGO_METHODS
        cls_m = STEGO_METHODS.get(code)
        method_display_name = getattr(cls_m, 'METHOD_NAME', code.upper()) if cls_m else code.upper()
        method_num = getattr(cls_m, 'METHOD_NUM', '') if cls_m else ''
        category = getattr(cls_m, 'CATEGORY', '') if cls_m else ''

        ranked_results.append({
            "method_code": code,
            "method_name": method_display_name,
            "method_num": method_num,
            "category": category,
            "composite_score": round(composite_score, 2),
            "component_scores": {
                "capacity": round(capacity_score, 1),
                "quality": round(quality_score, 1),
                "detectability": round(detect_score, 1),
                "robustness": round(robustness_score, 1),
                "speed": round(speed_score, 1)
            },
            "usable_capacity_bytes": usable_bytes,
            "payload_ratio_pct": round(payload_ratio * 100, 2),
            "description": base["description"]
        })

    # Sort descending by composite score
    ranked_results.sort(key=lambda x: x["composite_score"], reverse=True)
    return ranked_results
