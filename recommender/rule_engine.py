"""
StegoSmart AI - Stage 1: Rule-Based Filtering Engine
Filters steganography methods by image format, payload size, capacity, and implementation limits.
Generates explicit exclusion reasons for rejected methods.
Supports all 10 evaluation methods (M1 to M10).
"""

from typing import Dict, Any, List, Tuple
from stego import calculate_all_capacities

# Supported lossless formats required for spatial and transform reversibility
LOSSLESS_FORMATS = {"PNG", "BMP"}

# Transform domain methods needing minimum block/wavelet dimensions
BLOCK_DOMAIN_METHODS = {"dct", "dwt", "iwt", "svd"}

# Spatial domain methods destroyed by lossy compression
SPATIAL_METHODS = {"lsbr", "lsb", "lsbm", "edge_lsb", "adaptive", "pvd", "opap", "uniward", "wow"}


class RuleFilterEngine:
    """Stage 1 Rule-based Filter: eliminates ineligible methods before ranking."""

    @classmethod
    def filter_methods(
        cls,
        image_metadata: Dict[str, Any],
        payload_bytes: int,
        user_requirements: Dict[str, Any]
    ) -> Tuple[List[str], List[Dict[str, str]]]:
        """
        Evaluate all 10 candidate methods against rules.
        Returns:
            eligible_methods: list of method codes that pass all constraints.
            excluded_methods: list of dicts with 'method' and 'reason'.
        """
        width = image_metadata["width"]
        height = image_metadata["height"]
        format_name = image_metadata["format"].upper()
        is_lossless = format_name in LOSSLESS_FORMATS

        # All 10 methods capacities
        capacities = calculate_all_capacities(width, height, 3)

        eligible = []
        excluded = []

        # All 10 candidate methods (M1 to M10)
        from stego import TEN_METHODS_SPECS
        all_candidate_methods = [
            (spec["code"], spec["name"], capacities.get(spec["code"], capacities.get("lsb")))
            for spec in TEN_METHODS_SPECS
        ]

        for code, name, cap_info in all_candidate_methods:
            reasons = []

            # Rule 1: Lossless image format constraint
            if not is_lossless:
                reasons.append(
                    f"Format '{format_name}' is lossy or unsupported. Reversible steganography requires lossless PNG or BMP."
                )

            # Rule 2: Minimum image dimensions
            if code in BLOCK_DOMAIN_METHODS:
                min_dim = 64 if code in ["dct", "dwt", "iwt"] else 32  # SVD uses 4x4 blocks
            else:
                min_dim = 32
            if width < min_dim or height < min_dim:
                reasons.append(
                    f"Image dimensions ({width}x{height}) are below minimum required ({min_dim}x{min_dim}) for {code.upper()} block/wavelet decomposition."
                )

            # Rule 3: Available capacity constraint
            usable_bytes = cap_info["usable_payload_bytes"]
            if payload_bytes > usable_bytes:
                reasons.append(
                    f"Message size ({payload_bytes} bytes) exceeds {name} usable capacity ({usable_bytes} bytes)."
                )

            # Rule 4: Mandatory transform robustness requirement
            # If user demands strict robustness against lossy compression, spatial methods cannot survive
            if user_requirements.get("strict_compression_robustness", False):
                if code in SPATIAL_METHODS:
                    reasons.append(
                        f"{name} is a spatial-domain method and cannot survive requested compression transformations."
                    )

            if reasons:
                excluded.append({
                    "method_code": code,
                    "method_name": name,
                    "reasons": reasons,
                    "usable_capacity_bytes": usable_bytes
                })
            else:
                eligible.append(code)

        return eligible, excluded
