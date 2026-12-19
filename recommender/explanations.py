"""
StegoSmart AI - Explainable AI (XAI) Recommendation Generator
Synthesizes transparent, evidence-based natural language explanations connecting
image features, user priorities, trade-offs, and empirical measurements.
"""

from typing import Dict, Any, List


class RecommendationExplainer:
    """Generates structured, explainable rationales for steganography method selection."""

    @classmethod
    def generate_explanation(
        cls,
        ranked_methods: List[Dict[str, Any]],
        excluded_methods: List[Dict[str, Any]],
        image_metadata: Dict[str, Any],
        image_features: Dict[str, Any],
        payload_bytes: int,
        user_requirements: Dict[str, Any],
        weights: Dict[str, float]
    ) -> Dict[str, Any]:
        """
        Build an exhaustive, evidence-backed explanation package.
        """
        if not ranked_methods:
            return {
                "top_method": None,
                "summary": "No steganography methods satisfied the required constraints for this image and message.",
                "why_selected": "All candidate methods were eliminated during Stage 1 rule filtering.",
                "image_influences": [],
                "user_priority_alignment": "Constraints could not be satisfied.",
                "limitations_and_risks": "Consider reducing message length or converting to a larger lossless format.",
                "alternatives_comparison": [],
                "uncertainty_note": "Rule filter blocked execution."
            }

        top = ranked_methods[0]
        top_code = top["method_code"]
        top_name = top["method_name"]
        primary_priority = user_requirements.get("primary_priority", "quality").capitalize()
        secondary_priority = user_requirements.get("secondary_priority", "detectability").capitalize()

        edge_pct = image_features.get("edge_density_pct", 0.0)
        texture_var = image_features.get("texture_variance", 0.0)
        entropy = image_features.get("overall_entropy", 0.0)
        fmt = image_metadata.get("format", "PNG")
        dim = f"{image_metadata.get('width')}x{image_metadata.get('height')}"

        # 1. Why Selected (Core Rationale)
        why_selected_points = []
        if top_code in ("adaptive", "edge_lsb"):
            why_selected_points.append(
                f"{top_name} was selected as the top candidate with a composite score of {top['composite_score']}/100. "
                f"The image exhibits an edge density of {edge_pct}% and Laplacian texture variance of {texture_var:.1f}, "
                f"which provides ample high-frequency regions to naturally mask modifications from human perception and spatial steganalysis."
            )
            why_selected_points.append(
                f"Because your primary priority is '{primary_priority}', Adaptive steganography achieves the highest "
                f"imperceptibility and detectability resistance (score: {top['component_scores']['detectability']}/100) by strictly avoiding smooth/flat pixel zones."
            )
        elif top_code in ("lsb", "lsbr"):
            why_selected_points.append(
                f"{top_name} ranked first with a composite score of {top['composite_score']}/100 because the requested message "
                f"({payload_bytes} bytes) fits well within available capacity ({top['usable_capacity_bytes']} bytes), utilizing only "
                f"{top['payload_ratio_pct']}% of the image's capacity. LSB achieves near-zero computational latency (speed score: 98/100)."
            )
            why_selected_points.append(
                f"This strongly aligns with your priority of '{primary_priority}', as spatial LSB replacement operates with maximum speed "
                f"and negligible visual distortion at low payload rates."
            )
        elif top_code == "lsbm":
            why_selected_points.append(
                f"{top_name} ranked first ({top['composite_score']}/100) using +/-1 LSB matching. Unlike simple replacement, "
                f"matching prevents Pairs of Values (PoV) asymmetry, drastically reducing vulnerability to Chi-Square and sample pair attacks."
            )
        elif top_code == "pvd":
            why_selected_points.append(
                f"{top_name} earned the top recommendation ({top['composite_score']}/100) using Wu & Tsai Pixel Value Differencing. "
                f"PVD dynamically allocates larger payloads to sharp edges and smaller payloads to smooth regions conforming to Human Visual System (HVS) masking."
            )
        elif top_code == "opap":
            why_selected_points.append(
                f"{top_name} ranked first ({top['composite_score']}/100) utilizing Optimal Pixel Adjustment. "
                f"OPAP adjusts the remaining bits after multi-bit embedding to minimize the squared error between cover and stego pixels."
            )
        elif top_code == "dct":
            why_selected_points.append(
                f"{top_name} achieved the highest rank ({top['composite_score']}/100) due to its superior balance of frequency-domain "
                f"robustness (score: {top['component_scores']['robustness']}/100) and resistance to spatial statistical steganalysis. "
                f"Embedding in mid-frequency 2D-DCT coefficients shields the payload from spatial Chi-square and RS detectors."
            )
        elif top_code == "dwt":
            why_selected_points.append(
                f"{top_name} earned the top recommendation ({top['composite_score']}/100) by utilizing multiresolution wavelet "
                f"decomposition. Embedding in the LH horizontal detail subband provides high perceptual fidelity (score: {top['component_scores']['quality']}/100) "
                f"and robust resistance against spatial steganalysis."
            )
        elif top_code == "iwt":
            why_selected_points.append(
                f"{top_name} earned the highest rank ({top['composite_score']}/100) using Integer Wavelet Transform lifting. "
                f"IWT maps integers to integers, preventing floating-point truncation drift and delivering exact, reversible lossless payload recovery."
            )
        elif top_code == "svd":
            why_selected_points.append(
                f"{top_name} ranked first ({top['composite_score']}/100) through Singular Value Decomposition (SVD). "
                f"Embedding into primary singular values grants exceptional algebraic stability against geometric and additive spatial noise."
            )
        elif top_code in ("uniward", "wow"):
            why_selected_points.append(
                f"{top_name} achieved top rank ({top['composite_score']}/100) with state-of-the-art content-adaptive cost modeling. "
                f"By steering embeddings exclusively into directional texture residuals, UNIWARD minimizes spatial and wavelet steganalysis detectability."
            )
        else:
            why_selected_points.append(
                f"{top_name} was selected with a composite score of {top['composite_score']}/100 aligning with '{primary_priority}' and '{secondary_priority}' priorities."
            )

        why_selected = " ".join(why_selected_points)

        # 2. Image Influences
        image_influences = [
            f"Image Format & Reversibility: '{fmt}' image at {dim} resolution provides lossless pixel preservation required for exact extraction.",
            f"Texture & Edge Masking: Measured edge density of {edge_pct}% and texture variance of {texture_var:.1f} directly modulated the scoring weights.",
            f"Shannon Entropy: Overall entropy of {entropy:.3f} bits indicates natural information density supporting payload concealment."
        ]

        # 3. Limitations and Inherent Risks
        limitations_map = {
            "lsb": (
                "Known Limitations & Forensic Risks: Highly vulnerable to Chi-square PoV and Regular/Singular (RS) steganalysis. "
                "Any lossy compression (such as JPEG conversion) or spatial filtering will destroy the hidden message."
            ),
            "lsbr": (
                "Known Limitations & Forensic Risks: Highly vulnerable to Chi-square PoV and Regular/Singular (RS) steganalysis. "
                "Any lossy compression (such as JPEG conversion) or spatial filtering will destroy the hidden message."
            ),
            "lsbm": (
                "Known Limitations & Forensic Risks: While resistant to standard Chi-Square attacks, LSBM is detectable by higher-order "
                "HCF-COM or rich model detectors at high embedding rates."
            ),
            "dct": (
                "Known Limitations & Forensic Risks: Limited capacity compared to spatial LSB. Modifying 8x8 block mid-frequencies "
                "can cause slight blockiness if overfilled. Payload capacity is constrained by the number of 8x8 blocks."
            ),
            "dwt": (
                "Known Limitations & Forensic Risks: Moderate capacity ceiling. Wavelet coefficient quantization requires floating-point "
                "precision and can suffer from boundary artifacts if dimensions are odd."
            ),
            "iwt": (
                "Known Limitations & Forensic Risks: Moderate capacity limited to detail subband coefficients. Sensitive to post-embedding lossy recompression."
            ),
            "svd": (
                "Known Limitations & Forensic Risks: Higher computational overhead due to 4x4 matrix decomposition per block. Limited payload capacity."
            ),
            "adaptive": (
                "Known Limitations & Forensic Risks: Slower than simple LSB due to spatial gradient calculation. While resistant to "
                "uniform spatial steganalysis, specialized targeted detectors (e.g. SRM/Rich Models) can still detect clustered edge modifications."
            ),
            "edge_lsb": (
                "Known Limitations & Forensic Risks: Slower than simple LSB due to spatial gradient calculation. While resistant to "
                "uniform spatial steganalysis, specialized targeted detectors (e.g. SRM/Rich Models) can still detect clustered edge modifications."
            ),
            "pvd": (
                "Known Limitations & Forensic Risks: Step-discontinuity artifacts in histogram difference ranges may be detected by specialized difference histogram steganalysis."
            ),
            "opap": (
                "Known Limitations & Forensic Risks: Still operates in the spatial domain; while MSE is minimized, higher-order statistical steganalysis can detect multi-bit substitutions."
            ),
            "uniward": (
                "Known Limitations & Forensic Risks: Directional filter residual computation is computationally intensive. Capacity is strictly constrained to top low-distortion zones."
            ),
            "wow": (
                "Known Limitations & Forensic Risks: Directional filter residual computation is computationally intensive. Capacity is strictly constrained to top low-distortion zones."
            )
        }
        limitations = limitations_map.get(
            top_code,
            "Known Limitations & Forensic Risks: Spatial or transform modifications may be vulnerable to advanced machine-learning steganalysis at high embedding rates."
        )

        # 4. Alternatives Comparison (Why alternatives ranked lower)
        alternatives_comparison = []
        for alt in ranked_methods[1:]:
            alt_code = alt["method_code"]
            alt_name = alt["method_name"]
            diff = round(top["composite_score"] - alt["composite_score"], 2)

            reasons_lower = []
            if top["component_scores"]["quality"] > alt["component_scores"]["quality"]:
                reasons_lower.append(f"lower estimated visual quality ({alt['component_scores']['quality']} vs {top['component_scores']['quality']})")
            if top["component_scores"]["detectability"] > alt["component_scores"]["detectability"]:
                reasons_lower.append(f"higher vulnerability to steganalysis ({alt['component_scores']['detectability']} vs {top['component_scores']['detectability']})")
            if top["component_scores"]["robustness"] > alt["component_scores"]["robustness"]:
                reasons_lower.append(f"reduced transformation robustness ({alt['component_scores']['robustness']} vs {top['component_scores']['robustness']})")
            if top["component_scores"]["capacity"] > alt["component_scores"]["capacity"]:
                reasons_lower.append(f"lower available capacity headroom")

            reason_str = ", ".join(reasons_lower) if reasons_lower else "lower overall priority-weighted alignment"
            alternatives_comparison.append({
                "method_code": alt_code,
                "method_name": alt_name,
                "score_difference": diff,
                "explanation": f"{alt_name} ranked {diff} points lower due to {reason_str}."
            })

        # Add notes for excluded methods
        for exc in excluded_methods:
            alternatives_comparison.append({
                "method_code": exc["method_code"],
                "method_name": exc["method_name"],
                "score_difference": "N/A (Excluded)",
                "explanation": f"Disqualified in Stage 1 filtering: {'; '.join(exc['reasons'])}"
            })

        uncertainty_note = (
            "System Certainty & Experimental Notice: Scores and rankings are derived from measured image characteristics, "
            "algorithmic capacity formulas, and established steganographic benchmarks. However, detection resistance in real-world "
            "scenarios depends on the adversary's forensic toolchain, training datasets, and prior knowledge of the cover source."
        )

        return {
            "top_method": top,
            "summary": f"Recommended Method: {top_name} (Score: {top['composite_score']}/100)",
            "why_selected": why_selected,
            "image_influences": image_influences,
            "user_priority_alignment": f"Primary Priority: {primary_priority} (Weight: {weights.get(primary_priority.lower(), 0.35):.2f}), Secondary: {secondary_priority} (Weight: {weights.get(secondary_priority.lower(), 0.20):.2f})",
            "limitations_and_risks": limitations,
            "alternatives_comparison": alternatives_comparison,
            "uncertainty_note": uncertainty_note
        }
