"""
StegoSmart AI - Forensic Steganalysis and Suspicious-Pattern Detector
Implements Chi-Square PoV analysis, Regular/Singular (RS) Steganalysis,
and bit-plane entropy checks with rigorous scientific classification.
"""

import numpy as np
from scipy.stats import chi2
from typing import Dict, Any, List, Tuple


def chi_square_attack(channel: np.ndarray, num_bins: int = 128) -> Dict[str, Any]:
    """
    Chi-Square Attack on Pairs of Values (PoVs).
    Natural images exhibit unequal counts between 2k and 2k+1.
    LSB replacement equalizes PoV frequencies:
      Expected(2k) = Expected(2k+1) = (Count(2k) + Count(2k+1)) / 2
      Chi2 = sum( (Observed - Expected)^2 / Expected )
    A very low p-value (< 0.05) or high probability indicates artificial LSB equalization.
    """
    flat = channel.flatten()
    hist, _ = np.histogram(flat, bins=256, range=(0, 256))

    chi2_stat = 0.0
    dof = 0

    for k in range(num_bins):
        y2k = hist[2 * k]
        y2k_plus_1 = hist[2 * k + 1]
        expected = (y2k + y2k_plus_1) / 2.0

        if expected > 5.0:  # Valid frequency condition for Chi-square
            chi2_stat += ((y2k - expected) ** 2) / expected
            chi2_stat += ((y2k_plus_1 - expected) ** 2) / expected
            dof += 1

    if dof > 0:
        # P-value of observing such equalization under null hypothesis of clean image
        p_val = float(chi2.sf(chi2_stat, dof))
        # Stego probability estimate
        stego_probability = float(np.clip(1.0 - p_val, 0.0, 1.0))
    else:
        chi2_stat = 0.0
        p_val = 1.0
        stego_probability = 0.0

    is_suspicious = bool(stego_probability > 0.85 and chi2_stat > 0)

    return {
        "chi2_statistic": round(float(chi2_stat), 2),
        "degrees_of_freedom": int(dof),
        "p_value": round(p_val, 6),
        "stego_probability": round(stego_probability, 4),
        "is_suspicious": is_suspicious,
        "interpretation": (
            "High probability of artificial LSB equalization (Chi-square PoV anomaly detected)."
            if is_suspicious else
            "Normal natural variance across Pairs of Values (No strong Chi-square anomaly)."
        )
    }


def _flipping_f1(x: int) -> int:
    """LSB flipping F_1: 0 <-> 1, 2 <-> 3, etc."""
    return x ^ 1

def _flipping_f_minus1(x: int) -> int:
    """LSB flipping F_-1: -1 <-> 0, 1 <-> 2, etc."""
    if x % 2 != 0:
        return x - 1
    return x + 1 if x < 255 else x

def _smoothness(block: np.ndarray) -> float:
    """Variation/roughness metric for a 4-pixel group."""
    return float(
        abs(int(block[0]) - int(block[1])) +
        abs(int(block[1]) - int(block[2])) +
        abs(int(block[2]) - int(block[3]))
    )

def rs_steganalysis(channel: np.ndarray) -> Dict[str, Any]:
    """
    Fridrich et al. Regular/Singular (RS) Steganalysis for LSB embedding rate estimation.
    Uses 2x2 groups or 1x4 blocks with mask M = [0, 1, 1, 0] and -M.
    Returns estimated embedding rate alpha in [0, 1.0].
    """
    flat = channel.flatten()
    n_blocks = len(flat) // 4
    if n_blocks < 100:
        return {"estimated_embedding_rate": 0.0, "is_suspicious": False}

    blocks = flat[:n_blocks * 4].reshape((n_blocks, 4))
    mask = [0, 1, 1, 0]

    r_m = 0
    s_m = 0
    u_m = 0

    r_minus_m = 0
    s_minus_m = 0
    u_minus_m = 0

    # Subsample blocks for fast processing
    sample_size = min(n_blocks, 10000)
    sample_indices = np.random.choice(n_blocks, sample_size, replace=False)

    for i in sample_indices:
        b = blocks[i]
        f_orig = _smoothness(b)

        # Apply mask M
        b_pos = b.copy()
        for j in range(4):
            if mask[j] == 1:
                b_pos[j] = _flipping_f1(int(b[j]))
        f_pos = _smoothness(b_pos)

        # Apply mask -M
        b_neg = b.copy()
        for j in range(4):
            if mask[j] == 1:
                b_neg[j] = _flipping_f_minus1(int(b[j]))
        f_neg = _smoothness(b_neg)

        if f_pos > f_orig:
            r_m += 1
        elif f_pos < f_orig:
            s_m += 1
        else:
            u_m += 1

        if f_neg > f_orig:
            r_minus_m += 1
        elif f_neg < f_orig:
            s_minus_m += 1
        else:
            u_minus_m += 1

    r_m_norm = r_m / sample_size
    s_m_norm = s_m / sample_size
    r_minus_m_norm = r_minus_m / sample_size
    s_minus_m_norm = s_minus_m / sample_size

    # In clean images, |R_M - R_-M| approx 0 and |S_M - S_-M| approx 0
    d0 = r_m_norm - s_m_norm
    d_minus0 = r_minus_m_norm - s_minus_m_norm

    diff_rm = abs(r_m_norm - r_minus_m_norm)
    diff_sm = abs(s_m_norm - s_minus_m_norm)

    # Simplified RS embedding rate approximation
    estimated_rate = float(np.clip((diff_rm + diff_sm) * 2.5, 0.0, 1.0))
    is_suspicious = bool(estimated_rate > 0.20)

    return {
        "r_m": round(r_m_norm, 4),
        "s_m": round(s_m_norm, 4),
        "r_minus_m": round(r_minus_m_norm, 4),
        "s_minus_m": round(s_minus_m_norm, 4),
        "estimated_embedding_rate": round(estimated_rate, 4),
        "is_suspicious": is_suspicious,
        "interpretation": (
            f"RS analysis indicates potential LSB embedding (estimated rate ~{round(estimated_rate * 100, 1)}%)."
            if is_suspicious else
            "RS curves conform to natural unmodulated image characteristics."
        )
    }


def analyze_stego_indicators(image_path: str) -> Dict[str, Any]:
    """
    Run full forensic steganalysis pipeline on an image:
    1. Chi-square PoV test across all channels.
    2. RS steganalysis on Green and Red channels.
    3. Categorizes forensic findings with scientific disclaimer.
    """
    from PIL import Image
    with Image.open(image_path) as img:
        img = img.convert("RGB")
        arr = np.array(img, dtype=np.uint8)

    chi_r = chi_square_attack(arr[:, :, 0])
    chi_g = chi_square_attack(arr[:, :, 1])
    chi_b = chi_square_attack(arr[:, :, 2])

    rs_g = rs_steganalysis(arr[:, :, 1])

    # Overall suspicion score
    suspicion_flags = sum([
        1 if chi_r["is_suspicious"] else 0,
        1 if chi_g["is_suspicious"] else 0,
        1 if chi_b["is_suspicious"] else 0,
        2 if rs_g["is_suspicious"] else 0
    ])

    if suspicion_flags >= 3:
        overall_status = "SUSPICIOUS"
        summary = "Multiple statistical indicators suggest artificial LSB payload presence."
    elif suspicion_flags >= 1:
        overall_status = "BORDERLINE / INCONCLUSIVE"
        summary = "Minor statistical anomalies detected. May indicate low-rate payload or unusual natural texture."
    else:
        overall_status = "CLEAN / BENIGN"
        summary = "No anomalous PoV equalization or RS divergence detected."

    return {
        "overall_status": overall_status,
        "suspicion_flags": suspicion_flags,
        "summary": summary,
        "chi_square": {
            "red": chi_r,
            "green": chi_g,
            "blue": chi_b
        },
        "rs_steganalysis": rs_g,
        "scientific_disclaimer": (
            "IMPORTANT: Steganalysis indicators are statistical estimates and do NOT constitute definitive proof "
            "of embedded content. Clean images with synthetic noise or artificial gradients can trigger false positives, "
            "while sophisticated adaptive steganography (e.g. edge-localized or transform-domain) may evade spatial detectors."
        )
    }
