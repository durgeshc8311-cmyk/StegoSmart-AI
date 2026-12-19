"""
StegoSmart AI - Image Statistical Analysis Module
Computes Shannon entropy, adjacent pixel correlations, histogram moments (skewness, kurtosis).
"""

import numpy as np
from scipy.stats import skew, kurtosis
from typing import Dict, Any

def compute_shannon_entropy(channel: np.ndarray) -> float:
    """Compute Shannon entropy in bits for an 8-bit image channel."""
    hist, _ = np.histogram(channel.flatten(), bins=256, range=(0, 256))
    probs = hist / hist.sum()
    probs = probs[probs > 0]
    return float(-np.sum(probs * np.log2(probs)))


def compute_adjacent_pixel_correlation(channel: np.ndarray, num_pairs: int = 5000) -> Dict[str, float]:
    """
    Compute Pearson correlation coefficients between adjacent pixel pairs in:
    - Horizontal direction: (x, y) and (x+1, y)
    - Vertical direction: (x, y) and (x, y+1)
    - Diagonal direction: (x, y) and (x+1, y+1)
    Natural images exhibit correlations close to 1.0; heavy steganographic noise lowers it.
    """
    h, w = channel.shape
    if h < 2 or w < 2:
        return {"horizontal": 1.0, "vertical": 1.0, "diagonal": 1.0}

    # Horizontal pairs
    x_h = channel[:, :-1].flatten()
    y_h = channel[:, 1:].flatten()

    # Vertical pairs
    x_v = channel[:-1, :].flatten()
    y_v = channel[1:, :].flatten()

    # Diagonal pairs
    x_d = channel[:-1, :-1].flatten()
    y_d = channel[1:, 1:].flatten()

    def _corr(a, b):
        if len(a) > num_pairs:
            idx = np.random.choice(len(a), num_pairs, replace=False)
            a, b = a[idx], b[idx]
        std_a, std_b = np.std(a), np.std(b)
        if std_a == 0 or std_b == 0:
            return 1.0
        return float(np.corrcoef(a, b)[0, 1])

    return {
        "horizontal": round(_corr(x_h, y_h), 4),
        "vertical": round(_corr(x_v, y_v), 4),
        "diagonal": round(_corr(x_d, y_d), 4)
    }


def compute_channel_statistics(channel: np.ndarray) -> Dict[str, Any]:
    """Calculate descriptive statistics for a color channel."""
    flat = channel.flatten().astype(np.float64)
    return {
        "mean": round(float(np.mean(flat)), 2),
        "std": round(float(np.std(flat)), 2),
        "min": int(np.min(flat)),
        "max": int(np.max(flat)),
        "entropy": round(compute_shannon_entropy(channel), 4),
        "skewness": round(float(skew(flat)), 4),
        "kurtosis": round(float(kurtosis(flat)), 4)
    }
