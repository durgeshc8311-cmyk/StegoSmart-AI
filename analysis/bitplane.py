"""
StegoSmart AI - Bit-Plane Decomposition and Visualization Module
Decomposes images into 8 binary bit-planes (from LSB 0 to MSB 7).
Crucial for visual steganalysis: Bit-Plane 0 highlights LSB noise patterns.
"""

import os
import numpy as np
from PIL import Image
from typing import Dict, Any, List

def extract_bitplane(channel: np.ndarray, bit_index: int) -> np.ndarray:
    """
    Extract a single bit-plane (0 to 7) from an 8-bit image channel.
    Returns binary image scaled to 0 or 255.
    """
    if not (0 <= bit_index <= 7):
        raise ValueError("bit_index must be between 0 and 7.")
    bit_plane = (channel >> bit_index) & 1
    return (bit_plane * 255).astype(np.uint8)


def generate_bitplane_images(image_path: str, output_dir: str, channel_idx: int = 0) -> Dict[str, Any]:
    """
    Generate image files for all 8 bit-planes of a selected channel (default Red or Grayscale).
    Returns dictionary with file paths and LSB randomness metrics.
    """
    os.makedirs(output_dir, exist_ok=True)
    with Image.open(image_path) as img:
        img = img.convert("RGB")
        img_arr = np.array(img, dtype=np.uint8)

    channel_name = ["red", "green", "blue"][channel_idx]
    channel = img_arr[:, :, channel_idx]

    plane_paths = {}
    for b in range(8):
        plane_arr = extract_bitplane(channel, b)
        plane_img = Image.fromarray(plane_arr, mode="L")
        out_file = os.path.join(output_dir, f"bitplane_{channel_name}_{b}.png")
        plane_img.save(out_file, format="PNG")
        plane_paths[f"bit_{b}"] = out_file

    # Calculate LSB (plane 0) randomness indicator
    lsb_plane = (channel & 1)
    ones_ratio = float(np.mean(lsb_plane))
    # Natural images usually have slight deviation from 0.5000; uniform random payloads hover closely around 0.5000
    randomness_score = 1.0 - abs(ones_ratio - 0.5) * 2.0  # 1.0 = highly random, 0.0 = completely biased

    return {
        "channel": channel_name,
        "plane_paths": plane_paths,
        "lsb_plane_path": plane_paths["bit_0"],
        "msb_plane_path": plane_paths["bit_7"],
        "lsb_ones_ratio": round(ones_ratio, 4),
        "lsb_randomness_score": round(randomness_score, 4)
    }
