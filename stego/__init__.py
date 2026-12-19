"""
StegoSmart AI - Steganography Methods Package
Unified registry of 10 supported steganography algorithms (M1 to M10)
complying with the academic evaluation benchmark requirements.
"""

from typing import Dict, Any, Type, List
from stego.lsb import LSBSteganography
from stego.lsbm import LSBMSteganography
from stego.adaptive import AdaptiveSteganography
from stego.pvd import PVDSteganography
from stego.opap import OPAPSteganography
from stego.dct import DCTSteganography
from stego.dwt import DWTSteganography
from stego.iwt import IWTSteganography
from stego.svd import SVDSteganography
from stego.uniward import UNIWARDSteganography

from security.encryption import (
    METHOD_LSBR, METHOD_LSBM, METHOD_EDGE_LSB, METHOD_PVD, METHOD_OPAP,
    METHOD_DCT, METHOD_DWT, METHOD_IWT, METHOD_SVD, METHOD_UNIWARD,
    METHOD_LSB, METHOD_ADAPTIVE, METHOD_NAMES
)

# Canonical 10 Methods ordered M1 to M10
TEN_METHODS_SPECS: List[Dict[str, Any]] = [
    {
        "num": "M1",
        "code": "lsbr",
        "name": "LSB Replacement (LSBR)",
        "category": "Spatial domain",
        "class": LSBSteganography,
        "method_id": METHOD_LSBR,
        "description": "Standard least-significant-bit substitution across color channels."
    },
    {
        "num": "M2",
        "code": "lsbm",
        "name": "LSB Matching (LSBM)",
        "category": "Spatial domain",
        "class": LSBMSteganography,
        "method_id": METHOD_LSBM,
        "description": "Spatial ±1 LSB matching avoiding asymmetric pair-of-values histogram equalization."
    },
    {
        "num": "M3",
        "code": "edge_lsb",
        "name": "Adaptive Edge-Based LSB",
        "category": "Adaptive spatial",
        "class": AdaptiveSteganography,
        "method_id": METHOD_EDGE_LSB,
        "description": "MSB-invariant texture and edge guided embedding in high-variance zones."
    },
    {
        "num": "M4",
        "code": "pvd",
        "name": "Pixel Value Differencing (PVD)",
        "category": "Spatial domain",
        "class": PVDSteganography,
        "method_id": METHOD_PVD,
        "description": "Wu & Tsai pixel-pair difference range embedding utilizing human visual masking."
    },
    {
        "num": "M5",
        "code": "opap",
        "name": "Optimal Pixel Adjustment Process (OPAP)",
        "category": "Spatial domain",
        "class": OPAPSteganography,
        "method_id": METHOD_OPAP,
        "description": "Chan & Chen optimal mathematical error correction minimizing MSE distortion."
    },
    {
        "num": "M6",
        "code": "dct",
        "name": "DCT-Based Steganography",
        "category": "Transform domain",
        "class": DCTSteganography,
        "method_id": METHOD_DCT,
        "description": "8x8 Block 2D-DCT mid-frequency coefficient quantization index modulation."
    },
    {
        "num": "M7",
        "code": "dwt",
        "name": "DWT-Based Steganography",
        "category": "Transform domain",
        "class": DWTSteganography,
        "method_id": METHOD_DWT,
        "description": "Haar 2D Discrete Wavelet Transform LH subband quantization."
    },
    {
        "num": "M8",
        "code": "iwt",
        "name": "Integer Wavelet Transform (IWT)",
        "category": "Transform domain",
        "class": IWTSteganography,
        "method_id": METHOD_IWT,
        "description": "Lifting scheme integer-to-integer wavelet transform eliminating rounding drift."
    },
    {
        "num": "M9",
        "code": "svd",
        "name": "SVD-Based Steganography",
        "category": "Transform / matrix decomposition",
        "class": SVDSteganography,
        "method_id": METHOD_SVD,
        "description": "4x4 Block Singular Value Decomposition QIM on primary singular values."
    },
    {
        "num": "M10",
        "code": "uniward",
        "name": "WOW or UNIWARD",
        "category": "Content-adaptive embedding",
        "class": UNIWARDSteganography,
        "method_id": METHOD_UNIWARD,
        "description": "Directional filter residual cost model prioritizing high-variance complex textures."
    },
]

STEGO_METHODS: Dict[str, Type] = {
    "lsbr": LSBSteganography,
    "lsb": LSBSteganography,
    "m1": LSBSteganography,
    "lsbm": LSBMSteganography,
    "m2": LSBMSteganography,
    "edge_lsb": AdaptiveSteganography,
    "adaptive": AdaptiveSteganography,
    "m3": AdaptiveSteganography,
    "pvd": PVDSteganography,
    "m4": PVDSteganography,
    "opap": OPAPSteganography,
    "m5": OPAPSteganography,
    "dct": DCTSteganography,
    "m6": DCTSteganography,
    "dwt": DWTSteganography,
    "m7": DWTSteganography,
    "iwt": IWTSteganography,
    "m8": IWTSteganography,
    "svd": SVDSteganography,
    "m9": SVDSteganography,
    "uniward": UNIWARDSteganography,
    "wow": UNIWARDSteganography,
    "m10": UNIWARDSteganography,
}

METHOD_ID_MAP: Dict[int, Type] = {
    METHOD_LSBR: LSBSteganography,
    METHOD_LSBM: LSBMSteganography,
    METHOD_EDGE_LSB: AdaptiveSteganography,
    METHOD_PVD: PVDSteganography,
    METHOD_OPAP: OPAPSteganography,
    METHOD_DCT: DCTSteganography,
    METHOD_DWT: DWTSteganography,
    METHOD_IWT: IWTSteganography,
    METHOD_SVD: SVDSteganography,
    METHOD_UNIWARD: UNIWARDSteganography,
}


def get_stego_method(code_or_id) -> Type:
    """Get method class by code string ('lsbr', 'm1') or numeric ID (1)."""
    if isinstance(code_or_id, int):
        if code_or_id in METHOD_ID_MAP:
            return METHOD_ID_MAP[code_or_id]
    elif isinstance(code_or_id, str):
        code = code_or_id.lower().strip()
        if code in STEGO_METHODS:
            return STEGO_METHODS[code]
    raise ValueError(f"Unknown steganography method: {code_or_id}")


def calculate_all_capacities(width: int, height: int, channels: int = 3) -> Dict[str, Any]:
    """Calculate and return capacities for all 10 methods for a given image size."""
    return {
        "lsbr": LSBSteganography.calculate_capacity(width, height, channels),
        "lsb": LSBSteganography.calculate_capacity(width, height, channels),
        "lsbm": LSBMSteganography.calculate_capacity(width, height, channels),
        "edge_lsb": AdaptiveSteganography.calculate_capacity(width, height, channels),
        "adaptive": AdaptiveSteganography.calculate_capacity(width, height, channels),
        "pvd": PVDSteganography.calculate_capacity(width, height, channels),
        "opap": OPAPSteganography.calculate_capacity(width, height, channels),
        "dct": DCTSteganography.calculate_capacity(width, height, channels),
        "dwt": DWTSteganography.calculate_capacity(width, height, channels),
        "iwt": IWTSteganography.calculate_capacity(width, height, channels),
        "svd": SVDSteganography.calculate_capacity(width, height, channels),
        "uniward": UNIWARDSteganography.calculate_capacity(width, height, channels),
        "wow": UNIWARDSteganography.calculate_capacity(width, height, channels),
    }
