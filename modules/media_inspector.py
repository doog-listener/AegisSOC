import io
import math
from collections import Counter
from itertools import islice

import numpy as np
from PIL import Image, UnidentifiedImageError


def calculate_shannon_entropy(file_bytes: bytes):
    """Calculate grayscale pixel entropy for supported images (0–8 bits/pixel)."""
    if not file_bytes:
        return 0.0, "LOW (Empty File)"

    try:
        with Image.open(io.BytesIO(file_bytes)) as source:
            source.load()
            data = np.asarray(source.convert("L"), dtype=np.uint8).ravel()
        counts = np.bincount(data, minlength=256)
        total = int(data.size)
        probabilities = counts[counts > 0].astype(np.float64) / total
    except Exception as exc:
        raise ValueError(f"Invalid or unsupported raster image: {exc}") from exc

    entropy = float(-np.sum(probabilities * np.log2(probabilities)))
    if entropy > 7.5:
        risk = "HIGH (Encrypted/Obfuscated Payload Risk)"
    elif entropy >= 6.8:
        risk = "MEDIUM (Suspicious or Dense Noise)"
    else:
        risk = "LOW (Standard Structure)"

    return entropy, risk


def extract_lsb_text(file_bytes: bytes) -> str:
    """Sample red-channel LSBs without materializing the full image pixel list."""
    try:
        with Image.open(io.BytesIO(file_bytes)) as source:
            source.load()
            pixels = source.convert("RGB").getdata()
            bits = "".join(str(pixel[0] & 1) for pixel in islice(pixels, 2048))

        extracted = []
        for offset in range(0, len(bits) - 7, 8):
            value = int(bits[offset : offset + 8], 2)
            extracted.append(chr(value) if 32 <= value <= 126 else ".")

        sample = "".join(extracted).strip(".")
        return sample[:160] if sample else "No readable LSB text in sampled pixels."
    except UnidentifiedImageError:
        return "N/A (Non-image payload)"
    except Exception as exc:
        return f"Extraction unavailable: {type(exc).__name__}"
