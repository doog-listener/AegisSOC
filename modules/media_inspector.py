import io
import math
from collections import Counter
from itertools import islice

import numpy as np
from PIL import Image, UnidentifiedImageError


def _entropy_from_histogram(histogram) -> tuple[float, str]:
    """Calculate Shannon entropy from a 256-bin grayscale histogram."""
    total = int(sum(histogram))
    if total <= 0:
        return 0.0, "LOW (Empty File)"
    entropy = 0.0
    for count in histogram:
        if count:
            probability = count / total
            entropy -= probability * math.log2(probability)
    if entropy > 7.5:
        risk = "HIGH (Encrypted/Obfuscated Payload Risk)"
    elif entropy >= 6.8:
        risk = "MEDIUM (Suspicious or Dense Noise)"
    else:
        risk = "LOW (Standard Structure)"
    return entropy, risk


def calculate_shannon_entropy(file_bytes: bytes):
    """Calculate grayscale pixel entropy for supported images (0–8 bits/pixel)."""
    try:
        with Image.open(io.BytesIO(file_bytes)) as source:
            source.load()
            histogram = source.convert("L").histogram()
        return _entropy_from_histogram(histogram)
    except Exception as exc:
        raise ValueError(f"Invalid or unsupported raster image: {exc}") from exc


def inspect_raster_image(file_bytes: bytes):
    """Decode a raster image once and reuse it for entropy, LSB sampling and preview."""
    try:
        with Image.open(io.BytesIO(file_bytes)) as source:
            source.load()
            rgb_image = source.convert("RGB")
        entropy, entropy_risk = _entropy_from_histogram(rgb_image.convert("L").histogram())
        pixels = rgb_image.getdata()
        bits = "".join(str(pixel[0] & 1) for pixel in islice(pixels, 2048))
        extracted = []
        for offset in range(0, len(bits) - 7, 8):
            value = int(bits[offset:offset + 8], 2)
            extracted.append(chr(value) if 32 <= value <= 126 else ".")
        sample = "".join(extracted).strip(".")
        lsb_sample = sample[:160] if sample else "No readable LSB text in sampled pixels."
        return entropy, entropy_risk, lsb_sample, rgb_image
    except Exception as exc:
        raise ValueError(f"Invalid or unsupported raster image: {exc}") from exc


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
