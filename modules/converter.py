import math
import numpy as np
from PIL import Image


def bytes_to_matrix_image(file_bytes: bytes, target_size=(224, 224)) -> Image.Image:
    """Project an ordered byte stream into a fixed-width 256-pixel grayscale image.

    The first 256 KiB are used to bound memory and keep the operation predictable.
    Bytes are preserved in order; only the final row is zero-padded.
    """
    if not file_bytes:
        raise ValueError("Empty byte sequence received.")

    sample = file_bytes[: 256 * 1024]
    width = 256
    height = int(math.ceil(len(sample) / width))

    values = np.frombuffer(sample, dtype=np.uint8)
    padded = np.pad(values, (0, width * height - len(values)), mode="constant")
    matrix = padded.reshape((height, width))

    image = Image.fromarray(matrix, mode="L")
    return image.resize(target_size, Image.Resampling.NEAREST).convert("RGB")
