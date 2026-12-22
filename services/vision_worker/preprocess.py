"""OpenCV image preprocessing, ROI normalization, and defect candidate extraction."""

from dataclasses import dataclass

import cv2
import numpy as np
from numpy.typing import NDArray


@dataclass(frozen=True)
class PreprocessedInspection:
    """Intermediate OpenCV artifacts passed to the PyTorch defect classifier."""

    normalized_rgb: NDArray[np.float32]
    edge_density: float
    high_contrast_ratio: float
    candidate_bboxes: list[dict[str, int]]


def decode_image_bytes(image_bytes: bytes) -> NDArray[np.uint8]:
    """Decode raw PNG/JPEG/BMP bytes into a BGR uint8 OpenCV image."""
    buf = np.frombuffer(image_bytes, dtype=np.uint8)
    image = cv2.imdecode(buf, cv2.IMREAD_COLOR)
    if image is None:
        raise ValueError("Unable to decode image payload; expected valid PNG/JPEG/BMP bytes.")
    return image.astype(np.uint8)


def preprocess_component_image(image_bytes: bytes) -> PreprocessedInspection:
    """Extract normalized ROI, Canny edges, and defect candidate bounding boxes."""
    bgr = decode_image_bytes(image_bytes)
    resized = cv2.resize(bgr, (128, 128), interpolation=cv2.INTER_AREA)

    gray = cv2.cvtColor(resized, cv2.COLOR_BGR2GRAY)
    clahe = cv2.createCLAHE(clipLimit=2.0, tileGridSize=(8, 8))
    enhanced = clahe.apply(gray)
    blurred = cv2.GaussianBlur(enhanced, (3, 3), 0)

    # Local deviation from smoothed surface highlights scratches and pitting
    residual = cv2.absdiff(enhanced, blurred)
    _, thresh = cv2.threshold(residual, 18, 255, cv2.THRESH_BINARY)
    edges = cv2.Canny(enhanced, threshold1=60, threshold2=150)

    edge_density = float(np.count_nonzero(edges)) / float(edges.size)
    high_contrast_ratio = float(np.count_nonzero(thresh)) / float(thresh.size)

    contours, _ = cv2.findContours(thresh, cv2.RETR_EXTERNAL, cv2.CHAIN_APPROX_SIMPLE)
    candidate_bboxes: list[dict[str, int]] = []
    for cnt in contours:
        x, y, w, h = cv2.boundingRect(cnt)
        if w * h >= 12:
            candidate_bboxes.append({"x": int(x), "y": int(y), "w": int(w), "h": int(h)})

    # Fallback bounding box from Canny edge mask when sharp line scratches occur
    if not candidate_bboxes and edge_density > 0.015:
        edge_contours, _ = cv2.findContours(edges, cv2.RETR_EXTERNAL, cv2.CHAIN_APPROX_SIMPLE)
        for cnt in edge_contours:
            x, y, w, h = cv2.boundingRect(cnt)
            if w * h >= 16:
                candidate_bboxes.append({"x": int(x), "y": int(y), "w": int(w), "h": int(h)})

    candidate_bboxes.sort(key=lambda b: b["w"] * b["h"], reverse=True)

    rgb = cv2.cvtColor(resized, cv2.COLOR_BGR2RGB).astype(np.float32) / 255.0
    normalized_chw = np.transpose(rgb, (2, 0, 1)).astype(np.float32)

    return PreprocessedInspection(
        normalized_rgb=normalized_chw,
        edge_density=edge_density,
        high_contrast_ratio=high_contrast_ratio,
        candidate_bboxes=candidate_bboxes[:5],
    )
