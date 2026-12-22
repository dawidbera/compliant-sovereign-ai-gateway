"""Integration tests for OpenCV + PyTorch industrial vision inspection and LLM QA summary."""

import time
from pathlib import Path

import cv2
import numpy as np
from fastapi.testclient import TestClient
from sqlalchemy import select

from services.gateway.auth import get_test_jwks_provider
from services.gateway.config import GatewaySettings
from services.gateway.db import get_db_manager
from services.gateway.main import create_app
from services.gateway.models import InspectionRecord


def _encode_clean_part_png() -> bytes:
    """Create a smooth, defect-free metallic component surface image."""
    img = np.full((128, 128, 3), 160, dtype=np.uint8)
    ok, buf = cv2.imencode(".png", img)
    assert ok
    return bytes(buf)


def _encode_scratched_part_png() -> bytes:
    """Create a component image with a sharp diagonal surface scratch."""
    img = np.full((128, 128, 3), 160, dtype=np.uint8)
    cv2.line(img, (18, 28), (110, 42), (15, 15, 15), thickness=4)
    cv2.line(img, (22, 60), (96, 70), (245, 245, 245), thickness=3)
    ok, buf = cv2.imencode(".png", img)
    assert ok
    return bytes(buf)


def test_vision_inspect_clean_and_defective_parts_under_500ms(tmp_path: Path) -> None:
    """OpenCV + PyTorch classifies clean vs scratched parts deterministically in < 500ms."""
    settings = GatewaySettings(
        database_url=f"sqlite:///{tmp_path / 'vision_test.db'}",
        qdrant_mode="memory",
        allow_test_jwks=True,
        allow_mock_inference=True,
        vision_worker_url="http://127.0.0.1:59998",
    )
    token = get_test_jwks_provider().issue_token(
        subject="qa.engineer@dach-auto.de",
        tenant_id="tenant-stuttgart",
        groups=["qa_engineering"],
        clearance_level="confidential",
    )

    clean_png = _encode_clean_part_png()
    scratched_png = _encode_scratched_part_png()

    with TestClient(create_app(settings=settings)) as client:
        # Warm up singleton classifier once, then assert per-request CPU SLA < 500ms
        warm_resp = client.post(
            "/api/v1/vision/inspect",
            headers={"Authorization": f"Bearer {token}"},
            data={"part_id": "rotor-clean-001", "line_id": "stuttgart-line-1"},
            files={"image": ("clean.png", clean_png, "image/png")},
        )
        assert warm_resp.status_code == 200
        clean_data = warm_resp.json()
        assert clean_data["passed"] is True
        assert clean_data["defects"] == []
        assert "rotor-clean-001" in clean_data["qa_summary"]

        start = time.perf_counter()
        defect_resp = client.post(
            "/api/v1/vision/inspect",
            headers={"Authorization": f"Bearer {token}"},
            data={"part_id": "rotor-defect-002", "line_id": "stuttgart-line-1"},
            files={"image": ("scratched.png", scratched_png, "image/png")},
        )
        elapsed_ms = (time.perf_counter() - start) * 1000.0
        assert defect_resp.status_code == 200
        assert elapsed_ms < 500.0

        defect_data = defect_resp.json()
        assert defect_data["passed"] is False
        assert len(defect_data["defects"]) >= 1
        assert defect_data["defects"][0]["defect_class"] in {"scratch", "pitting"}
        assert defect_data["defects"][0]["confidence"] > 0.7
        assert "rotor-defect-002" in defect_data["qa_summary"]

        session_gen = get_db_manager().get_session()
        session = next(session_gen)
        try:
            records = session.scalars(select(InspectionRecord)).all()
            assert len(records) == 2
            failed = next(r for r in records if r.status == "failed")
            assert len(failed.defects) >= 1
        finally:
            session_gen.close()
