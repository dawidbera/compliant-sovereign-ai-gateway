"""FastAPI worker service for industrial computer vision defect inspection."""

from typing import Annotated

from fastapi import FastAPI, File, HTTPException, UploadFile
from pydantic import BaseModel

from services.vision_worker.model import VisionPrediction, get_defect_classifier
from services.vision_worker.preprocess import preprocess_component_image


class WorkerHealthResponse(BaseModel):
    """Health payload for the vision worker."""

    status: str
    service: str


def inspect_image_bytes(image_bytes: bytes) -> VisionPrediction:
    """Run synchronous OpenCV preprocessing and PyTorch defect inference."""
    preprocessed = preprocess_component_image(image_bytes)
    classifier = get_defect_classifier()
    return classifier.predict(preprocessed)


app = FastAPI(title="Sovereign Industrial Vision Worker", version="0.1.0")


@app.get("/healthz", response_model=WorkerHealthResponse)
def healthz() -> WorkerHealthResponse:
    """Liveness probe for Kubernetes and Docker Compose."""
    return WorkerHealthResponse(status="ok", service="vision-worker")


@app.post("/inspect", response_model=VisionPrediction)
async def inspect(image: Annotated[UploadFile, File(...)]) -> VisionPrediction:
    """Inspect an industrial component frame and return defect classifications."""
    raw = await image.read()
    try:
        return inspect_image_bytes(raw)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
