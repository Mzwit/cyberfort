"""Registry for ML models (`ai_models`): candidate -> validated -> approved -> released.

* register: records a training run from the pipeline's report.json and model.json. The artifact hash
  is recomputed here, never trusted from the report. Status is `validated` only when every pipeline
  gate passed, otherwise `candidate` (kept for the record, never publishable).
* approve: a named owner signs off. Refused for synthetic data, unapproved licences or failed gates.
* release: content.register calls `require_approved_for_release` for every `ml_model` package, so a
  signed model can only reach endpoints if its exact bytes were approved here first.
"""
from __future__ import annotations

import hashlib
import uuid
from datetime import UTC, datetime

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models import AiModel, User


class ModelRegistryError(Exception):
    pass


def register(db: Session, report: dict, artifact_text: str) -> AiModel:
    sha = hashlib.sha256(artifact_text.encode()).hexdigest()
    if report.get("artifact_sha256") != sha:
        raise ModelRegistryError("model.json does not match the report's artifact_sha256")
    if db.scalar(select(AiModel).where(AiModel.artifact_sha256 == sha)):
        raise ModelRegistryError("this artifact is already registered")
    gates = report.get("gates", {})
    row = AiModel(
        name=report["model_id"],
        version=f"fv{report['feature_version']}",
        task="pe_classifier",
        framework="lightgbm-gbdt",
        artifact_sha256=sha,
        dataset_manifest={"dataset": report["dataset"], "split": report["split"], "samples": report["samples"]},
        metrics={
            "validation": report["validation"],
            "test": report["test"],
            "threshold": report["threshold"],
            "target_fpr": report["target_fpr"],
            "latency": report.get("latency"),
            "gates": gates,
        },
        status="validated" if gates.get("passed") is True else "candidate",
    )
    db.add(row)
    db.flush()
    return row


def approve(db: Session, model_id: uuid.UUID, approver: User) -> AiModel:
    row = db.get(AiModel, model_id)
    if row is None:
        raise ModelRegistryError("model not found")
    if approver.role != "owner" or not approver.is_active:
        raise ModelRegistryError("only an active owner can approve a model")
    ds = (row.dataset_manifest or {}).get("dataset", {})
    gates = (row.metrics or {}).get("gates", {})
    if ds.get("synthetic", True):
        raise ModelRegistryError("model was trained on synthetic data")
    if not ds.get("commercial_use_approved"):
        raise ModelRegistryError("dataset licence is not approved for commercial use")
    if row.status != "validated" or gates.get("passed") is not True:
        raise ModelRegistryError(f"model status is {row.status!r}; only validated models (all gates passed) can be approved")
    row.status = "approved"
    row.approved_by = approver.id
    row.approved_at = datetime.now(UTC)
    db.flush()
    return row


def require_approved_for_release(db: Session, content_sha256: str) -> AiModel:
    row = db.scalar(select(AiModel).where(AiModel.artifact_sha256 == content_sha256))
    if row is None:
        raise ModelRegistryError("ml_model content does not match any registered model")
    if row.status != "approved":
        raise ModelRegistryError(f"model {row.name} is {row.status!r}, not approved")
    return row
