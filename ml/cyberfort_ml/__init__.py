"""CYBERFORT ML pipeline (Phase 6).

Feature extraction is delegated to the engine's own extractor (`cfscan features`) so training and
inference use byte-for-byte the same code. Nothing here ships a model: a model is only produced from
a labelled dataset whose licence the operator has recorded, and is only packaged after its gates pass
and a human approves it in the backend.
"""

FEATURE_VERSION = 1
