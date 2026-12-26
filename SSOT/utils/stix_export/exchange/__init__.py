"""Detections out as STIX 2.1, and indicators in from OpenCTI: docs/STIX-Exchange.md says what each does, and why.

    byakugan stix-export --hits detections.jsonl --bundle byakugan.json --out bundle.json [--push]
    byakugan cti-pull --out cti.ndjson
    byakugan cti-sightings --alerts alerts.json --out sightings.json [--push]
"""
from .config import StixConfig, load_config
from .export import build_bundle, run_export, validate_bundle
from .hits import Hit, hit_from_document, read_hits
from .opencti import OpenCTIClient, PullResult, PushResult, Transport
from .cti import run_pull, run_sightings, to_cti_docs

__all__ = [
    "Hit", "OpenCTIClient", "PullResult", "PushResult", "StixConfig", "Transport",
    "build_bundle", "hit_from_document", "load_config", "read_hits",
    "run_export", "run_pull", "run_sightings", "to_cti_docs", "validate_bundle",
]
