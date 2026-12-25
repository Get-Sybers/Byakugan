"""A build pairs its tree with the manifests of the sources that fed it (epic #86, #8).

When a source is built, its tree gets a `sources.yaml`: one manifest for each
contributing source, declaring what it yields and where it came from, and the
build checks that coverage against the CAR model. This holds the engine to
that without real evidence on disk: a build told which maps to run writes
their manifests whether or not a record matched.
"""
import os

import yaml

from engine import pipeline
from test_anamnesis_interchange import _fixture_tables, _load_fixture_model, _make_anamnesis_car_db


def test_a_build_writes_and_validates_its_sources_manifests(tmp_path):
    source = tmp_path / "x.json"
    source.write_text('{"EventId": 1}\n', encoding="utf-8")
    out = str(tmp_path / "out")
    built = pipeline.process_file(str(source), out, artefacts=["evtx_security", "plaso_fseventsd"])

    # contributing sources are recorded
    assert built["sources"] == ["evtx_security", "plaso_fseventsd"]
    # a source may never claim coverage outside the CAR data model
    assert built["source_issues"] == []

    # the manifest file is written beside the tree's rows, one doc per source,
    # each carrying end-to-end provenance
    assert built["source_manifests"] == os.path.join(out, "sources.yaml")
    with open(built["source_manifests"], encoding="utf-8") as fh:
        docs = list(yaml.safe_load_all(fh))
    assert {d["sensor_name"] for d in docs} == set(built["sources"])
    for d in docs:
        assert d["derived_from"]
        assert d["extractor"]["tool"]


def test_the_memory_passthrough_is_the_memory_source(tmp_path):
    image = tmp_path / "memory" / "IMG-7"
    image.mkdir(parents=True)
    _make_anamnesis_car_db(str(image / "car.db"), _load_fixture_model(), _fixture_tables())
    built = pipeline.process_file(str(image / "car.db"), str(tmp_path / "out"))
    assert built["artefacts"] == ["memory (passthrough)"] and built["sources"] == ["memory"]
    with open(built["source_manifests"], encoding="utf-8") as fh:
        assert [d["sensor_name"] for d in yaml.safe_load_all(fh)] == ["memory"]
