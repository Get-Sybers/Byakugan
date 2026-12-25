"""The CAR->ECS projection contract stays in step with the CAR model.

Thin: the contract's own validator (validate_elastic.py) does the work; these tests
invoke it as the repo's checks do, and prove it actually catches drift.
"""
import importlib
import pathlib
import subprocess
import sys

REPO = pathlib.Path(__file__).resolve().parent.parent


def _validator():
    """A fresh copy of the module: a test changes what it loaded."""
    name = "SSOT.utils.generator.validate_elastic"
    sys.modules.pop(name, None)
    return importlib.import_module(name)


def test_validate_cli_passes():
    r = subprocess.run([sys.executable, "-m", "SSOT.utils.generator.validate_elastic"],
                       capture_output=True, text=True, check=False, cwd=str(REPO))
    assert r.returncode == 0, r.stdout + r.stderr
    assert "car-ecs projection OK" in r.stdout


def test_render_elastic_check_passes():
    """elastic/ (component/index templates, the Byakugan Kibana space) is
    committed output — --check re-renders to memory and must find it in sync."""
    r = subprocess.run([sys.executable, "-m", "SSOT.utils.generator.render_elastic", "--check"],
                       capture_output=True, text=True, check=False, cwd=str(REPO))
    assert r.returncode == 0, r.stdout + r.stderr
    assert "OK" in r.stdout


def test_orphan_and_missing_fields_are_drift():
    v = _validator()
    car = v.load_car_model()
    conventions, header, objects = v.load_contract()
    assert v.validate(car, conventions, header, objects) == []

    objects["process"]["fields"].append({"car": "not_a_car_field", "ecs": "process.name"})
    dropped = objects["file"]["fields"].pop()
    errors = v.validate(car, conventions, header, objects)
    assert any("not_a_car_field" in e and "orphan" in e for e in errors)
    assert any(dropped["car"] in e and "no projection entry" in e for e in errors)


def test_a_header_home_outside_the_contract_is_drift():
    """The header's projection is generated from the schema's header; the
    validator still holds each home to ECS and to the declared custom namespace."""
    v = _validator()
    car = v.load_car_model()
    conventions, header, objects = v.load_contract()

    header["volume_guid"]["ecs"] = "car.not_declared"
    header["link_confidence"]["type"] = "keyword"
    del header["source_host"]
    errors = v.validate(car, conventions, header, objects)
    assert any("header.volume_guid" in e and "not declared in custom_namespace" in e for e in errors)
    assert any("header.link_confidence" in e and "declares car.link_confidence as 'float'" in e for e in errors)
    assert any("'source_host' has no projection" in e for e in errors)
