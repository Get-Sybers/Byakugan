"""The files of the model that are data, held to a LinkML schema of their own.

The model's rows are one schema (SSOT/model/byakugan.yaml). What is written by hand besides it, as rules
or as lists, has a schema beside it that says what an entry is made of: SSOT/model/relationships/rules.yaml,
SSOT/model/spindle/registry.yaml and SSOT/model/schema/evidence.yaml.
"""

from __future__ import annotations

import functools

from linkml.validator import Validator
from linkml.validator.plugins import JsonschemaValidationPlugin

from SSOT.utils.generator.go_inputs import odd_keys


@functools.lru_cache(maxsize=None)
def _validator(schema: str) -> Validator:
    return Validator(schema, validation_plugins=[JsonschemaValidationPlugin(closed=True)])


def problems(schema: str, docs: dict[str, object], classes: dict[str, str]) -> list[str]:
    """What is wrong with the shape of some files: `docs` is each one's content by its name, `schema` the
    path of their schema, and `classes` the class of it that each file is one of. Nothing else can be
    checked in a file of another shape."""
    odd = [problem for name, doc in docs.items() for problem in odd_keys(doc, name)]
    return odd or [f"{name}: {result.message}" for name, cname in classes.items()
                   for result in _validator(schema).validate(docs[name], cname).results]
