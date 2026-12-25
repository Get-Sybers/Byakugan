# `SSOT/fixtures/` — the rows the model must accept, and the rows it must reject

The fixtures are the contract. Each file is one stored row, as the engine
writes it to a `car_<object>.jsonl` file: the header, the fields it has a
value for, and `car_object`, the name of its object.

```text
valid/      rows every target must accept
invalid/    rows every target must reject, each with the reason as its first line
```

`tests/test_schema.py` runs them:

| target | valid | invalid |
| --- | --- | --- |
| the schema (as a JSON Schema, LinkML's own generator) | accepted | rejected, every one |
| the engine's run-through (`byakugan verify`), over the rows as one tree | passes | fails on the action the model does not have |

The run-through checks a tree, not a row, and it does not look for a column
that should not be there, a value of the wrong kind, or a word outside a
closed set other than the actions: those invalid rows are the schema's to
reject. When a target is added, it is tested against the
same files.

The same test file also holds every row the engine builds from the test
sources to the schema: about 3,200 rows of most of the objects.

A fixture was a real row first. To add one, build a source, take a row from
its tree, and cut it down to what the case is about.
