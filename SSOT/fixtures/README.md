# `SSOT/fixtures/` — the rows the model must accept, and the rows it must reject

The fixtures are the contract. Each file is one stored row, as the engine
writes it. A row of an object (`process.from-an-event-log.yaml`) is as in a
`car_<object>.jsonl` file: the header, the fields it has a value for, and
`car_object`, the name of its object. A relationship, an inferred node or a
content node (`relationships.declared.yaml`) is as in `car_relationships.jsonl`,
`car_inferred.jsonl` or `car_content.jsonl`: all of its columns, and the first
part of the file's name says which of the three it is.

```text
valid/      rows every target must accept
invalid/    rows every target must reject, each with the reason as its first line
forms.yaml  values as sources write them, and what each is in a row
```

`tests/test_schema.py` runs them:

| target | valid | invalid |
| --- | --- | --- |
| the schema (as a JSON Schema, LinkML's own generator) | accepted | rejected, every one |
| the engine's run-through (`byakugan verify`), over the rows of the objects as one tree | passes | fails on the action the model does not have |
| the Python models (`elastic/loader/car_models.py`) | go in and come back the same | refused, but for a text that is not in its form: the schema's alone to reject |
| the Go types (`go/carmodel/types.go`, tested in that package) | go in and come back the same | refused when a column is unknown or a value is of the wrong kind |
| a real Elasticsearch, through the loader (`scripts/e2e_elastic.py`, the `elastic-e2e` workflow) | every row is taken, and each stream's mapping there is the schema's | not sent |

Every column of a row holds one kind of value, the range its field has in the
schema, written in the one form that range has, whatever the source wrote
(`go/internal/kinds`). So a fixture's process id is a number and its hashes are in
small letters, and a row with another kind or another form is an invalid one. What
each form makes of a value is in `forms.yaml`: the engine and the Python tools,
which each have their own code for it, are both held to that file.

The run-through checks a tree, not a row, and it does not look for a column
that should not be there or that has to have a value, a value of the wrong kind,
or a word outside a closed set other than the actions: those invalid rows are the
schema's to reject. When a target is added, it is tested against the
same files.

The same test file also holds every row the engine builds from the test
sources to the schema: about 3,200 rows of most of the objects, and about
3,900 relationships and nodes, whose keys must be the schema's columns, in
order.

A fixture was a real row first. To add one, build a source, take a row from
its tree, and cut it down to what the case is about.
