# One-off helpers for moving `model/` under `SSOT/`

Delete this folder once `model/` has moved. The full recipe, including what
these scripts do not do, is in
[the handover brief](../../../docs/restructure-handover.md), section 7.

Both run from the repository root, after `git mv model SSOT/model`.

| script | what it does |
| --- | --- |
| `repath.py` | rewrites text references `model/<known folder>` to `SSOT/model/...`. It only rewrites a reference that starts a path, so published addresses such as `.../main/model/schema/...` are left alone. It skips generated files (regenerate those), `.gitmodules`, vendored trees and the published extension schema. `--docs` works on Markdown instead of code and config, `--only a,b,c` limits it to the files named, `--dry` reports without writing |
| `relink.py` | repairs relative Markdown links that no longer resolve, by working out what each pointed at before the move. `--dry` reports without writing |

```bash
python SSOT/utils/restructure/repath.py --dry
```

```bash
python SSOT/utils/restructure/relink.py --dry
```

Neither script fixes paths built from parts (`os.path.join(root, "model",
...)`), the repository-root computation in the moved scripts, or the
`byakugan/_schema` link. Those are steps 2, 3 and 6 of the recipe.
