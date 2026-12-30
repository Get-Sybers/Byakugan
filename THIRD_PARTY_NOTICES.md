# Third-party notices

Data this repository ships that is derived from third-party work, and the
terms it is used under. Each entry names the file, what it is derived from and
the pin it was built at; the pin also rides in the file's own header.

Content that is vendored verbatim keeps its notice beside it and is not
repeated here: the OASIS STIX 2.1 schemas
([`SSOT/model/schema/vendor/oasis/VENDOR.md`](SSOT/model/schema/vendor/oasis/VENDOR.md)),
the STIX 2.1 specification text and OASIS's note of STIX best practices
(`docs/standards/`) and the ATT&CK data-sources
file (`SSOT/model/sources/attack-datasources/`, pin in its header). The CAR and
ForensicArtifacts catalogues are submodules, fetched with their own licences.
What is made from them and committed has an entry below.

## Made from MITRE CAR, ForensicArtifacts and MITRE ATT&CK

| file | made from | at | terms |
| --- | --- | --- | --- |
| `go/internal/analytics/car_analytics.json`, `SSOT/model/car/objects/` | [mitre-attack/car](https://github.com/mitre-attack/car) | [`1b922fe`](https://github.com/mitre-attack/car/tree/1b922fe1527d956e222a99473472e594f10f610b) | [Apache-2.0](https://github.com/mitre-attack/car/blob/1b922fe1527d956e222a99473472e594f10f610b/LICENSE.txt), [NOTICE](https://github.com/mitre-attack/car/blob/1b922fe1527d956e222a99473472e594f10f610b/NOTICE.txt) |
| `SSOT/model/sources/forensicartifacts.index.json` | [ForensicArtifacts/artifacts](https://github.com/ForensicArtifacts/artifacts) | [`7272630`](https://github.com/ForensicArtifacts/artifacts/tree/72726309f0cf8232d633c27e26dc1c0348709351) | [Apache-2.0](https://github.com/ForensicArtifacts/artifacts/blob/72726309f0cf8232d633c27e26dc1c0348709351/LICENSE) |
| `SSOT/utils/stix_export/exchange/data/attack-index.json` | [mitre-attack/attack-stix-data](https://github.com/mitre-attack/attack-stix-data) | ATT&CK 19.2 | [ATT&CK Terms of Use](https://attack.mitre.org/resources/terms-of-use/) |

## Well-known GUID node set — `SSOT/model/sources/wellknown_guid_nodes.json`

The node (the last 12 hex digits) of every version-1 GUID in two published
GUID tables. `go/internal/nativeids` reads it to tell a hardware MAC from the
node of a published constant. Rebuilt by `SSOT/utils/import/wellknown_guids.py`
from a checkout of each source; neither source is redistributed, only the
node set derived from them.

| source | pin | licence |
| --- | --- | --- |
| [EricZimmerman/GuidMapping](https://github.com/EricZimmerman/GuidMapping), `GuidMapping/Resources/GuidToName.txt` | `96ce8e635847532b405a4ddd6d669538e7890dc6` | MIT, Copyright (c) 2026 Eric Zimmerman |
| [marlersoft/win32json](https://github.com/marlersoft/win32json), `api/*.json` (win32metadata 31.0.4-preview) | `071df4995290b72320010ecfc2fca51946b5c6b4` | MIT, Copyright (c) Microsoft Corporation |

The MIT terms both sources carry:

> Permission is hereby granted, free of charge, to any person obtaining a copy
> of this software and associated documentation files (the "Software"), to
> deal in the Software without restriction, including without limitation the
> rights to use, copy, modify, merge, publish, distribute, sublicense, and/or
> sell copies of the Software, and to permit persons to whom the Software is
> furnished to do so, subject to the following conditions: The above copyright
> notice and this permission notice shall be included in all copies or
> substantial portions of the Software. THE SOFTWARE IS PROVIDED "AS IS",
> WITHOUT WARRANTY OF ANY KIND, EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED
> TO THE WARRANTIES OF MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE AND
> NONINFRINGEMENT. IN NO EVENT SHALL THE AUTHORS OR COPYRIGHT HOLDERS BE
> LIABLE FOR ANY CLAIM, DAMAGES OR OTHER LIABILITY, WHETHER IN AN ACTION OF
> CONTRACT, TORT OR OTHERWISE, ARISING FROM, OUT OF OR IN CONNECTION WITH THE
> SOFTWARE OR THE USE OR OTHER DEALINGS IN THE SOFTWARE.
