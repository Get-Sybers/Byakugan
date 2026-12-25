"""The Byakugan Kibana space: what is imported into Kibana for the CAR streams.

`SSOT/utils/generator/build.py` writes what `files` returns under elastic/kibana/dashboards/byakugan/:

    space.json               the space, as Kibana's spaces API takes it
    00-data-views.ndjson     the logs-car.* data view
    car-timeline.ndjson      the CAR timeline: a saved search, a Lens histogram and the dashboard,
                             the dashboard last

A space is a folder, and its *.ndjson are imported into it as one payload, so a reference may
cross files. tests/test_kibana_assets.py holds every field they name to the rendered templates.

typeMigrationVersion 8.9.0 and coreMigrationVersion 8.8.0 are on the Lens object only: without them
Kibana 9.5.3 runs its old Lens migrations over this state and the import fails (seen on a live
Kibana, 2026-09-05). The other objects import without a stamp.
"""
from __future__ import annotations

import json

SPACE_ID = "byakugan"
FOLDER = f"kibana/dashboards/{SPACE_ID}"
DATA_VIEW_ID = "car-logs-all"
SEARCH_ID = "car-timeline"
LENS_ID = "car-timeline-histogram"
DASHBOARD_ID = "car-timeline-dashboard"


def _line(obj) -> str:
    return json.dumps(obj, sort_keys=True)


def _lens_histogram() -> dict:
    return {
        "id": LENS_ID,
        "type": "lens",
        "managed": False,
        "coreMigrationVersion": "8.8.0",
        "typeMigrationVersion": "8.9.0",
        "attributes": {
            "title": "CAR events over time (by object)",
            "description": "Document count over @timestamp, split by car.object.",
            "visualizationType": "lnsXY",
            "state": {
                "datasourceStates": {
                    "formBased": {
                        "layers": {
                            "layer1": {
                                "columnOrder": ["colBreak", "colDate", "colCount"],
                                "columns": {
                                    "colBreak": {
                                        "dataType": "string", "isBucketed": True,
                                        "label": "car.object", "operationType": "terms",
                                        "params": {
                                            "missingBucket": False,
                                            "orderBy": {"columnId": "colCount", "type": "column"},
                                            "orderDirection": "desc", "otherBucket": True,
                                            "parentFormat": {"id": "terms"}, "size": 10,
                                        },
                                        "scale": "ordinal", "sourceField": "car.object",
                                    },
                                    "colCount": {
                                        "dataType": "number", "isBucketed": False,
                                        "label": "Count of records", "operationType": "count",
                                        "params": {"emptyAsNull": True},
                                        "scale": "ratio", "sourceField": "___records___",
                                    },
                                    "colDate": {
                                        "dataType": "date", "isBucketed": True,
                                        "label": "@timestamp", "operationType": "date_histogram",
                                        "params": {"dropPartials": False, "includeEmptyRows": True,
                                                  "interval": "auto"},
                                        "scale": "interval", "sourceField": "@timestamp",
                                    },
                                },
                                "incompleteColumns": {},
                            },
                        },
                    },
                },
                "filters": [],
                "query": {"language": "kuery", "query": ""},
                "visualization": {
                    "fittingFunction": "None",
                    "layers": [{
                        "accessors": ["colCount"], "layerId": "layer1", "layerType": "data",
                        "seriesType": "bar_stacked", "splitAccessor": "colBreak", "xAccessor": "colDate",
                    }],
                    "legend": {"isVisible": True, "position": "right"},
                    "preferredSeriesType": "bar_stacked", "valueLabels": "hide",
                },
            },
        },
        "references": [{"id": DATA_VIEW_ID, "name": "indexpattern-datasource-layer-layer1",
                        "type": "index-pattern"}],
    }


def _dashboard() -> dict:
    panels = [
        {"panelIndex": "1", "type": "lens", "gridData": {"x": 0, "y": 0, "w": 48, "h": 15, "i": "1"},
         "panelRefName": "panel_1", "embeddableConfig": {}},
        {"panelIndex": "2", "gridData": {"x": 0, "y": 15, "w": 48, "h": 20, "i": "2"},
         "panelRefName": "panel_2", "embeddableConfig": {}},
    ]
    return {
        "id": DASHBOARD_ID,
        "type": "dashboard",
        "managed": False,
        "attributes": {
            "title": "CAR timeline",
            "description": "The CAR event timeline: every logs-car.* document (the car-timeline "
                           "saved search) and its shape over time by object (the histogram).",
            "panelsJSON": json.dumps(panels, sort_keys=True),
            "timeRestore": False,
            "kibanaSavedObjectMeta": {
                "searchSourceJSON": json.dumps(
                    {"query": {"query": "", "language": "kuery"}, "filter": []}, sort_keys=True),
            },
        },
        "references": [
            {"id": LENS_ID, "name": "panel_1", "type": "lens"},
            {"id": SEARCH_ID, "name": "panel_2", "type": "search"},
        ],
    }


def _space() -> dict:
    """The space. Steel blue (#4682B4) is the colour DX_DFIR's elastic/spaces.md keeps for it."""
    return {
        "id": SPACE_ID,
        "name": "Byakugan",
        "description": ("The Byakugan MITRE CAR engine's served tier: the logs-car.* data streams "
                        "(13 CAR objects, the relationship timeline, inferred and content nodes) "
                        "and the CAR timeline dashboard"),
        "initials": "By",
        "color": "#4682B4",
        "disabledFeatures": [],
    }


def _data_views() -> str:
    index_pattern = {
        "id": DATA_VIEW_ID,
        "type": "index-pattern",
        "managed": False,
        "attributes": {
            "title": "logs-car.*",
            "name": "CAR (logs-car.*)",
            "timeFieldName": "@timestamp",
        },
        "references": [],
    }
    return _line(index_pattern) + "\n"


def _car_timeline() -> str:
    search = {
        "id": SEARCH_ID,
        "type": "search",
        "managed": False,
        "attributes": {
            "title": "CAR timeline",
            "columns": ["car.object", "event.action", "event.provider", "host.name"],
            "sort": [["@timestamp", "asc"]],
            "kibanaSavedObjectMeta": {
                "searchSourceJSON": json.dumps(
                    {"query": {"query": "", "language": "kuery"}, "filter": [],
                     "indexRefName": "kibanaSavedObjectMeta.searchSourceJSON.index"},
                    sort_keys=True),
            },
        },
        "references": [{"name": "kibanaSavedObjectMeta.searchSourceJSON.index",
                        "type": "index-pattern", "id": DATA_VIEW_ID}],
    }
    # the dashboard names the other two by id, so it comes last
    objects = [search, _lens_histogram(), _dashboard()]
    return "\n".join(_line(o) for o in objects) + "\n"


def files() -> dict[str, str]:
    """{path under elastic/: content} of the space."""
    return {f"{FOLDER}/space.json": json.dumps(_space(), indent=2, sort_keys=True) + "\n",
            f"{FOLDER}/00-data-views.ndjson": _data_views(),
            f"{FOLDER}/car-timeline.ndjson": _car_timeline()}
