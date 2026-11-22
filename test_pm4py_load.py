"""Check that the generated OCEL 2.0 log is loaded correctly by PM4Py."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any


DEFAULT_LOG = "ocel2_tornado_cash_governance.json"


def _source_counts(path: Path) -> dict[str, int]:
    with path.open("r", encoding="utf-8") as handle:
        document: dict[str, Any] = json.load(handle)

    events = document.get("events", [])
    objects = document.get("objects", [])
    if not isinstance(events, list) or not isinstance(objects, list):
        raise ValueError("The JSON document has invalid events or objects containers.")

    qualified_e2o_relations = [
        (event.get("id"), relation.get("objectId"), relation.get("qualifier", ""))
        for event in events
        if isinstance(event, dict)
        for relation in event.get("relationships", [])
        if isinstance(relation, dict)
    ]
    # PM4Py stores a single row for each event-object pair, even when the
    # source JSON contains several distinct qualifiers for that pair.
    e2o_relation_pairs = {
        (event_id, object_id)
        for event_id, object_id, _ in qualified_e2o_relations
    }

    return {
        "events": len(events),
        "objects": len(objects),
        "qualified_e2o_relations": len(qualified_e2o_relations),
        "e2o_relation_pairs": len(e2o_relation_pairs),
        "o2o_relations": sum(
            len(obj.get("relationships", []))
            for obj in objects
            if isinstance(obj, dict)
        ),
    }


def _require(condition: bool, message: str) -> None:
    if not condition:
        raise AssertionError(message)


def check_pm4py_load(path: Path) -> None:
    try:
        import pm4py
    except ImportError as error:
        raise RuntimeError(
            "PM4Py is not installed. Run: python -m pip install pm4py"
        ) from error

    expected = _source_counts(path)
    ocel = pm4py.read_ocel2_json(str(path))

    events = ocel.events
    objects = ocel.objects
    relations = ocel.relations
    o2o = ocel.o2o

    _require(len(events) == expected["events"],
             f"events: expected {expected['events']}, loaded {len(events)}")
    _require(len(objects) == expected["objects"],
             f"objects: expected {expected['objects']}, loaded {len(objects)}")
    _require(len(relations) == expected["e2o_relation_pairs"],
             "event-to-object pairs: expected "
             f"{expected['e2o_relation_pairs']}, loaded {len(relations)}")
    _require(len(o2o) == expected["o2o_relations"],
             "object-to-object relations: expected "
             f"{expected['o2o_relations']}, loaded {len(o2o)}")

    event_ids = events[ocel.event_id_column]
    object_ids = objects[ocel.object_id_column]
    _require(event_ids.is_unique, "PM4Py loaded duplicate event identifiers.")
    _require(object_ids.is_unique, "PM4Py loaded duplicate object identifiers.")
    _require(events[ocel.event_timestamp].notna().all(),
             "At least one event timestamp was not parsed by PM4Py.")
    _require(events[ocel.event_activity].notna().all(),
             "At least one event has no activity after loading.")
    _require(objects[ocel.object_type_column].notna().all(),
             "At least one object has no type after loading.")

    relation_event_ids = set(relations[ocel.event_id_column])
    relation_object_ids = set(relations[ocel.object_id_column])
    _require(relation_event_ids <= set(event_ids),
             "Some relations reference unknown event identifiers.")
    _require(relation_object_ids <= set(object_ids),
             "Some relations reference unknown object identifiers.")

    version = getattr(pm4py, "__version__", "unknown")
    print(f"PM4Py {version}: OCEL 2.0 load OK")
    print(f"Events: {len(events)}")
    print(f"Objects: {len(objects)}")
    print("Qualified event-to-object relations in JSON: "
          f"{expected['qualified_e2o_relations']}")
    print(f"Event-to-object pairs loaded by PM4Py: {len(relations)}")
    print(f"Object-to-object relations: {len(o2o)}")


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Load an OCEL 2.0 JSON file with PM4Py and verify it."
    )
    parser.add_argument(
        "log",
        nargs="?",
        type=Path,
        default=Path(__file__).resolve().parent / DEFAULT_LOG,
        help=f"OCEL 2.0 JSON file (default: {DEFAULT_LOG}).",
    )
    args = parser.parse_args()

    if not args.log.is_file():
        print(f"ERROR: log file not found: {args.log}", file=sys.stderr)
        return 2

    try:
        check_pm4py_load(args.log.resolve())
    except (AssertionError, RuntimeError, ValueError) as error:
        print(f"ERROR: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
