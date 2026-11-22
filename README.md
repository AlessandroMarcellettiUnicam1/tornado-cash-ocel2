# Tornado Cash governance log to OCEL 2.0

This repository contains the raw Tornado Cash governance log, the conversion
script, and the generated OCEL 2.0 log.

## Files

- `0x5efda50f22d34f262c29268506c5fa42cb56a1ce.json`: raw decoded log without
  internal transaction calls.
- `generate_OCEL2_log.py`: converts the raw log to OCEL 2.0 JSON and validates
  the generated document.
- `ocel2_tornado_cash_governance.json`: generated OCEL 2.0 log.
- `test_pm4py_load.py`: loads the generated log with PM4Py and checks its
  events, objects, timestamps, and relations.

## Usage

Python 3.10 or newer is required. The script uses only the Python standard
library.

Run the conversion from the repository directory:

```bash
python generate_OCEL2_log.py
```

The command regenerates `ocel2_tornado_cash_governance.json` and creates
`ocel2_tornado_cash_validation_report.json`, which contains validation results,
coverage information, and detected anomalies.

Custom paths can be supplied when needed:

```bash
python generate_OCEL2_log.py --input RAW_LOG.json --output OCEL2.json --report REPORT.json
```

The command exits with status `0` when every validation check passes and `1`
otherwise.

## PM4Py compatibility check

Install PM4Py and run the loading test:

```bash
python -m pip install pm4py
python test_pm4py_load.py
```

The test compares events, objects, event-to-object pairs, and object-to-object
relations loaded by PM4Py with the source JSON. PM4Py stores one row per
event-object pair, so the test also reports the larger number of qualified E2O
relations present in the JSON. It exits with status `0` when all checks pass. A
different log can be tested by passing its path as the first argument:

```bash
python test_pm4py_load.py OTHER_OCEL2_LOG.json
```
