# Tornado Cash governance log to OCEL 2.0

This repository contains the raw Tornado Cash governance log, the conversion
script, and the generated OCEL 2.0 log.

## Files

- `0x5efda50f22d34f262c29268506c5fa42cb56a1ce.json`: raw decoded log without
  internal transaction calls.
- `generate_OCEL2_log.py`: converts the raw log to OCEL 2.0 JSON and validates
  the generated document.
- `ocel2_tornado_cash_governance.json`: generated OCEL 2.0 log.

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
