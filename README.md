# SOC-Sentinel: Offline Log Analysis Demo

SOC-Sentinel is a small, standard-library Python demonstration that parses
sample log strings, applies fixed regular-expression rules, compares against
hard-coded demonstration indicators, and prints suggested next steps.

It is **not** an AI system, live SIEM, threat-intelligence feed, real-time
monitor, or automated incident-response tool. The indicators and logs are
synthetic; a match is not evidence that an address or domain is malicious.
Detection rules are illustrative and can produce false positives and false
negatives.

## Requirements

- Python 3.8+
- No third-party dependencies

## Run on Windows

From this repository directory:

```powershell
python -X utf8 sentinel.py
```

The command analyzes only the `DEMO_LOGS` constant in `sentinel.py`. It does
not read external files, make network requests, block addresses, or execute the
printed response suggestions.

The demonstration indicators use the documentation-only IPv4 ranges and the
reserved `.example` domain suffix.

![Real SOC-Sentinel terminal output](assets/soc-sentinel-terminal.svg)

## Tests

Run the standard-library tests with:

```powershell
python -m unittest discover -s tests -v
```

The tests cover valid and invalid IPv4 parsing, exact indicator matching, and
the recommendation-only output.

## Safe scope

Do not treat this demo as an operational security control or feed it
confidential production logs. It has no authenticated inputs, external threat
intelligence, persistence, alert transport, or response integration.
