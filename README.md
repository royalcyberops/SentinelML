# SentinelML

A local mini-SIEM for exploring synthetic SSH and HTTP evidence. Select an alert to see the source window, severity, measured features, ATT&CK hypothesis, and original log lines. The command line and Streamlit dashboard use the same detection pipeline.

```mermaid
flowchart LR
  L[SSH and HTTP logs] --> P[UTC parser]
  P --> W[Source windows]
  W --> R[YAML rules]
  W --> F[Behavioral features]
  B[Benign training logs] --> M[Isolation Forest]
  F --> M
  R --> A[Explained alerts]
  M --> A
  A --> S[(SQLite)]
  S --> D[Streamlit alert desk]
```

## Run locally

From the repository root with Python 3.11 or newer:

```sh
python -m venv .venv
. .venv/bin/activate
pip install -e .
python -m sentinelml demo
streamlit run src/sentinelml/app/dashboard.py
```

Open the local URL printed by Streamlit. The default demo writes 1,982 normalized events and produces 75 alerts with the recorded environment. Click **Run demo attack** to replay the local synthetic fixture. Select **Analyze log** to investigate either a bundled demo log or a synthetic upload. Severity, technique, source IP, and UTC range filter the timeline, source ranking, heatmap, table and detail view together.

**Dashboard screenshot / GIF placeholder:** capture the alert desk after choosing a password-spray finding and expanding its raw window evidence.

## Run with Docker

```sh
docker compose up --build
```

Open **http://localhost:8501** after the health check passes. The non-root container seeds a named volume on startup. Browser sessions work on individual temporary investigations. Set `SENTINELML_PORT` to change the host port. Use `docker compose down` to stop the service.

## Command-line workflow

```sh
python scripts/generate_logs.py data/training --benign --seed 12
python -m sentinelml train data/training/auth.log data/training/access.log
python -m sentinelml ingest data/sample/auth.log data/sample/access.log
python -m sentinelml detect
python -m sentinelml report
python -m sentinelml evaluate --output docs
ruff check .
pytest --cov-fail-under=80
```

`detect` also accepts log paths directly. Without a baseline it runs rules only. Train on a known-benign split. The default state directory is `.sentinelml/`. Supply `--state DIR`, `--year YYYY`, or `--config thresholds.yaml` **before** the subcommand. YAML keys override packaged defaults in `src/sentinelml/defaults.yaml`. Retrain after changing window length. The report reads the latest completed detection snapshot. Demo overwrites demo inputs and the baseline in its selected state directory.

## Held-out evaluation

A prediction is positive if any detector in that mode flags an IP in a five-minute UTC window. The test seed generated 144 benign and 48 attack windows, six per attack class. All three modes saw the same events.

| Mode | Precision | Recall | F1 | False positives | Misses |
|---|---:|---:|---:|---:|---:|
| Rules | 1.000 | 1.000 | 1.000 | 0 | 0 |
| Isolation Forest | 0.889 | 0.500 | 0.640 | 3 | 24 |
| Combined (union) | 0.941 | 1.000 | 0.970 | 3 | 0 |

Rules encode signatures and thresholds present in the generator. The forest uses behavioral aggregates and has no request-content features. Combining both added three false positives and recovered no additional attack windows. This single-generator benchmark cannot estimate production precision or recall. Exact confusion counts and validation results are in [metrics.json](docs/metrics.json) and [confusion.csv](docs/confusion.csv).

## Scope and responsible use

Use only synthetic, local logs. The generator writes text files with documentation-range IPs and invented account names. HTTP path fragments are inert indicators. Detection performs no network probing. An alert is a triage lead. Shared IPs, legitimate bursts, UTC schedules, and failed authentication have benign explanations. Raw window evidence includes nearby benign events and is retained in local SQLite. See [SECURITY.md](SECURITY.md).

The parser supports OpenSSH password/public-key outcomes and common/combined access logs. Unsupported records are skipped and counted at ingestion. Fixed window boundaries can split activity. Account-level features are available through the Python API. The default model scores IP windows. The HTTP burst fixture approximates scan-like timing; access logs cannot establish which network ports were contacted.

## Future work

1. Add overlapping windows and compare boundary misses.
2. Evaluate multiple generator families and report per-class uncertainty.
3. Calibrate anomaly thresholds separately for SSH and HTTP.
4. Correlate account activity across multiple sources.
5. Add incident history and configurable evidence retention.

See [architecture](docs/architecture.md), [design decisions](docs/DECISIONS.md), and the [ATT&CK mapping](docs/MITRE_MAPPING.md).

