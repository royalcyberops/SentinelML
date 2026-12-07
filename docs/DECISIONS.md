# Design decisions

| Decision | Reason and trade-off |
|---|---|
| Python 3.11+, pandas, SQLite, Streamlit | A single-process workflow is easy to inspect and run locally. Batch ingestion and in-memory feature tables limit scale. |
| RFC 5737 source addresses and invented accounts | Fixtures can be distributed and replayed without personal data. Seed 42 defines the demo. |
| Five-minute UTC tumbling windows | Stable keys make rule evidence, evaluation labels, and ML predictions directly comparable. Boundary effects remain. |
| Benign-only Isolation Forest | A small, deterministic baseline suits limited labels. No autoencoder is required. Store benign feature rows in CSV and refit on load to avoid executable model deserialization. |
| Independent synthetic seeds | Fit on seed 12, select contamination from 0.01, 0.02 and 0.05 by validation F1 on seed 13, score seed 14 once. Ties favor lower contamination. All splits share generator logic. |
| Fixed rule thresholds | Thresholds are readable and editable. Calibration on production distributions is outside this synthetic exercise. |
| Severity and ATT&CK are hypotheses | Multi-user failures with some successes receive critical triage priority. Logs cannot identify reused passwords, exposed credentials, or successful exploitation. ML-only mappings are provisional context. |
| SQLite snapshot and per-session copies | Replaying input yields a fresh alert desk. Long-term incident history is outside this version. |
| Package test tools alongside runtime dependencies | A clean editable install supplies both required verification commands. The container includes the same tools. |
| Private GitHub visibility by default | The request named GitHub without requesting public release. The workspace repository retains the complete local history. |


The reference run used Python 3.12.14, scikit-learn 1.8.0, pandas 2.3.3 and NumPy 2.5.5. Coverage includes CLI, storage, generator, evaluation and analysis modules. The Streamlit entry script and module launcher are excluded from the coverage denominator. Dashboard behavior is checked separately with Streamlit AppTest.
