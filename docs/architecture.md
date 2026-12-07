# Architecture

The parser validates source addresses, converts timestamps to UTC, and preserves each accepted raw line alongside the normalized schema. Legacy syslog timestamps use the supplied year and UTC. HTTP status is stored as a string alongside SSH outcomes. Parsing counts skipped records in DataFrame metadata.

The feature layer groups sorted events into half-open UTC windows. Each observed IP or account receives event count, error ratio, distinct users and paths, mean and population standard deviation of arrival gaps, and sine/cosine of the first event's UTC hour. Empty user and path fields are excluded from distinct counts. Singletons receive zero gap statistics.

Rules inspect the underlying events. The model consumes only numeric features. Each positive signal creates its own alert, so alert counts can exceed positive evaluation windows. Rule explanations list predicate evidence. Model explanations show observed values for the three features furthest from benign medians in standard-deviation units. This descriptive ranking does not attribute individual tree decisions.

A SQLite transaction replaces the latest alert set. Readers see a complete snapshot. Each Streamlit session creates a private local investigation. Uploads are saved under a fixed local filename and displayed as text. The dashboard reads its own SQLite snapshot after analyses. CLI state directories should be separated for independent concurrent investigations.

Evaluation generates benign fit, labeled validation and held-out test splits. It aligns labels by timestamp and source before scoring. Confusion matrices use true class by row and predicted class by column, ordered benign then malicious.

