<img src="assets/netshield.svg" width="76" alt="NetShield shield and network mark">

# NetShield – Network Intrusion Detection and Threat Monitoring System

**Detect. Analyze. Defend.**

The **NetShield Security Operations Center** dashboard brings traffic patterns, rule alerts and packet evidence into one offline workspace.

M.Tech Information Security project. This offline educational prototype helps an analyst review recorded traffic and SSH events. It is unsuitable for production use. A rule match is a lead for investigation and cannot confirm an attack.

## Problem and objectives
Individual connections rarely explain whether a pattern merits investigation. This project groups evidence by source and time, explains each threshold crossing, and preserves reviewable reports without probing hosts or changing network controls.

## Run NetShield in Windows PowerShell
Install standard CPython 3.14 x64 with the Python launcher. From the project directory run

```powershell
py -3.14 -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
.\.venv\Scripts\python.exe -m unittest discover -s tests -v
.\.venv\Scripts\python.exe -m streamlit run app.py
```

With the environment active, you can also run `streamlit run app.py`. Open http://127.0.0.1:8501 locally. Stop with Ctrl+C. Installation needs packages from PyPI or an offline wheelhouse. Analysis uses local files only.

## Architecture and features
Streamlit passes in-memory uploads to Scapy or the CSV and SSH parsers. Pandas structures CSV fields and normalizes timestamps. The detector sorts events in UTC, maintains per-source queues and hands matches to the alert manager. SQLite stores scan settings, metrics, per-second traffic counts, protocol totals and alert details in database/history.sqlite. Plotly visualizes the selected scan. The Reports page builds NetShield PDF and CSV downloads in memory. CSV exports include a NetShield report column identifying the export type. Intrusion Alerts filters by source, rule and severity.

## Demo
The initial dashboard previews data/sample_traffic.csv and data/sample_auth.log without saving. Run & save demo persists it with the sidebar settings. Defaults yield 481 packets, 120 outside matching windows, 12 SSH records and five alerts including one critical. Traffic alone demonstrates port diversity, SYN and volume separately on 198.51.100.1, .2 and .3. Log Analyzer alone shows failed logins. Supply both files in Traffic Analyzer to correlate .1. Open a stored scan in Scan History before switching to Reports. Rebuild the synthetic files with the environment Python and data/generate.py.

## Formats
Each file must be nonempty, at most 100 MiB with a 2,000,000 record cap for captures, packet CSVs and SSH logs. Use Ethernet, Linux cooked, loopback or raw IP PCAP/PCAPNG with timestamps. CSV uses UTF-8 with these headings (extra columns and common aliases are accepted)

```
timestamp,src_ip,dst_ip,src_port,dst_port,protocol,flags,length
```

Use ISO 8601 dates with time (naive dates assumed UTC), literal IPv4/IPv6, ports 0–65535 for TCP/UDP only, TCP flags such as S or SA, and length 1–1048576 bytes. Other protocols are ICMP, ICMPV6 or OTHER with empty ports and flags. SSH format example

```
2026-11-10T09:00:00Z gateway sshd[123]: Failed password for analyst from 192.0.2.4 port 50123 ssh2
```

Accepted and Failed password/publickey lines are supported. Invalid records are skipped where recoverable. Empty results, invalid headers and unreadable files are rejected.

## Algorithms
Windows include both endpoints. Each rule fires once when its source reaches the configured count and can fire again after the active count drops below threshold. Settings apply on the next run.

|Rule|Default|Severity|
|---|---|---|
|Port scan|20 distinct destination port numbers across destinations in 10 s|Medium|
|SYN flood|100 TCP SYN without ACK in 5 s|High|
|DoS-like traffic|200 packets in 1 s|Critical|
|Brute force|5 failed SSH logins in 60 s|High|
|Suspicious IP|2 primary alerts in 300 s from the same source within this scan|High|

A port number alone has no risk score. Normal packets exclude the union of packet rows contributing to matching windows, including the buildup and sustained activity. Unmatched traffic may still pose risk. Alert timestamps refer to threshold crossings. Severity indicates review priority and confidence is heuristic.

## Limitations and future scope
Shared IPs, legitimate bursts, retransmission and incomplete captures can mislead these rules. No stream reassembly, deep payload inspection, live capture, enforcement or cross-scan correlation. Encapsulation, fragmentation and IPv6 extensions may obscure transport fields. The parser may stop early on truncated captures. File limits cannot guarantee bounded CPU or memory for hostile files. Use a disposable isolated environment for untrusted inputs. Keep the local database private as it retains addresses and timestamps. Original uploads are not written to history. Future work includes isolated parser workers, more log formats, retention controls and evaluation against labeled datasets.


## Large CSV datasets
Restart Streamlit after updating the server upload limit. In Traffic Analyzer select either UNSW_NB15_training-set.csv or UNSW_NB15_testing-set.csv and click Analyze & save. Each upload is a separate scan. Open Dashboard to view results or Scan History to reopen either summary. Flow packet totals sum spkts and dpkts. Attack categories come from attack_cat. No model is trained and no per-packet detections are inferred from these labels.

Other header-based CSVs use an overview when required packet columns are missing. UTF-8 and BOM-marked UTF-16 text with comma, semicolon, tab or pipe delimiters is supported. Overview mode reads 10,000 rows at a time without a total row cap, previews 100 rows, limits headers to 1,024 columns and displays the top 15 protocols and labels when available. Packet and log previews show up to 500 rows. Large packet analyses can require substantial memory. Unsupported capture records are skipped. Files with no supported IP packets, malformed tables or invalid fields may be rejected.


Dataset uploads now display the first 100 suspicious labeled flows on Dashboard, Traffic Analyzer, Intrusion Alerts, Scan History and Reports. The full CSV is searched in original order, including rows after the first chunk. The preview is retained in scan metadata and has its own CSV download. Re-upload scans saved before this feature to populate the preview. Supplied attack labels provide this evidence, without training a prediction model.

## Machine learning
Open Machine Learning in the sidebar. The project includes a locally trained binary model using the supplied 175,341-row training split. Its evaluation uses all 82,332 testing rows. The saved model and testing predictions load automatically. Use Train, evaluate & save to train Binary or Attack category using two uploaded CSVs. Training replaces the local saved model. Predictions and exports appear on this page, independently of packet-rule scan history. Model results remain in models/random_forest.joblib and evaluation JSON in models/random_forest.json. Only locally generated joblib artifacts are loaded. Do not replace them with files from untrusted sources.

The Random Forest has 120 trees, depth 20, minimum leaf size 2, balanced subsample class weights, two worker threads and seed 42. It uses 42 explicitly allowed traffic features. id, label and attack_cat are excluded from features for both tasks. Median imputation and categorical encoding are fitted on training data only. Unknown category values receive -1. Category strings and numeric fields are validated. The model requires the UNSW-NB15 schema, independently of the general CSV overview feature.

Evaluation includes confusion matrix, class metrics, accuracy, precision, recall, F1 and false-positive rate. Binary headline metrics describe Suspicious. Category headline metrics are macro averages. The test split is reserved for evaluation. Training/test feature overlap is disclosed without removing rows. The measured binary accuracy is 90.15%, Suspicious precision 86.28%, recall 97.64%, F1 91.61%, and false-positive rate 19.03%. There are 8,541 testing rows whose complete feature values also occur in training. These results describe the provided split and may be optimistic. They do not establish effectiveness on a deployed network.

Predictions can run without labels. The page previews the first 100 predicted suspicious flows, exports all predictions, and offers investigation of a selected row. Forest importance summarizes the entire model. The per-row explanation replaces each feature with its training median/mode and measures the change in predicted class probability. It is an approximate sensitivity analysis with correlated-feature limitations. Probabilities are uncalibrated model scores.

Install the updated requirements before starting the app. To rebuild the default model from PowerShell run the following in the project folder.

    .\.venv\Scripts\python.exe train_model.py --training C:/Users/User/Downloads/dataset/archive/UNSW_NB15_training-set.csv --testing C:/Users/User/Downloads/dataset/archive/UNSW_NB15_testing-set.csv

Add --task "Attack category" for category training. The CLI saves all testing predictions to reports/ml_predictions.csv. The web app also offers prediction and evaluation downloads. Run all tests using python -m unittest discover -s tests -v in the virtual environment.

Implementation references include [RandomForestClassifier](https://scikit-learn.org/stable/modules/generated/sklearn.ensemble.RandomForestClassifier.html). Feature importance and replacement sensitivity require cautious interpretation, especially for correlated features. This model does not extract UNSW features from PCAPs. Captures use the existing rules.


## KDD / NSL-KDD support
Machine Learning automatically recognizes both UNSW-NB15 and KDD/NSL-KDD schemas. For KDD upload a matching training/testing pair such as KDDTrain+_2.csv and KDDTest+_2.csv and click Train, evaluate & save. Training replaces the active locally saved model. Existing UNSW models remain compatible with the application, but prediction files must match the active model's schema. A different benchmark requires a newly trained model.

Headerless KDD files use the standard 41-feature order, followed by an optional attack label and optional difficulty score. Headered KDD CSVs with the standard feature names are also supported. The first data row is retained. The difficulty score and labels are excluded from prediction features. Binary training maps normal to Normal and attack names to Suspicious. Category training predicts the supplied attack subtype names. Test subtypes absent from training remain in evaluation reports and cannot be learned from that training split. Headerless files containing only the 41 features are supported for prediction without evaluation.

Traffic Analyzer also recognizes these KDD CSVs and shows category summaries and the first 100 suspicious labeled flows. ML predictions appear on the Machine Learning page. Unknown benchmark schemas receive a clear format message rather than an UNSW feature-list error. Automatic ML compatibility is limited to the two supported schemas.

KDD format information is described on the [University of New Brunswick NSL-KDD page](https://www.unb.ca/cic/datasets/nsl.html).


## Packet Origin
Open Packet Origin to inspect the source addresses in the active scan, or upload a PCAP, PCAPNG or packet CSV there and click Analyze & save. The demo supports source IP inspection. Analysis retains per-source counts, timestamps, destinations, protocols, destination ports, rule matches, and observed Ethernet MAC and TTL/hop-limit values when present. The source-to-destination diagram represents observed endpoints. It does not reconstruct intermediate routers.

The page previews 100 sources at a time, with a source IP search across the complete source list. Origin CSV export includes every matching source. Packet evidence samples contain the first 1,000 accepted packets. Aggregate source results cover all accepted packets and persist in scan metadata. Re-analyze older scans to populate this feature. Optional src_mac and dst_mac columns in packet CSVs accept colon-separated MAC addresses.

The source IP records what the capture observed. NAT, proxies, routing and address spoofing limit attribution. A MAC belongs to the captured link and can identify a forwarding router rather than the remote sender. No geographic location, device owner, original TTL or traveled hop count is inferred. No DNS requests, traceroutes or external lookups run. The provided UNSW-NB15 and KDD feature splits have no source IP field and cannot supply a packet origin.

Packet header decoding uses [Scapy](https://scapy.readthedocs.io/en/latest/api/scapy.layers.inet.html). Address scope uses Python's [ipaddress module](https://docs.python.org/3/library/ipaddress.html) with explicit private and documentation ranges.


## Interactive interface
The dark theme includes short entrance animations, staggered metric cards, hover feedback on buttons and uploads, and an active sidebar highlight. Interface animations can be disabled using the sidebar toggle. CSS effects respect the browser's reduced-motion preference. The offline status badge describes the application's operating mode, not a live traffic feed.

The packet dashboard offers area/bar timeline views and 1-second, 10-second or 1-minute grouping of actual packet counts. Hover, zoom, reset and image download are available from the Plotly toolbar. Recent alert display count is adjustable. Filtering and view changes operate on the active scan without changing saved evidence.


## Downloading reports for new datasets
Reports provides persistent Download CSV and Download PDF buttons. Analyze an upload in Traffic Analyzer to make it the active traffic scan, or train/evaluate/predict on Machine Learning and then select Machine learning results under Report source. The report shows the dataset name and uses a content identifier in its filename, so reports from successive uploads remain distinguishable. Prediction-only reports exclude metrics from earlier evaluations. Saved ML evaluation results become available after visiting Machine Learning. New traffic scans retain the uploaded filename in scan metadata.

Reports include summary values, category counts, traffic rule alerts and up to 100 suspicious evidence rows. Full ML prediction CSV remains available from Machine Learning.
