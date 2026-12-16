# NetShield Presenter Notes — revised academic format

Dhiraj Yadav | Scholar No. 26212021115 | Information Security | 2026–2027

The deck follows the supplied project_ppt_revised.pptx layouts and retains the original college logo on the cover. The underlying application evidence and synthetic tests come from the inspected NetShield project. Screenshots show the actual running app. No new benchmark or field-accuracy claim is made.

## Slide 01 — NETSHIELD

### Speaking script

Good morning. I am Dhiraj Yadav, scholar number 26212021115. My M.Tech Information Security project is NetShield. The central question is how recorded network traffic and authentication logs can reveal suspicious patterns in a form that an analyst can inspect. NetShield combines an offline rule engine with a Streamlit dashboard, persistent scan history and downloadable reports. The current code also includes a separate Random Forest workflow for supported benchmark flow datasets and a packet-origin inspection page. I will first explain the packet rules, then demonstrate the application using its synthetic demo. A rule match indicates a pattern for investigation and does not by itself confirm a successful attack.

### Sources

- User project brief: author and institution details.
- README.md; app.py; assets/netshield.png, supplied project branding.

## Slide 02 — Problem statement & objectives

### Speaking script

The problem is the difficulty of identifying relevant patterns in many individual records. Manual inspection can show a packet or a failed login, but an analyst must still connect those events to a source, a time interval and a plausible explanation. NetShield addresses four observable patterns: destination-port diversity, SYN packets without ACK, concentrated packet volume and failed SSH authentication. Unauthorized access remains a concern motivating the work, but the application does not prove an account compromise or inspect authorization policy. Legitimate administrative scanning, retransmissions and busy services can resemble the selected patterns. Automation helps collect the evidence and explain the condition that fired. Human review remains necessary to decide whether the activity is malicious and whether it affected a service.

### Sources

- detector/intrusion_detector.py, detect and DEFAULTS.
- detector/log_analyzer.py, SSH regex and authentication.
- detector/alert_manager.py, recommendations.

## Slide 03 — Key features

### Speaking script

The project objectives cover both detection and the investigation workflow around it. First, the application accepts recorded packet traffic and normalizes fields needed by the rules. Second, it implements four primary patterns with configurable counts and windows. Third, it gives each alert a severity, evidence description and review recommendation. Two primary alerts from the same source can also trigger the Suspicious IP correlation rule within a scan. Beyond detection, the dashboard supports traffic charts, alert filters and packet-origin inspection. Scan summaries and alert records persist in SQLite, with PDF and CSV downloads for later review. The actual application also includes benchmark flow classification through Random Forest. That module operates separately from the packet engine and does not automatically derive benchmark features from PCAP captures.

### Sources

- app.py; detector/intrusion_detector.py; detector/origin_analyzer.py.
- database/db_manager.py; utils/report_generator.py; detector/ml_detector.py.

## Slide 04 — Existing approach & proposed NetShield

### Speaking script

This comparison uses manual review as the baseline. It is a conceptual comparison of workflows, not a measured speed or accuracy experiment. With manual review, the analyst connects records and maintains evidence separately. NetShield groups events using explicit rules and presents results in a common workspace. Its correlation is intentionally narrow: it combines primary rule alerts from the same source within the current scan, rather than performing general multi-host or cross-scan event correlation. Persistent alert management means the program saves scans and alert details and provides filtering. The implementation does not include a full incident-ticket lifecycle such as ownership, escalation and closure. The contribution is an educational prototype with an explainable analysis path. I make no claim that it outperforms commercial intrusion detection products.

### Sources

- README.md, Architecture and features and Algorithms.
- database/db_manager.py, scans and alerts schema.
- app.py, Intrusion Alerts and Scan History.

## Slide 05 — Technology stack

### Speaking script

The stack follows directly from requirements and imports in the source code. Python hosts the application and detection logic. Streamlit provides navigation, input upload widgets, parameters and downloads. Scapy decodes supported packet captures, while Pandas structures tables and handles UTC timestamps. Plotly provides interactive charts. SQLite stores scans and alerts, with JSON carrying metadata and detailed evidence. ReportLab produces PDFs and Pandas or the standard csv tooling produces exports. The ML module uses scikit-learn for preprocessing and Random Forest classification, with joblib storing the locally generated pipeline. These are the actual roles rather than a proposed stack. Wireshark appears in the references as a useful technical capture-analysis reference. It is not an imported runtime dependency of this project.

### Sources

- requirements.txt; app.py imports.
- detector/packet_analyzer.py; detector/ml_detector.py.
- database/db_manager.py; utils/report_generator.py; utils/brand.py.

## Slide 06 — System architecture

### Speaking script

The upper path describes packet analysis. Streamlit passes uploaded content in memory to the Scapy capture parser or the packet CSV parser. Preprocessing validates addresses and timestamps, normalizes accepted records and orders events in UTC. The rule engine maintains per-source sliding windows. SSH logs enter through a separate authentication parser and join rule evaluation as login events. The alert manager attaches severity, evidence and recommendations. SQLite saves scan metadata and alerts, and the dashboard and report functions read these results. The diagram’s arrows show conceptual processing and storage dependencies. Two additional CSV routes exist: a dataset overview based on supplied labels and a separate Random Forest workflow using supported benchmark features. Supplied dataset labels are not packet-rule detections, and ML prediction exports are distinct from packet scan history. Original uploads are not retained in the history database.

### Sources

- app.py, analyze and dashboard routes.
- detector/packet_analyzer.py; detector/log_analyzer.py; detector/intrusion_detector.py.
- database/db_manager.py, save/load; utils/report_generator.py.

## Slide 07 — Methodology | End-to-end workflow

### Speaking script

This workflow begins with parsing and validation rather than immediate classification. Accepted timestamps use UTC, and the engine sorts packet and log events together. Features feed source-specific windows for each rule. When a count crosses its threshold, the application creates an alert with an explanation. For packet rules, the flagged set includes packets that contributed to a matching window, including the buildup and sustained activity. The displayed Normal packets value means packets outside that union, so it is not independently established benign ground truth. Authentication alerts and correlation alerts do not represent additional packet rows. Saving persists the metadata and alerts, and the dashboard and report layer expose the evidence. The no-match branch still contributes aggregate scan statistics. No match does not imply the absence of an attack. The software offers investigation support and does not block traffic.

### Sources

- detector/packet_analyzer.py; detector/log_analyzer.py.
- detector/intrusion_detector.py, flagged set and observe.
- app.py, analyze and metrics; database/db_manager.py.

## Slide 08 — Intrusion detection | Configured rules

### Speaking script

Let W be the inclusive interval from t minus the configured window to t, evaluated separately for each source IP. Port scan counts distinct destination port numbers across destinations. It fires at 20 ports within 10 seconds. SYN flood counts TCP records containing SYN but not ACK and fires at 100 records within 5 seconds. This does not track complete TCP conversations or prove failed handshakes. DoS-like traffic counts all accepted packets for a source and fires at 200 within one second. It is a burst-count test, with implied rate N divided by window duration, rather than a measured service outage. Brute force counts five failed supported SSH logins in 60 seconds. A fifth rule correlates two primary alerts within 300 seconds. Alerts occur at threshold crossings and can recur after the active count drops below the threshold. Settings affect the next analysis run.

### Sources

- detector/intrusion_detector.py, DEFAULTS, Window.add, observe and event loop.
- detector/alert_manager.py, GUIDANCE.
- tests/test_detector.py, test_boundaries and test_correlation.

## Slide 09 — Advantages & security considerations

### Speaking script

The modular architecture keeps packet parsing, detection, alert construction and reporting separate, which helps explain and extend behavior. A rule alert states what count crossed what threshold, and scan history preserves the context for later review. Multiple file formats and the packet-origin page broaden the evidence an analyst can inspect. The limitations are equally important. Thresholds require baseline knowledge, and legitimate bursts, retransmissions or shared NAT addresses can trigger alerts. An attacker can remain below the thresholds or use behavior outside the defined rules. The offline application does not provide continuous live monitoring or enforcement. It lacks stream reassembly, full payload inspection and cross-scan correlation. Packet origin means observed addresses rather than verified real-world attribution. The separate Random Forest module requires supported flow features, and benchmark performance cannot establish deployed effectiveness. File-size and record limits also do not guarantee safe resource use for arbitrary hostile inputs.

### Sources

- README.md, Limitations and future scope; Machine learning; Packet Origin.
- detector/intrusion_detector.py; detector/packet_analyzer.py; detector/ml_detector.py.

## Slide 10 — Database & application modules

### Speaking script

SQLite separates scan-level records from individual alerts. The scans table stores an integer ID, creation time, label and JSON metadata. The alerts table stores the alert ID, a scan reference and JSON detail. The report functions consume summaries and alert evidence rather than maintaining a separate reports table. Packet and SSH parsers, detection and source correlation are separate modules. Packet-origin aggregates persist within scan metadata. The separate ML workflow stores a local model and evaluation artifacts outside packet-rule history. Original input uploads are not written into scan history. These details come from the inspected database manager and report generator.

### Sources

- database/db_manager.py: scans and alerts schema.
- utils/report_generator.py: csv_report and pdf_report.
- detector/origin_analyzer.py; detector/ml_detector.py.

## Slide 11 — Application dashboard | Actual screenshots

### Speaking script

These are screenshots of the actual running application, not mockups. The screen used the default Demo preview, which reads the project’s synthetic packet CSV and SSH log without saving a new history entry. The KPI cards show 481 accepted packets, 120 outside matching packet windows, five suspicious events and one critical alert. The distributions show packet protocols and the five rule categories, including the correlation alert. The timeline displays actual counts from the synthetic timestamps, including the constructed bursts. The three excerpts preserve the captured application content. At this browser width some application labels truncate, so the slide captions identify the panels without altering the screenshots. Recent alerts appear below the timeline in the application and the next slide includes their real capture alongside verified cases. For a live demonstration, run the Streamlit command listed in the notes document.

### Sources

- app.py, initial demo preview and dashboard rendering.
- data/sample_traffic.csv; data/sample_auth.log.
- Real browser captures in .presentation_build/dashboard*.png, 15 December 2026.

## Slide 12 — Results | Verified synthetic scenarios

### Speaking script

I executed the detector directly on isolated subsets of the supplied synthetic demo. The normal subset contains 120 packet records and returns no alerts. The 23-packet port-diversity subset produces Port scan. The 112-packet SYN subset produces SYN flood. The 226-packet UDP burst produces DoS-like traffic. The 12-record SSH log contains eight failures and four accepted logins, and it produces Brute force. In the combined run the same source generates both a port-scan and a brute-force alert, adding the Suspicious IP correlation alert for five alerts overall. The screenshot is the actual recent-alert list. Separately, all 20 existing project tests passed, including boundaries, capture formats, persistence, ML behavior, origin analysis and reporting. These tests establish implemented behavior for selected cases. They do not estimate real-world detection accuracy, recall or throughput. I did not rerun benchmark model training for this presentation.

### Sources

- .presentation_build/verified_evidence.json, direct detector execution on source-separated demo subsets.
- tests/test_detector.py, test_demo, test_boundaries and test_correlation.
- Executed: .venv/Scripts/python.exe -m unittest discover -s tests -v, 20 tests, OK, 15 December 2026.
- data/generate.py documents the synthetic construction.

## Slide 13 — Limitations & future scope

### Speaking script

Future work starts from what the code already implements. Because Random Forest classification is already present, machine learning is not wholly future scope. The next research step is a more rigorous evaluation of the current module, independent benchmark testing and exploration of anomaly models. Benchmark feature overlap needs explicit attention, and future experiments should report the data split and the meaning of every metric. Engineering extensions include continuous packet capture, threat-intelligence enrichment and additional authentication log formats. Event correlation could expand beyond the same-source, same-scan rule to distributed evidence and longer histories. Improved alert prioritization could incorporate asset context and analyst feedback. In conclusion, NetShield demonstrates an end-to-end educational workflow: accept recorded evidence, apply understandable rules, preserve findings and support investigation through visualizations and reports. Its value is a traceable prototype for learning and extension.

### Sources

- README.md; detector/ml_detector.py; detector/intrusion_detector.py.
- models/random_forest.json: current saved binary model uses KDD / NSL-KDD. Saved benchmark metrics were inspected but not independently rerun or presented as new results.

## Slide 14 — Conclusion & references

### Speaking script

NetShield demonstrates a complete educational workflow for recorded network and SSH evidence. It accepts inputs, applies explainable rules, saves findings and supports review through charts and reports. Its separate Random Forest module and packet-origin page extend the investigation tools while retaining important limits on interpretation. The references listed on the slide include official Scapy, Streamlit and Wireshark documentation, Denning’s 1987 intrusion-detection model and the 2009 anomaly-detection survey by Chandola and colleagues. Thank you. I welcome questions about the implementation, threshold semantics and the verified synthetic examples.

### Sources

- https://scapy.readthedocs.io/en/stable/
- https://docs.streamlit.io/
- https://www.wireshark.org/docs/wsug_html_chunked/
- Denning, D. E. (1987). An Intrusion-Detection Model. IEEE Transactions on Software Engineering, SE-13(2), 222–232. https://doi.org/10.1109/TSE.1987.232894
- Chandola, V., Banerjee, A., & Kumar, V. (2009). Anomaly detection: A survey. ACM Computing Surveys, 41(3), Article 15, 1–58. https://doi.org/10.1145/1541880.1541882
- Documentation and bibliographic records verified online on 15 December 2026.
