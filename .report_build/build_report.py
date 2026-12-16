from pathlib import Path
from copy import deepcopy
from zipfile import ZipFile, ZIP_DEFLATED
from lxml import etree as E
from PIL import Image, ImageDraw, ImageFont
import json, hashlib, re

ROOT=Path(__file__).resolve().parent.parent
OUT=ROOT/'NetShield_Dhiraj_Yadav_26212021115.docx'
REF=Path(r'C:\Users\User\Downloads\Optimus_Alok_26212031127.docx')
NS={'w':'http://schemas.openxmlformats.org/wordprocessingml/2006/main'}
W='{'+NS['w']+'}'
z=ZipFile(REF); parts={n:z.read(n) for n in z.namelist()}; tree=E.fromstring(parts['word/document.xml']); body=tree.find(W+'body'); old=list(body); ps=body.findall(W+'p')
patterns={'body':ps[23], 'h1':ps[89], 'h2':ps[90], 'chapter':ps[88], 'front':ps[22], 'sign':ps[18], 'toc':ps[35], 'tocmain':ps[34]}
sect=deepcopy(body.find(W+'sectPr'))
for c in list(body):body.remove(c)
page=1
def para(text,role='body'):
    src=patterns[role]; p=E.Element(W+'p'); pr=src.find(W+'pPr')
    if pr is not None:
        pr=deepcopy(pr)
        for q in pr.findall(W+'sectPr')+pr.findall(W+'pageBreakBefore'):pr.remove(q)
        p.append(pr)
    r=E.SubElement(p,W+'r'); rp=src.find('.//'+W+'rPr')
    if rp is not None:r.append(deepcopy(rp))
    for i,line in enumerate(text.split('\n')):
        if i:E.SubElement(r,W+'br')
        t=E.SubElement(r,W+'t');t.text=line;t.set('{http://www.w3.org/XML/1998/namespace}space','preserve')
    if role in ('toc','tocmain'):
        ppr=p.find(W+'pPr')
        tabs=ppr.find(W+'tabs')
        if tabs is not None:ppr.remove(tabs)
        tabs=E.SubElement(ppr,W+'tabs');tab=E.SubElement(tabs,W+'tab');tab.set(W+'val','right');tab.set(W+'leader','dot');tab.set(W+'pos','8936')
        for t in r.findall(W+'t'):
            if '    ' in (t.text or ''):
                title,number=t.text.rsplit('    ',1);t.text=title;E.SubElement(r,W+'tab');E.SubElement(r,W+'t').text=number
        if re.match(r'^\d+\.\d',text):
            bold=r.find('.//'+W+'b')
            if bold is not None:bold.set(W+'val','0')
    body.append(p);return p
def br():
    global page
    p=E.SubElement(body,W+'p');r=E.SubElement(p,W+'r');b=E.SubElement(r,W+'br');b.set(W+'type','page');page+=1
def heading(n,title,cont=False):
    para('CHAPTER '+str(n)+(' (continued)' if cont else ''),'chapter');para(title.upper(),'h1')
def h(t):para(t,'h2')
def table(headers, rows, widths=None):
    t=E.SubElement(body,W+'tbl'); pr=E.SubElement(t,W+'tblPr'); tw=E.SubElement(pr,W+'tblW');tw.set(W+'w','8936');tw.set(W+'type','dxa')
    borders=E.SubElement(pr,W+'tblBorders')
    for edge in ['top','left','bottom','right','insideH','insideV']:
        q=E.SubElement(borders,W+edge);q.set(W+'val','single');q.set(W+'sz','4');q.set(W+'color','9BAAB5')
    grid=E.SubElement(t,W+'tblGrid'); widths=widths or [8936//len(headers)]*len(headers)
    for width in widths:E.SubElement(grid,W+'gridCol').set(W+'w',str(width))
    for i,row in enumerate([headers]+rows):
        tr=E.SubElement(t,W+'tr');trpr=E.SubElement(tr,W+'trPr');E.SubElement(trpr,W+'cantSplit')
        if i==0:E.SubElement(trpr,W+'tblHeader')
        for val,width in zip(row,widths):
            tc=E.SubElement(tr,W+'tc');tcp=E.SubElement(tc,W+'tcPr');w=E.SubElement(tcp,W+'tcW');w.set(W+'w',str(width));w.set(W+'type','dxa')
            if i==0:E.SubElement(tcp,W+'shd').set(W+'fill','E6EDF3')
            p=E.SubElement(tc,W+'p');ppr=E.SubElement(p,W+'pPr');sp=E.SubElement(ppr,W+'spacing');sp.set(W+'after','70');sp.set(W+'before','70')
            r=E.SubElement(p,W+'r');rp=E.SubElement(r,W+'rPr');f=E.SubElement(rp,W+'rFonts');f.set(W+'ascii','Times New Roman');f.set(W+'hAnsi','Times New Roman');E.SubElement(rp,W+'sz').set(W+'val','21')
            if i==0:E.SubElement(rp,W+'b')
            E.SubElement(r,W+'t').text=str(val)
    para('')

# Cover retains the supplied reference's institution, emblem and direct formatting.
repl={'Optimus – Autonomous DevOps & Developer Career Platform':'NetShield – Network Intrusion Detection and Threat Monitoring System','M.Tech. in Advanced Computing':'M.Tech. in Information Security','Alok Kumar Panda':'Dhiraj Yadav','26212031127':'26212021115'}
for i in range(10):
    p=deepcopy(ps[i])
    for t in p.iter(W+'t'):
        if t.text:
            for a,b in repl.items():t.text=t.text.replace(a,b)
    body.append(p)
p=deepcopy(ps[12]);body.append(p)
br()
para('MAULANA AZAD NATIONAL INSTITUTE OF TECHNOLOGY, BHOPAL','chapter');para('CANDIDATE’S DECLARATION','front')
para('I hereby declare that the project report entitled “NetShield – Network Intrusion Detection and Threat Monitoring System”, submitted to the Department of Computer Science and Engineering, Maulana Azad National Institute of Technology, Bhopal, in partial fulfilment of the requirements for the degree of Master of Technology in Information Security, describes the project implementation and its documented evaluation.')
para('The report distinguishes implemented features, saved experimental results and proposed future work. Sources used for the implementation and evaluation are identified in the references.')
para('Dhiraj Yadav\n(Scholar No. 26212021115)','sign');para('Date: ____________________')
br();para('ABSTRACT','front')
para('NetShield is an offline network intrusion detection and threat monitoring prototype developed for Information Security. It brings recorded packet traffic, SSH authentication events, rule alerts and machine learning results into a single analyst workspace. Its purpose is to make suspicious activity reviewable through timestamps, source addresses, threshold evidence and downloadable reports. [1, 2]')
para('The application uses Streamlit for the interface, Scapy for capture parsing, Pandas for tabular processing, Plotly for visualisation and SQLite for scan history. A sliding-window detector identifies port diversity, SYN bursts, high packet volume and repeated failed SSH logins. A correlation rule links primary alerts from the same source. A separate Random Forest pipeline supports UNSW-NB15 and KDD/NSL-KDD feature tables. Benchmark labels, packet-rule alerts and model predictions are kept conceptually distinct. [1–4]')
para('The saved UNSW-NB15 binary evaluation contains 175,341 training rows and 82,332 testing rows. It records 90.15% accuracy, 97.64% suspicious-class recall and a 19.03% false-positive rate. The high recall is accompanied by a substantial normal-traffic review burden. In addition, 8,541 testing rows have complete feature values present in training, which limits conclusions about generalisation. [5]')
para('The report explains requirements, architecture, storage, rule algorithms, machine learning, packet-origin inspection and verification. The system analyses local evidence and does not provide live capture or automatic blocking. Future development should prioritise independent evaluation, parser isolation, retention controls and threshold tuning.')
br();para('ACKNOWLEDGEMENT','front')
para('I thank the Department of Computer Science and Engineering, Maulana Azad National Institute of Technology, Bhopal, for the academic environment and resources supporting this Information Security project.')
para('I acknowledge the developers and maintainers of the open-source software used in NetShield, including Python, Streamlit, Scapy, Pandas, Plotly and scikit-learn. Their documentation and tools made it possible to build a practical interface for reviewing network evidence.')
para('I also acknowledge the researchers and institutions responsible for the benchmark datasets used in the project. I am grateful to my classmates and family for their encouragement during the preparation of this report.')
para('Dhiraj Yadav\n(Scholar No. 26212021115)','sign')
br();para('TABLE OF CONTENTS','front')
toc=[('1. Introduction',7),('1.1 Background and motivation',7),('1.2 Problem statement and objectives',7),('1.3 Scope of the project',7),('2. Requirements and Analyst Workflows',8),('2.1 Functional requirements',8),('2.2 Quality requirements and analyst journey',8),('3. System Architecture',9),('3.1 Processing layers and data flow',9),('3.2 Separation of analysis modes',10),('3.3 Trust boundaries and evidence handling',10),('4. Database Design and Data Handling',11),('4.1 Scan history and alert records',11),('4.2 Input formats and validation',11),('5. Rule-Based Intrusion Detection',12),('5.1 Sliding windows and default rules',12),('5.2 Correlation and worked examples',13),('5.3 Meaning of matched packet counts',13)]
for name,num in toc:para(f'{name}    {num}','tocmain' if name[1:2]=='.' else 'toc')
br();para('CONTENTS (continued)','front')
for name,num in [('6. Machine Learning for Intrusion Detection',14),('6.1 Dataset preparation and feature control',14),('6.2 Model configuration and prediction',14),('6.3 Saved evaluation results',15),('6.4 Interpretation and validity limits',15),('7. Dashboard, Packet Origin and Reports',16),('7.1 Analyst interface and source inspection',16),('7.2 Reporting and evidence continuity',17),('7.3 Dataset labels and prediction exports',17),('8. Implementation and Verification',18),('8.1 Environment and module organisation',18),('8.2 Test approach and demonstration',18),('8.3 Verification scenarios and acceptance criteria',19),('9. Limitations and Future Work',20),('9.1 Technical and evaluation limitations',20),('9.2 Development priorities',20),('10. Conclusion and References',21),('10.1 Project contribution',21),('10.2 References',21)]:para(f'{name}    {num}','tocmain' if name[1:2]=='.' else 'toc')
para('Abbreviations: IDS — Intrusion Detection System; PCAP — Packet Capture; SSH — Secure Shell; SYN — TCP connection initiation flag; FPR — False-Positive Rate; ML — Machine Learning.','body')
br();heading(1,'Introduction')
h('1.1 Background and motivation')
para('Network records become useful for security analysis when individual events can be related to time, source and surrounding activity. One TCP connection may be ordinary; many destination ports contacted by one source within a short interval may require investigation. Repeated failed SSH logins add a different kind of evidence. NetShield combines these observations in an offline workspace that supports review rather than immediate enforcement. [1, 2]')
para('The project is relevant to Information Security because it addresses visibility, evidence interpretation and the limits of automated decisions. A detector must explain what triggered an alert and preserve enough context for an analyst to check alternative explanations. The interface therefore presents rule thresholds, timestamps, severity and evidence alongside traffic summaries.')
h('1.2 Problem statement and objectives')
para('Packet captures, authentication logs and benchmark flow tables use different representations. Reviewing them separately makes it difficult to reproduce an analysis or distinguish a supplied attack label from a prediction. NetShield addresses this problem through explicit input modes, repeatable rules, persistent scan summaries and a separate model evaluation workflow.')
para('The objectives are to parse supported local files; detect selected patterns using configurable windows; associate alerts with their source and evidence; retain scan history; classify supported benchmark features with a Random Forest; and export results for review. Detection quality is assessed using class metrics and false positives rather than accuracy alone. [1–5]')
h('1.3 Scope of the project')
para('The implementation covers offline analysis, synthetic demonstrations, saved machine learning evaluation and a local web interface. It does not include live packet capture, inline prevention, endpoint agents or a production incident response service. Packet-origin views describe observed addresses and link metadata; they do not identify the person behind an event.')
br();heading(2,'Requirements and Analyst Workflows')
h('2.1 Functional requirements')
table(['Analyst goal','Required behaviour'],[['Inspect traffic','Read PCAP, PCAPNG and validated packet CSV inputs.'],['Review authentication','Parse supported SSH success and failure records.'],['Identify patterns','Apply configurable rules and display evidence.'],['Use benchmark data','Summarise labels or run a compatible saved model.'],['Revisit evidence','Store scan metadata and alert details in SQLite.'],['Share findings','Export CSV and PDF summaries.']],[2500,6436])
para('The analyst should be able to change detection settings before an analysis, inspect source addresses and filter alerts by rule or severity. A saved scan must retain the settings that produced it so that later review can interpret the thresholds correctly. The machine learning page separately supports training, evaluation and prediction. [1, 3, 4]')
h('2.2 Quality requirements and analyst journey')
para('The interface should distinguish preview data from persisted scans and identify the selected report source. Input errors should produce a useful message rather than silently changing analysis mode. Timestamps are normalised for consistent ordering, and malformed records are skipped only where recovery is supported. Large uploads require explicit limits and cautious resource handling.')
para('A typical workflow begins by uploading traffic and an optional authentication log. The analyst runs analysis, reviews summary counts, checks each alert’s evidence and compares the source with Packet Origin. Scan History reopens the saved summary, and Reports exports the selected evidence. For benchmark classification, the analyst instead supplies a compatible training/testing pair or a prediction file to Machine Learning. [1]')
br();heading(3,'System Architecture')
h('3.1 Processing layers and data flow')
para('NetShield is a local Python application. Streamlit manages navigation, uploads and session state. Parser modules transform uploaded bytes into structured packet records, authentication events or dataset profiles. The rule engine consumes packet and log events, while a separate machine learning pipeline consumes benchmark feature tables. SQLite stores traffic-scan history; local model files store the trained estimator and evaluation metadata. [1–4]')
table(['Layer','Principal responsibility'],[['Interface: app.py','Dashboard, Traffic Analyzer, Intrusion Alerts, Log Analyzer, Scan History, Reports, Machine Learning and Packet Origin.'],['Parsing and profiling','Decode supported captures, validate packet fields, parse SSH logs and recognise dataset schemas.'],['Analysis','Apply sliding-window rules; train or apply a schema-compatible Random Forest.'],['Persistence','Store scan metadata and alerts; save model and evaluation files.'],['Presentation','Build charts, evidence previews and CSV/PDF downloads.']],[2650,6286])
para('The traffic path is: upload → format identification → parsing → time ordering → rule evaluation → summary and origin aggregation → optional persistence → review and export. The model path is: benchmark table → schema validation → fitted preprocessing → Random Forest → predictions and optional evaluation. This distinction prevents a benchmark label from being treated as a packet-level detection.')
para('Processing occurs on local files. The observed source-to-destination diagram represents endpoints in the evidence. No DNS lookup, traceroute or external geolocation service is required. [1]')
br();heading(3,'System Architecture',True)
h('3.2 Separation of analysis modes')
para('Packet analysis requires timestamped records containing observed source and destination addresses. The detector can therefore group activity by source and compute counts within time windows. Benchmark feature tables have a different purpose: they describe already summarised connections and may omit source addresses. The implementation profiles recognised tables without inventing packet-level events. [1, 3, 4]')
table(['Mode','Evidence produced','Interpretation'],[['Packet rules','Threshold crossings and contributing packets','A pattern merits review.'],['Dataset overview','Category counts and labeled suspicious rows','Labels were supplied in the dataset.'],['ML prediction','Predicted class and model score','The fitted model assigns a class.'],['Model evaluation','Confusion matrix and class metrics','Predictions are compared with supplied labels.']],[2100,3400,3436])
h('3.3 Trust boundaries and evidence handling')
para('An uploaded file enters a parser and can consume memory or computation. Capture and text validation reduce ordinary input errors, but they do not establish that an arbitrary hostile file is safe. A disposable isolated environment is appropriate for unknown evidence. Original uploads are not stored in traffic-scan history; retained summaries nevertheless include sensitive addresses and timestamps. [1]')
para('Only locally generated model artifacts should be loaded. A joblib model is a serialised Python object, so a replacement file from an unknown source should not be treated as ordinary data. Training replaces the active local model, and later prediction files must match its schema. [1, 4]')
para('The architecture leaves final interpretation with the analyst. Shared addresses, retransmissions, authorised scanning and short legitimate bursts can all explain rule matches. Severity determines review priority; heuristic confidence is not a measured probability of malicious activity.')
br();heading(4,'Database Design and Data Handling')
h('4.1 Scan history and alert records')
para('SQLite provides two principal tables. The scans table contains id, created, label and metadata. The alerts table contains id, scan and detail, with an index on scan. Metadata and alert details are JSON-encoded. A save operation inserts a scan and its associated alert records within a database transaction. History lists scans in descending identifier order. [3]')
table(['Stored item','Purpose'],[['Scan identity and time','Identify an analysis and its creation time.'],['Metrics and settings','Retain totals and the rule configuration used.'],['Protocol and timeline summaries','Reconstruct the saved dashboard view.'],['Alert details','Retain rule, severity, source and evidence.'],['Optional source metadata','Retain origin aggregates and dataset previews.']],[3100,5836])
para('The scan column associates each alert with its scan. Although the table declares a REFERENCES relationship, application-level association and transaction handling remain important; the implementation does not explicitly enable SQLite foreign-key enforcement in the connection routine. Model predictions are managed separately from traffic history. [3, 4]')
h('4.2 Input formats and validation')
para('Packet CSV expects timestamp, src_ip, dst_ip, src_port, dst_port, protocol, flags and length. Supported aliases and extra fields are accepted. Literal IPv4/IPv6 addresses, valid transport ports and positive lengths are checked. Authentication parsing supports accepted and failed password/publickey SSH records. PCAP and PCAPNG decoding supports common link types. [1]')
para('Each upload is limited to 100 MiB. Capture, packet CSV and SSH paths also have a two-million-record cap. Generic CSV overview uses chunked reads and limited previews; these controls do not guarantee bounded resource use for every input. Missing required headers, unreadable files and empty usable results should produce clear errors. [1]')
br();heading(5,'Rule-Based Intrusion Detection')
h('5.1 Sliding windows and default rules')
para('The detector sorts packet and authentication events by timestamp. For each source and rule, a queue retains events within the configured interval. Events older than the lower boundary are removed before the current event is counted. Both endpoints of the active interval are included. This supports repeatable threshold evaluation on recorded evidence. [2]')
table(['Rule','Default threshold','Severity'],[['Port scan','20 distinct destination port numbers in 10 seconds','Medium'],['SYN flood','100 SYN packets without ACK in 5 seconds','High'],['DoS-like traffic','200 packets in 1 second','Critical'],['Brute force','5 failed SSH logins in 60 seconds','High'],['Suspicious IP','2 primary alerts in 300 seconds','High']],[2200,5136,1600])
para('The port-scan rule counts distinct destination port numbers across destinations. It does not count distinct hosts, and a port number alone does not imply risk. The SYN rule checks the presence of SYN and absence of ACK. The volume rule counts accepted packet records; it does not measure application availability. The authentication rule uses failed logins only. [2]')
para('An alert fires when a source crosses from below threshold to the configured count. Continued activity above threshold contributes evidence without generating an alert for every new event. A later alert becomes possible when the active count first falls below the threshold and then crosses it again. The recorded timestamp is the crossing time.')
para('Positive integer thresholds and window sizes are required. Changes take effect on the next analysis, so saved results remain associated with the settings used when they were produced. [1, 2]')
br();heading(5,'Rule-Based Intrusion Detection',True)
h('5.2 Correlation and worked examples')
para('Primary alerts are passed to a second window for the same source. Two primary alerts in 300 seconds produce a Suspicious IP correlation alert under default settings. The correlation alert does not feed itself back into that count. Correlation is limited to the current scan, so events in separately saved scans are not joined automatically. [2]')
para('In the saved synthetic demonstration, source 198.51.100.1 reaches 20 distinct destination ports in 10 seconds and later reaches five failed SSH logins in 60 seconds. The second primary alert also crosses the correlation threshold. A separate source, 198.51.100.2, demonstrates the SYN rule, and 198.51.100.3 demonstrates the packet-volume rule. These are deliberately constructed examples, not observations from a production network. [6]')
table(['Demonstration','Saved observation'],[['Packet input','481 accepted packets'],['SSH input','12 authentication records'],['Matching packet union','361 packets'],['Outside matching windows','120 packets'],['Alerts','5 total: port scan, brute force, correlation, SYN flood and DoS-like traffic']],[3000,5936])
h('5.3 Meaning of matched packet counts')
para('The flagged-packet set is the union of packet rows contributing to matching windows, including the build-up to a crossing and sustained activity afterward. A packet is counted once even if it contributes to more than one rule. Thus 481 − 361 = 120 packets fall outside the matched union in the saved demonstration. [2, 6]')
para('The interface may call this remainder “Normal packets”, but it means unmatched by these rules. It is not proof of benign behaviour. Likewise, a matching packet is evidence for a selected pattern rather than proof of intrusion. An analyst should compare the activity with approved scanning schedules, service behaviour and host authentication records.')
br();heading(6,'Machine Learning for Intrusion Detection')
h('6.1 Dataset preparation and feature control')
para('The machine learning workflow recognises UNSW-NB15 and KDD/NSL-KDD schemas. It supports binary classification and attack-category classification. A training/testing pair must use a compatible schema, and the active saved model determines the feature layout required for prediction. Category classes come from the supplied labels. [1, 4]')
para('For UNSW-NB15, the implementation allows 42 traffic features and excludes id, label and attack_cat. Numeric imputation and categorical encoding are fitted using training data only. Unseen category values receive −1. This separation prevents the test split from determining preprocessing values, while feature exclusion reduces direct label leakage. [1, 4]')
para('Headerless KDD files use the standard 41-feature order, followed by an optional attack label and optional difficulty score. Headered KDD files are also supported. The first data row is preserved, and difficulty and labels are excluded from model features. Binary labels map normal to Normal and attack names to Suspicious. Test-only attack subtypes remain visible in evaluation even when they were absent from training. [1, 4]')
h('6.2 Model configuration and prediction')
para('The saved Random Forest configuration uses 120 trees, maximum depth 20, minimum leaf size 2, balanced-subsample class weights, two worker threads and random seed 42. It combines decisions from multiple trees. The configuration constrains model growth and makes a repeated run under comparable inputs more reproducible. [1, 4]')
para('Prediction can run on unlabeled compatible feature tables. The interface previews predicted suspicious rows and exports all predictions. Forest importance summarises model-wide feature use. Per-row replacement sensitivity substitutes each feature with its training median or mode and measures the score change. This is approximate sensitivity analysis; correlated features limit causal interpretation, and model scores are uncalibrated. [1, 4]')
br();heading(6,'Machine Learning for Intrusion Detection',True)
h('6.3 Saved evaluation results')
para('The following values are taken from the saved UNSW-NB15 binary evaluation in models/random_forest.json. They describe that recorded experiment; no new training run is claimed for preparation of this report. Training used 175,341 rows, and evaluation used 82,332 rows. [5]')
table(['Actual class','Predicted Normal','Predicted Suspicious'],[['Normal','29,959','7,041'],['Suspicious','1,071','44,261']],[3100,2918,2918])
table(['Metric','Saved result'],[['Accuracy','90.15%'],['Suspicious precision','86.28%'],['Suspicious recall','97.64%'],['Suspicious F1 score','91.61%'],['False-positive rate','19.03%'],['Testing rows also present in training by full feature values','8,541']],[6500,2436])
h('6.4 Interpretation and validity limits')
para('Treating Suspicious as the positive class, precision is TP/(TP+FP), recall is TP/(TP+FN), F1 is 2TP/(2TP+FP+FN), and FPR is FP/(FP+TN). The matrix yields 44,261 true positives, 7,041 false positives, 1,071 false negatives and 29,959 true negatives. These counts sum to 82,332. [5]')
para('High recall means that most supplied suspicious examples were detected. The 7,041 false positives among 37,000 normal examples create a substantial review burden. Complete-feature overlap affects approximately 10.37% of testing rows and may make the evaluation optimistic. Results on these benchmark splits do not establish performance on a deployed network. Independent data, overlap controls and operational false-alarm analysis are needed before broader claims.')
br();heading(7,'Dashboard, Packet Origin and Reports')
h('7.1 Analyst interface and source inspection')
para('The dashboard presents totals, protocol distribution, time-based traffic and recent alerts for the active scan. Plotly charts support hover inspection, zoom and alternative timeline groupings. Intrusion Alerts filters results by source, rule and severity. Scan History restores previously saved summaries. The offline badge describes operating mode, rather than an active traffic feed. [1]')
para('Packet Origin groups accepted packets by observed source address. It retains counts, first and last timestamps, destinations, protocols, destination ports, matching rules and available link metadata. Source search operates across the complete list, while paged previews limit screen size. Origin CSV exports all matching sources. Aggregate counts cover all accepted packets, whereas packet evidence samples retain the first 1,000 accepted packets. [1]')
table(['Observed field','What it can support','Important limit'],[['Source IP','Grouping records by captured address','NAT, proxies and spoofing affect attribution.'],['Ethernet MAC','Link-level association at the capture point','May identify a forwarding router.'],['TTL / hop limit','Review of captured header values','Does not establish original TTL or travelled hops.'],['Destination endpoints','Observed communication relationships','Does not reconstruct intermediate routing.']],[2100,3400,3436])
para('UNSW-NB15 and KDD feature splits used by the model do not provide source IP addresses for this view. The application therefore cannot infer packet origin from those feature tables. Geographic location, device ownership and real-world identity are outside the evidence provided. [1]')
br();heading(7,'Dashboard, Packet Origin and Reports',True)
h('7.2 Reporting and evidence continuity')
para('Reports offers CSV and PDF downloads for the selected traffic scan or machine learning result. Report filenames include a content identifier so that successive uploads remain distinguishable. Traffic reports contain summary values, category counts where applicable, rule alerts and available evidence rows. The original uploaded filename is retained in newer scan metadata. [1]')
para('An analyst should select the intended report source before export. After opening a stored scan in Scan History, Reports uses that scan’s saved metadata. Machine learning results become available after visiting the Machine Learning page. Prediction-only reporting excludes metrics from earlier evaluations, avoiding an inaccurate association between new predictions and old test results. [1]')
h('7.3 Dataset labels and prediction exports')
para('Dataset profiling displays the first 100 suspicious labeled flows found in original file order, including rows after the first read chunk. These rows are supplied-label evidence. They are not newly detected packets or newly generated predictions. Older saved scans may require re-analysis to populate this preview. [1]')
para('The machine learning page has a separate full-prediction CSV export. A report preview containing 100 rows should not be mistaken for the complete prediction output. The same distinction applies to packet previews, which are intentionally smaller than the underlying analysis. A clear report identifies the dataset, mode and scope of included evidence.')
table(['Export','Review purpose'],[['Traffic CSV / PDF','Review aggregate traffic results and rule evidence.'],['Origin CSV','Inspect all matching observed source aggregates.'],['Labeled evidence CSV','Inspect previewed dataset rows with supplied labels.'],['Full ML predictions CSV','Review every generated model prediction.'],['Evaluation JSON','Retain metrics, class order, matrix and dataset identifiers.']],[3400,5536])
br();heading(8,'Implementation and Verification')
h('8.1 Environment and module organisation')
para('The project runs as a Python Streamlit application. Its documented Windows setup creates a virtual environment, installs requirements and starts the interface with python -m streamlit run app.py. A local browser connects to the Streamlit service. The machine learning training script provides a command-line alternative for rebuilding the default model from explicit training and testing paths. [1]')
table(['Module or artifact','Role'],[['app.py','Navigation, uploads, active analysis and interface orchestration.'],['detector/','Packet and log parsing, dataset profiling, rules, origin analysis and ML support.'],['database/db_manager.py','SQLite save, history and load operations.'],['utils/','Theme, branding and report generation.'],['tests/','Detector, model, KDD, origin and reporting checks.'],['models/ and reports/','Saved estimators, evaluation metadata and exported results.']],[3200,5736])
h('8.2 Test approach and demonstration')
para('The repository includes unittest suites for detector behaviour, machine learning, KDD compatibility, origin analysis and reporting. The documented command is python -m unittest discover -s tests -v. This report describes the existing suites and saved evidence; it does not claim that a new full test run was performed while authoring the document. [1, 7]')
para('The saved demonstration evidence records normal traffic, port diversity, SYN activity, a high-volume burst and failed SSH logins. Each synthetic case has a recorded expected and observed result. The combined inputs produce the five alerts described in Chapter 5. These checks establish selected examples of implemented behaviour, rather than a measured detection rate on naturally occurring traffic. [6]')
br();heading(8,'Implementation and Verification',True)
h('8.3 Verification scenarios and acceptance criteria')
table(['Scenario','Check','Expected observation'],[['Window boundary','Place events exactly at and just outside the interval.','Inclusive endpoint behaviour matches the configured rule.'],['Rule re-arming','Cross threshold, let the count fall and cross again.','One alert per crossing; a new crossing can alert.'],['Packet union','Make one packet contribute to multiple rules.','Matched total counts that packet once.'],['Schema separation','Upload a benchmark table without packet fields.','Dataset mode is used without inventing source evidence.'],['Train/test control','Inspect fitted preprocessing and excluded columns.','Training-only fit; labels and identifiers excluded.'],['History continuity','Save and reopen a scan.','Settings, metrics and alert association are retained.'],['Report source','Export a new prediction-only result.','Earlier evaluation metrics are omitted.'],['Origin interpretation','Inspect MAC and TTL fields.','Observed values are shown without identity claims.']],[2000,3300,3636])
para('These are acceptance criteria for further verification. They should be executed using small deterministic fixtures and compared with the expected outcome. An execution log should identify the input, settings, software version, result and any failure. No universal pass rate is inferred from the presence of test files. [7]')
para('For model validation, compare predictions with a reserved labelled split and report per-class support, precision, recall, F1 and confusion counts. Evaluate false positives separately because normal examples dominate many operational workloads. A later study should use independent collection periods and examine complete-feature duplication before interpreting improvements over the saved result. [4, 5]')
br();heading(9,'Limitations and Future Work')
h('9.1 Technical and evaluation limitations')
para('Threshold rules cover a small set of patterns. Low-rate scanning, distributed activity and attacks without the selected indicators may remain unmatched. Legitimate maintenance, shared NAT addresses and retransmissions may trigger alerts. A SYN burst is not evidence that a service failed, and a failed login does not identify an account compromise. [1, 2]')
para('The parser does not perform full stream reassembly or deep payload inspection. Encapsulation, fragmentation, IPv6 extensions and truncated captures can hide fields or end parsing early. File-size and record limits help manage normal workloads, but large or hostile files can still consume significant resources. Live capture and automatic network enforcement are absent. [1]')
para('Machine learning depends on supported feature schemas and the representativeness of the labelled data. The supplied UNSW features are not extracted from raw captures by this project. Class imbalance, duplicate feature rows and test-only categories affect interpretation. The saved false-positive rate and feature overlap require explicit attention before any deployment claim. [1, 4, 5]')
h('9.2 Development priorities')
para('The first priority is stronger evaluation: use independent datasets or collection periods, quantify overlap, retain class-level metrics and compare review burden at different decision thresholds. Threshold tuning should be performed on separate validation data so that the final test set remains reserved for evaluation.')
para('The next priorities are isolated parser workers, resource controls, database retention and deletion features, richer authentication formats and reproducible experiment records. Additional work could introduce cross-scan correlation with explicit time and identity assumptions. Live capture would require a separate design for privileges, buffering and evidence handling. These are proposed extensions, not implemented features. [1]')
br();heading(10,'Conclusion and References')
h('10.1 Project contribution')
para('NetShield combines offline packet review, SSH event analysis, explainable threshold alerts and benchmark classification in one Information Security project. Its main contribution is a traceable workflow from local input to reviewable evidence and export. The saved model achieves high suspicious-class recall, while its false-positive rate and training/test overlap show why accuracy alone is insufficient. The prototype provides a basis for further controlled evaluation and practical study of intrusion detection.')
h('10.2 References')
refs=[
'[1] NetShield project README.md. Local project documentation: objectives, setup, architecture, formats, limitations, machine learning, KDD support, Packet Origin and reporting.',
'[2] NetShield detector/intrusion_detector.py and detector/alert_manager.py. Local implementation of sliding-window detection, correlation and alert evidence.',
'[3] NetShield database/db_manager.py and app.py. Local implementation of scan persistence, stored metadata and analysis orchestration.',
'[4] NetShield detector/ machine learning implementation and train_model.py. Local model preparation, schema handling, training, prediction and evaluation code.',
'[5] NetShield models/random_forest.json. Saved UNSW-NB15 Binary evaluation: 175,341 training rows, 82,332 testing rows, confusion matrix, metrics and feature overlap.',
'[6] NetShield .presentation_build/verified_evidence.json. Saved synthetic case outcomes, packet and authentication counts, and combined rule-alert evidence.',
'[7] NetShield tests/test_detector.py, test_ml.py, test_kdd.py, test_origin.py and test_reports.py. Repository verification suites; described as existing checks, without a new execution claim.'
]
for r in refs:
    p=para(r)
    for sz in p.findall('.//'+W+'sz'):sz.set(W+'val','21')
    sp=p.find('.//'+W+'spacing')
    if sp is not None:sp.set(W+'after','65')

# Keep source geometry and recurring page furniture; use continuous Arabic numbering.
for n in sect.findall(W+'pgNumType'):sect.remove(n)
num=E.SubElement(sect,W+'pgNumType');num.set(W+'fmt','decimal');num.set(W+'start','1')
body.append(sect)
parts['word/document.xml']=E.tostring(tree,xml_declaration=True,encoding='UTF-8',standalone=True)
for name,data in list(parts.items()):
    if name.startswith('word/header') and name.endswith('.xml'):
        rt=E.fromstring(data)
        for t in rt.iter(W+'t'):
            if t.text and 'Optimus' in t.text:t.text='NetShield – Network Intrusion Detection and Threat Monitoring System'
        parts[name]=E.tostring(rt,xml_declaration=True,encoding='UTF-8',standalone=True)
    if name=='docProps/core.xml':
        rt=E.fromstring(data)
        for node in rt:
            if E.QName(node).localname in ('creator','lastModifiedBy'):node.text='Dhiraj Yadav'
            if E.QName(node).localname=='title':node.text='NetShield – Network Intrusion Detection and Threat Monitoring System'
        parts[name]=E.tostring(rt,xml_declaration=True,encoding='UTF-8',standalone=True)
if 'word/settings.xml' in parts:
    settings=E.fromstring(parts['word/settings.xml']);uf=settings.find(W+'updateFields')
    if uf is None:uf=E.SubElement(settings,W+'updateFields')
    uf.set(W+'val','true');parts['word/settings.xml']=E.tostring(settings,xml_declaration=True,encoding='UTF-8',standalone=True)
with ZipFile(OUT,'w',ZIP_DEFLATED) as zz:
    for n,d in parts.items():zz.writestr(n,d)
contract=f'''Reference: {REF}\nSHA-256: {hashlib.sha256(REF.read_bytes()).hexdigest()}\nReference page count: 21; reference sections: 5.\nOutput: {OUT}\nRetain A4 portrait, margins top 1.00694, bottom .90278, left 1.125, right .9375 inches. Retain Times New Roman direct run formatting, 12 pt body, 13 pt subsection, 16 pt chapter heading, 15 pt front heading. Cover retains emblem and title component; topic, degree and author slots replaced. Guide/supervisor components removed. All chapter content, diagrams and screenshots from unrelated Optimus topic replaced by NetShield content. Source paragraph and run patterns cloned; charts/images from unrelated topic omitted. Source package opaque parts retained. All editable body text rebuilt into 21 intentional pages; retain final source section page geometry, header/footer; continuous Arabic pagination. Tables use source-like pale header fill and thin grid. Reference page patterns inspected via rendered contact sheet; new document requires Word PDF render and all-page review. Static contents use verified intended page map.\n'''
(ROOT/'.report_build/artifact.md').write_text(contract,encoding='utf8')
print(OUT);print('Intended pages:',page)
alltext=' '.join(tree.itertext())
for forbidden in ['Alok','Manisha','GUIDED BY','Supervisor','Advanced Computing','Optimus']:
    assert forbidden.lower() not in alltext.lower(),forbidden
print('Identity and guide-name checks passed')
