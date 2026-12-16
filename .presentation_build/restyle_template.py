from pathlib import Path
from copy import deepcopy
import re, json, hashlib
from pptx import Presentation
from pptx.util import Inches, Pt
from pptx.dml.color import RGBColor
from pptx.enum.text import PP_ALIGN
from pptx.oxml.xmlchemy import OxmlElement

ROOT=Path(__file__).resolve().parents[1]
SOURCE=Path(r'C:\Users\User\Downloads\project_ppt_revised.pptx')
prs=Presentation(SOURCE)
old=Presentation(ROOT/'NetShield_Project_Presentation.pptx')
src=list(prs.slides)
NAVY='23374F';INK='26313D';MUTED='667586';PALE='F2F4F6'
def sh(s,i):return next(x for x in s.shapes if x.shape_id==i)
def settext(s,i,text,size=None):
    a=sh(s,i);tf=a.text_frame
    samples=[deepcopy(p._p) for p in tf.paragraphs]
    for p in list(tf._txBody.findall('{http://schemas.openxmlformats.org/drawingml/2006/main}p')):tf._txBody.remove(p)
    for j,value in enumerate(text.split('\n')):
        proto=deepcopy(samples[min(j,len(samples)-1)])
        for child in list(proto):
            if child.tag.endswith('}r') or child.tag.endswith('}br') or child.tag.endswith('}fld'):proto.remove(child)
        r=OxmlElement('a:r')
        original=samples[min(j,len(samples)-1)].find('{http://schemas.openxmlformats.org/drawingml/2006/main}r')
        rp=original.find('{http://schemas.openxmlformats.org/drawingml/2006/main}rPr') if original is not None else None
        if rp is not None:r.append(deepcopy(rp))
        t=OxmlElement('a:t');t.text=value;r.append(t)
        end=proto.find('{http://schemas.openxmlformats.org/drawingml/2006/main}endParaRPr')
        if end is None:proto.append(r)
        else:proto.insert(list(proto).index(end),r)
        tf._txBody.append(proto)
    for p in tf.paragraphs:
        for r in p.runs:
            if r.font.color.type is None:r.font.color.rgb=RGBColor.from_string(INK)
        if size:
            p.font.size=Pt(size)
            for r in p.runs:r.font.size=Pt(size)
    return a
def textbox(s,text,x,y,w,h,size=18,color=INK,bold=False):
    a=s.shapes.add_textbox(Inches(x),Inches(y),Inches(w),Inches(h));tf=a.text_frame;tf.word_wrap=True
    tf.margin_left=tf.margin_right=0;tf.margin_top=tf.margin_bottom=0
    for i,l in enumerate(text.split('\n')):
        p=tf.paragraphs[0] if not i else tf.add_paragraph();p.text=l;p.font.name='Aptos';p.font.size=Pt(size);p.font.bold=bold;p.font.color.rgb=RGBColor.from_string(color);p.space_after=Pt(5)
    return a
def cards(s,title,vals):
    settext(s,3,title)
    for n,(head,body) in enumerate(vals):settext(s,7+n*3,head);settext(s,8+n*3,body)
def clone_base(source):
    s=prs.slides.add_slide(source.slide_layout)
    for a in list(s.shapes):s.shapes._spTree.remove(a._element)
    for a in source.shapes:s.shapes._spTree.insert_element_before(deepcopy(a._element),'p:extLst')
    s._element.get_or_add_cSld() if False else None
    return s
def clear_body(s):
    for a in list(s.shapes):
        if a.shape_id not in (3,4,5):a._element.getparent().remove(a._element)
def addtable(s,heads,rows,widths):
    a=s.shapes.add_table(len(rows)+1,len(heads),Inches(.7),Inches(1.9),Inches(sum(widths)),Inches(4.7));t=a.table
    for c,w in enumerate(widths):t.columns[c].width=Inches(w)
    for r,values in enumerate([heads]+rows):
        for c,text in enumerate(values):
            cell=t.cell(r,c);cell.text=text;cell.text_frame.word_wrap=True;cell.margin_left=Inches(.16);cell.margin_right=Inches(.12);cell.margin_top=Inches(.12)
            cell.fill.solid();cell.fill.fore_color.rgb=RGBColor.from_string(NAVY if not r else PALE if r%2 else 'FFFFFF')
            for p in cell.text_frame.paragraphs:p.font.name='Aptos';p.font.size=Pt(18);p.font.bold=not r;p.font.color.rgb=RGBColor.from_string('FFFFFF' if not r else INK)
    return a

# Preserve the institution heading, rule and original college-logo element in place.
logo_xml=deepcopy(sh(src[0],4)._element)
settext(src[0],8,'INFORMATION SECURITY DEPARTMENT')
settext(src[0],11,'Presented By:\nDhiraj Yadav\nScholar No. 26212021115\nInformation Security\nAcademic Year: 2026–2027',20)
sh(src[0],11).height=Inches(2.25)
a=settext(src[0],12,'NETSHIELD\nDesign and Implementation of a Network Intrusion\nDetection and Threat Monitoring System')
a.top=Inches(2.75);a.width=Inches(9.8);a.height=Inches(1.7)
for i,p in enumerate(a.text_frame.paragraphs):
    for r in p.runs:r.font.size=Pt(32 if i==0 else 24);r.font.color.rgb=RGBColor.from_string(NAVY)
textbox(src[0],'Detect. Analyze.',2.69,4.56,6,.4,20,NAVY,True)

cards(src[1],'Problem statement & objectives',[
('Network visibility','Recorded traffic helps analysts review suspicious activity.'),
('Reconnaissance','Identify unusual destination-port diversity per source.'),
('Traffic bursts','Flag SYN concentrations and DoS-like packet volumes.'),
('Authentication failures','Group repeated failed SSH logins by source and time.'),
('Automated investigation','Generate explainable alerts with severity and evidence.'),
('Historical review','Store scans and export PDF / CSV reports.')])
cards(src[2],'Key features',[
('Traffic analysis','Accept packet CSV, PCAP and PCAPNG captures.'),
('Threat detection','Four primary rules plus same-source alert correlation.'),
('Central dashboard','KPI cards, protocol charts, timelines and alert filters.'),
('Persistent history','SQLite retains scan settings, summaries and alerts.'),
('Packet origin','Inspect observed IPs, endpoints and packet evidence.'),
('Machine learning','Separate Random Forest analysis for supported flow datasets.')])
cards(src[3],'Technology stack',[
('Application','Python logic and Streamlit interface.'),
('Traffic processing','Scapy capture decoding and Pandas data handling.'),
('Database','SQLite stores scan metadata and alert details as JSON.'),
('Visualization','Plotly charts show traffic, protocols and alert categories.'),
('Reporting','ReportLab PDFs and Pandas / csv exports.'),
('Machine learning','scikit-learn Random Forest and joblib model persistence.')])

s=src[4]
for i,t in {3:'System architecture',6:'PCAP / PCAPNG / packet CSV',7:'SSH authentication logs',8:'↓ Parse',9:'Packet extraction and UTC feature normalization',10:'↓',11:'Detection engine: port scan, SYN, DoS-like traffic and brute force',12:'↓',13:'Persistence\nSecurity alerts → SQLite',14:'Outputs\nDashboard → PDF / CSV reports',15:'Separate flow-CSV paths provide label summaries and Random Forest prediction / evaluation.'}.items():settext(s,i,t)
settext(s,11,'Detection engine: port scan, SYN, DoS-like traffic and brute force',21)
settext(s,15,'Separate flow-CSV paths provide label summaries and Random Forest prediction / evaluation.',15)

cards(src[5],'Methodology | End-to-end workflow',[
('01  Input','Upload recorded traffic or SSH authentication logs.'),
('02  Preprocess','Validate fields and normalize UTC timestamps.'),
('03  Extract','Read source IP, port, TCP flags and event time.'),
('04  Evaluate','Apply per-source sliding-window rules.'),
('05  Generate','Create severity, evidence and review guidance.'),
('06  Review','Save in SQLite, inspect charts and export reports.')])

s=src[6]
settext(s,3,'Intrusion detection | Configured rules')
for i,t in {6:'Port scan: |{destination ports in 10 s}| ≥ 20',8:'SYN flood: N(TCP SYN without ACK in 5 s) ≥ 100',10:'DoS-like traffic: N(packets in 1 s) ≥ 200',12:'Brute force: N(failed SSH logins in 60 s) ≥ 5',14:'MATCH → Evidence + severity',15:'NO MATCH → Retain summary',16:'CORRELATION\n\n≥ 2 primary alerts\nper source / 300 s\n\nHigh severity\n\nConfigurable defaults'}.items():settext(s,i,t,20 if i==16 else 19)
for p in sh(s,16).text_frame.paragraphs:
    for r in p.runs:r.font.color.rgb=RGBColor.from_string(INK)
for i in (7,9,11,13):
    a=sh(s,i);a._element.getparent().remove(a._element)
textbox(s,'Independent rules. Inclusive windows per source IP. Alerts fire on threshold crossings.',.8,6.63,11.8,.3,15,MUTED)

cards(src[7],'Advantages & security considerations',[
('Modular architecture','Separate parsers, rule engine, alert handling and reports.'),
('Explainable evidence','Alerts state the threshold, count and time window.'),
('Severity-based review','Medium: port scan. High: SYN / brute force. Critical: bursts.'),
('Input validation','Check formats, timestamps and accepted field values.'),
('Offline operation','Analyze local files without probing or blocking hosts.'),
('Attribution limits','Observed source IPs may reflect NAT, proxies or spoofing.')])
s=src[8]
for i,t in {3:'Database & application modules',6:'SCANS\nid, created, label, metadata',7:'ALERTS\nid, scan reference, detail',8:'REPORTS\nRead scan summaries and alert evidence',11:'Supporting modules\nPacket / SSH parsers, detection, correlation, origin analysis and ML',12:'Verified SQLite schema: alerts.scan references scans.id. Metadata and alert detail use JSON.'}.items():settext(s,i,t)
settext(s,6,'SCANS\nid, created, label, metadata',21);settext(s,7,'ALERTS\nid, scan reference, detail',21);settext(s,8,'REPORTS\nRead scan summaries and alerts',21)
settext(s,11,'Supporting modules\nPacket / SSH parsers, detection, correlation, origin analysis and ML',23)
settext(s,12,'Verified SQLite schema. Reports read scan metadata and alert detail stored as JSON.',16)

cards(src[9],'Results | Verified synthetic scenarios',[
('Normal traffic','120 packets. Expected: no alert. Actual: no alert.'),
('Port scanning','23 packets. Expected: Port scan. Actual: Port scan.'),
('SYN pattern','112 packets. Expected: SYN flood. Actual: SYN flood.'),
('Volume burst','226 packets. Expected: DoS-like. Actual: DoS-like.'),
('Failed logins','12 SSH records. Expected: Brute force. Actual: Brute force.'),
('Combined demo','5 alerts: 4 primary detections and 1 source-correlation alert.')])
textbox(src[9],'Supplied synthetic data, default thresholds. All 20 existing project tests passed.',.75,6.64,11.9,.28,15,MUTED)
cards(src[10],'Limitations & future scope',[
('Threshold tuning','Legitimate bursts and shared IPs can cause false positives.'),
('Detection coverage','Defined rules can miss attacks. No match does not prove safety.'),
('Live monitoring','Add continuous capture. The current system works offline.'),
('ML evaluation','Extend existing models with independent tests and anomaly models.'),
('Threat intelligence','Add enrichment and better alert prioritization.'),
('Event correlation','Extend beyond a single scan to distributed evidence.')])

s=src[11]
settext(s,3,'Conclusion & references')
settext(s,6,'• Supports investigation of recorded network and SSH evidence.\n• Combines explainable detection with historical scans and reports.\n• Provides an educational platform for further IDS research.',24)
sh(s,6).height=Inches(2.3)
settext(s,7,'Scapy documentation   |   Streamlit documentation   |   Wireshark User’s Guide\nD. E. Denning, “An Intrusion-Detection Model,” IEEE TSE, 13(2), 222–232, 1987.\nV. Chandola, A. Banerjee & V. Kumar, “Anomaly detection: A survey,”\nACM Computing Surveys, 41(3), Article 15, 2009.',17)
sh(s,7).top=Inches(4.5);sh(s,7).height=Inches(1.95)
settext(s,8,'THANK YOU — Questions & Discussion — NETSHIELD: Detect. Analyze. Defend.',19)
sh(s,8).height=Inches(.45)

# Add two layouts required by the NetShield brief, using the template's title/footer.
comparison=clone_base(src[1]);clear_body(comparison);settext(comparison,3,'Existing approach & proposed NetShield')
addtable(comparison,['Review activity','Manual approach','NetShield'],[
['Pattern detection','Inspect records individually','Apply rules to source/time windows'],
['Event correlation','Connect observations manually','Correlate same-source primary alerts'],
['Analysis workspace','Review separate files','Central dashboard and alert filters'],
['Historical review','Maintain separate records','SQLite scan and alert history'],
['Reporting','Assemble evidence manually','Export PDF and CSV reports']],[2.45,4.35,4.9])
textbox(comparison,'Workflow comparison. No commercial IDS performance claim.',.75,6.69,11.9,.28,15,MUTED)

dashboard=clone_base(src[1]);clear_body(dashboard);settext(dashboard,3,'Application dashboard | Actual screenshots')
for name,x,y,w,h in [('shot_kpi.png',.75,1.8,3.8,3.41),('shot_dist.png',4.8,1.8,3.4,2.91),('shot_time.png',8.6,1.8,3.6,3.86)]:
    dashboard.shapes.add_picture(str(ROOT/'.presentation_build'/name),Inches(x),Inches(y),width=Inches(w),height=Inches(h))
textbox(dashboard,'Main dashboard and KPIs',.75,5.35,3.85,.4,17)
textbox(dashboard,'Protocol and alert distributions',4.8,4.87,3.4,.7,17)
textbox(dashboard,'Recorded traffic timeline',8.6,5.81,3.8,.4,17)
textbox(dashboard,'Synthetic demo: 481 packets, 120 outside matching windows, 5 alerts and 1 critical alert.',.75,6.4,12,.4,19,NAVY,True)

order=src[:3]+[comparison]+src[3:9]+[dashboard]+src[9:]
ids=list(prs.slides._sldIdLst)
idmap={r.rId:r for r in ids}
for element in list(prs.slides._sldIdLst):prs.slides._sldIdLst.remove(element)
for s in order:
    element=next(el for el in ids if prs.part.related_slide(el.rId)==s)
    prs.slides._sldIdLst.append(element)

# Reuse verified speaking scripts and sources, then adapt notes to the new order.
mapping=[0,2,3,4,6,5,8,7,11,None,9,10,12,13]
# Correct source scripts for final positions: cover, problems, features, comparison,
# stack, architecture, workflow, rules, advantages, database, dashboard, cases, future, close.
mapping=[0,2,3,4,6,5,8,7,11,None,9,10,12,13]
scripts=[]
for i,s in enumerate(order,1):
    if i>1:
        settext(s,4,'NETSHIELD  /  Detect. Analyze.  •  M.Tech Information Security')
        settext(s,5,f'{i:02d}')
    if mapping[i-1] is None:
        script='SQLite separates scan-level records from individual alerts. The scans table stores an integer ID, creation time, label and JSON metadata. The alerts table stores the alert ID, a scan reference and JSON detail. The report functions consume summaries and alert evidence rather than maintaining a separate reports table. Packet and SSH parsers, detection and source correlation are separate modules. Packet-origin aggregates persist within scan metadata. The separate ML workflow stores a local model and evaluation artifacts outside packet-rule history. Original input uploads are not written into scan history. These details come from the inspected database manager and report generator.'
        sources=['database/db_manager.py: scans and alerts schema.','utils/report_generator.py: csv_report and pdf_report.','detector/origin_analyzer.py; detector/ml_detector.py.']
    else:
        note=old.slides[mapping[i-1]].notes_slide.notes_text_frame.text
        script=note.split('Notes\n',1)[-1].split('\n\n\nSources',1)[0]
        sources=note.split('Sources\n',1)[-1].splitlines()
    # The close follows the supplied format, with fuller bibliographic links in notes.
    if i==14:
        script='NetShield demonstrates a complete educational workflow for recorded network and SSH evidence. It accepts inputs, applies explainable rules, saves findings and supports review through charts and reports. Its separate Random Forest module and packet-origin page extend the investigation tools while retaining important limits on interpretation. The references listed on the slide include official Scapy, Streamlit and Wireshark documentation, Denning’s 1987 intrusion-detection model and the 2009 anomaly-detection survey by Chandola and colleagues. Thank you. I welcome questions about the implementation, threshold semantics and the verified synthetic examples.'
    body=s.notes_slide.notes_text_frame;body.clear();body.text='Notes\n'+script+'\n\n\nSources\n'+'\n'.join(sources)
    title='NETSHIELD' if i==1 else sh(s,3).text
    scripts.append((i,title,script,sources))

out=ROOT/'NetShield_Project_Presentation_Revised.pptx';prs.save(out)
assert sh(prs.slides[0],4)._element.xml==logo_xml.xml,'College logo element changed'
reopened=Presentation(out);assert len(reopened.slides)==14
assert not any('MSGAnonymous' in a.text or 'Tushar' in a.text for s in reopened.slides for a in s.shapes if a.has_text_frame)
md=['# NetShield Presenter Notes — revised academic format','','Dhiraj Yadav | Scholar No. 26212021115 | Information Security | 2026–2027','',
'The deck follows the supplied project_ppt_revised.pptx layouts and retains the original college logo on the cover. The underlying application evidence and synthetic tests come from the inspected NetShield project. Screenshots show the actual running app. No new benchmark or field-accuracy claim is made.','']
for i,title,script,sources in scripts:md += [f'## Slide {i:02d} — {title}','','### Speaking script','',script,'','### Sources','']+['- '+v for v in sources if v]+['']
(ROOT/'NetShield_Presenter_Notes_Revised.md').write_text('\n'.join(md),encoding='utf8')
print('Saved revised 14-slide deck. Original first-page college logo preserved unchanged.')
