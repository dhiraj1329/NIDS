from pathlib import Path
import sys, json, sqlite3, math
from collections import Counter
from PIL import Image
from pptx import Presentation
from pptx.util import Inches, Pt
from pptx.dml.color import RGBColor
from pptx.enum.shapes import MSO_SHAPE, MSO_CONNECTOR
from pptx.enum.text import PP_ALIGN, MSO_ANCHOR
from pptx.chart.data import CategoryChartData
from pptx.enum.chart import XL_CHART_TYPE, XL_LABEL_POSITION, XL_LEGEND_POSITION
from pptx.oxml.xmlchemy import OxmlElement

ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT))
from detector.packet_analyzer import traffic
from detector.log_analyzer import authentication
from detector.intrusion_detector import detect, DEFAULTS
BUILD=ROOT/'.presentation_build'
BG='080D18'; PANEL='111B2E'; BLUE='168BFF'; CYAN='00D4FF'; WHITE='F4F7FD'; MUTED='AAB8CE'; RED='FF4757'; ORANGE='FF9F43'; GREEN='2ED573'; LINE='253650'
prs=Presentation(); prs.slide_width=Inches(13.333333); prs.slide_height=Inches(7.5)
prs.core_properties.title='NetShield: Design and Implementation of a Network Intrusion Detection and Threat Monitoring System'
prs.core_properties.author='Dhiraj Yadav'
prs.core_properties.subject='M.Tech Information Security Project, 2026–2027'
# Keep hyperlink text legible against the dark reference slide.
theme=prs.slide_master.part.theme_part if hasattr(prs.slide_master.part,'theme_part') else None
notes=[]

def rgb(c): return RGBColor.from_string(c)
def rect(s,x,y,w,h,fill=PANEL,line=None,shape=MSO_SHAPE.RECTANGLE):
    a=s.shapes.add_shape(shape, Inches(x), Inches(y), Inches(w), Inches(h)); a.fill.solid(); a.fill.fore_color.rgb=rgb(fill)
    if line: a.line.color.rgb=rgb(line); a.line.width=Pt(1)
    else: a.line.fill.background()
    return a
def txt(s,text,x,y,w,h,size=20,color=WHITE,bold=False,align=None,name=None):
    a=s.shapes.add_textbox(Inches(x), Inches(y), Inches(w), Inches(h)); a.name=name or 'Text'
    tf=a.text_frame; tf.clear(); tf.word_wrap=True
    tf.margin_left=tf.margin_right=Inches(.015); tf.margin_top=tf.margin_bottom=0
    for i,line in enumerate(text.split('\n')):
        p=tf.paragraphs[0] if i==0 else tf.add_paragraph(); p.text=line
        p.font.name='Arial'; p.font.size=Pt(size); p.font.bold=bold; p.font.color.rgb=rgb(color)
        p.space_after=Pt(7)
        if align is not None:p.alignment=align
    return a
def line(s,x1,y1,x2,y2,color=LINE,width=1.3,arrow=False):
    a=s.shapes.add_connector(MSO_CONNECTOR.STRAIGHT, Inches(x1), Inches(y1), Inches(x2), Inches(y2));a.line.color.rgb=rgb(color);a.line.width=Pt(width)
    if arrow:
        e=OxmlElement('a:tailEnd');e.set('type','triangle');a.line._get_or_add_ln().append(e)
    return a
def node(s,title,sub,x,y,w=2.65,h=1.0,color=BLUE):
    a=rect(s,x,y,w,h,PANEL,LINE);rect(s,x,y,.045,h,color)
    txt(s,title,x+.16,y+.13,w-.3,.35,19,WHITE,True)
    if sub:txt(s,sub,x+.16,y+.53,w-.3,h-.57,13.5,MUTED)
    return a
def footer(s,n,source=''):
    line(s,.55,7.03,12.78,7.03)
    s.shapes.add_picture(str(ROOT/'assets/netshield.png'), Inches(.56), Inches(7.13),height=Inches(.2))
    txt(s,'NETSHIELD',.84,7.14,1.1,.2,10,CYAN,True)
    if source:txt(s,source,2.1,7.14,9.7,.22,9.5,MUTED)
    a=txt(s,'',12.25,7.12,.5,.25,10,MUTED,align=PP_ALIGN.RIGHT)
    p=a.text_frame.paragraphs[0];fld=OxmlElement('a:fld');fld.set('id','{33C71A80-5457-4F79-9A54-0DA500000001}');fld.set('type','slidenum')
    rp=OxmlElement('a:rPr');rp.set('lang','en-US');rp.set('sz','1000');fill=OxmlElement('a:solidFill');co=OxmlElement('a:srgbClr');co.set('val',MUTED);fill.append(co);rp.append(fill);fld.append(rp)
    t=OxmlElement('a:t');t.text=f'{n:02}';fld.append(t);p._p.append(fld)
def slide(title,sub='',source=''):
    s=prs.slides.add_slide(prs.slide_layouts[6]);s.background.fill.solid();s.background.fill.fore_color.rgb=rgb(BG)
    rect(s,.56,.43,.08,.49,CYAN)
    txt(s,title,.79,.39,11.98,.62,32,WHITE,True,name='Title')
    if sub:txt(s,sub,.8,1.11,11.9,.62,18,MUTED,name='Subtitle')
    footer(s,len(prs.slides),source);return s
def addnotes(s,script,sources):
    body=s.notes_slide.notes_text_frame;body.clear()
    for i,(text,bold,bullet) in enumerate([('Notes',True,False),(script,False,True),('',False,False),('',False,False),('Sources',True,False)]+[(v,False,True) for v in sources]):
        p=body.paragraphs[0] if i==0 else body.add_paragraph();p.text=text;p.font.name='Arial';p.font.size=Pt(12);p.font.bold=bold
        if bullet:
            pp=p._p.get_or_add_pPr();bc=OxmlElement('a:buChar');bc.set('char','•');pp.append(bc)
    notes.append((len(prs.slides),s.shapes.title.text if s.shapes.title else next((a.text for a in s.shapes if a.name=='Title'),''),script,sources))
def bullets(s,items,x,y,w=5.6,size=21,gap=.82,color=CYAN):
    for i,(head,body) in enumerate(items):
        yy=y+i*gap;rect(s,x,yy+.07,.055,.26,color);txt(s,head,x+.2,yy,w-.2,.4,size,WHITE,True)
        if body:txt(s,body,x+.2,yy+.43,w-.2,.52,16,MUTED)
def table(s,heads,rows,x,y,widths,rowh=.69,size=17):
    a=s.shapes.add_table(len(rows)+1,len(heads), Inches(x), Inches(y), Inches(sum(widths)), Inches(rowh*(len(rows)+1)))
    tb=a.table
    for i,w in enumerate(widths):tb.columns[i].width=Inches(w)
    for r,vals in enumerate([heads]+rows):
        for c,val in enumerate(vals):
            cell=tb.cell(r,c);cell.fill.solid();cell.fill.fore_color.rgb=rgb('143557' if r==0 else PANEL if r%2 else '0C1423')
            cell.margin_left=Inches(.17);cell.margin_right=Inches(.12);cell.margin_top=Inches(.12);cell.margin_bottom=Inches(.05)
            cell.text=str(val)
            for p in cell.text_frame.paragraphs:p.font.name='Arial';p.font.size=Pt(size);p.font.bold=r==0;p.font.color.rgb=rgb(CYAN if r==0 else WHITE)
    return a

# Verify inputs directly, without modifying application history or model artifacts.
packets,bad=traffic('sample.csv',(ROOT/'data/sample_traffic.csv').read_bytes())
logs,skipped=authentication((ROOT/'data/sample_auth.log').read_bytes());alerts,flagged=detect(packets,logs)
cases=[]
for label,p,l,expected in [
    ('Normal traffic',[p for p in packets if p['src_ip'].startswith('192.0.2.')],[],[]),
    ('Port scan',[p for p in packets if p['src_ip']=='198.51.100.1'],[],['Port scan']),
    ('SYN flood',[p for p in packets if p['src_ip']=='198.51.100.2'],[],['SYN flood']),
    ('DoS-like burst',[p for p in packets if p['src_ip']=='198.51.100.3'],[],['DoS-like traffic']),
    ('Failed SSH logins',[],logs,['Brute force'])]:
    actual=[a['attack_type'] for a in detect(p,l)[0]];assert actual==expected,(label,actual)
    cases.append([label,str(len(p))+' packets' if p else str(len(l))+' log records','No alert' if not expected else expected[0],'No alert' if not actual else actual[0]])
assert (len(packets),len(logs),len(flagged),len(alerts),bad,skipped)==(481,12,361,5,0,0)
db=sqlite3.connect('file:'+str(ROOT/'database/history.sqlite')+'?mode=ro',uri=True)
db_evidence={n:db.execute('SELECT COUNT(*) FROM '+n).fetchone()[0] for n in ('scans','alerts')};db.close()
(BUILD/'verified_evidence.json').write_text(json.dumps(dict(cases=cases,packets=len(packets),logs=len(logs),flagged=len(flagged),alerts=alerts,database_counts=db_evidence),indent=2),encoding='utf8')

# 01
s=prs.slides.add_slide(prs.slide_layouts[6]);s.background.fill.solid();s.background.fill.fore_color.rgb=rgb(BG)
rect(s,8.0,0,5.333,7.02,'0B1426')
for xx,yy in [(8.4,1.05),(12.5,1.7),(8.6,5.85),(12.7,5.7),(10.8,.55)]:
    line(s,xx,yy,10.65,3.4,'1D4267',1.5);rect(s,xx-.055,yy-.055,.11,.11,CYAN,shape=MSO_SHAPE.OVAL)
s.shapes.add_picture(str(ROOT/'assets/netshield.png'),Inches(8.67), Inches(1.45),width=Inches(3.95))
txt(s,'M.TECH INFORMATION SECURITY PROJECT',.65,.55,7,.35,13,CYAN,True)
txt(s,'NETSHIELD',.65,1.24,7.5,.88,54,WHITE,True,name='Title')
txt(s,'Design and Implementation of a\nNetwork Intrusion Detection and\nThreat Monitoring System',.68,2.3,7.15,1.65,25,WHITE)
txt(s,'Detect. Analyze.',.68,4.14,6,.48,25,CYAN,True)
txt(s,'Dhiraj Yadav    /    Scholar No. 26212021115',.68,5.18,7.0,.4,18,WHITE,True)
txt(s,'Department of Information Security\nMaulana Azad National Institute of Technology',.68,5.72,7.05,.7,17,MUTED)
txt(s,'2026–2027',.68,6.59,6,.25,14,MUTED)
footer(s,1)
addnotes(s,'Good morning. I am Dhiraj Yadav, scholar number 26212021115. My M.Tech Information Security project is NetShield. The central question is how recorded network traffic and authentication logs can reveal suspicious patterns in a form that an analyst can inspect. NetShield combines an offline rule engine with a Streamlit dashboard, persistent scan history and downloadable reports. The current code also includes a separate Random Forest workflow for supported benchmark flow datasets and a packet-origin inspection page. I will first explain the packet rules, then demonstrate the application using its synthetic demo. A rule match indicates a pattern for investigation and does not by itself confirm a successful attack.',['User project brief: author and institution details.','README.md; app.py; assets/netshield.png, supplied project branding.'])

# 02
s=slide('Introduction','Recorded traffic and authentication events provide evidence for security review','Sources: NetShield README; Denning (1987)')
bullets(s,[('Network security protects availability','Unexpected connection patterns can signal misuse.'),('Threats produce patterns across events','A single packet rarely explains the whole incident.'),('IDS supports analyst investigation','Collect evidence, apply rules and prioritize review.'),('Continuous visibility is the wider goal','NetShield currently analyzes uploaded files offline.')],.8,1.98,6.0,gap=1.02)
node(s,'Clients','Ordinary service requests',8.05,2.0,3.8,.95)
node(s,'Network services','TCP / UDP endpoints',8.05,3.6,3.8,.95)
line(s,9.95,2.95,9.95,3.6,CYAN,2,True)
node(s,'NetShield review','Capture + logs + explainable alerts',8.05,5.2,3.8,1.05)
line(s,9.95,4.55,9.95,5.2,CYAN,2,True)
txt(s,'Scan / burst /\nfailed login',10.15,3.04,2.4,.54,13.5,ORANGE)
addnotes(s,'Network security aims to preserve the availability and authorized use of services. Suspicious behavior often becomes meaningful only after we group several events over time. Reconnaissance can touch many destination ports, a flood can concentrate connection attempts, and repeated login failures can suggest password guessing. Intrusion detection provides a structured way to examine such evidence. The diagram shows ordinary clients and services, with recorded captures and logs feeding analyst review. The broader motivation is continuing visibility as threats evolve. This implementation performs offline analysis of uploaded files, so I do not describe the dashboard as a live sensor. The project focuses on making threshold crossings understandable and reviewable. Denning’s intrusion-detection model provides foundational context for using observed activity to detect deviations or suspicious behavior.',['README.md, Problem and objectives; Architecture and features; Limitations.','D. E. Denning, “An Intrusion-Detection Model,” IEEE TSE 13(2), 222–232, 1987. https://doi.org/10.1109/TSE.1987.232894'])

# 03
s=slide('Problem statement','Manual review struggles to connect source activity across time and evidence types','Source: NetShield detection and authentication modules')
table(s,['Security concern','Observable evidence','Analyst challenge'],[
['Unauthorized access risk','Unexpected activity + login context','Needs investigation beyond a rule match'],
['Port reconnaissance','Many destination ports per source','Separate discovery from approved scanning'],
['SYN / DoS-like activity','SYN counts and packet bursts','Distinguish attacks from legitimate peaks'],
['Repeated login failures','Failed SSH password/publickey events','Group failures by source and time']],.8,2.0,[3.15,4.2,4.35],.78,18)
txt(s,'Automated grouping makes suspicious patterns easier to investigate',.82,6.23,11.7,.52,23,CYAN,True)
addnotes(s,'The problem is the difficulty of identifying relevant patterns in many individual records. Manual inspection can show a packet or a failed login, but an analyst must still connect those events to a source, a time interval and a plausible explanation. NetShield addresses four observable patterns: destination-port diversity, SYN packets without ACK, concentrated packet volume and failed SSH authentication. Unauthorized access remains a concern motivating the work, but the application does not prove an account compromise or inspect authorization policy. Legitimate administrative scanning, retransmissions and busy services can resemble the selected patterns. Automation helps collect the evidence and explain the condition that fired. Human review remains necessary to decide whether the activity is malicious and whether it affected a service.',['detector/intrusion_detector.py, detect and DEFAULTS.','detector/log_analyzer.py, SSH regex and authentication.','detector/alert_manager.py, recommendations.'])

# 04
s=slide('Project objectives','Build an inspectable workflow for offline network threat analysis','Source: implemented NetShield modules')
bullets(s,[('Analyze recorded traffic','Accept packet CSV, PCAP and PCAPNG inputs.'),('Detect four suspicious patterns','Port scan, SYN flood, volume burst and SSH failures.'),('Prioritize evidence for review','Assign severity and correlate repeated source alerts.')],.8,2.05,5.8,gap=1.28)
bullets(s,[('Centralize investigation','Explore traffic, alerts and observed packet origins.'),('Retain scan history and reports','Store results in SQLite and export PDF / CSV.'),('Support benchmark ML analysis','Train and evaluate supported flow schemas separately.')],7.05,2.05,5.4,gap=1.28)
addnotes(s,'The project objectives cover both detection and the investigation workflow around it. First, the application accepts recorded packet traffic and normalizes fields needed by the rules. Second, it implements four primary patterns with configurable counts and windows. Third, it gives each alert a severity, evidence description and review recommendation. Two primary alerts from the same source can also trigger the Suspicious IP correlation rule within a scan. Beyond detection, the dashboard supports traffic charts, alert filters and packet-origin inspection. Scan summaries and alert records persist in SQLite, with PDF and CSV downloads for later review. The actual application also includes benchmark flow classification through Random Forest. That module operates separately from the packet engine and does not automatically derive benchmark features from PCAP captures.',['app.py; detector/intrusion_detector.py; detector/origin_analyzer.py.','database/db_manager.py; utils/report_generator.py; detector/ml_detector.py.'])

# 05
s=slide('Existing approach and proposed NetShield','Comparison with manual review, without a commercial IDS performance claim','Source: NetShield implementation; manual-review comparison is conceptual')
table(s,['Review activity','Manual approach','Implemented NetShield'],[
['Pattern identification','Inspect events individually','Automated rules over source/time windows'],
['Event correlation','Connect separate observations manually','Same-source primary alert correlation'],
['Analysis workspace','Switch among captures and log files','Central Streamlit dashboard'],
['Alert tracking','Maintain separate review records','Persistent scans and alert details in SQLite'],
['Reporting','Assemble evidence manually','Download PDF and CSV reports']],.8,1.98,[2.5,4.35,4.85],.76,18)
txt(s,'Designed for academic investigation of recorded inputs',.82,6.64,11,.28,16,CYAN)
addnotes(s,'This comparison uses manual review as the baseline. It is a conceptual comparison of workflows, not a measured speed or accuracy experiment. With manual review, the analyst connects records and maintains evidence separately. NetShield groups events using explicit rules and presents results in a common workspace. Its correlation is intentionally narrow: it combines primary rule alerts from the same source within the current scan, rather than performing general multi-host or cross-scan event correlation. Persistent alert management means the program saves scans and alert details and provides filtering. The implementation does not include a full incident-ticket lifecycle such as ownership, escalation and closure. The contribution is an educational prototype with an explainable analysis path. I make no claim that it outperforms commercial intrusion detection products.',['README.md, Architecture and features and Algorithms.','database/db_manager.py, scans and alerts schema.','app.py, Intrusion Alerts and Scan History.'])

# 06
s=slide('System architecture','Packet rules, benchmark flow analysis and reporting follow distinct paths','Sources: app.py; detector modules; SQLite schema; report generator')
for i,(a,b) in enumerate([('Recorded input','PCAP / PCAPNG / packet CSV'),('Packet extraction','Scapy or CSV parser'),('Feature analysis','UTC, source, port, flags, time'),('Detection engine','Per-source sliding windows')]):
    node(s,a,b,.8+3.12*i,2.0,2.82,1.04)
    if i<3:line(s,3.62+3.12*i,2.52,3.92+3.12*i,2.52,CYAN,1.5,True)
node(s,'SSH logs','Failed / accepted events',.8,3.68,2.82,1.02,ORANGE)
node(s,'Rules + correlation','Port scan, SYN, DoS-like, brute force',4.2,3.68,5.0,1.02,ORANGE)
line(s,3.62,4.2,4.2,4.2,ORANGE,1.5,True)
line(s,11.57,3.04,11.57,4.2,CYAN,1.5);line(s,11.57,4.2,9.2,4.2,CYAN,1.5,True)
for i,(a,b) in enumerate([('Security alerts','Evidence + severity'),('SQLite database','Scans + alert JSON'),('Dashboard','Charts + history'),('Reports','PDF / CSV downloads')]):
    node(s,a,b,.8+3.12*i,5.25,2.82,.97)
    if i<3:line(s,3.62+3.12*i,5.73,3.92+3.12*i,5.73,CYAN,1.5,True)
line(s,6.7,4.7,6.7,4.98,ORANGE,1.4);line(s,6.7,4.98,2.21,4.98,ORANGE,1.4);line(s,2.21,4.98,2.21,5.25,ORANGE,1.4,True)
txt(s,'Separate CSV paths: dataset-label overview and Random Forest prediction / evaluation',.8,6.55,11.8,.3,16,MUTED)
addnotes(s,'The upper path describes packet analysis. Streamlit passes uploaded content in memory to the Scapy capture parser or the packet CSV parser. Preprocessing validates addresses and timestamps, normalizes accepted records and orders events in UTC. The rule engine maintains per-source sliding windows. SSH logs enter through a separate authentication parser and join rule evaluation as login events. The alert manager attaches severity, evidence and recommendations. SQLite saves scan metadata and alerts, and the dashboard and report functions read these results. The diagram’s arrows show conceptual processing and storage dependencies. Two additional CSV routes exist: a dataset overview based on supplied labels and a separate Random Forest workflow using supported benchmark features. Supplied dataset labels are not packet-rule detections, and ML prediction exports are distinct from packet scan history. Original uploads are not retained in the history database.',['app.py, analyze and dashboard routes.','detector/packet_analyzer.py; detector/log_analyzer.py; detector/intrusion_detector.py.','database/db_manager.py, save/load; utils/report_generator.py.'])

# 07
s=slide('Technology stack','Python coordinates parsing, detection, visualization and persistence','Source: requirements.txt and imported project modules')
table(s,['Technology','Role in the implemented application'],[
['Python','Rule engine, parsing, orchestration and application logic'],
['Streamlit','Local web UI, uploads, controls and download buttons'],
['Scapy + Pandas','Capture decoding, tabular data and UTC timestamps'],
['Plotly','Interactive timelines and protocol / alert distributions'],
['SQLite + JSON','Persistent scan metadata and alert details'],
['ReportLab + Pandas / csv','PDF reports and CSV exports'],
['scikit-learn + joblib','Random Forest pipeline, evaluation and local model storage']],.8,1.92,[3.25,8.45],.59,18)
addnotes(s,'The stack follows directly from requirements and imports in the source code. Python hosts the application and detection logic. Streamlit provides navigation, input upload widgets, parameters and downloads. Scapy decodes supported packet captures, while Pandas structures tables and handles UTC timestamps. Plotly provides interactive charts. SQLite stores scans and alerts, with JSON carrying metadata and detailed evidence. ReportLab produces PDFs and Pandas or the standard csv tooling produces exports. The ML module uses scikit-learn for preprocessing and Random Forest classification, with joblib storing the locally generated pipeline. These are the actual roles rather than a proposed stack. Wireshark appears in the references as a useful technical capture-analysis reference. It is not an imported runtime dependency of this project.',['requirements.txt; app.py imports.','detector/packet_analyzer.py; detector/ml_detector.py.','database/db_manager.py; utils/report_generator.py; utils/brand.py.'])

# 08
s=slide('Intrusion detection methodology','Each count is computed per source IP within an inclusive sliding time window','Source: detector/intrusion_detector.py, DEFAULTS and observe')
table(s,['Rule','Mathematical condition','Configured default','Priority'],[
['Port scan','|{destination ports in W}| ≥ 20','W = [t − 10 s, t]','Medium'],
['SYN flood','Σ 1(TCP ∧ SYN ∧ ¬ACK) ≥ 100','W = [t − 5 s, t]','High'],
['DoS-like traffic','N(packets in W) ≥ 200','W = [t − 1 s, t]','Critical'],
['Brute force','N(failed SSH events in W) ≥ 5','W = [t − 60 s, t]','High']],.8,1.93,[2.15,5.0,2.9,1.65],.78,18)
txt(s,'Correlation: ≥ 2 primary alerts from one source within 300 s → High',.82,6.08,11.7,.4,20,CYAN,True)
txt(s,'Configurable in the sidebar. Fire on threshold crossing, re-arm after the active count falls below it',.82,6.57,11.8,.28,15,MUTED)
addnotes(s,'Let W be the inclusive interval from t minus the configured window to t, evaluated separately for each source IP. Port scan counts distinct destination port numbers across destinations. It fires at 20 ports within 10 seconds. SYN flood counts TCP records containing SYN but not ACK and fires at 100 records within 5 seconds. This does not track complete TCP conversations or prove failed handshakes. DoS-like traffic counts all accepted packets for a source and fires at 200 within one second. It is a burst-count test, with implied rate N divided by window duration, rather than a measured service outage. Brute force counts five failed supported SSH logins in 60 seconds. A fifth rule correlates two primary alerts within 300 seconds. Alerts occur at threshold crossings and can recur after the active count drops below the threshold. Settings affect the next analysis run.',['detector/intrusion_detector.py, DEFAULTS, Window.add, observe and event loop.','detector/alert_manager.py, GUIDANCE.','tests/test_detector.py, test_boundaries and test_correlation.'])

# 09
s=slide('Detection workflow','Suspicious classification means a rule matched the available evidence','Sources: packet parser; intrusion detector; alert manager; app.py')
for x,a,b in [(1.0,'Input','Capture / packet CSV / SSH'),(4.7,'Preprocessing','Validate and normalize UTC'),(8.4,'Feature extraction','Source, port, TCP flags, time')]:node(s,a,b,x,2.0,3.0,1.08)
line(s,4,2.54,4.7,2.54,CYAN,1.8,True);line(s,7.7,2.54,8.4,2.54,CYAN,1.8,True)
node(s,'Rule evaluation','Sorted events + sliding windows',8.4,3.85,3,1.06)
line(s,9.9,3.08,9.9,3.85,CYAN,1.8,True)
node(s,'Suspicious match','Generate evidence + severity',4.7,3.85,3,1.06,ORANGE)
line(s,8.4,4.38,7.7,4.38,ORANGE,1.8,True)
node(s,'No rule match','Outside matching windows',8.4,5.66,3,.92,GREEN)
line(s,9.9,4.91,9.9,5.66,GREEN,1.8,True)
node(s,'Database storage','Save scan metadata + alerts',1.0,3.85,3,1.06)
line(s,4.7,4.38,4,4.38,CYAN,1.8,True)
node(s,'Dashboard + reports','Inspect history and export',1.0,5.66,3,.92)
line(s,2.5,4.91,2.5,5.66,CYAN,1.8,True)
txt(s,'Unmatched traffic\nmay still pose risk',4.5,5.95,3.7,.68,17,MUTED,align=PP_ALIGN.CENTER)
addnotes(s,'This workflow begins with parsing and validation rather than immediate classification. Accepted timestamps use UTC, and the engine sorts packet and log events together. Features feed source-specific windows for each rule. When a count crosses its threshold, the application creates an alert with an explanation. For packet rules, the flagged set includes packets that contributed to a matching window, including the buildup and sustained activity. The displayed Normal packets value means packets outside that union, so it is not independently established benign ground truth. Authentication alerts and correlation alerts do not represent additional packet rows. Saving persists the metadata and alerts, and the dashboard and report layer expose the evidence. The no-match branch still contributes aggregate scan statistics. No match does not imply the absence of an attack. The software offers investigation support and does not block traffic.',['detector/packet_analyzer.py; detector/log_analyzer.py.','detector/intrusion_detector.py, flagged set and observe.','app.py, analyze and metrics; database/db_manager.py.'])

# 10: screenshot excerpts are cropped only, never repainted or fabricated.
im=Image.open(BUILD/'dashboard.png');im.crop((300,60,790,500)).save(BUILD/'shot_kpi.png')
im=Image.open(BUILD/'dashboard_charts.png');im.crop((315,200,778,596)).save(BUILD/'shot_dist.png')
im=Image.open(BUILD/'dashboard_lower.png');im.crop((315,210,778,706)).save(BUILD/'shot_time.png')
im=Image.open(BUILD/'dashboard_alerts.png');im.crop((314,330,779,711)).save(BUILD/'shot_alert.png')
s=slide('Application dashboard','Actual running application, using the supplied synthetic demo','Source: local Streamlit app, captured 15 December 2026; screenshot excerpts')
for file,x,y,w,h,caption in [('shot_kpi.png',.8,2.05,3.82,3.43,'Main dashboard and KPI cards'),('shot_dist.png',4.85,2.05,3.4,2.91,'Protocol and alert distributions'),('shot_time.png',8.65,2.05,3.6,3.86,'Recorded traffic timeline')]:
    s.shapes.add_picture(str(BUILD/file),Inches(x),Inches(y),width=Inches(w),height=Inches(h));txt(s,caption,x,y+h+.14,w,.47,16,MUTED)
txt(s,'481 packets     120 outside matching windows     5 alerts     1 critical',.82,6.46,11.8,.32,19,CYAN,True)
addnotes(s,'These are screenshots of the actual running application, not mockups. The screen used the default Demo preview, which reads the project’s synthetic packet CSV and SSH log without saving a new history entry. The KPI cards show 481 accepted packets, 120 outside matching packet windows, five suspicious events and one critical alert. The distributions show packet protocols and the five rule categories, including the correlation alert. The timeline displays actual counts from the synthetic timestamps, including the constructed bursts. The three excerpts preserve the captured application content. At this browser width some application labels truncate, so the slide captions identify the panels without altering the screenshots. Recent alerts appear below the timeline in the application and the next slide includes their real capture alongside verified cases. For a live demonstration, run the Streamlit command listed in the notes document.',['app.py, initial demo preview and dashboard rendering.','data/sample_traffic.csv; data/sample_auth.log.','Real browser captures in .presentation_build/dashboard*.png, 15 December 2026.'])

# 11
s=slide('Results and demonstration','Verified synthetic cases at default thresholds, without a field-accuracy claim','Sources: executed detector cases; 20 passing project tests; actual demo screenshot')
table(s,['Synthetic case','Input size','Expected','Actual'],cases,.8,1.97,[2.45,1.65,2.0,2.0],.71,16)
s.shapes.add_picture(str(BUILD/'shot_alert.png'),Inches(9.2),Inches(2.45),width=Inches(3.35),height=Inches(2.75))
txt(s,'Actual recent-alert list',9.2,2.0,3.4,.35,17,CYAN,True)
txt(s,'Combined demo: 5 alerts',.84,6.38,5.9,.36,21,CYAN,True)
txt(s,'4 primary detections + 1 same-source correlation',6.3,6.4,6.1,.35,17,MUTED)
addnotes(s,'I executed the detector directly on isolated subsets of the supplied synthetic demo. The normal subset contains 120 packet records and returns no alerts. The 23-packet port-diversity subset produces Port scan. The 112-packet SYN subset produces SYN flood. The 226-packet UDP burst produces DoS-like traffic. The 12-record SSH log contains eight failures and four accepted logins, and it produces Brute force. In the combined run the same source generates both a port-scan and a brute-force alert, adding the Suspicious IP correlation alert for five alerts overall. The screenshot is the actual recent-alert list. Separately, all 20 existing project tests passed, including boundaries, capture formats, persistence, ML behavior, origin analysis and reporting. These tests establish implemented behavior for selected cases. They do not estimate real-world detection accuracy, recall or throughput. I did not rerun benchmark model training for this presentation.',['.presentation_build/verified_evidence.json, direct detector execution on source-separated demo subsets.','tests/test_detector.py, test_demo, test_boundaries and test_correlation.','Executed: .venv/Scripts/python.exe -m unittest discover -s tests -v, 20 tests, OK, 15 December 2026.','data/generate.py documents the synthetic construction.'])

# 12
s=slide('Advantages and limitations','Explainable rules support review, while incomplete evidence and thresholds constrain detection','Sources: implemented modules; NetShield README limitations')
txt(s,'Advantages',.8,1.95,5.5,.45,24,CYAN,True);txt(s,'Limitations',7.0,1.95,5.5,.45,24,ORANGE,True)
bullets(s,[('Modular processing','Separate parsers, rules, alerts and reporting.'),('Explainable decisions','Evidence names the count and time window.'),('Flexible evidence review','Multiple formats, origins and alert filters.'),('Persistent outputs','Historical scans and PDF / CSV reports.')],.8,2.65,5.7,size=20,gap=.92)
bullets(s,[('Thresholds require tuning','Shared IPs and bursts may trigger false positives.'),('Rule coverage is incomplete','False negatives and unseen attacks remain possible.'),('Offline analysis','No continuous live capture or enforcement.'),('Benchmark scope is limited','ML needs supported feature schemas and careful evaluation.')],7.0,2.65,5.5,size=20,gap=.92,color=ORANGE)
addnotes(s,'The modular architecture keeps packet parsing, detection, alert construction and reporting separate, which helps explain and extend behavior. A rule alert states what count crossed what threshold, and scan history preserves the context for later review. Multiple file formats and the packet-origin page broaden the evidence an analyst can inspect. The limitations are equally important. Thresholds require baseline knowledge, and legitimate bursts, retransmissions or shared NAT addresses can trigger alerts. An attacker can remain below the thresholds or use behavior outside the defined rules. The offline application does not provide continuous live monitoring or enforcement. It lacks stream reassembly, full payload inspection and cross-scan correlation. Packet origin means observed addresses rather than verified real-world attribution. The separate Random Forest module requires supported flow features, and benchmark performance cannot establish deployed effectiveness. File-size and record limits also do not guarantee safe resource use for arbitrary hostile inputs.',['README.md, Limitations and future scope; Machine learning; Packet Origin.','detector/intrusion_detector.py; detector/packet_analyzer.py; detector/ml_detector.py.'])

# 13
s=slide('Future scope and conclusion','NetShield is an educational prototype for explainable intrusion investigation','Source: inspected project capabilities and limitations')
txt(s,'Next research and engineering steps',.8,1.96,7.1,.45,24,CYAN,True)
bullets(s,[('Evaluate and extend the existing ML module','Independent benchmarks, leakage checks and anomaly models.'),('Add continuous capture and broader evidence','Real-time monitoring, threat intelligence and more log formats.'),('Improve event correlation','Cross-scan / distributed evidence and alert prioritization.')],.8,2.75,7.2,size=20,gap=1.16)
rect(s,9.05,2.0,3.45,4.55,PANEL)
s.shapes.add_picture(str(ROOT/'assets/netshield.png'),Inches(9.94),Inches(2.35),width=Inches(1.65))
txt(s,'Conclusion',9.35,4.25,2.9,.44,24,WHITE,True)
txt(s,'Recorded evidence\nExplainable rules\nReviewable results',9.35,4.95,2.85,1.25,21,CYAN)
addnotes(s,'Future work starts from what the code already implements. Because Random Forest classification is already present, machine learning is not wholly future scope. The next research step is a more rigorous evaluation of the current module, independent benchmark testing and exploration of anomaly models. Benchmark feature overlap needs explicit attention, and future experiments should report the data split and the meaning of every metric. Engineering extensions include continuous packet capture, threat-intelligence enrichment and additional authentication log formats. Event correlation could expand beyond the same-source, same-scan rule to distributed evidence and longer histories. Improved alert prioritization could incorporate asset context and analyst feedback. In conclusion, NetShield demonstrates an end-to-end educational workflow: accept recorded evidence, apply understandable rules, preserve findings and support investigation through visualizations and reports. Its value is a traceable prototype for learning and extension.',['README.md; detector/ml_detector.py; detector/intrusion_detector.py.','models/random_forest.json: current saved binary model uses KDD / NSL-KDD. Saved benchmark metrics were inspected but not independently rerun or presented as new results.'])

# 14
s=slide('References and discussion','Technical documentation and foundational intrusion-detection research')
refs=[
('1','Scapy project. Scapy documentation.','https://scapy.readthedocs.io/en/stable/'),
('2','Streamlit. Streamlit documentation.','https://docs.streamlit.io/'),
('3','Wireshark Foundation. Wireshark User’s Guide.','https://www.wireshark.org/docs/wsug_html_chunked/'),
('4','D. E. Denning. “An Intrusion-Detection Model.” IEEE TSE, 13(2), 222–232, 1987.','https://doi.org/10.1109/TSE.1987.232894'),
('5','V. Chandola, A. Banerjee and V. Kumar. “Anomaly detection: A survey.”\nACM Computing Surveys, 41(3), Article 15, 1–58, 2009.','https://doi.org/10.1145/1541880.1541882')]
for num,text,url in refs:
    yy=1.94+(int(num)-1)*.83;txt(s,num,.8,yy,.35,.35,16,CYAN,True)
    a=txt(s,text,1.2,yy,7.05,.68,16,WHITE)
    for p in a.text_frame.paragraphs:
        for r in p.runs:
            r.hyperlink.address=url
            r.font.color.rgb=rgb(WHITE)
            # Explicit hyperlink color also overrides the default hlink theme color.
            h=r._r.get_or_add_rPr().find('{http://schemas.openxmlformats.org/drawingml/2006/main}hlinkClick')
            if h is not None:
                h.set('highlightClick','0')
rect(s,8.65,1.93,3.9,4.85,PANEL)
txt(s,'THANK\nYOU',8.98,2.52,3.2,1.65,43,WHITE,True)
txt(s,'Questions & Discussion',8.98,4.6,3.1,.7,22,CYAN,True)
txt(s,'NETSHIELD\nDetect. Analyze. Defend.',8.98,5.8,3.15,.65,16,MUTED)
addnotes(s,'Thank you for your attention. I welcome questions about window semantics, threshold selection, the distinction between packet-rule detections and dataset labels, and how alerts support investigation. The references include the official Scapy, Streamlit and Wireshark documentation. Denning’s 1987 paper is a foundational intrusion-detection model, while the 2009 survey by Chandola, Banerjee and Kumar provides broader anomaly-detection context. The technical references are clickable in the PowerPoint and full links appear below. Wireshark is a reference tool rather than a runtime dependency. For questions on the implementation, I can trace the architecture to the parser, detection engine, alert manager and database modules, and reproduce the synthetic cases without running attacks against any network. NetShield: Detect. Analyze. Defend.',['https://scapy.readthedocs.io/en/stable/','https://docs.streamlit.io/','https://www.wireshark.org/docs/wsug_html_chunked/','Denning, D. E. (1987). An Intrusion-Detection Model. IEEE Transactions on Software Engineering, SE-13(2), 222–232. https://doi.org/10.1109/TSE.1987.232894','Chandola, V., Banerjee, A., & Kumar, V. (2009). Anomaly detection: A survey. ACM Computing Surveys, 41(3), Article 15, 1–58. https://doi.org/10.1145/1541880.1541882','Documentation and bibliographic records verified online on 15 December 2026.'])

from lxml import etree
for part in prs.part.package.iter_parts():
    if str(part.partname).startswith('/ppt/theme/') and str(part.partname).endswith('.xml'):
        root=etree.fromstring(part.blob)
        ns={'a':'http://schemas.openxmlformats.org/drawingml/2006/main'}
        for tag in ('hlink','folHlink'):
            for holder in root.findall('.//a:clrScheme/a:'+tag,ns):
                for child in list(holder):holder.remove(child)
                color=etree.SubElement(holder,'{'+ns['a']+'}srgbClr');color.set('val',CYAN)
        part._blob=etree.tostring(root,xml_declaration=True,encoding='UTF-8',standalone=True)
out=ROOT/'NetShield_Project_Presentation.pptx';prs.save(out)
md=['# NetShield Presenter Notes','', 'M.Tech Information Security | Dhiraj Yadav | Scholar No. 26212021115 | 2026–2027','',
'## Evidence and demonstration guidance','',
'This presentation describes the inspected local implementation as of 15 December 2026. Screenshots show the actual Streamlit app with its supplied synthetic demo. Results are rule-level synthetic checks, not field detection accuracy. All 20 existing tests passed. The current saved model is KDD/NSL-KDD; older UNSW metrics in the README are not used as current results. No model training or benchmark evaluation was rerun for this deck.','',
'Start the local demo from the project directory:','', '```powershell',r'.\.venv\Scripts\python.exe -m streamlit run app.py','```','',
'Open http://127.0.0.1:8501. The initial preview does not save a scan. Use “Run & save demo” only when you want a new history record. View Dashboard, Intrusion Alerts and Packet Origin. For persisted reports, open a stored scan before going to Reports. Keep the distinction between dataset labels, ML predictions and packet-rule alerts explicit.','']
for num,title,script,sources in notes:
    md += [f'## Slide {num:02d} — {title}','','### Speaking script','',script,'','### Evidence / sources','']+['- '+v for v in sources]+['']
(ROOT/'NetShield_Presenter_Notes.md').write_text('\n'.join(md),encoding='utf8')
check=Presentation(out);assert len(check.slides)==14
for i,s in enumerate(check.slides,1):
    assert s.has_notes_slide and s.notes_slide.notes_text_frame.text
    for sh in s.shapes:
        assert sh.left>=0 and sh.top>=0 and sh.left+sh.width<=prs.slide_width+10 and sh.top+sh.height<=prs.slide_height+10,(i,sh.name)
print('Created',out,'with',len(check.slides),'slides; notes and package reopened successfully.')
