"""NetShield scan summaries and printable investigation evidence."""
from collections import Counter
from io import BytesIO
from html import escape

import pandas as pd
from reportlab.lib.colors import HexColor, white
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle
from reportlab.platypus import SimpleDocTemplate, Paragraph, KeepTogether, Spacer, Table, TableStyle
from .brand import LOGO, NAME, TITLE, TAGLINE, report_csv


def summary(meta, alerts):
    counts = Counter(a["severity"] for a in alerts)
    mode = {"CSV mode":meta["format"]} if "format" in meta else {}
    source = {"Dataset":meta["source"]} if "source" in meta else {}
    return {**source, **mode, **meta["metrics"], "Suspicious events": len(alerts),
            **{k: counts[k] for k in ("Critical", "High", "Medium")}}


def csv_report(meta, alerts):
    totals = summary(meta, alerts)
    records = [{"Record type":"Summary"}]
    records += [{"Record type":"Category", "Category":k, "Category rows":v} for k,v in meta.get("categories",{}).items()]
    records += [{"Record type":"Rule alert", **a} for a in alerts]
    records += [{"Record type":"Suspicious evidence", **row} for row in meta.get("suspicious_preview",[])[:100]]
    if not meta.get("categories") and not meta.get("suspicious_preview") and alerts:
        records = [{"Record type":"Rule alert", **a} for a in alerts]
    return report_csv(pd.DataFrame([{**totals, **r} for r in records]), "Analysis")


def pdf_report(meta, alerts):
    buf = BytesIO()
    doc = SimpleDocTemplate(buf, pagesize=A4, title=TITLE + " | Scan report", author=NAME,
                            topMargin=103, bottomMargin=55, leftMargin=36, rightMargin=36)
    ink, blue, muted = "#081A36", "#1359CB", "#465F80"
    width = doc.width - 12

    def page(canvas, document):
        w, h = A4
        canvas.saveState()
        canvas.setFillColor(HexColor("#060F22"))
        canvas.rect(0, h-85, w, 85, fill=1, stroke=0)
        canvas.drawImage(str(LOGO), 39, h-57, width=39, height=39, mask="auto")
        canvas.setFillColor(white)
        canvas.setFont("Helvetica-Bold", 19)
        canvas.drawString(86,h-37,"NETSHIELD")
        canvas.setFillColor(HexColor("#55E8FF"))
        canvas.setFont("Helvetica-Bold",9)
        canvas.drawString(86,h-52,TAGLINE)
        canvas.drawRightString(w-42,h-37,"SCAN REPORT   /   UTC")
        canvas.setFillColor(HexColor("#C8DCF6"))
        canvas.setFont("Helvetica",9)
        canvas.drawString(42,h-72,TITLE)
        canvas.setFillColor(HexColor("#1778FF"))
        canvas.rect(0,h-88,w,3,fill=1,stroke=0)
        canvas.setStrokeColor(HexColor("#CBDDEF"))
        canvas.line(42,42,w-42,42)
        canvas.setFillColor(HexColor(muted))
        canvas.drawString(42,26,"NetShield    /    Offline analysis    /    Review rule matches before drawing conclusions.")
        canvas.drawRightString(w-42,26,f"Page {document.page}")
        canvas.restoreState()

    def p(text, size=10, bold=False, color=ink):
        return Paragraph(escape(str(text)), ParagraphStyle("text", fontName="Helvetica-Bold" if bold else "Helvetica",
                         fontSize=size, leading=size*1.34, textColor=HexColor(color)))

    def section(text):
        heading = p(text, 15, True)
        heading.keepWithNext = True
        return heading

    totals = summary(meta, alerts)
    story = [section("Scan summary"), Spacer(1, 9)]
    if "source" in meta:
        story.extend([p("Dataset",9,True,muted),p(meta["source"],11,True,blue),Spacer(1,8)])
    fields = [(k,v) for k,v in totals.items() if k!="Dataset"]
    cells = [[p(k,8,True,muted), p(f"{v:,}" if isinstance(v,int) else v,12,True,blue)] for k,v in fields]
    grid = [cells[i:i+4]+['']*(4-len(cells[i:i+4])) for i in range(0,len(cells),4)]
    story.append(Table(grid,colWidths=[width/4]*4,style=[
        ('BACKGROUND',(0,0),(-1,-1),HexColor('#EFF6FF')),('GRID',(0,0),(-1,-1),1.5,white),
        ('VALIGN',(0,0),(-1,-1),'TOP'),('TOPPADDING',(0,0),(-1,-1),8),
        ('BOTTOMPADDING',(0,0),(-1,-1),8),('TOPPADDING',(0,0),(-1,-1),1.8),('BOTTOMPADDING',(0,0),(-1,-1),1.8),
                ('LEFTPADDING',(0,0),(-1,-1),10)]))
    story.append(Spacer(1,14))
    if "format" in meta:
        ml = meta["format"] == "Machine learning"
        story.extend([section("Model predictions" if ml else "Dataset labels"),
                      p("Random Forest predictions. Probabilities are uncalibrated model scores." if ml else
                        "The CSV supplied these labels. Only accompanying SSH logs were evaluated for rule alerts.")])
        for category, count in list(meta["categories"].items())[:15]:
            story.append(p(f"{category}    {count:,} rows"))
        story.append(Spacer(1,14))
    story.append(section("Detection results"))
    if not alerts:
        story.append(p("No rule alerts recorded. Continue baseline monitoring."))
    for a in alerts:
        severity = a["severity"]
        color = {"Critical":"#B51F45","High":"#B14708","Medium":"#155DD0"}.get(severity,muted)
        card = Table([
            [p(severity.upper(),9,True,color),p(f"{a['attack_type']}   /   {a['src_ip']}",11,True)],
            [p("Observed",9,True,muted),p(f"{a['timestamp']}   |   {a['confidence']}",9)],
            [p("Evidence",9,True,muted),p(a["evidence"],9)],
            [p("Rule",9,True,muted),p(a["rule"],9)],
            [p("Next step",9,True,muted),p(a["recommendation"],9)],
            [p("Alert ID",8,True,muted),p(a["id"],8,False,muted)]],
            colWidths=[85,width-85],style=TableStyle([
                ('VALIGN',(0,0),(-1,-1),'TOP'),('BACKGROUND',(0,0),(-1,0),HexColor('#EAF2FF')),
                ('BOX',(0,0),(-1,-1),0.6,HexColor('#CFDFF4')),
                ('LINEBEFORE',(0,0),(0,-1),2,HexColor(color)),
                ('TOPPADDING',(0,0),(-1,-1),1.8),('BOTTOMPADDING',(0,0),(-1,-1),1.8),
                ('LEFTPADDING',(0,0),(-1,-1),10)]))
        story.append(KeepTogether([Spacer(1,9),card]))
    evidence = meta.get("suspicious_preview",[])[:100]
    if evidence:
        story.extend([Spacer(1,14),section("Suspicious evidence"),p(f"First {len(evidence)} suspicious rows. Supplied labels and model predictions are identified by their columns."),Spacer(1,8)])
        keys = [k for k in ("CSV row","id","Prediction","attack_cat","label","proto","protocol_type","Model probability") if any(k in row for row in evidence)][:6]
        if not keys:
            keys = list(evidence[0])[:4]
        data = [[p(k,8,True) for k in keys]]
        for row in evidence:
            data.append([p(str(row.get(k,""))[:100],8) for k in keys])
        story.append(Table(data,repeatRows=1,colWidths=[width/len(keys)]*len(keys),
                           style=[('BACKGROUND',(0,0),(-1,0),HexColor('#EAF2FF')),
                                  ('VALIGN',(0,0),(-1,-1),'TOP'),('GRID',(0,0),(-1,-1),.3,HexColor('#CFDFF4'))]))
    doc.build(story,onFirstPage=page,onLaterPages=page)
    return buf.getvalue()
