"""Export the current scan or the latest machine learning result explicitly."""
import hashlib
import json
import re
import pandas as pd
import streamlit as st
from .report_generator import csv_report, pdf_report, summary


def ml_context(results, bundle, info, metrics=None):
    counts = results['Prediction'].value_counts()
    measures = {'CSV rows':len(results), 'Predicted Normal':int(counts.get('Normal',0)),
                'Predicted suspicious':int(len(results)-counts.get('Normal',0)),
                'Training rows':bundle['train_rows']}
    if info.get('kind') == 'Evaluation' and metrics:
        measures['Accuracy'] = f"{metrics['accuracy']:.2%}"
        measures['False-positive rate'] = 'N/A' if metrics['false_positive_rate'] is None else f"{metrics['false_positive_rate']:.2%}"
    suspicious = results.loc[results['Prediction']!='Normal'].head(100)
    fields = [c for c in ['CSV row','Prediction','Model probability','attack_cat','label','proto','protocol_type','service'] if c in suspicious]
    return dict(format='Machine learning', report_kind=info.get('kind','Predictions'),
                source=info.get('source','Saved model testing results'), task=bundle['task'],
                metrics=measures, categories={str(k):int(v) for k,v in counts.items()},
                suspicious_preview=json.loads(suspicious[fields].to_json(orient='records')))


@st.cache_data(show_spinner=False, max_entries=8)
def prepared_pdf(meta, alerts):
    return pdf_report(meta,alerts)


def render(label, meta, alerts):
    options = ['Traffic scan']
    if st.session_state.get('ml_results') is not None and 'ml_bundle' in st.session_state:
        options.append('Machine learning results')
    preferred = st.session_state.get('latest_report_source','Traffic scan')
    source = st.radio('Report source',options,index=options.index(preferred) if preferred in options else 0,
                      horizontal=True)
    if source == 'Machine learning results':
        meta = ml_context(st.session_state.ml_results, st.session_state.ml_bundle,
                          st.session_state.get('ml_result_info',{}),st.session_state.get('ml_metrics'))
        alerts = []
        label = meta['source']
    else:
        label = meta.get('source',label)
    st.subheader('NetShield analysis report')
    st.write(f'Dataset · {label}')
    st.caption('Download the current summary, category counts and up to 100 suspicious evidence rows. Rule alerts are included for traffic scans.')
    st.dataframe(pd.DataFrame(summary(meta,alerts).items(),columns=['Measure','Value']).astype(str),hide_index=True,width='stretch')
    identity = hashlib.sha256(json.dumps([meta,alerts],sort_keys=True,default=str).encode()).hexdigest()[:12]
    stem = re.sub(r'[^A-Za-z0-9_.-]+','_',str(label))[:65].strip('._') or 'analysis'
    filename = f'NetShield_{stem}_{identity}'
    try:
        with st.spinner('Preparing the current report...'):
            pdf = prepared_pdf(meta,alerts)
            csv = csv_report(meta,alerts)
        a,b = st.columns(2)
        a.download_button('Download CSV',csv,filename+'.csv','text/csv',on_click='ignore',key='csv_'+identity)
        b.download_button('Download PDF',pdf,filename+'.pdf','application/pdf',on_click='ignore',key='pdf_'+identity)
    except (ValueError,TypeError,KeyError) as exc:
        st.error(f'Could not prepare this report. {exc}')
