import json
import pandas as pd
import plotly.express as px
import streamlit as st
from utils.brand import report_csv
from utils.theme import style_figure
from detector.ml_detector import (MODEL, read_csv, train, evaluate, predict, persist,
                                  load_model, importance, explain, fingerprint, schema, targets)


def render():
    st.write('Upload matching UNSW-NB15 or KDD/NSL-KDD training and testing splits. KDD CSVs can have headers or use the standard column order without headers. Choose binary detection or attack category classification.')
    task = st.selectbox('Training task', ['Binary','Attack category'])
    left,right = st.columns(2)
    training = left.file_uploader('Training CSV (100 MB)', type=['csv'], key='ml_train')
    testing = right.file_uploader('Testing CSV (100 MB)', type=['csv'], key='ml_test')
    if st.button('Train, evaluate & save', type='primary', disabled=not(training and testing)):
        try:
            raw_train,raw_test = training.getvalue(),testing.getvalue()
            if fingerprint(raw_train)==fingerprint(raw_test):
                raise ValueError('Training and testing files are identical. Select separate splits.')
            with st.spinner('Training Random Forest and evaluating all testing rows. This may take a few minutes.'):
                train_frame, test_frame = read_csv(raw_train), read_csv(raw_test)
                if schema(train_frame)[0] != schema(test_frame)[0]:
                    raise ValueError("Training and testing files use different dataset formats. Choose a matching pair.")
                targets(test_frame,task)
                bundle = train(train_frame, task)
                bundle["training_sha256"] = fingerprint(raw_train)
                metrics,results = evaluate(bundle,test_frame)
                metrics.update(training_sha256=fingerprint(raw_train),testing_sha256=fingerprint(raw_test))
                persist(bundle,metrics,results=results)
                st.session_state.ml_bundle = bundle
                st.session_state.ml_metrics = metrics
                st.session_state.ml_results = results
                st.session_state.ml_result_info = dict(source=testing.name,kind="Evaluation")
                st.session_state.latest_report_source = "Machine learning results"
            st.success('Model saved. Testing labels were used for evaluation only.')
        except (ValueError,UnicodeError) as exc:
            st.error(str(exc))
    if 'ml_bundle' not in st.session_state and MODEL.exists():
        try:
            st.session_state.ml_bundle = load_model()
            saved = st.session_state.ml_bundle.pop("saved_predictions", None)
            if saved is not None:
                st.session_state.ml_results = saved
                st.session_state.ml_result_info = dict(source="Saved model testing results",kind="Evaluation")
            st.session_state.ml_metrics = json.loads(MODEL.with_suffix('.json').read_text(encoding='utf8'))
        except (OSError,ValueError,EOFError) as exc:
            st.error(f'Could not load saved model. Train again. {exc}')
    if 'ml_bundle' not in st.session_state:
        st.info('Select matching training and testing files above to train your first model.')
        return
    bundle = st.session_state.ml_bundle
    st.caption(f"Saved model task · {bundle['task']} · {bundle['train_rows']:,} training rows · 120 trees · seed 42")
    with st.expander('Evaluate or predict another CSV'):
        upload = st.file_uploader('Features CSV matching the saved model',type=['csv'],key='ml_predict')
        action = st.radio('Use this file for', ['Predict only','Evaluate with labels'],horizontal=True)
        if st.button('Run model',disabled=not upload):
            try:
                raw = upload.getvalue()
                if action == 'Evaluate with labels' and fingerprint(raw)==bundle.get('training_sha256',st.session_state.ml_metrics.get('training_sha256')):
                    raise ValueError('This is the training file. Use the separate testing split for evaluation.')
                with st.spinner('Running model...'):
                    frame = read_csv(raw)
                    st.session_state.latest_report_source = "Machine learning results"
                    if action == 'Predict only':
                        st.session_state.ml_results = predict(bundle,frame)
                        st.session_state.ml_result_kind = 'Prediction only'
                        st.session_state.ml_result_info = dict(source=upload.name,kind='Predictions')
                    else:
                        metrics,results = evaluate(bundle,frame)
                        st.session_state.ml_results = results
                        st.session_state.ml_metrics = metrics
                        st.session_state.ml_result_kind = 'Evaluation'
                        st.session_state.ml_result_info = dict(source=upload.name,kind='Evaluation')
            except (ValueError,UnicodeError) as exc:
                st.error(str(exc))
    metrics = st.session_state.get('ml_metrics')
    if metrics:
        st.subheader('Model evaluation')
        st.caption(f"Held-out evaluation · {metrics['test_rows']:,} rows. Displayed metrics describe this evaluation, independently of any prediction-only upload.")
        score = metrics['report'].get('Suspicious',metrics['report']['macro avg'])
        for col,key,value in zip(st.columns(5),['Accuracy','Precision','Recall','F1-score','False-positive rate'],
                                 [metrics['accuracy'],score['precision'],score['recall'],score['f1-score'],metrics['false_positive_rate']]):
            col.metric(key, 'N/A' if value is None else f'{value:.2%}')
        st.caption('Precision, recall and F1 describe Suspicious for binary detection, or the macro average for category classification. False-positive rate is the fraction of Normal rows predicted as an attack.')
        if metrics['feature_overlap_rows']:
            st.warning(f"{metrics['feature_overlap_rows']:,} testing rows share identical feature values with training rows. This can inflate measured performance. Evaluation retains the supplied split.")
        st.plotly_chart(style_figure(px.imshow(metrics['confusion'], x=metrics['classes'],y=metrics['classes'],text_auto=True,
                                 labels={'x':'Predicted','y':'Actual','color':'Rows'},color_continuous_scale=['#091830','#144EE6','#30DFF9'],aspect='auto')),width='stretch',theme=None)
        rows = {k:v for k,v in metrics['report'].items() if isinstance(v,dict)}
        st.dataframe(pd.DataFrame(rows).T, width='stretch')
        st.download_button('Download evaluation JSON',json.dumps(metrics,indent=2),'NetShield_ml_evaluation.json','application/json')
        st.download_button('Download class metrics CSV',report_csv(pd.DataFrame(rows).T.rename_axis('Class').reset_index(),'Class metrics'),'NetShield_ml_class_metrics.csv','text/csv')
    st.subheader('Feature importance')
    st.plotly_chart(style_figure(px.bar(importance(bundle).head(15).iloc[::-1],x='Importance',y='Feature',orientation='h')),width='stretch',theme=None)
    st.caption('Forest split importance summarizes the fitted model. Correlated features and features with many possible values can affect this ranking.')
    results = st.session_state.get('ml_results')
    if results is not None:
        st.subheader('Predictions and investigation')
        suspicious = results[results['Prediction']!='Normal']
        st.metric('Flows predicted suspicious',f'{len(suspicious):,}')
        choices = ['Suspicious predictions','All predictions','Incorrect predictions'] if 'label' in results and bundle['task']=='Binary' else ['Suspicious predictions','All predictions']
        view = st.selectbox('Display',choices)
        subset = suspicious if view=='Suspicious predictions' else results
        if view=='Incorrect predictions':
            truth = pd.to_numeric(results['label'],errors='coerce').map({0:'Normal',1:'Suspicious'})
            subset = results[results['Prediction']!=truth]
        preview = subset.head(100)
        primary = ['CSV row','Prediction','Model probability','Evidence source','attack_cat','label','proto','protocol_type','service','state','flag','dur','duration','spkts','dpkts','src_bytes','dst_bytes']
        st.caption(f'Showing {len(preview):,} of {len(subset):,} rows. Model probabilities are uncalibrated scores.')
        st.dataframe(preview[[c for c in primary if c in preview]],hide_index=True,width='stretch')
        st.download_button('Export all predictions',report_csv(results,'Predictions'),'NetShield_ml_predictions.csv','text/csv')
        if not preview.empty:
            selected = st.selectbox('Investigate CSV row',preview['CSV row'].tolist())
            record = results[results['CSV row']==selected]
            st.dataframe(record.T.rename(columns={record.index[0]:'Value'}).astype(str),width='stretch')
            if st.button('Explain this prediction'):
                st.dataframe(explain(bundle,record).head(12),hide_index=True,width='stretch')
                st.caption('Each feature is replaced independently by its training median or mode. Positive change means the observed value increased the predicted class score relative to that replacement. This sensitivity test is approximate and does not establish causation.')
            st.write('Recommended review · Check service and account logs, confirm the flow context, and compare with approved activity before escalating.')
    st.caption('PCAPs continue to use the packet rules. Each flow model requires the features of the dataset it was trained on and does not infer them from packet uploads.')
