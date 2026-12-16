import unittest
from io import BytesIO
import pandas as pd
from utils.report_generator import csv_report,pdf_report
from utils.reports_page import ml_context


class ReportTests(unittest.TestCase):
    def test_dataset_export_is_current(self):
        for name,count,attack in [('first.csv',20,'DoS'),('second.csv',50,'Generic')]:
            meta=dict(source=name,format='CSV overview',metrics={'CSV rows':count},
                      categories={attack:count},suspicious_preview=[{'CSV row':2,'attack_cat':attack}])
            rows=pd.read_csv(BytesIO(csv_report(meta,[])))
            self.assertEqual(set(rows['Dataset']),{name})
            self.assertEqual(rows.loc[rows['Record type']=='Category','Category'].iloc[0],attack)
            self.assertEqual(rows.loc[rows['Record type']=='Suspicious evidence','attack_cat'].iloc[0],attack)
            self.assertTrue(pdf_report(meta,[]).startswith(b'%PDF'))

    def test_prediction_report_avoids_previous_evaluation(self):
        results=pd.DataFrame({'Prediction':['Normal','Suspicious'],'Model probability':[.8,.9],'CSV row':[2,3]})
        bundle={'task':'Binary','train_rows':100}
        metrics={'accuracy':1.,'false_positive_rate':0.}
        meta=ml_context(results,bundle,{'source':'fresh.csv','kind':'Predictions'},metrics)
        self.assertNotIn('Accuracy',meta['metrics'])
        self.assertEqual(meta['metrics']['Predicted suspicious'],1)
        self.assertEqual(meta['source'],'fresh.csv')
        self.assertEqual(len(meta['suspicious_preview']),1)
        self.assertTrue(pdf_report(meta,[]).startswith(b'%PDF'))
