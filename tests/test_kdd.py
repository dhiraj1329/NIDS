import unittest
from io import BytesIO
import pandas as pd
from detector.ml_schema import KDD_FEATURES
from detector.ml_detector import read_csv, train, evaluate, predict, explain, importance
from detector.dataset import profile


def sample(rows=20, difficulty=False):
    records = []
    for i in range(rows):
        values = [str(i % 2)]*41
        values[1:4] = ['tcp','http','SF'] if i % 2 == 0 else ['udp','private','S0']
        records.append(','.join(values+['normal' if i % 2 == 0 else 'neptune']+(['21'] if difficulty else [])))
    return ('\n'.join(records)+'\n').encode()


class KDDTests(unittest.TestCase):
    def test_headerless_first_row_and_difficulty(self):
        for difficulty in (False,True):
            frame = read_csv(sample(difficulty=difficulty))
            self.assertEqual(len(frame),20)
            self.assertEqual(frame.iloc[0]['service'],'http')
            self.assertEqual(frame['label'].tolist(),[0,1]*10)
            model = train(frame,trees=6)
            self.assertEqual(len(model['feature_columns']),41)
            self.assertNotIn('difficulty',model['feature_columns'])
            self.assertNotIn('label',model['feature_columns'])
            result = predict(model,frame)
            self.assertEqual(result.iloc[0]['CSV row'],1)
            metrics,_ = evaluate(model,frame)
            self.assertGreater(metrics['accuracy'],.9)
            self.assertEqual(set(importance(model)['Feature']),set(KDD_FEATURES))
            self.assertEqual(len(explain(model,frame)),41)

    def test_headered_unlabeled_and_category(self):
        frame = read_csv(sample())
        headered = read_csv(frame.to_csv(index=False).encode())
        self.assertEqual(len(headered),20)
        model = train(headered,task='Attack category',trees=6)
        self.assertIn('Normal',model['pipeline'].classes_)
        # Headerless 41-feature inference remains possible without ground truth.
        raw = pd.read_csv(BytesIO(sample()),header=None).iloc[:,:41].to_csv(header=False,index=False).encode()
        unlabeled = read_csv(raw)
        self.assertEqual(len(predict(model,unlabeled)),20)
        with self.assertRaises(ValueError):
            evaluate(model,unlabeled)

    def test_profile_and_schema_error(self):
        meta,preview = profile(sample(240))
        self.assertEqual(meta['metrics']['CSV rows'],240)
        self.assertEqual(meta['metrics']['Suspicious labeled flows'],120)
        self.assertEqual(len(meta['suspicious_preview']),100)
        self.assertEqual(meta['suspicious_preview'][0]['CSV row'],2)
        with self.assertRaisesRegex(ValueError,'Unrecognized feature schema'):
            train(pd.DataFrame({'a':[1,2],'label':[0,1]}),trees=2)
