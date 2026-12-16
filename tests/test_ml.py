import tempfile
import unittest
from pathlib import Path
import numpy as np
import pandas as pd
from detector.ml_detector import (FEATURES, NUMERIC, CATEGORICAL, train, predict,
                                  evaluate, explain, importance, persist, load_model)


class MLTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        rng = np.random.default_rng(42)
        cls.frame = pd.DataFrame({c:rng.random(100) for c in NUMERIC})
        for c in CATEGORICAL:
            cls.frame[c] = ['tcp','udp']*50
        cls.frame['label'] = [0,1]*50
        cls.frame['attack_cat'] = ['Normal','DoS']*50
        cls.frame['id'] = range(100)
        cls.bundle = train(cls.frame,trees=8)

    def test_targets_excluded_and_unseen_categories(self):
        original = predict(self.bundle,self.frame)
        changed = self.frame.copy()
        changed['label'] = 1-changed['label']
        changed['attack_cat'] = 'unrelated'
        changed['id'] = -1
        self.assertEqual(original['Prediction'].tolist(),predict(self.bundle,changed)['Prediction'].tolist())
        changed['service'] = 'unseen'
        self.assertEqual(len(predict(self.bundle,changed)),100)
        self.assertFalse(set(['id','label','attack_cat']) & set(FEATURES))

    def test_evaluation_explanation_and_persistence(self):
        metrics,results = evaluate(self.bundle,self.frame)
        self.assertEqual(sum(map(sum,metrics['confusion'])),100)
        self.assertEqual(metrics['feature_overlap_rows'],100)
        self.assertGreater(metrics['accuracy'],.9)
        self.assertTrue(results['Model probability'].between(0,1).all())
        self.assertEqual(set(explain(self.bundle,self.frame)['Feature']),set(FEATURES))
        self.assertAlmostEqual(importance(self.bundle)['Importance'].sum(),1)
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp)/'model.joblib'
            persist(self.bundle,metrics,path)
            self.assertEqual(predict(load_model(path),self.frame)['Prediction'].tolist(),results['Prediction'].tolist())

    def test_category_and_malformed(self):
        bundle = train(self.frame,task='Attack category',trees=8)
        self.assertEqual(set(bundle['pipeline'].classes_),{'Normal','DoS'})
        metrics,_ = evaluate(bundle,self.frame)
        self.assertIn('DoS',metrics['report'])
        with self.assertRaises(ValueError):
            predict(self.bundle,self.frame.drop(columns=['dur']))
        invalid = self.frame.copy()
        invalid['label'] = 2
        with self.assertRaises(ValueError):
            train(invalid,trees=2)
