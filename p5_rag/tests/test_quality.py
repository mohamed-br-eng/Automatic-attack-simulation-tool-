"""Depth/intent rubric uses exact canonical matching, not word count alone."""
import json
from pathlib import Path
import unittest
from p5_rag.quality_evaluate import evaluate_quality,CanonicalFixture
from p5_rag.assistant import AssistantService,claim_options
from p5_rag.retrieval import KnowledgeBase,build_context
from p5_rag.http_contract import to_response,validate_response
from p5_rag.markdown import presentation_for,compose_markdown
from p5_rag.providers import ModelReply
class QualityTests(unittest.TestCase):
    def test_all_ten_question_rubrics_pass_with_canonical_fixture(self):
        report=evaluate_quality();self.assertEqual((report['passed'],report['failed']),(10,0))
        for case in report['cases']:
            self.assertTrue(case['checks']['grounding']);self.assertTrue(case['checks']['citations']);self.assertTrue(case['checks']['completeness'])
    def test_brief_fix_detailed_and_verification_are_distinct(self):
        cases={r['id']:r for r in evaluate_quality()['cases']}
        self.assertLess(cases['sql-brief']['word_count'],cases['sql-fix']['word_count'])
        self.assertLess(cases['sql-fix']['word_count'],cases['sql-detail']['word_count'])
        self.assertNotIn('```',cases['sql-fix']['response']['answer_markdown'])
        self.assertIn('```java',cases['sql-detail']['response']['answer_markdown'])
        self.assertEqual(cases['sql-verify']['response']['presentation']['focus'],'verification')
    def test_source_excerpts_and_rationale_survive_existing_security_boundary(self):
        kb=KnowledgeBase()
        for title in ('SQL injection','XSS','IDOR','SSRF'):
            options,_=claim_options(build_context(kb.retrieve({'title':title}),kb))
            self.assertGreater(len(options[0]['text'].split()),35)
        sql=to_response(AssistantService(CanonicalFixture()).answer('SQL injection'),'How do I fix SQL injection?')
        self.assertIn('Binding keeps',sql['answer_markdown']);self.assertIn('regression',sql['answer_markdown'])
    def test_model_abstention_is_never_overridden_for_quality(self):
        class Abstain(CanonicalFixture):
            def generate(self,*args):return ModelReply(json.dumps({'status':'abstain','claims':[]}),self.model)
        report=evaluate_quality(Abstain())
        self.assertGreater(report['failed'],0)
        for result in report['cases']:
            if result['id'] not in ('unknown','ambiguous'):self.assertEqual(result['status'],'abstained')
    def test_v1_and_v2_fixtures_remain_valid(self):
        for filename in ('assistant-markdown-response.json','assistant-quality-response.json'):
            value=json.loads((Path('frontend/src/test/fixtures')/filename).read_text(encoding='utf-8'))
            self.assertEqual(validate_response(value),value)
    def test_example_focus_and_verification_intent(self):
        self.assertTrue(presentation_for('Explain XSS with examples.')['code_requested'])
        self.assertEqual(presentation_for('How can I verify an SQL injection fix?')['focus'],'verification')
if __name__=='__main__':unittest.main()
