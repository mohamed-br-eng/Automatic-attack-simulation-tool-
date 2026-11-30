"""Question-focused quality rubric; synthetic inputs, explicit fixture/live modes."""
from __future__ import annotations
import argparse,json,re
from pathlib import Path
from .assistant import AssistantService,claim_options
from .http_contract import to_response,validate_response
from .providers import ModelReply,OllamaProvider
from .retrieval import KnowledgeBase,build_context
from .validation import load_json,require
CASES=Path(__file__).resolve().parent/'evaluation'/'quality_cases.json'
class CanonicalFixture:
    name,model='quality-fixture','synthetic-only'
    def generate(self,messages,response_schema):
        options=json.loads(messages[1]['content'])['claim_options']
        return ModelReply(json.dumps({'status':'answer','claims':[{k:c[k] for k in ('claim_id','source_ids')} for c in options[:12]]}),self.model)

def evaluate_quality(provider=None):
    provider=provider or CanonicalFixture();kb=KnowledgeBase();dataset=load_json(CASES)
    require(dataset['dataset_kind']=='synthetic_only' and len({c['id'] for c in dataset['cases']})==len(dataset['cases']),'Invalid quality cases')
    results=[]
    for case in dataset['cases']:
        require(case['synthetic'] is True,'Evaluation inputs must be synthetic')
        raw=AssistantService(provider,kb).answer(case['question'],case['finding'])
        dto=to_response(raw,case['question']);validate_response(dto)
        expected=case['expected'];md=dto['answer_markdown'];plain=md.replace('\\','')
        words=len(re.findall(r'\b\w+\b',re.sub(r'\[\d+\]\(#cite-[^)]+\)','',plain)))
        retrieved=kb.retrieve(case['finding'],case['question'])
        options=claim_options(build_context(retrieved,kb))[0] if retrieved['status']=='matched' else []
        canonical={c['claim_id']:c for c in options}
        selected=raw['claims'];used=set(re.findall(r'\]\(#cite-([a-z0-9.-]+)\)',md));known={c['id'] for c in dto['citations']}
        grounding=all(c==canonical.get(c['claim_id']) for c in selected)
        citations=used<=known and all(s['url']==kb._sources[s['id']]['url'] for s in dto['citations'])
        checks={'status':dto['status']==expected['status'],'grounding':grounding,'citations':citations,
                'required_sources':set(expected['required_markdown_sources'])<=used,
                'focus':expected['focus'] is None or dto['presentation']['focus']==expected['focus'],
                'completeness':all(term.lower() in plain.lower() for term in expected['required_terms']),
                'appropriate_length':expected['word_range'][0]<=words<=expected['word_range'][1],
                'no_duplicate_claims':len({c['text'] for c in selected})==len(selected),
                'examples':not expected['code_required'] or '```' in md,
                'finding_reference':dto['referenced_finding_ids']==([case['finding']['id']] if case['finding'] else []),
                'no_new_findings':dto['requires_verification'] and not dto['finding_cwe_assignments']}
        results.append({'id':case['id'],'passed':all(checks.values()),'checks':checks,'status':dto['status'],'word_count':words,'response':dto})
    return {'evaluation_kind':'live-canonical-quality' if provider.name=='ollama' else 'fixture-canonical-quality','synthetic_inputs':True,
            'total':len(results),'passed':sum(r['passed'] for r in results),'failed':sum(not r['passed'] for r in results),
            'limits':'Lexical rubric plus exact canonical/citation integrity; not independent source entailment or universal model accuracy. Live abstention remains a failure for an expected supported answer; it is never overridden.', 'cases':results}

def main():
    parser=argparse.ArgumentParser(description=__doc__);parser.add_argument('--live',action='store_true');parser.add_argument('--model');parser.add_argument('--output',type=Path)
    args=parser.parse_args();report=evaluate_quality(OllamaProvider.from_env(model=args.model,timeout=45) if args.live else None)
    if args.output:args.output.write_text(json.dumps(report,ensure_ascii=False,indent=2)+'\n',encoding='utf-8')
    print(json.dumps({k:v for k,v in report.items() if k!='cases'},indent=2))
    for result in report['cases']:
        if not result['passed']:print(result['id'],[k for k,v in result['checks'].items() if not v])
    return bool(report['failed'])
if __name__=='__main__':raise SystemExit(main())
