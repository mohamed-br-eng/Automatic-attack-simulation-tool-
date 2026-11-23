"""Deterministic presentation only. Never rewrite or add cybersecurity claims."""
from __future__ import annotations
import re
from .redaction import redact
from .validation import fields, require

FOCUSES = ('definition', 'remediation', 'verification', 'overview')
DETAILS = ('concise', 'standard', 'detailed')
CODE_NOTICE = 'The retrieved guidance does not include a reviewed code example or command.'

def presentation_for(question=''):
    # Classify redacted text; never interpolate question/finding/model text into Markdown.
    question = redact(question)[0].lower()
    fix = bool(re.search(r'\b(fix|remediat\w*|prevent\w*|mitigat\w*|secure)\b', question))
    verify = bool(re.search(r'\b(verif\w*|check|test|validat\w*)\b', question))
    define = bool(re.search(r'\b(what is|what are|define|explain|definition)\b', question))
    verification_first = bool(re.search(r'\bhow(?: can i| do i| should i)? (?:verify|check|test|validate)\b', question))
    focus = 'verification' if verification_first else 'overview' if fix and verify else 'remediation' if fix else 'verification' if verify else 'definition' if define else 'overview'
    detail = 'concise' if re.search(r'\b(brief\w*|short|concise|simple|one sentence)\b', question) or (focus == 'definition' and not re.search(r'\b(example\w*|code|snippet\w*)\b',question)) else 'standard'
    if not re.search(r'\b(brief\w*|short|concise|one sentence)\b', question) and (re.search(r'\b(detail\w*|comprehensive|thorough|step.by.step)\b', question) or len(question) > 300):
        detail = 'detailed'
    return {'version': 'canonical-markdown-v2', 'focus': focus, 'detail': detail,
            'code_requested': bool(re.search(r'\b(code|snippet\w*|example\w*|command\w*)\b', question))}

def validate_presentation(value):
    fields(value, {'version','focus','detail','code_requested'}, 'presentation')
    require(value['version'] in ('canonical-markdown-v1','canonical-markdown-v2') and value['focus'] in FOCUSES and value['detail'] in DETAILS and type(value['code_requested']) is bool, 'Invalid presentation')

# Escape regular claim text so corpus text cannot create HTML, images, URLs or citations.
# Only exact inline-code spans and balanced fenced blocks are retained as formatting.
TOKEN = re.compile(r'(^```([a-zA-Z0-9_+-]*)\n[\s\S]*?\n```(?=\n|$))|(`[^`\n]+`)', re.M)
def escape_text(value):
    return re.sub(r'([\\`*{}_\[\]()#+.!|>~\-])', r'\\\1', value).replace('&','&amp;').replace('<','&lt;')

def claim_markdown(text):
    pieces, offset = [], 0
    for match in TOKEN.finditer(text):
        pieces.append(escape_text(text[offset:match.start()]))
        pieces.append(match.group(0))
        offset = match.end()
    pieces.append(escape_text(text[offset:]))
    return ''.join(pieces)

def compose_markdown(value, presentation):
    validate_presentation(presentation)
    if value['status'] != 'answered': return escape_text(value['answer_text'])
    sources = {s['id']: i+1 for i,s in enumerate(value['citations'])}
    def render(row):
        body = claim_markdown(row['text'])
        refs = ' '.join(f"[{sources[s]}](#cite-{s})" for s in row['source_ids'])
        return body + ('\n\n' if '```' in body else ' ') + refs
    sections = value['sections']
    focus, detail = presentation['focus'], presentation['detail']
    def take(name):
        rows = sections[name]
        if presentation['version'] == 'canonical-markdown-v2' and not presentation['code_requested'] and detail != 'detailed':
            rows = [r for r in rows if '```' not in r['text']] or rows[:1]
        return rows[:1] if detail == 'concise' else rows
    groups = ['description'] if focus == 'definition' and detail != 'detailed' and (presentation['version'] == 'canonical-markdown-v1' or not presentation['code_requested']) else ['remediation'] if focus == 'remediation' and detail == 'concise' else ['verification'] if focus == 'verification' and detail != 'detailed' else (['remediation','verification'] if presentation['version'] == 'canonical-markdown-v1' else ['description','remediation','verification']) if focus == 'remediation' and detail == 'standard' else ['description','remediation','verification']
    blocks = []
    for name in groups:
        rows = take(name)
        if name == 'remediation' and not any('```' in row['text'] for row in rows):
            blocks.append('\n'.join(f"{i}. {render(row)}" for i,row in enumerate(rows,1)))
        else: blocks.extend(render(row) for row in rows)
    if presentation['code_requested'] and not any('```' in row['text'] for name in groups for row in take(name)):
        blocks.append('*' + CODE_NOTICE + '*')
    return '\n\n'.join(blocks)
