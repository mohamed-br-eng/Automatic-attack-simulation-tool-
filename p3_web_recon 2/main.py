import argparse, asyncio, json
from dataclasses import asdict
from core import Target, Context
from plugins.web import PLUGINS

async def main():
    p=argparse.ArgumentParser(description='P3 — analyse web locale et autorisée')
    p.add_argument('--url',default='http://127.0.0.1:8008/')
    p.add_argument('--i-have-authorization',action='store_true')
    p.add_argument('--output',default='findings.json')
    args=p.parse_args()
    ctx=Context(authorized=args.i_have_authorization)
    findings=[]
    for plugin in PLUGINS:
        try:
            result=await plugin.run(Target(args.url),ctx)
            findings.extend(result)
            print(f'{plugin.name}: {len(result)} résultat(s)')
        except Exception as e:
            print(f'{plugin.name}: erreur {type(e).__name__}: {e}')
    with open(args.output,'w',encoding='utf-8') as f:
        json.dump([asdict(x) for x in findings],f,indent=2,ensure_ascii=False,default=str)
    print('Rapport JSON:',args.output)

if __name__=='__main__': asyncio.run(main())
