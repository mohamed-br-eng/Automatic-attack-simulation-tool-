from __future__ import annotations
import asyncio, re
from collections import deque
from urllib.parse import urljoin, urlparse, parse_qsl, urlencode, urlunparse
import httpx
from bs4 import BeautifulSoup
from core import AttackPlugin, Target, Context, finding

async def get(client, ctx, url):
    ctx.check(url)
    return await client.get(url, follow_redirects=False)

def same_origin(a,b):
    x,y=urlparse(a),urlparse(b)
    return (x.scheme,x.hostname,x.port)==(y.scheme,y.hostname,y.port)

class Crawler(AttackPlugin):
    name='crawler'; owasp_category='Reconnaissance'
    async def run(self,target,ctx):
        q=deque([target.url]); seen=set()
        async with httpx.AsyncClient(timeout=ctx.timeout,trust_env=False) as client:
            # Respecter robots.txt par défaut, y compris en cas d'erreur réseau.
            robots=urljoin(target.url,'/robots.txt')
            try:
                r=await get(client,ctx,robots)
                from urllib.robotparser import RobotFileParser
                parser=RobotFileParser(); parser.parse(r.text.splitlines() if r.status_code==200 else ['User-agent: *','Disallow: /'] if r.status_code>=500 else [])
            except (httpx.HTTPError, RuntimeError):
                return [finding('robots-unavailable','Reconnaissance','info','robots.txt indisponible; exploration annulée','Vérifier le lab')]
            while q and len(seen)<15 and ctx.request_count<ctx.max_requests:
                url=q.popleft()
                if url in seen or not same_origin(url,target.url) or not parser.can_fetch('P3LabCrawler',url): continue
                seen.add(url)
                try: r=await get(client,ctx,url)
                except httpx.HTTPError: continue
                if 'text/html' not in r.headers.get('content-type',''): continue
                soup=BeautifulSoup(r.text,'html.parser')
                for a in soup.select('a[href]'):
                    u=urljoin(url,a['href']).split('#')[0]
                    if same_origin(u,target.url) and u not in seen: q.append(u)
                for form in soup.select('form'):
                    ctx.forms.append({'page':url,'action':urljoin(url,form.get('action') or url),'method':form.get('method','GET').upper(),'fields':[x.get('name') for x in form.select('input[name],textarea[name],select[name]')]})
            ctx.discovered_urls.update(seen)
        return [finding('crawler-summary','Reconnaissance','info',f'{len(seen)} pages explorées; {len(ctx.forms)} formulaires; URLs: {sorted(seen)}','Examiner les points d’entrée identifiés')]

class Headers(AttackPlugin):
    name='headers'; owasp_category='A02:2025 Security Misconfiguration'
    async def run(self,target,ctx):
        async with httpx.AsyncClient(timeout=ctx.timeout,trust_env=False) as client:
            r=await get(client,ctx,target.url)
        issues=[]
        required={'content-security-policy':'Définir une politique CSP adaptée','x-content-type-options':'Ajouter nosniff','referrer-policy':'Définir une Referrer-Policy','x-frame-options':'Utiliser frame-ancestors dans CSP ou X-Frame-Options'}
        for key,rec in required.items():
            if key not in r.headers: issues.append(finding('header-'+key,self.owasp_category,'low',f'En-tête absent: {key}',rec))
        if urlparse(target.url).scheme=='https' and 'strict-transport-security' not in r.headers:
            issues.append(finding('header-hsts',self.owasp_category,'low','HSTS absent','Configurer Strict-Transport-Security'))
        if 'unsafe-inline' in r.headers.get('content-security-policy',''):
            issues.append(finding('csp-inline',self.owasp_category,'low','CSP contient unsafe-inline','Éviter unsafe-inline lorsque possible'))
        return issues

class Fingerprint(AttackPlugin):
    name='fingerprint'; owasp_category='Reconnaissance'
    async def run(self,target,ctx):
        async with httpx.AsyncClient(timeout=ctx.timeout,trust_env=False) as client:
            r=await get(client,ctx,target.url)
        signals={k:r.headers[k] for k in ('server','x-powered-by') if k in r.headers}
        for key in ('PHPSESSID','JSESSIONID'):
            if key.lower() in r.headers.get('set-cookie','').lower(): signals['cookie-marker']=key
        return [finding('fingerprint','Reconnaissance','info',str(signals) if signals else 'Aucune signature évidente','Ne pas exposer inutilement les versions serveur')]

class Fuzzer(AttackPlugin):
    name='fuzzer'; owasp_category='A02:2025 Security Misconfiguration'
    PATHS=('/.git/HEAD','/.env','/server-status','/phpinfo.php','/admin/')
    async def run(self,target,ctx):
        result=[]
        async with httpx.AsyncClient(timeout=ctx.timeout,trust_env=False) as client:
            for path in self.PATHS:
                url=urljoin(target.url,path)
                try: r=await get(client,ctx,url)
                except httpx.HTTPError: continue
                if r.status_code==200:
                    result.append(finding('exposed-'+path,self.owasp_category,'medium',f'{path} retourne HTTP 200 (à confirmer, possible page 404 personnalisée)','Restreindre l’accès et vérifier le contenu retourné'))
        return result

class SQLi(AttackPlugin):
    name='sqli'; owasp_category='A05:2025 Injection'
    ERRORS=re.compile(r'(SQL syntax|mysql_fetch|ORA-\d+|PostgreSQL.*ERROR|SQLite.*error)',re.I)
    async def run(self,target,ctx):
        # Sonde non destructive : seul un guillemet est ajouté aux paramètres GET.
        urls=[u for u in ctx.discovered_urls|{target.url} if urlparse(u).query]
        out=[]
        async with httpx.AsyncClient(timeout=ctx.timeout,trust_env=False) as client:
            for url in urls[:5]:
                p=urlparse(url); pairs=parse_qsl(p.query,keep_blank_values=True)
                for i,(key,val) in enumerate(pairs[:3]):
                    modified=pairs.copy(); modified[i]=(key,val+"'")
                    probe=urlunparse(p._replace(query=urlencode(modified)))
                    try: r=await get(client,ctx,probe)
                    except httpx.HTTPError: continue
                    if self.ERRORS.search(r.text):
                        out.append(finding('sqli-indicator-'+key,self.owasp_category,'medium',f'Signature erreur SQL sur paramètre {key}, HTTP {r.status_code}; non confirmée','Utiliser des requêtes paramétrées et vérifier manuellement'))
        return out

class XSS(AttackPlugin):
    name='xss'; owasp_category='A05:2025 Injection'
    async def run(self,target,ctx):
        urls=[u for u in ctx.discovered_urls|{target.url} if urlparse(u).query]
        out=[]; marker='P3CANARY2026'
        async with httpx.AsyncClient(timeout=ctx.timeout,trust_env=False) as client:
            for url in urls[:5]:
                p=urlparse(url); pairs=parse_qsl(p.query,keep_blank_values=True)
                for i,(key,val) in enumerate(pairs[:3]):
                    modified=pairs.copy(); modified[i]=(key,marker)
                    probe=urlunparse(p._replace(query=urlencode(modified)))
                    try: r=await get(client,ctx,probe)
                    except httpx.HTTPError: continue
                    if marker in r.text:
                        out.append(finding('reflection-'+key,self.owasp_category,'info',f'Canari inerte reflété dans la réponse pour {key}; ne prouve PAS une XSS','Vérifier encodage contextuel et CSP; confirmer en environnement contrôlé'))
        return out

class CommandNoSQL(AttackPlugin):
    name='cmdi'; owasp_category='A05:2025 Injection'
    async def run(self,target,ctx):
        # Aucun payload actif n'est envoyé; nécessite une intégration avec les fixtures du lab.
        return [finding('cmd-nosql-not-tested',self.owasp_category,'info','Tests Command/NoSQL non exécutés : aucun endpoint de laboratoire défini','Définir des endpoints de test synthétiques et des assertions spécifiques')]

PLUGINS=[Crawler(),Headers(),Fingerprint(),Fuzzer(),SQLi(),XSS(),CommandNoSQL()]
