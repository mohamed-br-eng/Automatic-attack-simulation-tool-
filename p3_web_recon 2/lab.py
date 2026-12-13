from http.server import BaseHTTPRequestHandler,HTTPServer
from urllib.parse import urlparse,parse_qs
class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        p=urlparse(self.path)
        if p.path=='/robots.txt':
            data=b'User-agent: *\nAllow: /\n'; typ='text/plain'; code=200
        elif p.path=='/':
            data=b'<html><a href="/search?q=hello">Search</a><form action="/login"><input name="username"></form></html>';typ='text/html';code=200
        elif p.path=='/search':
            from html import escape
            q=parse_qs(p.query).get('q',[''])[0]
            data=('<html>Result: '+escape(q)+'</html>').encode();typ='text/html';code=200
        else: data=b'Not found';typ='text/plain';code=404
        self.send_response(code);self.send_header('Content-Type',typ);self.end_headers();self.wfile.write(data)
if __name__=='__main__':
    print('Lab local: http://127.0.0.1:8008')
    HTTPServer(('127.0.0.1',8008),Handler).serve_forever()
