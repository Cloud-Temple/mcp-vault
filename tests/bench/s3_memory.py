"""S3 factice en mémoire (contrôle visuel local uniquement) : aucune authentification."""
import datetime, hashlib, threading, urllib.parse as u
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from xml.sax.saxutils import escape
D, L = {}, threading.Lock()
def http_date(): return datetime.datetime.now(datetime.timezone.utc).strftime('%a, %d %b %Y %H:%M:%S GMT')
class H(BaseHTTPRequestHandler):
    protocol_version = 'HTTP/1.1'
    def log_message(self, *a): pass
    def out(self, code, body=b'', head=None, ctype='application/xml'):
        self.send_response(code)
        for k, v in (head or {}).items(): self.send_header(k, v)
        self.send_header('Content-Type', ctype); self.send_header('Content-Length', str(len(body))); self.end_headers()
        if self.command != 'HEAD': self.wfile.write(body)
    def parts(self):
        p = u.urlsplit(self.path); seg = u.unquote(p.path).lstrip('/').split('/', 1)
        return (seg[1] if len(seg) > 1 else ''), u.parse_qs(p.query, keep_blank_values=True)
    def body(self):
        if 'chunked' in self.headers.get('Transfer-Encoding', ''):
            raw = b''
            while True:
                n = int(self.rfile.readline().split(b';')[0], 16)
                if n == 0: self.rfile.readline(); break
                raw += self.rfile.read(n); self.rfile.readline()
        else: raw = self.rfile.read(int(self.headers.get('Content-Length') or 0))
        if 'aws-chunked' in self.headers.get('Content-Encoding', '') or 'STREAMING' in self.headers.get('x-amz-content-sha256', ''):
            out, i = b'', 0
            while True:
                j = raw.index(b'\r\n', i); n = int(raw[i:j].split(b';')[0], 16)
                if n == 0: return out
                out += raw[j+2:j+2+n]; i = j + 2 + n + 2
        return raw
    def missing(self): self.out(404, b'<Error><Code>NoSuchKey</Code><Message>absent</Message></Error>')
    def do_PUT(self):
        k, _ = self.parts(); b = self.body(); e = '"%s"' % hashlib.md5(b).hexdigest()
        with L:
            if self.headers.get('If-None-Match') == '*' and k in D: return self.out(412, b'<Error><Code>PreconditionFailed</Code></Error>')
            m = self.headers.get('If-Match')
            if m and (k not in D or D[k][1] != m): return self.out(412, b'<Error><Code>PreconditionFailed</Code></Error>')
            D[k] = (b, e)
        self.out(200, head={'ETag': e})
    def do_GET(self):
        k, q = self.parts()
        if not k:
            pre = q.get('prefix', [''])[0]
            with L: items = [(a, v) for a, v in sorted(D.items()) if a.startswith(pre)]
            now = datetime.datetime.now(datetime.timezone.utc).strftime('%Y-%m-%dT%H:%M:%S.000Z')
            x = ''.join(f'<Contents><Key>{escape(a)}</Key><LastModified>{now}</LastModified><ETag>{escape(v[1])}</ETag><Size>{len(v[0])}</Size><StorageClass>STANDARD</StorageClass></Contents>' for a, v in items)
            return self.out(200, f'<?xml version="1.0"?><ListBucketResult xmlns="http://s3.amazonaws.com/doc/2006-03-01/"><Name>b</Name><Prefix>{escape(pre)}</Prefix><KeyCount>{len(items)}</KeyCount><MaxKeys>1000</MaxKeys><IsTruncated>false</IsTruncated>{x}</ListBucketResult>'.encode())
        if k not in D: return self.missing()
        self.out(200, D[k][0], {'ETag': D[k][1], 'Last-Modified': http_date()}, 'application/octet-stream')
    def do_HEAD(self):
        k, _ = self.parts()
        if not k: return self.out(200)
        if k not in D: return self.out(404)
        self.out(200, D[k][0], {'ETag': D[k][1], 'Last-Modified': http_date()}, 'application/octet-stream')
    def do_DELETE(self):
        k, _ = self.parts(); D.pop(k, None); self.out(204)
    def do_POST(self):
        import re
        b = self.body().decode()
        for k in re.findall(r'<Key>(.*?)</Key>', b): D.pop(k, None)
        self.out(200, b'<DeleteResult/>')
ThreadingHTTPServer(('0.0.0.0', 9000), H).serve_forever()
