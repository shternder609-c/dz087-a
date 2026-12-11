#!/usr/bin/env python3
import json, os, time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

class Handler(BaseHTTPRequestHandler):
    protocol_version = 'HTTP/1.1'
    def log_message(self, *args):
        pass
    def do_GET(self):
        path = self.path.split('?', 1)[0]
        bodies = {'/work': b'RESULT-087A\n', '/check': b'OK\n'}
        body = bodies.get(path, b'NOT FOUND\n')
        status = 200 if path in bodies else 404
        self.send_response(status)
        self.send_header('Content-Length', str(len(body)))
        self.send_header('Connection', 'close')
        self.end_headers()
        self.wfile.write(body)
        self.close_connection = True
        print(json.dumps(dict(ts=time.time(), pid=os.getpid(),
            src=self.client_address[0], sport=self.client_address[1],
            path=self.path, status=status, body_bytes=len(body))), flush=True)

if __name__ == '__main__':
    server = ThreadingHTTPServer(('127.0.0.1', 18087), Handler)
    print('READY 127.0.0.1:18087', flush=True)
    server.serve_forever()
