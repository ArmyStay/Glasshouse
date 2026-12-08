"""Serve a local-only, harmless browser-automation test page."""
import argparse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

PAGE = b'''<!doctype html>
<html><head><meta charset="utf-8"><title>Glasshouse Local Canary</title></head>
<body>
  <main>
    <h1>Local Glasshouse Canary</h1>
    <label for="note">Demo note</label>
    <input id="note" name="note" autocomplete="off">
    <button id="update" type="button">Update message</button>
    <p id="result">Waiting for a demo action.</p>
  </main>
  <script>
    document.querySelector('#update').addEventListener('click', () => {
      document.querySelector('#result').textContent =
        'Canary received: ' + document.querySelector('#note').value;
    });
  </script>
</body></html>'''

class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path not in ("/", "/index.html"):
            self.send_error(404)
            return
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(PAGE)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(PAGE)

    def log_message(self, fmt, *args):
        # Keep the demo output quiet and avoid logging request data unnecessarily.
        pass

if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--host", default="127.0.0.1", help="Bind address (use a VM-reachable host interface for guest access)")
    parser.add_argument("--port", type=int, default=8765)
    args = parser.parse_args()
    print(f"Local canary page: http://{args.host}:{args.port}/ (Ctrl+C to stop)")
    ThreadingHTTPServer((args.host, args.port), Handler).serve_forever()
