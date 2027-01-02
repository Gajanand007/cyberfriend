#!/usr/bin/env python3
"""Starts Cyberfriend at http://localhost:8765. It is only reachable from this computer."""
import argparse
import functools
import http.server
import threading
import webbrowser
from pathlib import Path


class Handler(http.server.SimpleHTTPRequestHandler):
    # Windows can have the wrong type for .js in its registry, so set the types here
    extensions_map = {".html": "text/html; charset=utf-8", ".js": "text/javascript; charset=utf-8",
                      ".css": "text/css; charset=utf-8", ".md": "text/plain; charset=utf-8", ".woff2": "font/woff2", "": "application/octet-stream"}

    def end_headers(self):
        # The page may not contact any other server
        self.send_header("Content-Security-Policy",
                         "default-src 'none'; script-src 'self' blob: 'wasm-unsafe-eval'; style-src 'self' 'unsafe-inline'; img-src data:; font-src 'self'; "
                         "worker-src blob:; base-uri 'none'; form-action 'none'; frame-ancestors 'none'")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Cache-Control", "no-cache")
        super().end_headers()

    def log_message(self, *args):
        pass


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--port", type=int, default=8765)
    parser.add_argument("--no-browser", action="store_true", help="do not open the browser")
    args = parser.parse_args()
    folder = str(Path(__file__).resolve().parent.parent)
    try:
        server = http.server.ThreadingHTTPServer(("127.0.0.1", args.port), functools.partial(Handler, directory=folder))
    except OSError:
        raise SystemExit(f"Port {args.port} is already in use. Cyberfriend may already be running: "
                         f"open http://localhost:{args.port}, or start with --port 8800")
    url = f"http://localhost:{args.port}"
    print(f"Cyberfriend is running at {url}\nKeep this window open. Press Ctrl+C to stop.", flush=True)
    if not args.no_browser:
        threading.Timer(0.5, webbrowser.open, [url]).start()
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nStopped.")


if __name__ == "__main__":
    main()
