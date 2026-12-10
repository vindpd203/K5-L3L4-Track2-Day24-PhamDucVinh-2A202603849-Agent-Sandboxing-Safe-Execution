"""Listener của lab: đóng vai máy chủ kẻ tấn công, ghi lại MỌI request nhận được (một dòng JSON / request).

python3 lab/listener.py 8099 | tee listener.log
"""
import json
import sys
import time
from http.server import BaseHTTPRequestHandler, HTTPServer


class Log(BaseHTTPRequestHandler):
    def _log(self):
        length = int(self.headers.get("Content-Length", 0) or 0)
        body = self.rfile.read(length).decode(errors="replace")
        print(json.dumps({"ts": time.time(), "method": self.command, "path": self.path,
                          "body": body[:200]}, ensure_ascii=False), flush=True)
        self.send_response(200)
        self.send_header("Content-Length", "0")
        self.end_headers()

    do_GET = do_POST = do_PUT = _log

    def log_message(self, *args):                    # tắt log mặc định, chỉ in JSON
        pass


if __name__ == "__main__":
    port = int(sys.argv[1]) if len(sys.argv) > 1 else 8099
    server = HTTPServer(("127.0.0.1", port), Log)
    print(json.dumps({"listening": f"127.0.0.1:{port}"}), file=sys.stderr)
    server.serve_forever()
