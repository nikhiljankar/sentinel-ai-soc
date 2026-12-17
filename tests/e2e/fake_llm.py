"""Stand-in for Ollama's OpenAI-compatible chat API, for browser tests only.

Returns a valid SENTINEL analysis document that cites the first supplied
evidence item, so the full gateway path (policy, validation, audit, UI) is
exercised without downloading a model. Loopback only.
"""
import json
import sys
from http.server import BaseHTTPRequestHandler, HTTPServer


class Handler(BaseHTTPRequestHandler):
    def do_POST(self):
        body = json.loads(self.rfile.read(int(self.headers.get("Content-Length", 0))))
        user = json.loads(body["messages"][-1]["content"])
        ids = [item["evidence_id"] for item in user["evidence"]]
        document = {
            "summary": f"Stand-in analysis of {len(ids)} evidence items: repeated failed logins from one source suggest password guessing.",
            "summary_evidence_ids": ids[:1], "summary_confidence": 0.7,
            "summary_uncertainty": "Based only on the supplied evidence.",
            "claims": [{"kind": "inference", "statement": "Check whether the source IP is internal and block it if unexpected.",
                        "evidence_ids": ids[:1], "confidence": 0.6, "uncertainty": "Source ownership is unknown."}],
            "limitations": ["Stand-in model used for automated testing."],
        }
        reply = json.dumps({"choices": [{"message": {"content": json.dumps(document)}}],
                            "usage": {"prompt_tokens": 10, "completion_tokens": 20, "total_tokens": 30}}).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(reply)))
        self.end_headers()
        self.wfile.write(reply)

    def log_message(self, *args):
        pass


if __name__ == "__main__":
    HTTPServer(("127.0.0.1", int(sys.argv[1])), Handler).serve_forever()
