#!/usr/bin/env python3
"""Write the API's OpenAPI document to a file (for scanners such as OWASP ZAP).

The running API does not serve /openapi.json unless SENTINEL_API_DOCS=1 (audit F5);
this builds the same document offline, without starting a server or opening a port.
Optionally fills one path parameter (e.g. tenant_id) so scanners reach real routes.

  backend/.venv/bin/python tools/ops/export_openapi.py --out /tmp/openapi.json --fill tenant_id=tenant_default
"""
import argparse
import json
import os
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
os.environ["SENTINEL_API_DOCS"] = "1"


def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--out", required=True)
    p.add_argument("--fill", action="append", default=[], help="name=value for a path parameter")
    args = p.parse_args()
    from backend.main import app

    document = app.openapi()
    for item in args.fill:
        name, _, value = item.partition("=")
        paths = {}
        for path, operations in document["paths"].items():
            for operation in operations.values():
                if isinstance(operation, dict) and "parameters" in operation:
                    operation["parameters"] = [x for x in operation["parameters"] if x.get("name") != name]
            paths[path.replace("{" + name + "}", value)] = operations
        document["paths"] = paths
    Path(args.out).write_text(json.dumps(document))
    print(f"wrote {args.out}: {len(document['paths'])} paths")


if __name__ == "__main__":
    main()
