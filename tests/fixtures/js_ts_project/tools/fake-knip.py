from __future__ import annotations

import json

print(
    json.dumps(
        {
            "files": ["src/unused.ts"],
            "issues": [
                {
                    "file": "src/complex.ts",
                    "exports": [{"name": "unusedExport", "line": 1}],
                }
            ],
        }
    )
)
