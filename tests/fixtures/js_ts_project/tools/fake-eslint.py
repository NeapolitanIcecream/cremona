from __future__ import annotations

import json
import sys

file_path = next(path for path in sys.argv[1:] if path.endswith("complex.ts"))
print(
    json.dumps(
        [
            {
                "filePath": file_path,
                "messages": [
                    {
                        "ruleId": "complexity",
                        "message": "Function 'complex' has a complexity of 16. Maximum allowed is 10.",
                        "line": 1,
                        "column": 1,
                    }
                ],
            }
        ]
    )
)
raise SystemExit(1)
