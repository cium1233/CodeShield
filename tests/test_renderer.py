# -*- coding: utf-8 -*-
"""renderer 四种输出验证。"""
import os
import sys
import tempfile
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from renderer import render_text, render_json, render_sarif, render_html

FINDINGS = [
    {
        "vuln": "反序列化", "rule_id": "deser.pickle.loads",
        "label": "pickle.loads 反序列化不可信数据", "level": "严重",
        "advice": "禁止解析不可信 pickle 流。", "line": 3,
        "code": "pickle.loads(x)", "provenance": "单函数内确证",
        "confidence": "A", "file": "demo/app.py",
        "path": [
            {"line": 2, "code": "x = request.data", "name": "data", "kind": "source"},
            {"line": 2, "code": "x = request.data", "name": "x", "kind": "assign"},
            {"line": 3, "code": "pickle.loads(x)", "name": "loads", "kind": "sink"},
        ],
    },
    {
        "vuln": "命令注入", "rule_id": "cmd.os.system",
        "label": "os.system 执行 shell 命令", "level": "高",
        "advice": "改用 subprocess.run 参数列表。", "line": 7,
        "code": "run(user_cmd)", "provenance": "跨函数近似确证",
        "confidence": "B", "file": "demo/cli.py",
        "path": [
            {"line": 6, "code": 'user_cmd = request.args.get("c")', "name": "get", "kind": "source"},
            {"line": 6, "code": 'user_cmd = request.args.get("c")', "name": "user_cmd", "kind": "assign"},
            {"line": 7, "code": "run(user_cmd)", "name": "run(cmd)", "kind": "cross"},
            {"line": 4, "code": "os.system(cmd)", "name": "system", "kind": "sink"},
        ],
    },
]

print("=== TEXT ===")
print(render_text(FINDINGS, "standard", "demo/", elapsed=1.23))

print("\n=== JSON (前 400 字) ===")
print(render_json(FINDINGS, "standard", "demo/", 1.23)[:400])

print("\n=== SARIF (校验可解析) ===")
import json as _json
sarif = _json.loads(render_sarif(FINDINGS, "standard", "demo/", 1.23))
assert sarif["version"] == "2.1.0"
assert len(sarif["runs"][0]["results"]) == 2
print("SARIF 结果数:", len(sarif["runs"][0]["results"]))

html_doc = render_html(FINDINGS, "standard", "demo/", 1.23)
assert "<svg" in html_doc and "pickle.loads" in html_doc
out = os.path.join(tempfile.gettempdir(), "mashield_report.html")
with open(out, "w", encoding="utf-8") as f:
    f.write(html_doc)
print("\nHTML 已生成:", out)
print("[OK] renderer 验证通过")
