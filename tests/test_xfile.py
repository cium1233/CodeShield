# -*- coding: utf-8 -*-
"""跨文件函数级污点传播测试验证（不依赖 rules.json）。"""
import os
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from engine import (AuditEngine, RuleMatcher, build_global_index,
                    collect_py_files)

TEMP_RULES = {
    "sources": [
        {"id": "src.flask.args", "kind": "web", "pattern": "request.args.get",
         "confidence": "A", "label": "Flask request.args.get"},
    ],
    "sinks": [
        {"id": "sink.os.system", "vuln": "命令注入", "pattern": "os.system",
         "confidence": "A", "level": "高", "label": "os.system 命令执行",
         "advice": "改用 subprocess.run 参数列表"},
    ],
    "sanitizers": [],
}

# 构造两个文件：a.py 经 import 调用 b.py 的转发函数，b.py 内部落到 sink
A_CODE = (
    "from b import handle\n"
    "def entry():\n"
    "    req = request.args.get('q')\n"
    "    handle(req)\n"
)
B_CODE = (
    "import os\n"
    "def handle(x):\n"
    "    os.system(x)\n"
)


def main():
    d = tempfile.mkdtemp()
    with open(os.path.join(d, "a.py"), "w", encoding="utf-8") as f:
        f.write(A_CODE)
    with open(os.path.join(d, "b.py"), "w", encoding="utf-8") as f:
        f.write(B_CODE)

    matcher = RuleMatcher(TEMP_RULES)
    files = collect_py_files(d)
    gidx = build_global_index(files, d, matcher, "standard")

    # 1. 两个文件的函数都应进入全局索引
    assert "entry" in gidx["by_name"], "a.py 的 entry 未进入全局索引"
    assert "handle" in gidx["by_name"], "b.py 的 handle 未进入全局索引"

    engine = AuditEngine(matcher, global_index=gidx)
    findings = []
    for p in files:
        with open(p, encoding="utf-8") as f:
            code = f.read()
        findings += engine.analyze_source(code, filename=os.path.basename(p))

    # 2. 跨文件链路最终应命中命令注入确证
    hit = [f for f in findings if f["vuln"] == "命令注入" and not f.get("candidate")]
    assert hit, "跨文件场景未命中命令注入确证"
    assert hit[0]["file"] == "b.py", f"确证 finding 应归属外部 sink 文件 b.py，实际 {hit[0]['file']}"
    assert hit[0]["provenance"] == "跨函数多层确证"
    print(f"[OK] 跨文件索引收录函数: {list(gidx['by_name'].keys())}")
    print(f"[OK] 命中命令注入 {len(hit)} 条，文件: {[f['file'] for f in hit]}")
    print("[OK] 跨文件函数级污点传播测试通过")


if __name__ == "__main__":
    main()
