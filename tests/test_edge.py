# -*- coding: utf-8 -*-
"""边界场景补充验证：闭包模块级污染、属性赋值、元组解包。"""
import os
import sys
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from engine import AuditEngine, RuleMatcher

RULES = {
    "sources": [
        {"id": "s1", "kind": "web", "pattern": "request.args.get", "confidence": "A", "label": "args"},
        {"id": "s2", "kind": "web", "pattern": "request.data", "confidence": "A", "label": "data"},
    ],
    "sinks": [
        {"id": "k1", "vuln": "命令注入", "pattern": "os.system", "confidence": "A", "level": "高", "label": "os.system", "advice": ""},
        {"id": "k2", "vuln": "反序列化", "pattern": "pickle.loads", "confidence": "A", "level": "严重", "label": "pickle.loads", "advice": ""},
    ],
    "sanitizers": [],
}

m = RuleMatcher(RULES)

# 1. 闭包引用模块级污染变量（原版 visit_FunctionDef 清空 tainted 会漏）
code1 = '''
q = request.args.get("q")
def f():
    os.system(q)
f()
'''
print("=== 闭包引用模块级污染 ===")
for f in AuditEngine(m, "standard").analyze_source(code1):
    print(f["line"], f["level"], f["provenance"], f["label"], [n["kind"] for n in f["path"]])

# 2. 元组解包赋值传播
code2 = '''
a, b = request.data, "clean"
pickle.loads(a)
'''
print("\n=== 元组解包赋值 ===")
for f in AuditEngine(m, "standard").analyze_source(code2):
    print(f["line"], f["level"], f["provenance"], f["label"], [n["kind"] for n in f["path"]])

# 3. 干净赋值覆盖污点（q = "safe" 后不再升级）
code3 = '''
q = request.args.get("q")
q = "safe"
os.system(q)
'''
print("\n=== 干净赋值覆盖污点 ===")
for f in AuditEngine(m, "standard").analyze_source(code3):
    print(f["line"], f["level"], f["provenance"], f["label"], [n["kind"] for n in f["path"]])

print("\n[OK] 边界场景验证完成")
