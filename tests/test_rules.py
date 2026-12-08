# -*- coding: utf-8 -*-
"""rules.json 加载与结构校验。"""
import os
import sys
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from rules import load_rules, validate_rules, filter_by_confidence, rule_stats
from engine import RuleMatcher

rules = load_rules()
validate_rules(rules)

stats = rule_stats(rules)
print("规则总数:", stats["total"])
print("按漏洞类型:", stats["by_vuln"])
print("按档位:", stats["by_conf"])

# 档位过滤：A 档应只含 A；deep 放开 C
a_only = filter_by_confidence(rules, "A")
deep = filter_by_confidence(rules, "C")
for section in ("sinks", "sources", "sanitizers"):
    a_conf = {r["confidence"] for r in a_only[section]}
    assert a_conf <= {"A"}, f"{section} A 档过滤混入非 A: {a_conf}"
    assert len(deep[section]) >= len(a_only[section]), f"{section} deep 规则少于 A 档"
print("档位过滤: OK")

# 引擎索引可用性
matcher = RuleMatcher(rules)
matcher.set_min_confidence("B")
hit = matcher.lookup_sink("pickle.loads", "loads")
assert hit and hit["vuln"] == "反序列化", "pickle.loads 未索引到"
hit = matcher.lookup_sink("os.system", "system")
assert hit and hit["vuln"] == "命令注入"
hit = matcher.lookup_source("request.args.get", "get")
assert hit, "request.args.get 未索引到"
hit = matcher.lookup_sanitizer("shlex.quote", "quote")
assert hit, "shlex.quote 未索引到"
print("规则索引查询: OK")

# 校验每条 sink 的 pattern 可解析出短名
for r in rules["sinks"]:
    short = r["pattern"].split(".")[-1]
    assert short, r["id"]
print("\n[OK] rules.json 校验通过")
