# -*- coding: utf-8 -*-
import os, sys, json
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from rules import load_rules
rules = load_rules()
for k, v in rules.items():
    if isinstance(v, list):
        print(f"{k}: {len(v)} 条")
    elif isinstance(v, dict):
        print(f"{k}: {len(v)} 项")
print("规则文件 rules.json 大小:", os.path.getsize(os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "rules.json")), "字节")
