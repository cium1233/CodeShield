# -*- coding: utf-8 -*-
"""gui ScanWorker 真实扫描链路验证。"""
import os
import sys
import tempfile
os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from PySide6.QtWidgets import QApplication
from gui import ScanWorker
from engine import RuleMatcher
from rules import load_rules, filter_by_confidence

app = QApplication(sys.argv)

# 造一个临时样例目录
d = tempfile.mkdtemp()
with open(os.path.join(d, "vuln.py"), "w", encoding="utf-8") as f:
    f.write("import pickle\n\ndef view():\n    raw = request.data\n    pickle.loads(raw)\n")

rules = filter_by_confidence(load_rules(), min_conf="B")
matcher = RuleMatcher(rules, min_conf="B")
worker = ScanWorker(d, "standard", matcher)
result = {}
worker.finished.connect(lambda findings, err: result.update(findings=findings, err=err))
worker.run()  # 同步执行 run()，避免事件循环依赖

assert not result["err"], result["err"]
confirmed = [x for x in result["findings"] if not x.get("candidate")]
print("findings:", len(result["findings"]), "确证:", len(confirmed))
assert confirmed, "未扫出确证 finding"
print("[OK] ScanWorker 真实扫描链路通过")
