# -*- coding: utf-8 -*-
"""
测试跑批脚本。

遍历 tests/cases/<分组>/*.py：
  - 正例（pos_*）：断言引擎产出「确证」finding（非 candidate），计入召回
  - 负例（neg_*）：断言不产出确证 finding，否则计入误报

输出：
  - 每个分组的召回率（命中正例 / 正例总数）
  - 全局误报数与每千行误报数
  - 失败用例明细

用法：
    python tests/run_benchmark.py
"""

import os
import sys
import re

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from engine import AuditEngine, RuleMatcher
from rules import load_rules, filter_by_confidence

CASES_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "cases")
GROUPS = ["deser", "cmd", "ssti", "sql", "ssrf", "path", "xxe", "xss", "crypto", "auth", "sanitizer", "cross_func", "misc", "negative"]


def parse_expect(code):
    """解析文件头 # expect: 注释，返回 (类型, 是否应确证)。"""
    for line in code.splitlines()[:5]:
        m = re.match(r"#\s*expect:\s*(.+)", line.strip())
        if m:
            text = m.group(1).strip()
            should_confirm = "不应确证" not in text and "无确证" not in text
            return text, should_confirm
    return "", True


def count_lines(code):
    return len([ln for ln in code.splitlines() if ln.strip()])


def run_case(path, engine):
    with open(path, "r", encoding="utf-8") as f:
        code = f.read()
    findings = engine.analyze_source(code, filename=os.path.basename(path))
    confirmed = [f for f in findings if not f.get("candidate")]
    return findings, confirmed, count_lines(code)


def main():
    rules = load_rules()
    rules_payload = filter_by_confidence(rules, "B")
    matcher = RuleMatcher(rules_payload)
    engine = AuditEngine(matcher, mode="standard")

    stats = {g: {"pos_total": 0, "pos_hit": 0, "false_positive": 0, "lines": 0}
             for g in GROUPS}
    failures = []
    total_lines = 0

    for group in GROUPS:
        group_dir = os.path.join(CASES_DIR, group)
        if not os.path.isdir(group_dir):
            continue
        for fname in sorted(os.listdir(group_dir)):
            if not fname.endswith(".py"):
                continue
            path = os.path.join(group_dir, fname)
            with open(path, "r", encoding="utf-8") as f:
                code = f.read()
            _, should_confirm = parse_expect(code)
            findings, confirmed, lines = run_case(path, engine)
            stats[group]["lines"] += lines
            total_lines += lines

            # boundary_ 前缀：超出分析边界的场景，不计入召回/误报统计
            if fname.startswith("boundary_"):
                continue

            is_positive = fname.startswith("pos_")
            if is_positive:
                stats[group]["pos_total"] += 1
                if confirmed:
                    stats[group]["pos_hit"] += 1
                else:
                    failures.append((group, fname, "正例未被确证",
                                     [f["label"] for f in findings]))
            else:
                if confirmed:
                    stats[group]["false_positive"] += 1
                    failures.append((group, fname, "负例误报",
                                     [f["label"] for f in confirmed]))

    # 输出报告
    print("=" * 70)
    print(" 码盾测试跑批结果")
    print("=" * 70)
    total_pos = 0
    total_hit = 0
    total_fp = 0
    for group in GROUPS:
        s = stats[group]
        if s["pos_total"] == 0 and s["false_positive"] == 0:
            continue
        recall = (s["pos_hit"] / s["pos_total"] * 100) if s["pos_total"] else 0.0
        print(f"[{group}] 正例 {s['pos_hit']}/{s['pos_total']}  "
              f"召回率 {recall:.1f}%  误报 {s['false_positive']}  "
              f"行数 {s['lines']}")
        total_pos += s["pos_total"]
        total_hit += s["pos_hit"]
        total_fp += s["false_positive"]

    overall_recall = (total_hit / total_pos * 100) if total_pos else 0.0
    fp_per_1k = (total_fp / total_lines * 1000) if total_lines else 0.0
    print("-" * 70)
    print(f"汇总：正例召回 {total_hit}/{total_pos} = {overall_recall:.1f}% ｜ "
          f"误报 {total_fp} ｜ 总行数 {total_lines} ｜ 每千行误报 {fp_per_1k:.2f}")

    if failures:
        print("\n失败明细：")
        for group, fname, reason, labels in failures:
            print(f"  ✗ [{group}] {fname} — {reason}: {labels}")
        return 1
    print("\n[OK] 全部用例通过")
    return 0


if __name__ == "__main__":
    sys.exit(main())
