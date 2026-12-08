# -*- coding: utf-8 -*-
"""
码盾 mashield —— CLI 入口

用法示例：
    python mashield.py ./src -f text
    python mashield.py ./src -f json -o report.json --fail-on 高
    python mashield.py ./src --mode deep --workers 4

退出码：
    0  扫描完成，未达到 fail-on 阈值
    1  扫描完成，命中达到/超过 fail-on 阈值
    2  扫描本身出错（参数错误、目标不可读、内部异常）
"""

import argparse
import os
import sys
import time
from concurrent.futures import ProcessPoolExecutor, as_completed

# 允许直接 python mashield.py 运行
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from engine import (
    AuditEngine, RuleMatcher, collect_py_files, normalize_rel, calc_max_level,
    build_global_index,
)
from rules import load_rules, filter_by_confidence
import rules as _rules_mod
import renderer
import sca
import scan_cache


# 退出码
EXIT_OK = 0
EXIT_THRESHOLD = 1
EXIT_ERROR = 2

# 级别阈值排序
LEVEL_RANK = {"低": 1, "中": 2, "高": 3, "严重": 4}

# 扫描时降级跳过的目录/文件路径片段
IGNORE_PATH_HINTS = ("test", "tests", "docs", "example", "examples", "demo", "migrations")


def parse_args(argv=None):
    p = argparse.ArgumentParser(
        prog="mashield", description="码盾 Python 代码静态污点审计 CLI")
    p.add_argument("target", help="待扫描的文件或目录路径")
    p.add_argument("-f", "--format", choices=["text", "json", "sarif", "html"],
                   default="text", help="输出格式，默认 text")
    p.add_argument("-o", "--output", help="报告输出文件路径，缺省写标准输出")
    p.add_argument("--mode", choices=["fast", "standard", "deep"], default="standard",
                   help="fast=仅规则匹配；standard=规则+单函数+跨函数查表；"
                        "deep=standard+字符串常量解析+启用 C 档规则")
    p.add_argument("--workers", type=int, default=4, help="多进程数，默认 4")
    p.add_argument("--fail-on", choices=["低", "中", "高", "严重"], default=None,
                   help="命中达到该级别及以上时退出码为 1")
    p.add_argument("--rules", help="自定义 rules.json 路径，缺省用内置")
    p.add_argument("--no-ignore", action="store_true",
                   help="关闭 # noqa 行内忽略与 test/docs 路径降级")
    return p.parse_args(argv)


def _scan_one_file(path, base_dir, mode, rules_payload, no_ignore=False, global_index=None):
    """子进程入口：扫描单个文件，返回 (rel_path, findings, elapsed, error)。"""
    start = time.time()
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as f:
            code = f.read()
    except Exception as e:
        return normalize_rel(path, base_dir), [], 0.0, f"读取失败: {e}"

    matcher = RuleMatcher(rules_payload)
    engine = AuditEngine(matcher, mode=mode, global_index=global_index)
    findings = engine.analyze_source(code, filename=normalize_rel(path, base_dir))
    # noqa 行内忽略：命中行若含 # noqa 则剔除
    if not no_ignore:
        findings = [f for f in findings if not _has_noqa(code, f.get("line"))]
    return normalize_rel(path, base_dir), findings, round(time.time() - start, 3), None


def _has_noqa(code, line_no):
    if not line_no:
        return False
    lines = code.splitlines()
    if 1 <= line_no <= len(lines):
        return "# noqa" in lines[line_no - 1].lower()
    return False


def _is_degraded_path(rel_path):
    low = rel_path.lower()
    return any(hint in low for hint in IGNORE_PATH_HINTS)


def _slice_index(global_index, rel):
    """从全局索引切出与当前文件同包前缀的局部索引，避免把整份索引序列化进子进程。

    多进程模式下跨文件回退以同包符号为主；完整跨文件索引在单进程模式可用。
    扁平同目录（相对路径不含目录前缀）视为同一包，保留完整索引，
    避免按文件名误切、把同目录其它文件的函数全部丢掉。
    """
    if not global_index:
        return {}
    if "/" not in rel:
        return global_index
    pkg = rel.split("/")[0] if rel else ""
    by_mf = {k: v for k, v in global_index.get("by_mf", {}).items()
             if v.get("file", "").split("/")[0] == pkg}
    by_name = {}
    for short, entries in global_index.get("by_name", {}).items():
        kept = [e for e in entries if e.get("file", "").split("/")[0] == pkg]
        if kept:
            by_name[short] = kept
    return {"by_name": by_name, "by_mf": by_mf}


def _scan_file_worker(args):
    """子进程入口：单文件分析，异常隔离为错误元组返回，避免拖垮整个进程池。"""
    path, base_dir, mode, rules_payload, no_ignore, local_index = args
    try:
        return _scan_one_file(path, base_dir, mode, rules_payload,
                              no_ignore, local_index)
    except Exception as e:  # 单文件失败不影响其余文件
        return normalize_rel(path, base_dir), [], 0.0, f"分析异常: {e}"


def main(argv=None):
    args = parse_args(argv)

    try:
        rules = load_rules(args.rules)
    except Exception as e:
        print(f"[码盾] 规则加载失败: {e}", file=sys.stderr)
        return EXIT_ERROR

    min_conf = "C" if args.mode == "deep" else "B"
    rules_payload = filter_by_confidence(rules, min_conf)

    target = os.path.abspath(args.target)
    if not os.path.exists(target):
        print(f"[码盾] 目标不存在: {args.target}", file=sys.stderr)
        return EXIT_ERROR

    if os.path.isfile(target):
        files = [target]
        base_dir = os.path.dirname(target)
    else:
        files = collect_py_files(target)
        base_dir = target

    if files:
        print(f"[码盾] 发现 {len(files)} 个 Python 文件，模式={args.mode}，"
              f"workers={args.workers}", file=sys.stderr)
    else:
        print("[码盾] 未发现 .py 文件，仅执行依赖(SCA)检查", file=sys.stderr)

    all_findings = []
    errors = []
    overall_start = time.time()

    # 主进程一次性建立跨文件全局索引（单进程完整可用；多进程按文件切局部索引下传）
    global_index = build_global_index(
        files, base_dir, RuleMatcher(rules_payload), args.mode)

    cache = scan_cache.load_cache()
    custom_rules_path = os.path.join(
        os.path.expanduser("~"), ".mashield_custom_rules.json")
    sig = scan_cache.rules_signature(
        _rules_mod._resource_path("rules.json"), custom_rules_path)

    if args.workers > 1 and len(files) > 1:
        # 多进程并发：未命中缓存的文件提交进程池；worker 内部异常隔离，主进程兜底捕获
        with ProcessPoolExecutor(max_workers=args.workers) as pool:
            futures = {}
            for p in files:
                rel = normalize_rel(p, base_dir)
                fp = scan_cache.file_fingerprint(p)
                cached = scan_cache.lookup(cache, target, rel, fp, sig)
                if cached is not None:
                    all_findings.extend(cached)
                    continue
                local = _slice_index(global_index, rel)
                fut = pool.submit(
                    _scan_file_worker,
                    (p, base_dir, args.mode, rules_payload, args.no_ignore, local))
                futures[fut] = (rel, fp)
            done = 0
            for fut in as_completed(futures):
                done += 1
                rel, fp = futures[fut]
                try:
                    _, findings, _, err = fut.result()
                except Exception as e:
                    err, findings = f"进程任务异常: {e}", []
                if err:
                    errors.append((rel, err))
                all_findings.extend(findings)
                scan_cache.store(cache, target, rel, fp, sig, findings)
                if done % 50 == 0:
                    print(f"[码盾] 进度 {done}/{len(files)}", file=sys.stderr)
        scan_cache.save_cache(cache)
    else:
        # 单进程模式：完整全局索引 + 增量缓存复用
        for p in files:
            rel = normalize_rel(p, base_dir)
            fp = scan_cache.file_fingerprint(p)
            cached = scan_cache.lookup(cache, target, rel, fp, sig)
            if cached is not None:
                all_findings.extend(cached)
                continue
            rel, findings, elapsed, err = _scan_one_file(
                p, base_dir, args.mode, rules_payload, args.no_ignore, global_index)
            if err:
                errors.append((rel, err))
            all_findings.extend(findings)
            scan_cache.store(cache, target, rel, fp, sig, findings)
        scan_cache.save_cache(cache)

    total_elapsed = round(time.time() - overall_start, 3)

    # 项目级 SCA：比对依赖清单中的已知漏洞
    try:
        all_findings += sca.run_sca(target)
    except Exception:
        pass

    # 汇总级别
    max_level = calc_max_level(all_findings)

    # 渲染输出
    if args.format == "text":
        report = renderer.render_text(all_findings, args.mode, args.target, total_elapsed)
    elif args.format == "json":
        report = renderer.render_json(all_findings, args.mode, args.target, total_elapsed)
    elif args.format == "sarif":
        report = renderer.render_sarif(all_findings, args.mode, args.target, total_elapsed)
    else:
        report = renderer.render_html(all_findings, args.mode, args.target, total_elapsed)

    if args.output:
        with open(args.output, "w", encoding="utf-8") as f:
            f.write(report)
        print(f"[码盾] 报告已写入: {args.output}", file=sys.stderr)
    else:
        print(report)

    # 错误摘要
    if errors:
        print(f"[码盾] {len(errors)} 个文件读取/解析失败", file=sys.stderr)

    # fail-on 判定
    if args.fail_on:
        threshold = LEVEL_RANK[args.fail_on]
        hit_levels = [LEVEL_RANK.get(f.get("level", "低"), 1) for f in all_findings]
        if hit_levels and max(hit_levels) >= threshold:
            print(f"[码盾] 达到 fail-on 阈值（{args.fail_on}）", file=sys.stderr)
            return EXIT_THRESHOLD

    print(f"[码盾] 完成，最高级别={max_level}，耗时 {total_elapsed}s", file=sys.stderr)
    return EXIT_OK


if __name__ == "__main__":
    sys.exit(main())
