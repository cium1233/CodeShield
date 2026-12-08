# -*- coding: utf-8 -*-
"""
规则加载器：读取 rules.json，做结构校验、置信度过滤、按节点短名索引。

规则档位（confidence）：
    A 常见库核心入口，默认启用，可保证准确
    B 参数敏感型（如 subprocess.run 的 shell 参数、yaml.load 的 Loader），
      逻辑对但具体参数组合需对照文档核，默认启用可关闭
    C 封装过一层的冷门 API，默认关闭

引擎里的 RuleMatcher 负责查询；本模块负责把 JSON 读进来并校验。
"""

import json
import os
import sys

CONF_RANK = {"A": 0, "B": 1, "C": 2}

REQUIRED_SINK_FIELDS = ("id", "vuln", "pattern", "confidence", "level", "label", "advice")
REQUIRED_SOURCE_FIELDS = ("id", "kind", "pattern", "confidence", "label")
REQUIRED_SANITIZER_FIELDS = ("id", "pattern", "confidence", "label")


class RuleLoadError(Exception):
    pass


def _resource_path(rel):
    """兼容 PyInstaller 打包：内置资源可能在 _MEIPASS 临时解压目录。"""
    if hasattr(sys, "_MEIPASS"):
        return os.path.join(sys._MEIPASS, rel)
    return os.path.join(os.path.dirname(os.path.abspath(__file__)), rel)


_RULES_CACHE = {}


def load_rules(path=None):
    """加载 rules.json，返回规则字典。同一文件路径只解析一次并缓存。"""
    cache_key = path or "_default"
    if cache_key in _RULES_CACHE:
        return _RULES_CACHE[cache_key]
    if path is None:
        path = _resource_path("rules.json")
    with open(path, "r", encoding="utf-8") as f:
        rules = json.load(f)
    validate_rules(rules)
    _RULES_CACHE[cache_key] = rules
    return rules


def validate_rules(rules):
    """结构校验：缺字段、档位非法、id 重复直接报错，不静默放过。"""
    if not isinstance(rules, dict):
        raise RuleLoadError("rules.json 顶层必须是对象")

    for section, fields in (
        ("sinks", REQUIRED_SINK_FIELDS),
        ("sources", REQUIRED_SOURCE_FIELDS),
        ("sanitizers", REQUIRED_SANITIZER_FIELDS),
    ):
        items = rules.get(section, [])
        if not isinstance(items, list):
            raise RuleLoadError(f"{section} 必须是数组")
        seen_ids = set()
        for i, item in enumerate(items):
            for field in fields:
                if field not in item:
                    raise RuleLoadError(f"{section}[{i}] 缺少字段 {field}")
            if item["confidence"] not in CONF_RANK:
                raise RuleLoadError(
                    f"{section}[{i}] confidence 非法: {item['confidence']}")
            if item["id"] in seen_ids:
                raise RuleLoadError(f"{section} id 重复: {item['id']}")
            seen_ids.add(item["id"])

    # sink 的 vuln 取值限定（污点型 sink 走规则+污点链路；
    # 纯规则型检测器由 engine.py 内置规则表处理，不进 rules.json）
    valid_vuln = {"反序列化", "命令注入", "SSTI", "SQL注入", "SSRF", "路径穿越", "XXE", "XSS"}
    for item in rules.get("sinks", []):
        if item["vuln"] not in valid_vuln:
            raise RuleLoadError(
                f"sink {item['id']} vuln 非法: {item['vuln']}，允许 {valid_vuln}")


def filter_by_confidence(rules, min_conf="A"):
    """按最低置信度过滤规则（deep 模式才放开 C 档）。返回新字典。"""
    rank = CONF_RANK[min_conf]
    out = {}
    for section in ("sinks", "sources", "sanitizers"):
        out[section] = [
            r for r in rules.get(section, [])
            if CONF_RANK[r["confidence"]] <= rank
        ]
    return out


def rule_stats(rules):
    """统计各漏洞类型、各档位规则数量，供 CLI 报告头部展示。"""
    stats = {"by_vuln": {}, "by_conf": {"A": 0, "B": 0, "C": 0}, "total": 0}
    for r in rules.get("sinks", []):
        stats["by_vuln"][r["vuln"]] = stats["by_vuln"].get(r["vuln"], 0) + 1
        stats["by_conf"][r["confidence"]] += 1
        stats["total"] += 1
    for section in ("sources", "sanitizers"):
        for r in rules.get(section, []):
            stats["by_conf"][r["confidence"]] += 1
            stats["total"] += 1
    return stats
