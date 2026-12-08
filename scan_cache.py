# -*- coding: utf-8 -*-
"""
增量扫描缓存：按项目目录记录每个文件的指纹（mtime+size）与上次 findings。

复扫时：文件指纹未变 且 规则签名一致 -> 直接复用缓存结果；
文件改动 / 新增 / 规则库或自定义规则变化 -> 重新分析。

缓存结构（~/.mashield_scan_cache.json）：
{
  "schema": 2,
  "projects": {
    "<项目绝对路径>": {
      "sig": "<规则签名>",
      "files": { "<相对路径>": {"fp": {...}, "findings": [...] } }
    }
  }
}
"""

import os
import json

CACHE_PATH = os.path.join(os.path.expanduser("~"), ".mashield_scan_cache.json")
SCHEMA = 2  # 引擎分析口径（含跨文件追踪）变更时递增，旧缓存整体失效重算


def file_fingerprint(path):
    """文件指纹：修改时间(纳秒)+大小；文件不存在返回 None。"""
    try:
        st = os.stat(path)
        return {"m": int(st.st_mtime_ns), "s": st.st_size}
    except OSError:
        return None


def rules_signature(*paths):
    """规则签名：纳入规则库与自定义规则文件的 mtime+size，任一变化即整批失效。"""
    parts = []
    for p in paths:
        if p and os.path.exists(p):
            st = os.stat(p)
            parts.append(f"{os.path.basename(p)}:{int(st.st_mtime_ns)}:{st.st_size}")
    return "|".join(parts)


def load_cache():
    try:
        if os.path.exists(CACHE_PATH):
            with open(CACHE_PATH, "r", encoding="utf-8") as f:
                data = json.load(f)
            if isinstance(data, dict) and data.get("schema") == SCHEMA:
                return data
    except Exception:
        pass
    return {"schema": SCHEMA, "projects": {}}


def save_cache(cache):
    try:
        with open(CACHE_PATH, "w", encoding="utf-8") as f:
            json.dump(cache, f, ensure_ascii=False, indent=2)
    except Exception:
        pass


def lookup(cache, project, rel, fp, sig):
    """命中缓存返回 findings 列表；未命中/已失效返回 None。"""
    if fp is None:
        return None
    proj = cache.get("projects", {}).get(project)
    if not proj or proj.get("sig") != sig:
        return None
    entry = proj.get("files", {}).get(rel)
    if entry and entry.get("fp") == fp:
        return entry.get("findings")
    return None


def store(cache, project, rel, fp, sig, findings):
    """写入单文件缓存结果。"""
    if fp is None:
        return
    proj = cache.setdefault("projects", {}).setdefault(project, {"sig": sig, "files": {}})
    proj["sig"] = sig
    proj["files"][rel] = {"fp": fp, "findings": findings}


def drop_project(cache, project):
    """移除某项目的全部缓存（如手动清空）。"""
    cache.get("projects", {}).pop(project, None)
