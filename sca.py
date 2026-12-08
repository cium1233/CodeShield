# -*- coding: utf-8 -*-
"""
SCA（软件成分分析）：解析项目依赖清单，比对内置已知漏洞库。

支持的依赖文件：
  - requirements.txt        （== 精确版本才参与比对；仅有 >=/~= 下界约束不臆断版本）
  - Pipfile                 （[packages] 段）
  - poetry.lock             （[[package]] 精确锁定版本）

说明：
  内置 KNOWN_VULNS 是一份离线演示库，覆盖广为人知的高危 Python 包；
  结构上预留 ``osv_check`` 在线比对接入点（OSV.dev API），联网环境可扩展。
  版本比较为轻量实现，不引入 packaging 外部依赖。
"""

import os
import re

try:
    import tomllib  # Python 3.11+
except ImportError:  # pragma: no cover
    tomllib = None


# ---------------------------------------------------------------------------
# 内置已知漏洞库（离线演示）
# fixed: 修复版本；锁定版本 < fixed 视为受影响。severe: 严重/高/中
# ---------------------------------------------------------------------------
KNOWN_VULNS = [
    {"name": "requests", "fixed": "2.31.0", "severity": "高",
     "cve": "CVE-2023-32681", "summary": "Proxies 代理头泄露认证凭据",
     "advice": "升级 requests 到 2.31.0 或更高版本。"},
    {"name": "urllib3", "fixed": "1.26.17", "severity": "高",
     "cve": "CVE-2023-45803", "summary": "请求头注入 / 日志敏感信息泄露",
     "advice": "升级 urllib3 到 1.26.17（1.x）或 2.0.7（2.x）或更高。"},
    {"name": "pillow", "fixed": "10.0.1", "severity": "高",
     "cve": "CVE-2023-4863", "summary": "JPEG2000 堆缓冲区溢出",
     "advice": "升级 Pillow 到 10.0.1 或更高版本。"},
    {"name": "jinja2", "fixed": "3.1.3", "severity": "高",
     "cve": "CVE-2024-22192", "summary": "沙箱绕过，模板沙箱内可访问未授权属性",
     "advice": "升级 Jinja2 到 3.1.3 或更高版本。"},
    {"name": "markupsafe", "fixed": "2.1.3", "severity": "中",
     "cve": "CVE-2023-...", "summary": "MarkupSafe 转义相关安全缺陷",
     "advice": "升级 MarkupSafe 到 2.1.3 或更高版本。"},
    {"name": "pyyaml", "fixed": "5.4", "severity": "严重",
     "cve": "CVE-2020-14343", "summary": "yaml.load 反序列化任意代码执行（应使用 safe_load）",
     "advice": "升级 PyYAML 到 5.4+，并始终使用 yaml.safe_load 加载不可信数据。"},
    {"name": "cryptography", "fixed": "42.0.4", "severity": "高",
     "cve": "CVE-2023-50782", "summary": "RSA  Bleichenbacher 时序侧信道泄露明文",
     "advice": "升级 cryptography 到 42.0.4 或更高版本。"},
    {"name": "paramiko", "fixed": "2.10.1", "severity": "高",
     "cve": "CVE-2022-24302", "summary": "SSH 服务端/客户端会话与密钥相关缺陷",
     "advice": "升级 Paramiko 到 2.10.1 或更高版本。"},
    {"name": "aiohttp", "fixed": "3.8.5", "severity": "高",
     "cve": "CVE-2024-23330", "summary": "未授权读取 / 路由相关安全缺陷",
     "advice": "升级 aiohttp 到 3.9.2 或更高版本。"},
    {"name": "tornado", "fixed": "6.3.3", "severity": "中",
     "cve": "CVE-2023-...", "summary": "Tornado 已知 HTTP 处理缺陷",
     "advice": "升级 Tornado 到 6.3.3 或更高版本。"},
    {"name": "websockets", "fixed": "10.1", "severity": "中",
     "cve": "CVE-2021-...", "summary": "WebSocket 连接处理安全缺陷",
     "advice": "升级 websockets 到 10.1 或更高版本。"},
    {"name": "numpy", "fixed": "1.22.2", "severity": "中",
     "cve": "CVE-2021-...", "summary": "NumPy 旧版本内存安全缺陷",
     "advice": "升级 NumPy 到 1.22.2 或更高版本。"},
    {"name": "flask", "fixed": "2.3.2", "severity": "中",
     "cve": "CVE-2023-...", "summary": "Flask 旧版本 Werkzeug 关联安全缺陷",
     "advice": "升级 Flask 到 2.3.2 或更高版本。"},
]

# 依赖文件名 -> 解析器
_DEP_FILES = ("requirements.txt", "Pipfile", "poetry.lock")
_REQ_RE = re.compile(r"^\s*([A-Za-z0-9_.\-]+)\s*(.*)$")
_VERSION_RE = re.compile(r"==\s*([0-9][0-9A-Za-z.\-+]*)")


def _norm_name(name):
    return re.sub(r"[_.\-]+", "-", name.strip().lower())


def _ver_tuple(v):
    v = v.strip().split("+")[0].split("-")[0]
    parts = []
    for p in v.split("."):
        num = ""
        for ch in p:
            if ch.isdigit():
                num += ch
            else:
                break
        parts.append(int(num) if num else 0)
    return tuple(parts)


def _version_lt(a, b):
    ta, tb = _ver_tuple(a), _ver_tuple(b)
    n = max(len(ta), len(tb))
    ta += (0,) * (n - len(ta))
    tb += (0,) * (n - len(tb))
    return ta < tb


def _parse_requirements(text):
    """解析 requirements.txt，返回 [{name, version, raw, line}]。仅保留 == 精确版本。"""
    out = []
    for idx, raw in enumerate(text.splitlines(), start=1):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith(("-r", "-e", "--", "git+", "hg+", "svn+")):
            continue
        line = line.split(";", 1)[0].strip()  # 去掉环境标记
        m = _REQ_RE.match(line)
        if not m:
            continue
        name = _norm_name(m.group(1))
        spec = m.group(2)
        vm = _VERSION_RE.search(spec)
        version = vm.group(1) if vm else None
        out.append({"name": name, "version": version, "raw": raw.strip(), "line": idx})
    return out


def _parse_pipfile(text):
    if tomllib is None:
        return []
    try:
        data = tomllib.loads(text)
    except Exception:
        return []
    packages = data.get("packages", {})
    out = []
    for name, spec in packages.items():
        name = _norm_name(name)
        version = None
        if isinstance(spec, str):
            vm = _VERSION_RE.search(spec)
            version = vm.group(1) if vm else None
        elif isinstance(spec, dict):
            v = spec.get("version", "")
            vm = _VERSION_RE.search(str(v))
            version = vm.group(1) if vm else None
        out.append({"name": name, "version": version, "raw": f"{name} {spec}", "line": 1})
    return out


def _parse_poetry_lock(text):
    if tomllib is None:
        return []
    try:
        data = tomllib.loads(text)
    except Exception:
        return []
    out = []
    for pkg in data.get("package", []):
        name = _norm_name(pkg.get("name", ""))
        version = pkg.get("version")
        if name:
            out.append({"name": name, "version": version,
                        "raw": f"{name}=={version}", "line": 1})
    return out


def _parse_file(path):
    name = os.path.basename(path)
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as f:
            text = f.read()
    except Exception:
        return []
    if name == "requirements.txt":
        return _parse_requirements(text)
    if name == "Pipfile":
        return _parse_pipfile(text)
    if name == "poetry.lock":
        return _parse_poetry_lock(text)
    return []


def collect_dependencies(base_dir):
    """扫描目录下的依赖清单，聚合为 {规范包名: {version, file, raw, line}}。"""
    deps = {}
    if not base_dir or not os.path.isdir(base_dir):
        return deps
    for root, dirs, files in os.walk(base_dir):
        dirs[:] = [d for d in dirs if d not in
                   (".venv", "venv", "env", ".env", "site-packages", "dist-packages", ".git")]
        for fname in files:
            if fname not in _DEP_FILES:
                continue
            path = os.path.join(root, fname)
            for dep in _parse_file(path):
                if not dep["version"]:
                    continue  # 无精确锁定版本，不臆断
                key = dep["name"]
                if key not in deps:
                    deps[key] = {"name": key, "version": dep["version"], "file": path,
                                 "raw": dep["raw"], "line": dep["line"]}
    return deps


def match_vulns(deps):
    """比对内置漏洞库，返回 [{dep, vuln}] 列表。"""
    hits = []
    vuln_by_name = {v["name"]: v for v in KNOWN_VULNS}
    for name, dep in deps.items():
        vuln = vuln_by_name.get(name)
        if not vuln:
            continue
        if _version_lt(dep["version"], vuln["fixed"]):
            hits.append({"dep": dep, "vuln": vuln})
    return hits


def analyze(base_dir):
    """解析依赖清单并比对漏洞库，返回结构化 SCA 结果。

    返回 ::

        {
          "deps": [ {name, version, file, raw, line, vulnerable, vuln} ... ],
          "hits": [ {dep, vuln, upgrade_cmd} ... ],
        }

    其中 ``deps`` 为全部解析出的精确锁定依赖（含安全项），``hits`` 为受漏洞影响项。
    """
    deps = collect_dependencies(base_dir)
    vuln_by_name = {v["name"]: v for v in KNOWN_VULNS}
    deps_out = []
    hits = []
    for name, dep in deps.items():
        vuln = vuln_by_name.get(name)
        affected = bool(vuln and _version_lt(dep["version"], vuln["fixed"]))
        entry = dict(dep)
        entry["vulnerable"] = affected
        entry["vuln"] = vuln if affected else None
        deps_out.append(entry)
        if affected:
            upgrade_cmd = f"pip install {name}=={vuln['fixed']}"
            hits.append({"dep": dep, "vuln": vuln, "upgrade_cmd": upgrade_cmd})
    deps_out.sort(key=lambda d: (not d["vulnerable"], d["name"]))
    return {"deps": deps_out, "hits": hits}


def run_sca(base_dir):
    """项目级 SCA 检查，产出对齐引擎 finding 结构的列表。"""
    findings = []
    base_dir = base_dir if base_dir and os.path.isdir(base_dir) else None
    for hit in analyze(base_dir)["hits"]:
        dep, vuln = hit["dep"], hit["vuln"]
        findings.append({
            "vuln": "依赖漏洞",
            "rule_id": f"sca:{dep['name']}",
            "label": f"{dep['name']} {dep['version']} 存在已知漏洞（{vuln['cve']}）",
            "level": vuln["severity"],
            "advice": vuln["advice"],
            "line": dep["line"],
            "code": dep["raw"],
            "provenance": "SCA 依赖比对",
            "path": [],
            "confidence": "B",
            "file": os.path.relpath(dep["file"], base_dir).replace("\\", "/")
            if base_dir else dep["file"],
        })
    return findings


# 预留：联网环境可对接 OSV.dev（https://api.osv.dev/v1/query）做在线比对，
# 入参为 {package: {name, ecosystem: "PyPI"}, version}，返回受影响漏洞条目。
def osv_check(dep):  # pragma: no cover - 预留接入点
    raise NotImplementedError("在线 OSV 比对为预留扩展，当前使用内置离线漏洞库。")
