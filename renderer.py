# -*- coding: utf-8 -*-
"""
报告渲染层。

四种输出：
    render_text   终端纯文本
    render_json   结构化 JSON
    render_sarif  SARIF 2.1.0（供 VSCode/DevOps 集成）
    render_html   独立 HTML，内嵌 SVG 分层 DAG 污点路径图

GUI（PySide6 内嵌窗口）不在本模块，单独 gui.py 实现。
"""

import json
import html
import hashlib
import datetime

from engine import VERSION, ANALYSIS_BOUNDARY


# 漏洞类型 -> CWE 编号（SARIF properties / 规则声明使用）
VULN_CWE = {
    "命令注入": "CWE-78",
    "SQL注入": "CWE-89",
    "代码注入": "CWE-94",
    "反序列化": "CWE-502",
    "SSTI": "CWE-1336",
    "SSRF": "CWE-918",
    "路径穿越": "CWE-22",
    "XXE": "CWE-611",
    "XSS": "CWE-79",
    "密码学误用": "CWE-327",
    "弱哈希": "CWE-328",
    "弱随机数": "CWE-330",
    "认证会话缺陷": "CWE-287",
    "硬编码密钥": "CWE-798",
    "安全配置": "CWE-1188",
    "裸except": "CWE-390",
    "依赖漏洞": "CWE-1035",
}


def _level_to_sarif(level):
    return {"严重": "error", "高": "error", "中": "warning", "低": "note"}.get(
        level, "note")


def _finding_fingerprint(f):
    """生成稳定指纹，供 CI 平台对同一问题去重。"""
    raw = "|".join(str(f.get(k, "")) for k in ("rule_id", "file", "line", "code"))
    return hashlib.md5(raw.encode("utf-8")).hexdigest()[:16]



# =========================================================
#  公共汇总
# =========================================================

def _summary(findings):
    levels = {"严重": 0, "高": 0, "中": 0, "低": 0, "安全": 0}
    vulns = {}
    for f in findings:
        levels[f.get("level", "低")] = levels.get(f.get("level", "低"), 0) + 1
        v = f.get("vuln", "其他")
        vulns[v] = vulns.get(v, 0) + 1
    return {"levels": levels, "vulns": vulns, "total": len(findings)}


def _meta_block(mode, target, elapsed):
    return {
        "tool": "码盾 mashield",
        "version": VERSION,
        "mode": mode,
        "target": target,
        "elapsed_seconds": round(elapsed, 3) if elapsed is not None else None,
        "generated_at": datetime.datetime.now().isoformat(timespec="seconds"),
        "analysis_boundary": ANALYSIS_BOUNDARY,
    }


# =========================================================
#  Text
# =========================================================

def render_text(findings, mode, target, elapsed=None):
    summary = _summary(findings)
    lines = []
    lines.append("=" * 64)
    lines.append(" 码盾 代码审计报告")
    lines.append("=" * 64)
    lines.append(f" 目标：{target}")
    lines.append(f" 模式：{mode}    耗时：{elapsed or '-'}s")
    lines.append(f" 命中：{summary['total']}  "
                 f"严重 {summary['levels']['严重']} / 高 {summary['levels']['高']} / "
                 f"中 {summary['levels']['中']} / 低 {summary['levels']['低']}")
    lines.append(f" 边界：{_meta_block(mode, target, elapsed)['analysis_boundary']}")
    lines.append("-" * 64)

    if not findings:
        lines.append(" 未发现规则命中。")
        return "\n".join(lines)

    for f in findings:
        lines.append(f"[{f.get('level', '低')}] {f.get('vuln', '')} | {f.get('label', '')}")
        lines.append(f"  文件：{f.get('file', '<string>')}  行：{f.get('line', '-')}")
        if f.get("code"):
            lines.append(f"  代码：{f['code']}")
        lines.append(f"  判定：{f.get('provenance', '')}    规则档位：{f.get('confidence', '-')}")
        if f.get("advice"):
            lines.append(f"  建议：{f['advice']}")
        if f.get("path"):
            lines.append("  污点路径：")
            for n in f["path"]:
                lines.append(f"    · {n['kind']:<7} L{n['line']} {n['name']} :: {n['code']}")
        lines.append("-" * 64)

    return "\n".join(lines)


# =========================================================
#  JSON
# =========================================================

def render_json(findings, mode, target, elapsed=None):
    payload = {
        "meta": _meta_block(mode, target, elapsed),
        "summary": _summary(findings),
        "findings": findings,
    }
    return json.dumps(payload, ensure_ascii=False, indent=2)


# =========================================================
#  CSV（供表格 / 二次消费）
# =========================================================

def _finding_path_summary(f):
    if not f.get("path"):
        return ""
    return " → ".join(
        f"{n.get('kind', '')}:{n.get('name', '')}" for n in f["path"])


def render_csv(findings, mode, target, elapsed=None):
    """导出为 CSV 文本（带 UTF-8 BOM，Excel 可直接识别中文）。"""
    import csv
    import io
    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow([
        "序号", "严重级别", "漏洞类型", "CWE", "文件", "行号",
        "代码片段", "判定/来源", "建议", "污点路径",
    ])
    for i, f in enumerate(findings, start=1):
        writer.writerow([
            i,
            f.get("level", "低"),
            f.get("vuln", ""),
            VULN_CWE.get(f.get("vuln", ""), ""),
            f.get("file", "<string>"),
            f.get("line", "-"),
            (f.get("code", "") or "").replace("\n", " "),
            f.get("provenance", ""),
            f.get("advice", ""),
            _finding_path_summary(f),
        ])
    return "﻿" + buf.getvalue()


# =========================================================
#  SARIF 2.1.0
# =========================================================

def render_sarif(findings, mode, target, elapsed=None):
    sarif = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {
                "driver": {
                    "name": "mashield",
                    "version": VERSION,
                    "informationUri": "https://example.com/mashield",
                    "rules": _sarif_rules(findings),
                }
            },
            "results": [_finding_to_sarif(f) for f in findings],
        }],
    }
    return json.dumps(sarif, ensure_ascii=False, indent=2)


def _sarif_rules(findings):
    """去重构建 SARIF 规则声明段（driver.rules）。"""
    seen = {}
    for f in findings:
        rid = f.get("rule_id") or f.get("label", "unknown")
        if rid in seen:
            continue
        vuln = f.get("vuln", "")
        seen[rid] = {
            "id": rid,
            "name": vuln,
            "shortDescription": {"text": f.get("label", "")},
            "helpUri": f"https://example.com/mashield/rules/{rid}",
            "defaultConfiguration": {"level": _level_to_sarif(f.get("level", "低"))},
            "properties": {
                "vuln": vuln,
                "cwe": VULN_CWE.get(vuln),
                "confidence": f.get("confidence", ""),
            },
        }
    return list(seen.values())


def _finding_to_sarif(f):
    result = {
        "ruleId": f.get("rule_id", f.get("label", "unknown")),
        "level": _level_to_sarif(f.get("level", "低")),
        "message": {"text": f.get("label", "")},
        "locations": [{
            "physicalLocation": {
                "artifactLocation": {"uri": f.get("file", "<string>")},
                "region": {"startLine": f.get("line", 1)},
            }
        }],
        "properties": {
            "vuln": f.get("vuln", ""),
            "provenance": f.get("provenance", ""),
            "confidence": f.get("confidence", ""),
            "advice": f.get("advice", ""),
            "cwe": VULN_CWE.get(f.get("vuln", "")),
        },
        "partialFingerprints": {
            "primaryLocationLineHash": _finding_fingerprint(f),
        },
    }
    if f.get("path"):
        result["codeFlows"] = [{
            "threadFlows": [{
                "locations": [
                    {"location": {
                        "physicalLocation": {
                            "artifactLocation": {"uri": f.get("file", "<string>")},
                            "region": {"startLine": n["line"]},
                        },
                        "message": {"text": f"{n['kind']}: {n['name']}"},
                    }}
                    for n in f["path"]
                ]
            }]
        }]
    return result


# =========================================================
#  HTML（内嵌 SVG 分层 DAG）
# =========================================================

KIND_COLORS = {
    "source": "#16a34a",
    "prop": "#2563eb",
    "assign": "#0891b2",
    "cross": "#d97706",
    "sink": "#dc2626",
}


def render_html(findings, mode, target, elapsed=None):
    summary = _summary(findings)
    meta = _meta_block(mode, target, elapsed)

    cards = []
    for i, f in enumerate(findings):
        cards.append(_finding_card(i, f))

    doc = f"""<!doctype html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<title>码盾审计报告 - {html.escape(str(target))}</title>
<style>
  :root {{ --bg:#0f172a; --panel:#1e293b; --text:#e2e8f0; --muted:#94a3b8; --border:#334155; }}
  * {{ box-sizing:border-box; }}
  body {{ margin:0; font-family:-apple-system,"Segoe UI",Roboto,sans-serif; background:var(--bg); color:var(--text); }}
  header {{ padding:24px 32px; border-bottom:1px solid var(--border); }}
  header h1 {{ margin:0 0 8px; font-size:22px; }}
  .meta {{ color:var(--muted); font-size:13px; line-height:1.7; }}
  .summary {{ display:flex; gap:16px; padding:16px 32px; }}
  .badge {{ background:var(--panel); border:1px solid var(--border); border-radius:8px; padding:8px 14px; font-size:13px; }}
  .wrap {{ padding:0 32px 48px; }}
  .card {{ background:var(--panel); border:1px solid var(--border); border-radius:12px; margin:16px 0; padding:18px; }}
  .card h3 {{ margin:0 0 6px; font-size:16px; }}
  .tag {{ display:inline-block; border-radius:6px; padding:2px 8px; font-size:12px; margin-right:8px; }}
  .code {{ background:#0b1220; border-left:3px solid var(--border); padding:8px 12px; margin:8px 0; font-family:Consolas,monospace; font-size:13px; }}
  .advice {{ color:var(--muted); font-size:13px; margin-top:6px; }}
  svg {{ display:block; margin-top:12px; }}
  .node text {{ font-size:11px; fill:var(--text); }}
</style>
</head>
<body>
<header>
  <h1>🛡️ 码盾代码审计报告</h1>
  <div class="meta">
    目标：{html.escape(str(target))} ｜ 模式：{html.escape(mode)} ｜ 耗时：{elapsed or '-'}s<br>
    分析边界：{html.escape(meta['analysis_boundary'])}
  </div>
</header>
<div class="summary">
  <div class="badge">命中 {summary['total']}</div>
  <div class="badge">严重 {summary['levels']['严重']}</div>
  <div class="badge">高 {summary['levels']['高']}</div>
  <div class="badge">中 {summary['levels']['中']}</div>
  <div class="badge">低 {summary['levels']['低']}</div>
</div>
<div class="wrap">
  {''.join(cards) if cards else '<div class="card">未发现规则命中。</div>'}
</div>
</body>
</html>"""
    return doc


def _finding_card(index, f):
    level_color = {"严重": "#dc2626", "高": "#ea580c", "中": "#d97706", "低": "#64748b"}.get(
        f.get("level", "低"), "#64748b")
    path_svg = _path_svg(f.get("path", []))
    advice = f"<div class='advice'>建议：{html.escape(f.get('advice', ''))}</div>" if f.get("advice") else ""
    return f"""
  <div class="card">
    <h3><span class="tag" style="background:{level_color}">{html.escape(f.get('level', '低'))}</span>
      {html.escape(f.get('vuln', ''))} — {html.escape(f.get('label', ''))}</h3>
    <div class="meta">文件：{html.escape(f.get('file', '<string>'))} ｜ 行：{f.get('line', '-')}
      ｜ 判定：{html.escape(f.get('provenance', ''))} ｜ 档位：{html.escape(str(f.get('confidence', '-')))}</div>
    <div class="code">{html.escape(f.get('code', ''))}</div>
    {advice}
    {path_svg}
  </div>"""


def _path_svg(path):
    """把传播链画成纵向分层 DAG：每一层一个节点，箭头连到下一层。"""
    if not path:
        return ""
    box_w, box_h, gap = 180, 44, 28
    width = box_w + 40
    height = len(path) * (box_h + gap) + 20
    parts = [f'<svg width="{width}" height="{height}" xmlns="http://www.w3.org/2000/svg">']
    for i, n in enumerate(path):
        y = 10 + i * (box_h + gap)
        color = KIND_COLORS.get(n["kind"], "#64748b")
        label = html.escape(f"{n['kind']} · L{n['line']} {n['name']}")
        code = html.escape(n["code"][:40])
        parts.append(
            f'<rect x="20" y="{y}" width="{box_w}" height="{box_h}" rx="8" '
            f'fill="#0b1220" stroke="{color}" stroke-width="1.5"/>')
        parts.append(f'<text x="32" y="{y + 18}">{label}</text>')
        parts.append(f'<text x="32" y="{y + 34}" fill="#94a3b8">{code}</text>')
        if i < len(path) - 1:
            parts.append(
                f'<line x1="{20 + box_w/2}" y1="{y + box_h}" '
                f'x2="{20 + box_w/2}" y2="{y + box_h + gap}" stroke="#475569" stroke-width="1.5" '
                f'marker-end="url(#arrow)"/>')
    parts.insert(1, '<defs><marker id="arrow" markerWidth="8" markerHeight="8" refX="4" refY="4" '
                    f'orient="auto"><path d="M0,0 L8,4 L0,8 z" fill="#475569"/></marker></defs>')
    parts.append("</svg>")
    return "".join(parts)


# =========================================================
#  富 HTML 报告（概览 + 证据链明细 + 规则说明 + 口径附录）
# =========================================================

_LEVEL_ORDER = {"严重": 0, "高": 1, "中": 2, "低": 3}
_LEVEL_COLOR = {"严重": "#dc2626", "高": "#ea580c", "中": "#d97706", "低": "#64748b"}

VULN_NOTES = {
    "命令注入": "用户可控输入被拼接进 shell / 命令执行函数，攻击者可借此执行任意系统命令。",
    "SQL注入": "外部输入未经参数化直接拼接进 SQL 语句，可能导致数据泄露、篡改或数据库被控制。",
    "代码注入": "输入流入 eval / exec / compile 等动态执行接口，可能被注入并运行任意代码。",
    "反序列化": "对不可信数据执行 pickle / 反序列化，可能触发对象注入与远程代码执行。",
    "SSTI": "模板引擎直接渲染用户输入，可能逃逸模板上下文执行服务端代码。",
    "SSRF": "服务端按用户输入发起网络请求，可能被探测内网、访问云元数据或攻击内部服务。",
    "路径穿越": "输入拼接到文件路径中且未规范化校验，可能读写受限目录之外的文件。",
    "XXE": "XML 解析未禁用外部实体，可能读取本地文件、发起内网请求或造成 DoS。",
    "XSS": "输出未转义就嵌入页面，可能在受害者浏览器中执行脚本。",
    "密码学误用": "使用了弱算法、弱模式（如 ECB）或过短密钥，导致机密性/完整性被削弱。",
    "弱哈希": "使用 MD5 / SHA1 等已被破解的哈希算法做安全相关校验，易被碰撞伪造。",
    "弱随机数": "用于安全场景（令牌、密钥、验证码）时使用了可预测的伪随机来源。",
    "认证会话缺陷": "Cookie 缺少安全标志、会话管理或身份校验存在缺陷，易被冒用或劫持。",
    "硬编码密钥": "代码中明文写死密钥、口令或凭证，入库/分发后难以轮换且易泄露。",
    "安全配置": "调试模式、证书校验关闭等不安全的默认配置暴露了攻击面。",
    "裸except": "用裸 except 吞掉所有异常，会掩盖错误并影响故障定位与稳定性。",
}

MODE_NOTES = [
    ("fast", "仅做规则匹配，不进行跨函数污点追踪，只保留候选命中；速度最快，适合初筛。"),
    ("standard", "规则匹配 + 单函数内传播 + 跨函数查表关联，置信度 B 档及以上保留；能力与速度均衡，推荐日常使用。"),
    ("deep", "在 standard 基础上收集字符串常量、解析 getattr / 别名引用，并放开 C 档低置信规则；覆盖最广，但低置信候选可能增多。"),
]


def _top_level(items):
    if not items:
        return "低"
    return min((f.get("level", "低") for f in items),
               key=lambda lv: _LEVEL_ORDER.get(lv, 9))


def render_report(findings, mode, target, elapsed=None, scanned_files=None):
    summary = _summary(findings)
    meta = _meta_block(mode, target, elapsed)
    confirmed = [f for f in findings if not f.get("candidate")]
    candidates = [f for f in findings if f.get("candidate")]

    # 按文件分组
    groups = {}
    for f in findings:
        groups.setdefault(f.get("file", "<string>"), []).append(f)
    # Top 文件（按条数、最高级别排序）
    top_files = sorted(
        groups.items(),
        key=lambda kv: (-len(kv[1]), _LEVEL_ORDER.get(_top_level(kv[1]), 9)))
    # Top 规则（按规则 ID / 类型聚合）
    rule_cnt = {}
    for f in findings:
        key = f.get("rule_id") or f.get("vuln", "其他")
        rule_cnt[key] = rule_cnt.get(key, 0) + 1
    top_rules = sorted(rule_cnt.items(), key=lambda kv: -kv[1])

    # ---- 概览：级别徽章 ----
    badges = [f'<div class="badge">命中 {summary["total"]}</div>',
              f'<div class="badge ok">确证 {len(confirmed)}</div>',
              f'<div class="badge cand">候选 {len(candidates)}</div>']
    for lv in ("严重", "高", "中", "低"):
        n = summary["levels"].get(lv, 0)
        if n:
            badges.append(
                f'<div class="badge" style="border-left:3px solid {_LEVEL_COLOR[lv]};">'
                f'{lv} {n}</div>')

    # ---- 类型分布表 ----
    type_rows = ""
    for v, n in sorted(summary["vulns"].items(), key=lambda kv: -kv[1]):
        type_rows += (f'<tr><td>{html.escape(v)}</td><td style="text-align:right;">{n}</td></tr>')

    # ---- Top 文件表 ----
    file_rows = ""
    for rel, items in top_files[:10]:
        lv = _top_level(items)
        file_rows += (
            f'<tr><td><span style="color:{_LEVEL_COLOR[lv]};">●</span> '
            f'{html.escape(rel)}</td><td style="text-align:right;">{len(items)}</td></tr>')
    if not file_rows:
        file_rows = '<tr><td colspan="2" style="color:#94a3b8;">无风险文件</td></tr>'

    # ---- Top 规则表 ----
    rule_rows = ""
    for rid, n in top_rules[:10]:
        rule_rows += f'<tr><td>{html.escape(str(rid))}</td><td style="text-align:right;">{n}</td></tr>'

    # ---- 明细：按文件分组 ----
    detail_blocks = []
    for rel, items in top_files:
        lv = _top_level(items)
        cards = "".join(_finding_card(i, f) for i, f in enumerate(items))
        detail_blocks.append(f"""
      <div class="file-group">
        <div class="file-head">
          <span style="color:{_LEVEL_COLOR[lv]};">●</span>
          <span class="file-path">{html.escape(rel)}</span>
          <span class="file-count">{len(items)} 条 · 最高 {lv}</span>
        </div>
        {cards}
      </div>""")
    detail_html = "".join(detail_blocks) or '<div class="card">未发现规则命中。</div>'

    # ---- 规则 / 漏洞说明 ----
    seen_vulns = []
    for f in findings:
        v = f.get("vuln", "其他")
        if v not in seen_vulns:
            seen_vulns.append(v)
    note_cards = ""
    for v in seen_vulns:
        note = VULN_NOTES.get(v, "该类问题来自内置规则或污点分析命中，建议结合代码上下文与污点路径判断可利用性。")
        note_cards += (
            f'<div class="card note"><div class="note-title">{html.escape(v)}</div>'
            f'<div class="note-body">{html.escape(note)}</div></div>')
    if not note_cards:
        note_cards = '<div class="card">本次未涉及具体漏洞类型。</div>'

    # ---- 附录：模式区别 ----
    mode_rows = ""
    for m, desc in MODE_NOTES:
        mode_rows += (f'<tr><td style="white-space:nowrap;"><b>{html.escape(m)}</b></td>'
                      f'<td>{html.escape(desc)}</td></tr>')

    scanned_n = len(scanned_files) if scanned_files is not None else "—"

    doc = f"""<!doctype html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<title>码盾审计报告 - {html.escape(str(target))}</title>
<style>
  :root {{ --bg:#0f172a; --panel:#1e293b; --text:#e2e8f0; --muted:#94a3b8; --border:#334155; }}
  * {{ box-sizing:border-box; }}
  body {{ margin:0; font-family:-apple-system,"Segoe UI",Roboto,sans-serif; background:var(--bg); color:var(--text); }}
  header {{ padding:24px 32px; border-bottom:1px solid var(--border); }}
  header h1 {{ margin:0 0 8px; font-size:22px; }}
  .meta {{ color:var(--muted); font-size:13px; line-height:1.7; }}
  .wrap {{ padding:0 32px 48px; max-width:1080px; margin:0 auto; }}
  section {{ margin-top:28px; }}
  h2 {{ font-size:17px; margin:0 0 14px; padding-left:10px; border-left:3px solid #d4a017; }}
  .summary {{ display:flex; flex-wrap:wrap; gap:12px; padding:16px 0; }}
  .badge {{ background:var(--panel); border:1px solid var(--border); border-radius:8px; padding:8px 14px; font-size:13px; }}
  .badge.ok {{ border-left:3px solid #16a34a; }}
  .badge.cand {{ border-left:3px solid #64748b; }}
  .cols {{ display:flex; gap:16px; flex-wrap:wrap; }}
  .col {{ flex:1; min-width:280px; }}
  table {{ width:100%; border-collapse:collapse; background:var(--panel); border:1px solid var(--border); border-radius:12px; overflow:hidden; }}
  td {{ padding:9px 14px; font-size:13px; border-top:1px solid var(--border); }}
  .file-group {{ margin:18px 0; }}
  .file-head {{ display:flex; align-items:center; gap:10px; margin:10px 0; font-size:14px; }}
  .file-path {{ font-weight:700; }}
  .file-count {{ color:var(--muted); font-size:12px; }}
  .card {{ background:var(--panel); border:1px solid var(--border); border-radius:12px; margin:12px 0; padding:18px; }}
  .card h3 {{ margin:0 0 6px; font-size:16px; }}
  .tag {{ display:inline-block; border-radius:6px; padding:2px 8px; font-size:12px; margin-right:8px; }}
  .code {{ background:#0b1220; border-left:3px solid var(--border); padding:8px 12px; margin:8px 0; font-family:Consolas,monospace; font-size:13px; }}
  .advice {{ color:var(--muted); font-size:13px; margin-top:6px; }}
  .note-title {{ font-weight:700; margin-bottom:4px; }}
  .note-body {{ color:var(--muted); font-size:13px; line-height:1.6; }}
  svg {{ display:block; margin-top:12px; }}
  .node text {{ font-size:11px; fill:var(--text); }}
</style>
</head>
<body>
<header>
  <h1>🛡️ 码盾代码审计报告</h1>
  <div class="meta">
    目标：{html.escape(str(target))} ｜ 模式：{html.escape(mode)} ｜ 耗时：{elapsed or '-'}s ｜ 扫描文件：{scanned_n}<br>
    工具版本：{html.escape(meta['version'])} ｜ 生成时间：{html.escape(meta['generated_at'])}<br>
    分析边界：{html.escape(meta['analysis_boundary'])}
  </div>
</header>
<div class="wrap">

  <section>
    <h2>一、风险概览</h2>
    <div class="summary">{''.join(badges)}</div>
    <div class="cols">
      <div class="col">
        <table><tbody>{type_rows or '<tr><td>—</td></tr>'}</tbody></table>
      </div>
      <div class="col">
        <table><tbody>{file_rows}</tbody></table>
      </div>
    </div>
    <div style="margin-top:16px;">
      <table><tbody>{rule_rows or '<tr><td>—</td></tr>'}</tbody></table>
    </div>
  </section>

  <section>
    <h2>二、风险明细与证据链</h2>
    {detail_html}
  </section>

  <section>
    <h2>三、规则 / 漏洞说明</h2>
    {note_cards}
  </section>

  <section>
    <h2>四、口径与模式附录</h2>
    <div class="card">
      <div class="note-title">判定口径</div>
      <div class="note-body">
        · <b>确证</b>：污点从可控源传播到危险函数，链路完整，可信度高。<br>
        · <b>候选</b>：规则命中或污点未最终到达 Sink，需人工结合上下文复核。<br>
        · <b>置信档位</b>：A 高置信、B 中置信、C 低置信（仅 deep 模式放开 C 档）。
      </div>
    </div>
    <table style="margin-top:16px;"><tbody>{mode_rows}</tbody></table>
  </section>

</div>
</body>
</html>"""
    return doc
