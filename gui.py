# -*- coding: utf-8 -*-
"""
码盾 mashield —— PySide6 内嵌图形界面。

启动方式：
    python gui.py                # 打开空窗口，再选择目标目录/文件
    python gui.py <目标路径>      # 启动即扫描

界面结构：
    顶部工具栏：目标选择、模式、扫描按钮、状态提示
    结果页标签：代码问题(SAST) / 依赖组件(SCA) / 污点路径
    SAST 面板：左侧 finding 文件分组列表，右侧详情（代码、判定、建议、档位）
    污点路径面板：DAG 传播链路图（左）与源码对照（右）

引擎复用 engine.AuditEngine / rules.load_rules，不重复实现分析逻辑。
"""

import os
import sys
import json

# 保证无论从哪个目录启动都能找到同包模块
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

try:
    from PySide6.QtCore import Qt, QThread, Signal, QSize, QTimer, QRect
    from PySide6.QtGui import QColor, QFont, QPainter, QPen, QBrush, QPixmap, QTextCharFormat, QTextCursor, QIcon
    from PySide6.QtWidgets import (
        QApplication, QMainWindow, QWidget, QVBoxLayout, QHBoxLayout,
        QPushButton, QComboBox, QLineEdit, QListWidget, QListWidgetItem,
        QLabel, QFileDialog, QSplitter, QTextEdit, QGraphicsView,
        QGraphicsScene, QGraphicsItem, QMessageBox, QTabWidget, QFrame,
        QStackedWidget, QDialog, QTextBrowser,
        QTreeWidget, QTreeWidgetItem, QSizePolicy, QPlainTextEdit,
        QTableWidget, QTableWidgetItem, QProgressBar,
        QRadioButton, QGroupBox, QFormLayout, QGridLayout,
        QSpinBox, QCheckBox,
    )
    PYSIDE_AVAILABLE = True
except ImportError:
    PYSIDE_AVAILABLE = False

from engine import (AuditEngine, RuleMatcher, collect_py_files, normalize_rel,
                    build_global_index)
from rules import load_rules, filter_by_confidence
import rules as _rules_mod
import sca
import scan_cache


LEVEL_COLORS = {
    "严重": QColor("#dc2626"),
    "高": QColor("#ea580c"),
    "中": QColor("#d97706"),
    "低": QColor("#64748b"),
}

LEVEL_RANK = {"严重": 0, "高": 1, "中": 2, "低": 3}


def _esc_html(s):
    return (str(s).replace("&", "&amp;").replace("<", "&lt;")
            .replace(">", "&gt;"))

KIND_COLORS = {
    "source": QColor("#16a34a"),
    "prop": QColor("#2563eb"),
    "assign": QColor("#0891b2"),
    "cross": QColor("#d97706"),
    "sink": QColor("#dc2626"),
}

KIND_BG = {
    "source": QColor("#12241a"),
    "prop": QColor("#16202e"),
    "assign": QColor("#10242a"),
    "cross": QColor("#1e2436"),
    "sink": QColor("#2a1414"),
}


# =========================================================
# 主题色板：深色 / 浅色两套，强调色金色贯穿
# =========================================================

THEME_PALETTES = {
    "dark": {
        "window": "#0b1220",
        "page": "#070d18",
        "panel": "rgba(20,28,46,0.82)",
        "card": "rgba(16,22,36,0.88)",
        "card_hover": "rgba(26,34,54,0.94)",
        "input": "rgba(26,34,54,0.9)",
        "text": "#e6ecf7",
        "text_sub": "#aebfe0",
        "text_muted": "#8fa3c8",
        "border": "#34466b",
        "border_soft": "#3a4d74",
        "accent": "#f3c969",
        "accent_deep": "#d4a017",
    },
    "light": {
        "window": "#f4f6fb",
        "page": "#eceff6",
        "panel": "#ffffff",
        "card": "#ffffff",
        "card_hover": "#f5f7fc",
        "input": "#ffffff",
        "text": "#1c2536",
        "text_sub": "#3d4a63",
        "text_muted": "#64748f",
        "border": "#d3dbe8",
        "border_soft": "#c2cede",
        "accent": "#b8860b",
        "accent_deep": "#d4a017",
    },
}

THEME_PATH = os.path.join(os.path.expanduser("~"), ".mashield_theme.json")
CUSTOM_RULES_PATH = os.path.join(os.path.expanduser("~"), ".mashield_custom_rules.json")
WHITELIST_PATH = os.path.join(os.path.expanduser("~"), ".mashield_whitelist.json")
STATUS_PATH = os.path.join(os.path.expanduser("~"), ".mashield_status.json")

# 内置背景候选图：(文件名, 建议分组 dark/light)，存于 assets/presets/
PRESET_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "assets", "presets")
PRESET_BGS = [
    ("preset_01.png", "light"), ("preset_02.png", "light"),
    ("preset_03.png", "light"), ("preset_04.png", "light"),
    ("preset_05.png", "light"), ("preset_13.png", "light"),
    ("preset_15.png", "light"), ("preset_16.png", "light"),
    ("preset_17.png", "light"),
    ("preset_06.png", "dark"), ("preset_07.png", "dark"),
    ("preset_08.png", "dark"), ("preset_09.png", "dark"),
    ("preset_10.png", "dark"), ("preset_11.png", "dark"),
    ("preset_12.png", "dark"), ("preset_14.png", "dark"),
    ("preset_18.png", "dark"),
]

# 问题状态：open 待处理 / fixed 已修复 / false_positive 误报 / ignored 已忽略
STATUS_LABELS = {
    "open": "待处理",
    "fixed": "已修复",
    "false_positive": "误报",
    "ignored": "已忽略",
}
STATUS_COLORS = {
    "open": "#38bdf8",
    "fixed": "#22c55e",
    "false_positive": "#fb7185",
    "ignored": "#94a3b8",
}

# ---------------- 国际化（i18n） ----------------
# 以中文原串为 key，英文为译文；未收录的串回退原文。
EN = {
    # 欢迎页
    "Python 静态安全审计 · 污点追踪与漏洞检测": "Python Static Security Audit · Taint Tracking & Vulnerability Detection",
    "开始使用": "Start",
    "使用教程": "Tutorial",
    "外观": "Theme",
    # 顶部栏
    "规则库 / 分类浏览": "Rules / Browse",
    "自定义规则": "Custom Rules",
    "白名单管理": "Whitelist",
    "🗂 项目工作区": "Workspace",
    "⚙ 设置": "Settings",
    # 目录扫描页
    "选择要扫描的文件或目录…": "Select a file or directory to scan…",
    "浏览…": "Browse…",
    "一键清空": "Clear",
    "开始扫描": "Start Scan",
    "fast=仅规则；standard=规则+污点+跨函数；deep=放开 C 档规则": "fast=rules only; standard=rules+taint+cross-function; deep=allow tier-C rules",
    # 粘贴代码页
    "← 返回": "← Back",
    "粘贴代码即测": "Paste Code to Scan",
    "模式": "Mode",
    "扫描这段代码": "Scan This Code",
    # 结果页
    "← 返回主界面": "← Back to Home",
    "扫描结果": "Scan Results",
    "文件风险树": "File Risk Tree",
    "导出报告": "Export Report",
    "发现项": "Findings",
    "全部级别": "All Levels",
    "严重": "Critical",
    "高": "High",
    "中": "Medium",
    "低": "Low",
    "全部类型": "All Types",
    "搜索…": "Search…",
    "详情": "Details",
    "← 上一条": "← Previous",
    "下一条 →": "Next →",
    "复制代码": "Copy Code",
    "复制建议": "Copy Advice",
    "忽略此条": "Ignore This",
    "标记已修复": "Mark Fixed",
    "标记误报": "Mark False Positive",
    "恢复待处理": "Reopen",
    # 状态标签
    "待处理": "Open",
    "已修复": "Fixed",
    "误报": "False Positive",
    "已忽略": "Ignored",
    # 仪表盘
    "问题总数": "Total",
    "内置背景：": "Preset Backgrounds:",
    "在此粘贴 Python 代码，例如：": "Paste Python code here, e.g.:",
    "基本信息": "Overview",
    "规则": "Rule",
    "位置": "Location",
    "判定": "Verdict",
    "跨文件": "Cross-file",
    "档位": "Tier",
    "状态": "Status",
    "代码": "Code",
    "修复建议": "Advice",
    "当前状态：": "Current status: ",
    "导出报告": "Export Report",
    "当前没有可导出的风险项（全部已归档）。": "No findings to export (all archived).",
    "导出中心": "Export Center",
    "所选范围下没有可导出的问题。": "No findings match the selected range.",
    "导出成功": "Exported",
    "报告已保存到：": "Report saved to:\n",
    "导出失败": "Export Failed",
    "提示": "Notice",
    "请填写要匹配的调用名（pattern）": "Please enter the call name (pattern) to match",
    "已保存": "Saved",
    "自定义规则已保存，下次扫描生效。": "Custom rules saved; they take effect on the next scan.",
    "文件中没有可导入的规则数组": "No rule array found in the file to import",
    "粘贴代码的历史不再保留源码，请重新粘贴后扫描。": "Pasted-code history does not keep the source; please paste again to scan.",
    "目标已不存在：": "Target no longer exists: ",
    "请先选择目标文件或目录": "Please select a target file or directory first",
    "目标不存在：": "Target does not exist: ",
    "请先粘贴要检测的 Python 代码": "Please paste the Python code to scan first",
    "扫描出错": "Scan Error",
    "扫描出错：": "Scan error: ",
    "程序异常": "Fatal Error",
    "出现未处理的异常：": "Unhandled exception: ",
    "详情已输出到终端，本次操作已终止，其余功能不受影响。": "Details are printed to the terminal. This operation was terminated; other features are unaffected.",
    # 窗口与品牌
    "码盾 mashield — 代码静态审计": "CodeShield mashield — Static Code Audit",
    "就绪": "Ready",
    "选择扫描方式": "Choose Scan Mode",
    "可发现命令注入、SQL 注入、路径穿越、SSRF、SSTI、XSS、XXE 等代码漏洞，以及硬编码密钥、弱加密算法、TLS 弱校验、内网/回环地址等敏感信息风险": "Detects command injection, SQL injection, path traversal, SSRF, SSTI, XSS, XXE and other code vulnerabilities, as well as hard-coded secrets, weak cryptography, weak TLS validation, and internal/loopback address risks.",
    "扫描目录": "Scan Directory",
    "选择本地文件夹或单个 Python 文件，批量扫描其中的源码风险。": "Pick a local folder or a single Python file to batch-scan source risks.",
    "粘贴代码": "Paste Code",
    "直接把一段 Python 代码粘贴进来，即时检测漏洞与污点链路。": "Paste a Python snippet to detect vulnerabilities and taint flows instantly.",
    "🕘 最近扫描记录": "🕘 Recent Scans",
    "最近扫描记录": "Recent Scans",
    "清空记录": "Clear History",
    "扫描控制台": "Scan Console",
    "尚未扫描依赖组件": "No dependencies scanned yet",
    "复制升级命令": "Copy Upgrade Command",
    "▾ 概览仪表盘": "▾ Overview Dashboard",
    "▸ 概览仪表盘": "▸ Overview Dashboard",
    "暂无漏洞类型统计": "No vulnerability type statistics",
    "暂无扫描记录，选择目录或粘贴代码开始第一次扫描": "No scan history yet; select a directory or paste code to run the first scan.",
    "文件风险树　·　暖色/红点表示存在风险，灰色为无风险文件": "File Risk Tree · warm/red dots indicate risk; gray means no-risk files",
    "扫描范围": "Scope",
    "关闭": "Close",
    "📌 置顶": "📌 Pin",
    "取消": "Cancel",
    "导出": "Export",
    "报告已导出：": "Report exported to: ",
    "全部分类": "All Categories",
    "分类：": "Category: ",
    "来源：": "Source: ",
    "共收录 ": "Total ",
    " 条检测规则，按漏洞分类浏览": " rules, grouped by vulnerability category",
    # 自定义规则
    "自定义规则管理": "Custom Rules",
    "自定义规则：为内部 RPC 框架 / 自研库补充检测规则": "Custom rules: add detectors for internal RPC frameworks / in-house libraries",
    "污点 sink 型：需外部可控输入流到该调用才出风险；命中即报型：出现该自研库/RPC 调用即告警。规则仅保存在本机用户目录。": "Sink type: a risk appears only when externally controlled input reaches this call; alert type: warn whenever this in-house/RPC call appears. Rules are stored locally only.",
    "被匹配的调用名，如 internal_rpc.invoke 或 loads": "Call name to match, e.g. internal_rpc.invoke or loads",
    "规则显示名称，如：内部 RPC 下发执行": "Display name, e.g. Internal RPC remote execution",
    "修复建议 / 处置说明": "Fix advice / remediation notes",
    "规则类型": "Rule Type",
    "风险类别": "Category",
    "风险级别": "Severity",
    "调用名": "Call Name",
    "规则名称": "Rule Name",
    "置信度": "Confidence",
    "保存规则": "Save Rule",
    "删除选中": "Delete Selected",
    "启用/停用": "Enable/Disable",
    "导出 JSON": "Export JSON",
    "导入 JSON": "Import JSON",
    "启用": "Enabled",
    "停用": "Disabled",
    # 白名单
    "白名单（已忽略的命中项）": "Whitelist (Ignored Findings)",
    "被忽略的命中不计入风险统计，但仍可在结果列表中置灰查看；在此删除即可恢复为正常风险项。": "Ignored findings are excluded from risk stats but stay grayed out in the list; delete an entry here to restore it as a normal finding.",
    "规则：": "Rule: ",
    "位置：": "Location: ",
    "代码：": "Code: ",
    "理由：": "Reason: ",
    "加入时间：": "Added: ",
    "撤销选中（恢复）": "Restore Selected",
    "清空全部": "Clear All",
    # 设置 / 工作区
    "设置": "Settings",
    "外观主题": "Theme",
    "语言": "Language",
    "中文": "中文",
    "English": "English",
    "跟随时间（白天浅色 / 夜晚深色）": "Follow Time (light by day / dark by night)",
    "跟随时间": "Follow Time",
    "浅色": "Light",
    "深色": "Dark",
    "选择图片…": "Choose Image…",
    "选择背景图": "Choose Background Image",
    "恢复默认": "Restore Default",
    "项目工作区": "Workspace",
    "以下为最近扫描过的项目目录，选中后可切换并重新扫描。": "Recently scanned project directories; select one to switch and rescan.",
    "暂无已保存的项目，先选择目录或粘贴代码开始扫描。": "No saved projects yet; select a directory or paste code to start scanning.",
    "打开并扫描": "Open & Scan",
    "全部未归档问题": "All unarchived findings",
    "仅高危及以上（严重 / 高）": "High and above (Critical / High)",
    "当前过滤结果": "Current filtered results",
    "HTML 富报告": "HTML Rich Report",
    "SARIF 2.1.0（供 CI/CD 集成）": "SARIF 2.1.0 (for CI/CD)",
    "结构化 JSON": "Structured JSON",
    "CSV 表格": "CSV Table",
    "导出范围": "Export Range",
    "导出格式": "Export Format",
    "扫描中…": "Scanning…",
    "上一次扫描尚未完成，请稍候…": "The previous scan is still running, please wait…",
    "准备扫描…": "Preparing scan…",
    "准备扫描": "Preparing scan…",
    "完成：": "Done: ",
    "确证 ": "Confirmed ",
    " 条，候选 ": " · Candidate ",
    " 条，共 ": " · Total ",
    "，已忽略 ": " · Ignored ",
    "恢复此条": "Restore This",
    "可填写忽略理由（可选，将记录到白名单）：": "Optional reason (recorded to the whitelist): ",
    "污点 sink 型（需可控输入到达）": "Sink type (needs controlled input)",
    "命中即报型（出现调用即告警）": "Alert type (warn on call match)",
    "解析粘贴代码片段": "Parsing pasted snippet",
    "解析文件": "Parsing file",
    "跳过过大文件": "Skipping oversized file",
    "复用缓存": "Cache reused",
    "解析": "Parsing",
    "（复用 ": " (cached ",
    "SCA 分析失败：": "SCA analysis failed: ",
    "代码问题 (SAST)": "Code Issues (SAST)",
    "依赖组件 (SCA)": "Dependencies (SCA)",
    "污点路径": "Taint Path",
    "该文件未检出风险。": "No risks detected in this file.",
    "建议：": "Advice: ",
    "候选（污点未到达）": "Candidate (taint not reached)",
    "确证": "Confirmed",
    "未检测到风险项": "No Findings Detected",
    "当前目标未命中任何规则，请检查扫描范围与模式": "No rule matched the current target; check the scan scope and mode.",
    "目录 / 文件": "Directory / File",
    "风险数": "Risk Count",
    "未知文件": "Unknown file",
    "未命名目标": "Untitled target",
    "HTML 报告 (*.html)": "HTML Report (*.html)",
    "导出自定义规则": "Export Custom Rules",
    "导入自定义规则": "Import Custom Rules",
    "选择目录": "Select Directory",
    "选择 Python 文件": "Select Python File",
    # SCA 表头与状态
    "包名": "Package",
    "当前版本": "Version",
    "CVE": "CVE",
    "严重级别": "Severity",
    "修复版本": "Fixed Version",
    "依赖文件": "Dependency File",
    "操作": "Action",
    "漏洞": "Vulnerable",
    "安全": "Safe",
    "未解析到带精确版本的依赖清单（requirements.txt / Pipfile / poetry.lock）": "No dependency manifest with exact versions found (requirements.txt / Pipfile / poetry.lock)",
    "共解析 ": "Resolved ",
    " 个依赖 · 存在漏洞 ": " deps · vulnerable ",
    " 个 · 安全 ": " · safe ",
    " 个": "",
    "共 ": "Total ",
    " 条 · 严重 ": " · Critical ",
    "　高 ": " High ",
    "　中 ": " Medium ",
    "　低 ": " Low ",
    "模式 ": "Mode ",
    " · 确证 ": " · Confirmed ",
    " · 候选 ": " · Candidate ",
    "候选 ": "Candidate ",
    " · 共 ": " · Total ",
    " 条": "",
    "🕘 最近扫描记录（": "🕘 Recent Scans (",
    "）": ")",
    # 空态
    "暂无发现项": "No Findings",
    "选择文件或目录后开始扫描": "Select a file or directory to start scanning",
    "无匹配结果": "No Match",
    "调整级别、类型或搜索关键词": "Adjust level, type or search keywords",
    "（无可显示的源码）": "(No source code to display)",
    "橙色 cross 节点表示函数间调用；当前已支持项目内模块 / 文件间的污点传播，但反射调用、动态导入、回调注册等间接调用未纳入追踪。": "Orange cross nodes denote cross-function calls; intra-project module/file taint propagation is supported, but reflection, dynamic import and callback registration are not tracked.",
    "污点路径限定在当前文件内分析。": "The taint path is analyzed within the current file only.",
    "🔍 路径大图": "🔍 Large View",
    "污点路径 · 大图": "Taint Path · Large View",
    "Ctrl + 滚轮缩放，按住拖拽平移；点击节点可在源码中定位。": "Ctrl + scroll to zoom, drag to pan; click a node to locate it in the source.",
    # 欢迎页能力标签
    "命令注入": "Command Injection",
    "SQL 注入": "SQL Injection",
    "路径穿越": "Path Traversal",
    "SSRF": "SSRF",
    "SSTI": "SSTI",
    "XSS": "XSS",
    "XXE": "XXE",
    "硬编码密钥": "Hard-coded Secret",
    "弱加密": "Weak Crypto",
    "TLS 弱校验": "Weak TLS Check",
    "用户可控输入被拼接到系统命令中执行。\n危害：攻击者可在服务器上执行任意系统命令，导致被控、数据泄露或被植入后门。": "User-controlled input is concatenated into a system command.\nRisk: an attacker can run arbitrary OS commands on the server, leading to takeover, data leak or backdoor installation.",
    "用户输入被拼接到 SQL 语句中篡改查询逻辑。\n危害：可越权读取、篡改或删除数据库数据，甚至提权控制数据库服务器。": "User input is concatenated into SQL and alters the query logic.\nRisk: unauthorized read/modify/delete of database data, or even privilege escalation on the DB server.",
    "通过 ../ 等序列构造非法文件路径，访问预期目录之外的文件。\n危害：可读取配置、密钥、源码等敏感文件，进而入侵系统。": "Uses sequences such as ../ to build illegal file paths outside the intended directory.\nRisk: reading configs, secrets, source and other sensitive files, leading to system intrusion.",
    "服务端按用户指定的地址发起网络请求。\n危害：可探测并访问内网服务、读取云平台元数据，或对内网发起攻击。": "The server makes network requests to a user-specified address.\nRisk: probing/reaching internal services, reading cloud metadata, or attacking the internal network.",
    "用户输入被传入模板引擎渲染，触发模板表达式执行。\n危害：可能在服务器端执行任意代码，造成远程命令执行。": "User input is rendered by a template engine, triggering template expression execution.\nRisk: possible arbitrary server-side code execution / remote command execution.",
    "不可信脚本被注入到页面中，在其他用户浏览器里执行。\n危害：可窃取会话 Cookie、篡改页面、钓鱼或劫持用户操作。": "Untrusted script is injected into a page and runs in other users' browsers.\nRisk: stealing session cookies, tampering the page, phishing or hijacking user actions.",
    "XML 解析器处理了外部实体引用。\n危害：可读取本地敏感文件、发起 SSRF，或造成拒绝服务。": "The XML parser processes external entity references.\nRisk: reading local sensitive files, SSRF, or denial of service.",
    "把密码、API Key、加密密钥等直接写死在源码中。\n危害：源码一旦泄露即可被直接盗用，导致账号、数据或接口失守。": "Passwords, API keys or encryption keys are hard-coded in source.\nRisk: leaked source can be directly abused, compromising accounts, data or APIs.",
    "使用 DES、MD5、SHA1、弱哈希或短密钥等不安全算法。\n危害：密文易被破解或碰撞还原，敏感数据失去保密性与完整性。": "Uses insecure algorithms such as DES, MD5, SHA1, weak hashes or short keys.\nRisk: ciphertext can be cracked or collided, losing confidentiality and integrity of sensitive data.",
    "关闭证书校验、信任自签名/过期证书或使用不安全协议套件。\n危害：通信可被中间人窃听、篡改，登录凭证和传输数据面临泄露风险。": "Certificate validation is disabled, self-signed/expired certs are trusted, or insecure cipher suites are used.\nRisk: communication can be intercepted/tampered by a MITM; credentials and data may leak.",
    "即时生效": "Apply Immediately",
    "重启后生效": "Takes Effect After Restart",
    "外观与语言": "Appearance & Language",
    "高级选项（重启后生效）": "Advanced (after restart)",
    "字体大小": "Font Size",
    "小": "Small",
    "标准": "Standard",
    "大": "Large",
    "特大": "Extra Large",
    "无痕模式：本次会话不保存历史、缓存与忽略记录": "Incognito: do not save history, cache or ignored findings this session",
    "隐私": "Privacy",
    "提示音": "Sound",
    "提示音样式": "Sound Style",
    "试听": "Preview",
    "提示音：扫描完成后播放提示音": "Sound: play a notification when the scan finishes",
    "关闭主面板": "Closing main window",
    "最小化到托盘，不退出程序": "Minimize to tray, keep running",
    "退出程序": "Exit application",
    "并发进程数": "Concurrent Workers",
    "规则库路径": "Rules Path",
    "恢复默认设置": "Restore Defaults",
    "确定恢复全部设置为默认值？当前主题、背景、语言、字号、并发、规则库路径、无痕与提示音设置将被重置。": "Reset all settings to defaults? Theme, background, language, font size, workers, rules path, incognito and sound will be reset.",
    "以下设置将在重启软件后生效。": "The following settings take effect after restarting the application.",
    "规则库文件 (*.json)": "Rules file (*.json)",
    "未选择（使用内置规则库）": "None (use built-in rules)",
    "自定义背景": "Custom Background",
    "▾ 自定义背景": "▾ Custom Background",
    "▸ 自定义背景": "▸ Custom Background",
    "默认（纯色：深色纯黑 / 浅色纯白）": "Default (solid: black for dark, white for light)",
    "▾ 污点路径 · 源码对照": "▾ Taint Path · Source Comparison",
    "▸ 污点路径 · 源码对照": "▸ Taint Path · Source Comparison",
}

_LANG = "zh"


def tr(text):
    """按当前语言翻译界面文案；英文未收录时回退原文。"""
    if _LANG != "zh":
        return EN.get(text, text)
    return text


def _load_json_list(path):
    """读取 JSON 数组；文件缺失/损坏时返回空列表，不抛异常。"""
    try:
        if os.path.exists(path):
            with open(path, "r", encoding="utf-8") as f:
                data = json.load(f)
            if isinstance(data, list):
                return data
    except Exception:
        pass
    return []


def _save_json_list(path, data):
    """持久化 JSON 数组；写盘异常静默，不影响主流程。"""
    try:
        with open(path, "w", encoding="utf-8") as f:
            json.dump(data, f, ensure_ascii=False, indent=2)
    except Exception:
        pass


def _load_json_dict(path):
    """读取 JSON 对象；文件缺失/损坏时返回空字典。"""
    try:
        if os.path.exists(path):
            with open(path, "r", encoding="utf-8") as f:
                data = json.load(f)
            if isinstance(data, dict):
                return data
    except Exception:
        pass
    return {}


def _save_json_dict(path, data):
    """持久化 JSON 对象；写盘异常静默，不影响主流程。"""
    try:
        with open(path, "w", encoding="utf-8") as f:
            json.dump(data, f, ensure_ascii=False, indent=2)
    except Exception:
        pass


def _system_is_light():
    """读取 Windows 系统明暗主题；读不到按深色处理。"""
    try:
        import winreg
        key = winreg.OpenKey(
            winreg.HKEY_CURRENT_USER,
            r"Software\Microsoft\Windows\CurrentVersion\Themes\Personalize")
        value, _ = winreg.QueryValueEx(key, "AppsUseLightTheme")
        return value == 1
    except Exception:
        return False


def _time_is_light():
    """按本地时间判断：白天（6:00–18:00）返回浅色，其余返回深色。"""
    import datetime
    hour = datetime.datetime.now().hour
    return 6 <= hour < 18


def _default_prefs():
    """全部设置项的默认值；恢复默认时整体回到该结构。"""
    return {"mode": "dark", "bg_dark": "", "bg_light": "", "lang": "zh",
            "font_size": "standard", "workers": 4, "rules_path": "",
            "incognito": False, "sound_enabled": True, "sound_style": "chime",
            "close_action": "tray"}


# 字体大小档位 -> 基准字号(px)
FONT_SIZES = {"small": 12, "standard": 14, "large": 16, "xlarge": 18}

# 扫描完成提示音样式：(code, 中文标签, 英文标签)
SOUND_STYLES = [
    ("chime", "叮咚", "Chime"),
    ("pop", "轻快", "Pop"),
    ("bell", "上行", "Bell"),
    ("deep", "低沉", "Deep"),
    ("beep", "单音", "Beep"),
]
SOUND_STYLE_CODES = {code for code, _, _ in SOUND_STYLES}


def _load_theme_prefs():
    """读取主题偏好：mode/背景/语言/字号/并发/规则库路径/无痕，损坏缺失时给默认值。"""
    prefs = _default_prefs()
    try:
        import json
        if os.path.exists(THEME_PATH):
            with open(THEME_PATH, "r", encoding="utf-8") as f:
                data = json.load(f)
            if isinstance(data, dict):
                mode = data.get("mode", "dark")
                if mode in ("system", "light", "dark"):
                    prefs["mode"] = mode
                prefs["bg_dark"] = data.get("bg_dark", "") or ""
                prefs["bg_light"] = data.get("bg_light", "") or ""
                lang = data.get("lang", "zh")
                prefs["lang"] = lang if lang in ("zh", "en") else "zh"
                fs = data.get("font_size", "standard")
                prefs["font_size"] = fs if fs in FONT_SIZES else "standard"
                try:
                    w = int(data.get("workers", 4))
                    prefs["workers"] = max(1, min(8, w))
                except (TypeError, ValueError):
                    prefs["workers"] = 4
                prefs["rules_path"] = data.get("rules_path", "") or ""
                prefs["incognito"] = bool(data.get("incognito", False))
                prefs["sound_enabled"] = bool(data.get("sound_enabled", True))
                style = data.get("sound_style", "chime")
                prefs["sound_style"] = style if style in SOUND_STYLE_CODES else "chime"
                ca = data.get("close_action", "tray")
                prefs["close_action"] = ca if ca in ("tray", "quit") else "tray"
    except Exception:
        pass
    return prefs


def _save_theme_prefs(prefs):
    """持久化主题偏好（模式 + 自定义背景），异常不影响主流程。"""
    try:
        import json
        with open(THEME_PATH, "w", encoding="utf-8") as f:
            json.dump(prefs, f, ensure_ascii=False, indent=2)
    except Exception:
        pass


def _load_theme_mode():
    """读取主题模式：system / light / dark，默认深色。"""
    return _load_theme_prefs()["mode"]


def _save_theme_mode(mode):
    """只更新主题模式，保留已存的自定义背景。"""
    prefs = _load_theme_prefs()
    prefs["mode"] = mode
    _save_theme_prefs(prefs)


def _load_lang():
    """读取界面语言，默认中文。"""
    return _load_theme_prefs()["lang"]


def _set_lang(lang):
    """持久化界面语言（zh / en）。"""
    prefs = _load_theme_prefs()
    prefs["lang"] = lang if lang in ("zh", "en") else "zh"
    _save_theme_prefs(prefs)


def _load_font_size():
    """读取字体档位：small / standard / large / xlarge。"""
    return _load_theme_prefs()["font_size"]


def _set_font_size(fs):
    """持久化字体档位。"""
    prefs = _load_theme_prefs()
    prefs["font_size"] = fs if fs in FONT_SIZES else "standard"
    _save_theme_prefs(prefs)


def _load_workers():
    """读取并发进程数（1–8），重启后生效。"""
    return _load_theme_prefs()["workers"]


def _set_workers(n):
    """持久化并发进程数。"""
    prefs = _load_theme_prefs()
    try:
        prefs["workers"] = max(1, min(8, int(n)))
    except (TypeError, ValueError):
        prefs["workers"] = 4
    _save_theme_prefs(prefs)


def _load_rules_path():
    """读取自定义规则库路径，空串表示内置 rules.json；重启后生效。"""
    return _load_theme_prefs()["rules_path"]


def _set_rules_path(path):
    """持久化自定义规则库路径。"""
    prefs = _load_theme_prefs()
    prefs["rules_path"] = (path or "").strip()
    _save_theme_prefs(prefs)


def _load_incognito():
    """读取无痕模式开关。"""
    return _load_theme_prefs()["incognito"]


def _set_incognito(flag):
    """持久化无痕模式开关。"""
    prefs = _load_theme_prefs()
    prefs["incognito"] = bool(flag)
    _save_theme_prefs(prefs)


def _load_sound_enabled():
    """读取扫描完成提示音开关，默认开启。"""
    return _load_theme_prefs()["sound_enabled"]


def _set_sound_enabled(flag):
    """持久化提示音开关。"""
    prefs = _load_theme_prefs()
    prefs["sound_enabled"] = bool(flag)
    _save_theme_prefs(prefs)


def _load_sound_style():
    """读取提示音样式，默认叮咚。"""
    return _load_theme_prefs()["sound_style"]


def _set_sound_style(code):
    """持久化提示音样式。"""
    prefs = _load_theme_prefs()
    prefs["sound_style"] = code if code in SOUND_STYLE_CODES else "chime"
    _save_theme_prefs(prefs)


def _load_close_action():
    """读取关闭主面板行为：tray=最小化到托盘不退出，quit=退出程序。默认 tray。"""
    return _load_theme_prefs()["close_action"]


def _set_close_action(action):
    """持久化关闭主面板行为。"""
    prefs = _load_theme_prefs()
    prefs["close_action"] = action if action in ("tray", "quit") else "tray"
    _save_theme_prefs(prefs)


def _reset_prefs():
    """把全部偏好写回默认值。"""
    _save_theme_prefs(_default_prefs())


def _resolve_base(mode):
    """把 system 模式解析成实际的 dark / light（按时间判断）。"""
    if mode == "light":
        return "light"
    if mode == "dark":
        return "dark"
    return "light" if _time_is_light() else "dark"


def build_qss(p, font_px=14):
    """根据色板生成全局样式表；font_px 为基准字号。"""
    return f"""
    QWidget {{
        background-color: transparent;
        color: {p['text']};
        font-size: {font_px}px;
        font-family: "Segoe UI", "Microsoft YaHei", "PingFang SC", sans-serif;
    }}
    QMainWindow, QDialog {{ background-color: {p['window']}; }}
    QWidget#centralRoot {{ background-color: transparent; }}

    QFrame#topbar {{ background-color: transparent; border-bottom: 1px solid {p['border_soft']}; }}

    QTabWidget::pane {{
        border: 1px solid {p['border']};
        border-radius: 12px;
        background-color: {p['panel']};
    }}
    QTabBar::tab {{ background: transparent; color: {p['text_muted']}; padding: 8px 16px; border: none; font-weight: 600; }}
    QTabBar::tab:selected {{ color: {p['accent']}; border-bottom: 2px solid {p['accent_deep']}; }}
    QTabBar::tab:hover:!selected {{ color: {p['text_sub']}; }}

    QLineEdit, QComboBox {{
        background-color: {p['input']};
        border: 1px solid {p['border']};
        border-radius: 8px;
        padding: 9px 12px;
        selection-background-color: {p['accent_deep']};
        color: {p['text']};
    }}
    QLineEdit:focus, QComboBox:focus {{ border: 1px solid {p['accent_deep']}; }}
    QComboBox::drop-down {{ border: none; width: 22px; }}
    QComboBox QAbstractItemView {{
        background-color: {p['panel']};
        border: 1px solid {p['border']};
        border-radius: 8px;
        selection-background-color: {p['border_soft']};
        color: {p['text']};
    }}

    QPushButton {{
        background-color: {p['panel']};
        border: 1px solid {p['border']};
        border-radius: 8px;
        padding: 9px 16px;
        color: {p['text_sub']};
    }}
    QPushButton:hover {{ border-color: {p['border_soft']}; }}
    QPushButton#primary {{
        background-color: qlineargradient(x1:0,y1:0,x2:0,y2:1, stop:0 #e8b93c, stop:1 #b8860b);
        border: 1px solid {p['accent']};
        color: #1a1405; font-weight: 700;
    }}

    QListWidget {{ background-color: transparent; border: none; outline: none; }}
    QListWidget::item {{
        border-radius: 10px; margin: 0 0 3px 0;
        background-color: {p['card']};
        border: 1px solid {p['border']};
    }}
    QListWidget::item:hover {{ border: 1px solid {p['border_soft']}; }}
    QListWidget::item:selected {{
        background-color: {p['card_hover']};
        border: 1px solid {p['accent_deep']};
    }}

    QTextEdit {{
        background-color: {p['panel']};
        border: 1px solid {p['border']};
        border-radius: 10px;
        padding: 12px;
        color: {p['text']};
    }}
    QGraphicsView {{
        background-color: {p['panel']};
        border: 1px solid {p['border']};
        border-radius: 10px;
    }}
    QFrame#panel {{ background-color: {p['panel']}; border: 1px solid {p['border']}; border-radius: 12px; }}

    QLabel {{ background: transparent; }}
    QStatusBar {{ background-color: {p['window']}; color: {p['text_muted']}; }}
    QStatusBar::item {{ border: none; }}

    QScrollBar:vertical {{ background: transparent; width: 10px; margin: 2px; }}
    QScrollBar::handle:vertical {{ background: {p['border']}; border-radius: 5px; min-height: 30px; }}
    QScrollBar::handle:vertical:hover {{ background: {p['border_soft']}; }}
    QScrollBar:horizontal {{ background: transparent; height: 10px; margin: 2px; }}
    QScrollBar::handle:horizontal {{ background: {p['border']}; border-radius: 5px; min-width: 30px; }}

    QRadioButton {{ spacing: 8px; }}
    QRadioButton::indicator {{
        width: 16px; height: 16px; border-radius: 9px;
        border: 1.5px solid {p['border']};
        background-color: {p['input']};
    }}
    QRadioButton::indicator:hover {{ border-color: {p['border_soft']}; }}
    QRadioButton::indicator:checked {{
        border: 1.5px solid {p['accent_deep']};
        background: qradial-gradient(circle, {p['accent_deep']} 0 4px, {p['input']} 4.5px);
    }}
    QRadioButton::indicator:disabled {{ opacity: 0.5; }}
    """




# =========================================================
# 列表条目卡片：级别色条 + 徽章 + 类型/位置/标签分行
# =========================================================

LEVEL_BADGE = {
    "严重": ("#f87171", "#2a1414"),
    "高": ("#fb923c", "#2a1c10"),
    "中": ("#fbbf24", "#1e2436"),
    "低": ("#94a3b8", "#1e2430"),
}

# 选中态柔和淡蓝（避免 Qt 默认饱和高亮）
SELECT_BG = "#eef4ff"
SELECT_BORDER = "#c7d7f7"


# =========================================================
# 后台扫描线程
# =========================================================

class ScanWorker(QThread):
    """在后台线程跑引擎，完成后回传 findings 列表。

    target 可以是文件/目录路径，也可以是待扫描的源码片段（source_mode=True）。
    matcher 由主线程按模式预建后传入，避免后台线程重复读规则文件与建索引。
    """

    finished = Signal(list, str, list)   # findings, 错误信息, 扫描文件相对路径清单
    scaReady = Signal(object)             # SCA 结构化结果 {deps, hits}
    logReady = Signal(str)                # 单行实时日志（[INFO]/[WARN] ...）
    progressReady = Signal(int, int, str)  # 已处理, 总数, 附加消息

    # 超过该大小（字节）的文件跳过静态分析，避免大文件拖慢扫描
    MAX_FILE_BYTES = 1_000_000

    def __init__(self, target, mode, matcher, source_mode=False, custom_alerts=None,
                 incognito=False, rules_path=""):
        super().__init__()
        self.target = target
        self.mode = mode
        self.matcher = matcher
        self.source_mode = source_mode
        self.custom_alerts = custom_alerts or []
        self.incognito = incognito
        self.rules_path = rules_path or ""
        self._stopped = False
        self.sca_result = {"deps": [], "hits": []}

    def request_stop(self):
        """请求停止（用于重复触发时回收旧线程）。"""
        self._stopped = True

    @staticmethod
    def _log_line(level, msg):
        return f"[{level}] {msg}"

    def run(self):
        try:
            global_index = {}
            if not self.source_mode and os.path.isdir(self.target):
                files = collect_py_files(self.target)
                # 第一遍全量解析，建立跨文件函数索引，供污点过程间传播查表
                global_index = build_global_index(
                    files, self.target, self.matcher, self.mode)
            engine = AuditEngine(self.matcher, mode=self.mode,
                                  custom_alerts=self.custom_alerts,
                                  global_index=global_index)

            findings = []
            if self.source_mode:
                self.logReady.emit(self._log_line("INFO", tr("解析粘贴代码片段")))
                findings += engine.analyze_source(
                    self.target, filename="<粘贴代码>")
                scanned = ["<粘贴代码>"]
                self.sca_result = {"deps": [], "hits": []}
            elif os.path.isfile(self.target):
                rel = normalize_rel(self.target, os.path.dirname(self.target))
                self.logReady.emit(self._log_line("INFO", tr("解析文件") + " " + rel))
                findings += self._scan_file(engine, self.target, os.path.dirname(self.target))
                scanned = [rel]
                self.sca_result = {"deps": [], "hits": []}
            else:
                total = len(files)
                self.progressReady.emit(0, total, tr("准备扫描"))
                # 增量扫描：文件指纹未变且规则签名一致时复用上次 findings；无痕不读/写盘缓存
                cache = {} if self.incognito else scan_cache.load_cache()
                default_rules = _rules_mod._resource_path("rules.json")
                sig = scan_cache.rules_signature(
                    self.rules_path or default_rules, CUSTOM_RULES_PATH)
                reused = 0
                for i, path in enumerate(files):
                    if self._stopped:
                        return
                    rel = normalize_rel(path, self.target)
                    # 过大文件跳过静态分析，避免拖慢大项目扫描
                    try:
                        if os.path.getsize(path) > self.MAX_FILE_BYTES:
                            self.logReady.emit(self._log_line("WARN", tr("跳过过大文件") + " " + rel))
                            self.progressReady.emit(i + 1, total, tr("跳过过大文件"))
                            continue
                    except OSError:
                        pass
                    fp = scan_cache.file_fingerprint(path)
                    cached = scan_cache.lookup(cache, self.target, rel, fp, sig)
                    if cached is not None:
                        findings += cached
                        reused += 1
                        self.logReady.emit(self._log_line("INFO", tr("复用缓存") + " " + rel))
                    else:
                        self.logReady.emit(self._log_line("INFO", tr("解析文件") + " " + rel))
                        file_findings = self._scan_file(engine, path, self.target)
                        findings += file_findings
                        if not self.incognito:
                            scan_cache.store(cache, self.target, rel, fp, sig, file_findings)
                    msg = tr("解析") + f" {i + 1}/{total}" + (tr("（复用 ") + str(reused) + tr("）") if reused else "")
                    self.progressReady.emit(i + 1, total, msg)
                if not self.incognito:
                    scan_cache.save_cache(cache)
                scanned = [normalize_rel(p, self.target) for p in files]
                # 项目级 SCA：独立回传依赖清单与漏洞命中，不混入 SAST 污点链路
                try:
                    self.sca_result = sca.analyze(self.target)
                    self.scaReady.emit(self.sca_result)
                except Exception as e:
                    self.logReady.emit(self._log_line("WARN", tr("SCA 分析失败：") + str(e)))
                    self.sca_result = {"deps": [], "hits": []}
            self.finished.emit(findings, "", scanned)
        except Exception as e:  # 后台线程异常不能崩 UI
            self.finished.emit([], str(e), [])

    @staticmethod
    def _scan_file(engine, path, base_dir):
        try:
            with open(path, "r", encoding="utf-8", errors="replace") as f:
                code = f.read()
            return engine.analyze_source(code, filename=normalize_rel(path, base_dir))
        except Exception as e:
            return [{
                "vuln": "读取失败", "rule_id": "io", "label": str(e),
                "level": "低", "advice": "", "line": 0, "code": "",
                "provenance": "IO", "path": [], "confidence": "-",
                "file": normalize_rel(path, base_dir),
            }]


# =========================================================
# 污点路径 DAG 图形项
# =========================================================

class PathNodeItem(QGraphicsItem):
    """DAG 中的一个路径节点矩形。"""

    def __init__(self, node, x=0, y=0):
        super().__init__()
        self.node = node
        self.w = 216
        self.h = 56
        self.selected = False
        self.setPos(x, y)

    def boundingRect(self):
        from PySide6.QtCore import QRectF
        return QRectF(0, 0, self.w, self.h)

    def paint(self, painter, option, widget=None):
        painter.setRenderHint(QPainter.Antialiasing)
        kind = self.node.get("kind", "")
        color = KIND_COLORS.get(kind, QColor("#64748b"))
        bg = KIND_BG.get(kind, QColor("#ffffff"))
        # 浅色卡片背景（按类型淡色底）
        painter.setBrush(QBrush(bg))
        pen_color = QColor("#f3c969") if self.selected else QColor("#2c3e5e")
        painter.setPen(QPen(pen_color, 2 if self.selected else 1))
        painter.drawRoundedRect(0, 0, self.w, self.h, 10, 10)
        # 左侧色条
        painter.setBrush(QBrush(color))
        painter.setPen(Qt.NoPen)
        painter.drawRoundedRect(0, 0, 4, self.h, 3, 3)
        # 标题行
        painter.setPen(QColor("#e6ecf7"))
        font = QFont()
        font.setPointSize(9)
        painter.setFont(font)
        title = f"{kind} · L{self.node.get('line', '-')} {self.node.get('name', '')}"
        painter.drawText(14, 22, title[:48])
        # 代码行
        painter.setPen(QColor("#8fa3c8"))
        code = self.node.get("code", "")[:50]
        painter.drawText(14, 41, code)


class DagView(QGraphicsView):
    """可点击的污点路径图：点击节点回传该节点数据；支持拖拽平移与 Ctrl+滚轮缩放。"""

    nodeClicked = Signal(dict)

    def __init__(self, parent=None):
        super().__init__(parent)

    def mousePressEvent(self, event):
        item = self.itemAt(event.pos())
        if isinstance(item, PathNodeItem):
            self.nodeClicked.emit(item.node)
        super().mousePressEvent(event)

    def wheelEvent(self, event):
        if event.modifiers() & Qt.ControlModifier:
            factor = 1.15 if event.angleDelta().y() > 0 else 1 / 1.15
            self.scale(factor, factor)
        else:
            super().wheelEvent(event)


class LineNumberArea(QWidget):
    """源码面板左侧行号区。"""

    def __init__(self, editor):
        super().__init__(editor)
        self.editor = editor

    def sizeHint(self):
        return QSize(self.editor.line_number_width(), 0)

    def paintEvent(self, event):
        self.editor.paint_line_numbers(event)


class SourceView(QPlainTextEdit):
    """源码对照面板：行号 + 当前定位行高亮 + 滚动定位。"""

    def __init__(self, theme, parent=None):
        super().__init__(parent)
        self._theme = theme
        self.setReadOnly(True)
        self.setUndoRedoEnabled(False)
        self._line_area = LineNumberArea(self)
        self._highlight_line = -1
        self.blockCountChanged.connect(lambda _: self._update_area_width())
        self.updateRequest.connect(self._on_update)
        self._apply_editor_style()
        self._update_area_width()

    def _apply_editor_style(self):
        t = self._theme
        self.setStyleSheet(
            f"QPlainTextEdit{{background:{t['card']};color:{t['text']};"
            f"border:1px solid {t['border']};border-radius:8px;"
            f"font-family:Consolas,monospace;font-size:12px;line-height:1.5;}}")

    def line_number_width(self):
        digits = len(str(max(1, self.blockCount())))
        return 24 + digits * 8

    def _update_area_width(self):
        self.setViewportMargins(self.line_number_width(), 0, 0, 0)

    def _on_update(self, rect, dy):
        if dy:
            self._line_area.scroll(0, dy)
        else:
            self._line_area.update(0, rect.y(), self.width(), rect.height())
        if rect.contains(self.viewport().rect()):
            self._update_area_width()

    def resizeEvent(self, event):
        super().resizeEvent(event)
        cr = self.contentsRect()
        self._line_area.setGeometry(
            QRect(cr.left(), cr.top(), self.line_number_width(), cr.height()))

    def paint_line_numbers(self, event):
        painter = QPainter(self._line_area)
        t = self._theme
        painter.fillRect(event.rect(), QColor(t["window"]))
        block = self.firstVisibleBlock()
        block_no = block.blockNumber()
        top = self.blockBoundingGeometry(block).translated(self.contentOffset()).top()
        bottom = top + self.blockBoundingRect(block).height()
        painter.setPen(QColor(t["text_muted"]))
        while block.isValid() and top <= event.rect().bottom():
            if block.isVisible() and bottom >= event.rect().top():
                painter.drawText(0, int(top), self._line_area.width() - 6,
                                 int(self.blockBoundingRect(block).height()),
                                 Qt.AlignRight, str(block_no + 1))
            block = block.next()
            top = bottom
            bottom = top + self.blockBoundingRect(block).height()
            block_no += 1

    def load_code(self, code, highlight_line=-1):
        self.setPlainText(code or "")
        self._highlight_line = highlight_line
        self._apply_highlight()
        if highlight_line and highlight_line > 0:
            self.goto_line(highlight_line)

    def goto_line(self, line):
        if not line or line <= 0:
            return
        block = self.document().findBlockByNumber(line - 1)
        if not block.isValid():
            return
        self.setTextCursor(QTextCursor(block))
        self.centerCursor()
        self._highlight_line = line
        self._apply_highlight()

    def _apply_highlight(self):
        self.setExtraSelections([])
        if self._highlight_line and self._highlight_line > 0:
            block = self.document().findBlockByNumber(self._highlight_line - 1)
            if block.isValid():
                sel = QTextEdit.ExtraSelection()
                fmt = QTextCharFormat()
                fmt.setBackground(QColor(243, 201, 105, 85))
                sel.format = fmt
                sel.cursor = QTextCursor(block)
                sel.cursor.select(QTextCursor.LineUnderCursor)
                self.setExtraSelections([sel])


# =========================================================
# 主窗口
# =========================================================

class HoverTag(QLabel):
    """悬停主动弹出说明 tooltip 的标签。"""
    def __init__(self, text, tip, parent=None):
        super().__init__(text, parent)
        self._tip = tip
        self.setToolTip(tip)
        self.setMouseTracking(True)

    def enterEvent(self, event):
        from PySide6.QtWidgets import QToolTip
        QToolTip.showText(self.mapToGlobal(self.rect().center()), self._tip, self)
        super().enterEvent(event)

    def leaveEvent(self, event):
        from PySide6.QtWidgets import QToolTip
        QToolTip.hideText()
        super().leaveEvent(event)


class MainWindow(QMainWindow):
    def __init__(self, initial_target=None):
        super().__init__()
        self.setWindowTitle(tr("码盾 mashield — 代码静态审计"))
        _prefs = _load_theme_prefs()
        self._custom_bg_dark = _prefs.get("bg_dark", "") or ""
        self._custom_bg_light = _prefs.get("bg_light", "") or ""
        self._fit_default_geometry()
        self.findings = []
        self._sca = {"deps": [], "hits": []}
        self._scan_files = []
        self._pending_nodes = []
        self.worker = None
        self._scanning = False
        self._matcher_cache = {}
        self._visible_rows = []
        self._current_finding = None
        self._current_idx = None
        self._dag_node_items = []
        # 历史记录持久化文件（放在用户目录，不污染工程目录）
        self._history_path = os.path.join(
            os.path.expanduser("~"), ".mashield_history.json")
        self._history = self._load_history()
        # 自定义规则与白名单（用户目录持久化）
        self._custom_rules = _load_json_list(CUSTOM_RULES_PATH)
        self._whitelist = _load_json_list(WHITELIST_PATH)
        self._status_map = _load_json_dict(STATUS_PATH)
        self._theme_mode = _load_theme_mode()
        self._theme = THEME_PALETTES[_resolve_base(self._theme_mode)]
        self._font_size = _load_font_size()
        self._workers = _load_workers()
        self._rules_path = _load_rules_path()
        self._incognito = _load_incognito()
        self._sound_enabled = _load_sound_enabled()
        self._sound_style = _load_sound_style()
        self._close_action = _load_close_action()
        self._sound_effect = None
        global _LANG
        _LANG = _load_lang()
        self._build_ui()
        self._setup_tray()
        self._refresh_history_view()
        if initial_target:
            self.target_edit.setText(initial_target)
            self.start_scan_path()

    def paintEvent(self, event):
        """按主题绘制页面背景：未设置自定义背景时铺纯底色，设置后铺自定义图。"""
        from PySide6.QtGui import QPixmap
        painter = QPainter(self)
        p = self._theme
        is_dark = _resolve_base(self._theme_mode) == "dark"
        on_welcome = getattr(self, "shell_stack", None) is not None \
            and self.shell_stack.currentIndex() == 0
        if on_welcome:
            painter.fillRect(self.rect(), QColor(p["page"]))
            deco_path = os.path.join(
                os.path.dirname(os.path.abspath(__file__)),
                "assets", "home_bg_cover.png")
            deco_pix = QPixmap(deco_path)
            if not deco_pix.isNull():
                self._draw_cover(painter, self.rect(), deco_pix)
            # 轻遮罩压平装饰图上下冷暖色差，避免底色出现分层
            painter.fillRect(self.rect(), QColor(7, 13, 24, 150))
            painter.end()
            return
        custom = self._custom_bg_dark if is_dark else self._custom_bg_light
        has_custom = bool(custom and os.path.exists(custom))
        on_home = getattr(self, "view_stack", None) is None \
            or self.view_stack.currentIndex() == 0
        if has_custom:
            pix = QPixmap(custom)
            if not pix.isNull():
                self._draw_cover(painter, self.rect(), pix)
                if is_dark:
                    painter.fillRect(self.rect(), QColor(12, 18, 32, 90))
            else:
                painter.fillRect(self.rect(), QColor(p["page"]))
        else:
            fill = p["page"] if on_home else p["window"]
            painter.fillRect(self.rect(), QColor(fill))
        painter.end()

    @staticmethod
    def _draw_cover(painter, rect, pixmap):
        """按 cover 方式绘制：等比缩放填满目标矩形，超出部分居中裁剪。"""
        pw, ph = pixmap.width(), pixmap.height()
        rw, rh = rect.width(), rect.height()
        if pw == 0 or ph == 0 or rw == 0 or rh == 0:
            return
        if pw * rh > ph * rw:  # 图偏宽：按高缩放，裁左右
            sw = int(ph * pw / rh)
            sh = ph
            sx = (pw - sw) // 2
            sy = 0
        else:  # 图偏高：按宽缩放，裁上下
            sw = pw
            sh = int(pw * rh / rw)
            sx = 0
            sy = (ph - sh) // 2
        painter.drawPixmap(rect, pixmap, QRect(sx, sy, sw, sh))

    def _active_custom_sinks(self):
        """启用的「污点 sink 型」自定义规则，并入 matcher 索引。"""
        return [r for r in self._custom_rules
                if r.get("enabled", True) and r.get("kind") == "sink"]

    def _active_custom_alerts(self):
        """启用的「命中即报型」自定义规则，交给引擎命中即告警。"""
        return [r for r in self._custom_rules
                if r.get("enabled", True) and r.get("kind") == "alert"]

    def _invalidate_matcher_cache(self):
        """自定义规则变更后失效规则匹配器缓存，下次扫描重建。"""
        self._matcher_cache = {}

    @staticmethod
    def _wl_match(f, w):
        """白名单项字段非空才要求相等；空字段表示该维度不限。"""
        if w.get("rule_id") and f.get("rule_id") != w["rule_id"]:
            return False
        if w.get("file") and f.get("file") != w["file"]:
            return False
        if w.get("line") and f.get("line") != w["line"]:
            return False
        if w.get("code") and f.get("code") != w["code"]:
            return False
        return True

    def _is_whitelisted(self, f):
        return any(self._wl_match(f, w) for w in self._whitelist)

    @staticmethod
    def _fingerprint(f):
        return "|".join(str(f.get(k, "")) for k in ("rule_id", "file", "line", "code"))

    def _status_of(self, f):
        if f.get("ignored"):
            return "ignored"
        return self._status_map.get(self._fingerprint(f), "open")

    @staticmethod
    def _is_active(f):
        """待处理状态才计入活跃风险；已修复/误报/已忽略均归档。"""
        return f.get("status", "open") == "open"

    def _set_status(self, f, status):
        fp = self._fingerprint(f)
        if status == "open":
            self._status_map.pop(fp, None)
        else:
            self._status_map[fp] = status
        if not self._incognito:
            _save_json_dict(STATUS_PATH, self._status_map)
        f["status"] = status

    def _add_whitelist(self, f, reason=""):
        """把一条命中加入白名单并持久化。"""
        import time
        entry = {
            "id": f"wl_{int(time.time()*1000)}_{abs(hash((f.get('file',''), f.get('rule_id',''), f.get('line',''), f.get('code','')))) % 100000}",
            "rule_id": f.get("rule_id", ""),
            "file": f.get("file", ""),
            "line": f.get("line"),
            "code": f.get("code", ""),
            "reason": reason,
            "label": f.get("label", ""),
            "added_at": time.strftime("%Y-%m-%d %H:%M:%S"),
        }
        self._whitelist.append(entry)
        if not self._incognito:
            _save_json_list(WHITELIST_PATH, self._whitelist)

    def _remove_whitelist(self, wl_id):
        self._whitelist = [w for w in self._whitelist if w.get("id") != wl_id]
        if not self._incognito:
            _save_json_list(WHITELIST_PATH, self._whitelist)

    def _get_matcher(self, mode):
        """按模式缓存规则匹配器，避免每次扫描重复读 JSON 与建索引。"""
        if mode not in self._matcher_cache:
            min_conf = "C" if mode == "deep" else "B"
            rules = filter_by_confidence(
                load_rules(self._rules_path or None), min_conf)
            rules = dict(rules)
            rules["sinks"] = list(rules.get("sinks", [])) + self._active_custom_sinks()
            self._matcher_cache[mode] = RuleMatcher(rules, min_conf=min_conf)
        return self._matcher_cache[mode]

    # ---------- UI 搭建 ----------

    # ---------- 欢迎进入页 ----------
    def _build_welcome(self):
        page = QWidget()
        lay = QVBoxLayout(page)
        lay.setSpacing(28)

        # 居中内容独立容器
        center = QVBoxLayout()
        center.setAlignment(Qt.AlignCenter)
        center.setSpacing(28)

        logo_path = os.path.join(os.path.dirname(os.path.abspath(__file__)),
                                 "assets", "logo_shield.png")
        logo_lab = QLabel()
        pix = QPixmap(logo_path)
        if not pix.isNull():
            logo_lab.setPixmap(pix.scaled(440, 240, Qt.KeepAspectRatio,
                                          Qt.SmoothTransformation))
        logo_lab.setAlignment(Qt.AlignCenter)
        center.addWidget(logo_lab)

        sub = QLabel(tr("Python 静态安全审计 · 污点追踪与漏洞检测"))
        sub.setAlignment(Qt.AlignCenter)
        sub.setStyleSheet(f"color:{self._theme['text_muted']};font-size:15px;letter-spacing:2px;")
        center.addWidget(sub)

        # 能力标签：鼠标悬停显示该类风险的定义与危害
        tags = [
            ("命令注入", "用户可控输入被拼接到系统命令中执行。\n危害：攻击者可在服务器上执行任意系统命令，导致被控、数据泄露或被植入后门。"),
            ("SQL 注入", "用户输入被拼接到 SQL 语句中篡改查询逻辑。\n危害：可越权读取、篡改或删除数据库数据，甚至提权控制数据库服务器。"),
            ("路径穿越", "通过 ../ 等序列构造非法文件路径，访问预期目录之外的文件。\n危害：可读取配置、密钥、源码等敏感文件，进而入侵系统。"),
            ("SSRF", "服务端按用户指定的地址发起网络请求。\n危害：可探测并访问内网服务、读取云平台元数据，或对内网发起攻击。"),
            ("SSTI", "用户输入被传入模板引擎渲染，触发模板表达式执行。\n危害：可能在服务器端执行任意代码，造成远程命令执行。"),
            ("XSS", "不可信脚本被注入到页面中，在其他用户浏览器里执行。\n危害：可窃取会话 Cookie、篡改页面、钓鱼或劫持用户操作。"),
            ("XXE", "XML 解析器处理了外部实体引用。\n危害：可读取本地敏感文件、发起 SSRF，或造成拒绝服务。"),
            ("硬编码密钥", "把密码、API Key、加密密钥等直接写死在源码中。\n危害：源码一旦泄露即可被直接盗用，导致账号、数据或接口失守。"),
            ("弱加密", "使用 DES、MD5、SHA1、弱哈希或短密钥等不安全算法。\n危害：密文易被破解或碰撞还原，敏感数据失去保密性与完整性。"),
            ("TLS 弱校验", "关闭证书校验、信任自签名/过期证书或使用不安全协议套件。\n危害：通信可被中间人窃听、篡改，登录凭证和传输数据面临泄露风险。"),
        ]
        tags_box = QVBoxLayout()
        tags_box.setSpacing(10)
        tags_box.setAlignment(Qt.AlignCenter)
        for i in range(0, len(tags), 5):
            row = QHBoxLayout()
            row.setAlignment(Qt.AlignCenter)
            row.setSpacing(10)
            for tg, tip in tags[i:i + 5]:
                lab = HoverTag(tr(tg), tr(tip))
                lab.setCursor(Qt.PointingHandCursor)
                lab.setStyleSheet(
                    "background:rgba(212,160,23,0.10);border:1px solid rgba(212,160,23,0.35);"
                    "border-radius:12px;padding:6px 13px;color:#c9b783;font-size:12px;")
                row.addWidget(lab)
            tags_box.addLayout(row)
        center.addLayout(tags_box)

        btn_row = QHBoxLayout()
        btn_row.setAlignment(Qt.AlignCenter)
        btn_row.setSpacing(18)

        start_btn = QPushButton(tr("开始使用"))
        start_btn.setCursor(Qt.PointingHandCursor)
        start_btn.setMinimumWidth(160)
        start_btn.setStyleSheet(
            "QPushButton{background:qlineargradient(x1:0,y1:0,x2:1,y2:0,"
            "stop:0 #d4a017,stop:1 #f3c969);border:none;border-radius:12px;"
            "padding:12px 28px;color:#1a1405;font-size:16px;font-weight:800;}"
            "QPushButton:hover{background:qlineargradient(x1:0,y1:0,x2:1,y2:0,"
            "stop:0 #e8b62a,stop:1 #ffd97a);}")
        start_btn.clicked.connect(self._enter_app)
        btn_row.addWidget(start_btn)

        tut_btn = QPushButton(tr("使用教程"))
        tut_btn.setCursor(Qt.PointingHandCursor)
        tut_btn.setMinimumWidth(140)
        tut_btn.setStyleSheet(
            "QPushButton{background:rgba(212,160,23,0.10);border:1px solid rgba(212,160,23,0.45);"
            "border-radius:12px;padding:12px 24px;color:#c9b783;font-size:15px;font-weight:700;}"
            "QPushButton:hover{background:rgba(212,160,23,0.22);color:#f3c969;}")
        tut_btn.clicked.connect(self._open_tutorial)
        btn_row.addWidget(tut_btn)
        center.addLayout(btn_row)

        # 外观主题选择：跟随时间 / 浅色 / 深色
        theme_row = QHBoxLayout()
        theme_row.setAlignment(Qt.AlignCenter)
        theme_row.setSpacing(10)
        theme_lab = QLabel(tr("外观"))
        theme_lab.setStyleSheet(f"color:{self._theme['text_muted']};font-size:13px;")
        theme_combo = QComboBox()
        theme_combo.setFixedWidth(150)
        theme_combo.addItem(tr("跟随时间"), "system")
        theme_combo.addItem(tr("浅色"), "light")
        theme_combo.addItem(tr("深色"), "dark")
        # 选中当前模式
        for i in range(theme_combo.count()):
            if theme_combo.itemData(i) == self._theme_mode:
                theme_combo.setCurrentIndex(i)
                break

        def _on_theme_changed(idx):
            self._set_theme_mode(theme_combo.itemData(idx))

        theme_combo.currentIndexChanged.connect(_on_theme_changed)
        theme_row.addWidget(theme_lab)
        theme_row.addWidget(theme_combo)
        center.addLayout(theme_row)

        lay.addLayout(center)
        lay.addStretch(1)
        return page

    def _enter_app(self):
        """从欢迎页进入主界面。"""
        self.shell_stack.setCurrentIndex(1)
        self._back_home()
        self.update()

    def _sync_status_bar(self):
        """欢迎页隐藏底部状态条（含“就绪”），主界面恢复显示。"""
        on_welcome = getattr(self, "shell_stack", None) is not None \
            and self.shell_stack.currentIndex() == 0
        self.statusBar().setVisible(not on_welcome)


    def _fit_default_geometry(self):
        """按屏幕工作区自适应默认窗口大小：不顶满宽度、不超出高度，并居中显示。"""
        screen = QApplication.primaryScreen()
        avail = screen.availableGeometry() if screen else None
        if avail is None:
            self.resize(1180, 700)
            return
        max_w, max_h = avail.width(), avail.height()
        w = int(min(1080, max_w * 0.90))
        h = int(min(680, max_h * 0.88))
        w = min(w, max_w)
        h = min(h, max_h)
        self.resize(w, h)
        # 最小下限不超过可用区，避免小屏被强制撑大
        self.setMinimumSize(min(920, max_w), min(560, max_h))
        # 用 resize 后的实际尺寸计算居中位置
        fw, fh = self.width(), self.height()
        x = avail.x() + (max_w - fw) // 2
        y = avail.y() + (max_h - fh) // 2
        self.move(x, y)

    def _build_ui(self):
        central = QWidget()
        central.setObjectName("centralRoot")
        self.setCentralWidget(central)
        outer = QVBoxLayout(central)
        outer.setContentsMargins(0, 0, 0, 0)
        outer.setSpacing(0)

        # 外层堆栈：0 欢迎进入页 / 1 主界面容器
        self.shell_stack = QStackedWidget()
        outer.addWidget(self.shell_stack)

        welcome_page = self._build_welcome()
        self.shell_stack.addWidget(welcome_page)
        self.shell_stack.currentChanged.connect(lambda _i: self._sync_status_bar())
        self._sync_status_bar()

        app_page = QWidget()
        root = QVBoxLayout(app_page)
        root.setContentsMargins(0, 0, 0, 0)
        root.setSpacing(0)
        self.shell_stack.addWidget(app_page)

        # ---- 顶部品牌栏（仅展示标题，模式入口在主界面卡片上）----
        topbar = QFrame()
        topbar.setObjectName("topbar")
        topbar.setFixedHeight(64)
        self._banner = os.path.join(os.path.dirname(os.path.abspath(__file__)),
                                    "assets", "banner.png")
        tb = QHBoxLayout(topbar)
        tb.setContentsMargins(24, 10, 20, 10)
        tb.setSpacing(14)

        logo = QLabel("◈")
        logo.setStyleSheet("font-size:24px;color:#f3c969;")
        brand = QLabel("码盾")
        brand.setStyleSheet(
            f"font-size: 23px; font-weight: 800; color: {self._theme['text']};"
            "letter-spacing: 3px;")
        brand_sub = QLabel("mashield")
        brand_sub.setStyleSheet(f"font-size: 13px; color: {self._theme['text_muted']};")
        tb.addWidget(logo)
        tb.addWidget(brand)
        tb.addWidget(brand_sub)
        tb.addStretch(1)

        self.rules_btn = QPushButton(tr("规则库 / 分类浏览"))
        self.rules_btn.setCursor(Qt.PointingHandCursor)
        self.rules_btn.setStyleSheet(
            "QPushButton{background:rgba(212,160,23,0.12);border:1px solid rgba(212,160,23,0.4);"
            "border-radius:10px;padding:7px 14px;color:#c9b783;font-size:13px;}"
            "QPushButton:hover{background:rgba(212,160,23,0.22);color:#f3c969;}")
        self.rules_btn.clicked.connect(self._open_rules_browser)
        tb.addWidget(self.rules_btn)

        self.custom_rules_btn = QPushButton(tr("自定义规则"))
        self.custom_rules_btn.setCursor(Qt.PointingHandCursor)
        self.custom_rules_btn.setStyleSheet(
            "QPushButton{background:rgba(212,160,23,0.12);border:1px solid rgba(212,160,23,0.4);"
            "border-radius:10px;padding:7px 14px;color:#c9b783;font-size:13px;}"
            "QPushButton:hover{background:rgba(212,160,23,0.22);color:#f3c969;}")
        self.custom_rules_btn.clicked.connect(self._open_custom_rules)
        tb.addWidget(self.custom_rules_btn)

        self.whitelist_btn = QPushButton(tr("白名单管理"))
        self.whitelist_btn.setCursor(Qt.PointingHandCursor)
        self.whitelist_btn.setStyleSheet(
            "QPushButton{background:rgba(212,160,23,0.12);border:1px solid rgba(212,160,23,0.4);"
            "border-radius:10px;padding:7px 14px;color:#c9b783;font-size:13px;}"
            "QPushButton:hover{background:rgba(212,160,23,0.22);color:#f3c969;}")
        self.whitelist_btn.clicked.connect(self._open_whitelist)
        tb.addWidget(self.whitelist_btn)

        self.workspace_btn = QPushButton(tr("🗂 项目工作区"))
        self.workspace_btn.setCursor(Qt.PointingHandCursor)
        self.workspace_btn.setStyleSheet(
            "QPushButton{background:rgba(212,160,23,0.12);border:1px solid rgba(212,160,23,0.4);"
            "border-radius:10px;padding:7px 14px;color:#c9b783;font-size:13px;}"
            "QPushButton:hover{background:rgba(212,160,23,0.22);color:#f3c969;}")
        self.workspace_btn.clicked.connect(self._open_workspace)
        tb.addWidget(self.workspace_btn)

        self.settings_btn = QPushButton(tr("⚙ 设置"))
        self.settings_btn.setCursor(Qt.PointingHandCursor)
        self.settings_btn.setStyleSheet(
            "QPushButton{background:rgba(212,160,23,0.12);border:1px solid rgba(212,160,23,0.4);"
            "border-radius:10px;padding:7px 14px;color:#c9b783;font-size:13px;}"
            "QPushButton:hover{background:rgba(212,160,23,0.22);color:#f3c969;}")
        self.settings_btn.clicked.connect(self._open_settings)
        tb.addWidget(self.settings_btn)

        # 右：状态 + 级别徽章
        self.stats_bar = QLabel(tr("就绪"))
        self.stats_bar.setStyleSheet(f"font-size:13px;color:{self._theme['text_muted']};")
        tb.addWidget(self.stats_bar)
        self.badge_row = QHBoxLayout()
        self.badge_row.setSpacing(6)
        tb.addLayout(self.badge_row)
        self._stat_badges = []
        root.addWidget(topbar)

        # ---- 三态堆栈：0 主界面 / 1 模式输入页 / 2 结果页 ----
        self.view_stack = QStackedWidget()
        root.addWidget(self.view_stack, stretch=1)

        # ---- 底部扫描控制台：实时日志 + 精确进度条 ----
        self._build_console(root)

        # ============ 态 0：主界面（两张并排大卡片入口）============
        home_page = QWidget()
        hm = QVBoxLayout(home_page)
        hm.setContentsMargins(48, 32, 48, 40)
        hm.setSpacing(24)
        hm.addStretch(1)

        home_title = QLabel(tr("选择扫描方式"))
        home_title.setAlignment(Qt.AlignCenter)
        home_title.setStyleSheet(
            "font-size: 28px; font-weight: 800; color: #f3c969; letter-spacing: 4px;")
        hm.addWidget(home_title)

        # 标题下金色装饰分隔线
        rule = QHBoxLayout()
        rule.addStretch(1)
        rule_line = QLabel()
        rule_line.setFixedSize(72, 2)
        rule_line.setStyleSheet("background:#d4a017;border-radius:1px;")
        rule_dot = QLabel("◆")
        rule_dot.setStyleSheet("color:#d4a017;font-size:10px;")
        rule.addWidget(rule_line)
        rule.addWidget(rule_dot)
        rule.addWidget(rule_line)
        rule.addStretch(1)
        hm.addLayout(rule)

        home_intro = QLabel(
            tr("可发现命令注入、SQL 注入、路径穿越、SSRF、SSTI、XSS、XXE 等代码漏洞，"
               "以及硬编码密钥、弱加密算法、TLS 弱校验、内网/回环地址等敏感信息风险"))
        home_intro.setAlignment(Qt.AlignCenter)
        home_intro.setWordWrap(True)
        home_intro.setStyleSheet(f"font-size: 14px; color: {self._theme['text_sub']}; line-height: 1.7;")
        hm.addWidget(home_intro)

        card_row = QHBoxLayout()
        card_row.setSpacing(28)
        card_row.addStretch(1)

        def _make_entry(title, desc, icon, slot):
            card = QPushButton()
            card.setCursor(Qt.PointingHandCursor)
            card.setMinimumSize(320, 210)
            card.setStyleSheet(
                f"QPushButton{{background:{self._theme['card']};border:1px solid {self._theme['border_soft']};"
                "border-radius:18px;text-align:left;padding:26px;}"
                f"QPushButton:hover{{background:{self._theme['card_hover']};border:1px solid {self._theme['accent_deep']};}}")
            lay = QVBoxLayout(card)
            lay.setSpacing(14)
            lay.addStretch(1)
            icon_wrap = QLabel()
            icon_wrap.setFixedSize(58, 58)
            icon_wrap.setAlignment(Qt.AlignCenter)
            icon_wrap.setStyleSheet(
                "background:rgba(212,160,23,0.14);border:1px solid rgba(212,160,23,0.45);"
                "border-radius:14px;")
            ic = QLabel(icon)
            ic.setAlignment(Qt.AlignCenter)
            ic.setStyleSheet("font-size:28px;color:#f3c969;background:transparent;")
            iw = QVBoxLayout(icon_wrap); iw.setContentsMargins(0,0,0,0)
            iw.addWidget(ic)
            t = QLabel(title)
            t.setStyleSheet(f"font-size:21px;font-weight:800;color:{self._theme['text']};letter-spacing:1px;")
            d = QLabel(desc)
            d.setWordWrap(True)
            d.setStyleSheet(f"font-size:14px;color:{self._theme['text_muted']};line-height:1.6;")
            lay.addWidget(icon_wrap)
            lay.addWidget(t)
            lay.addWidget(d)
            lay.addStretch(1)
            card.clicked.connect(slot)
            return card

        self.home_path_card = _make_entry(
            tr("扫描目录"), tr("选择本地文件夹或单个 Python 文件，批量扫描其中的源码风险。"), "⌂",
            lambda: self._enter_mode(0))
        self.home_code_card = _make_entry(
            tr("粘贴代码"), tr("直接把一段 Python 代码粘贴进来，即时检测漏洞与污点链路。"), "✎",
            lambda: self._enter_mode(1))
        card_row.addWidget(self.home_path_card)
        card_row.addWidget(self.home_code_card)
        card_row.addStretch(1)
        hm.addLayout(card_row)

        # 历史记录入口（默认不在主界面铺开，点击进入独立历史页）
        hist_entry_row = QHBoxLayout()
        hist_entry_row.addStretch(1)
        self.home_history_btn = QPushButton(tr("🕘 最近扫描记录"))
        self.home_history_btn.setCursor(Qt.PointingHandCursor)
        self.home_history_btn.setStyleSheet(
            f"QPushButton{{background:{self._theme['card']};border:1px solid {self._theme['border_soft']};"
            f"border-radius:12px;padding:10px 22px;color:{self._theme['text_sub']};font-size:14px;font-weight:600;}}"
            f"QPushButton:hover{{border-color:{self._theme['accent_deep']};color:{self._theme['accent']};}}")
        self.home_history_btn.clicked.connect(self._open_history)
        hist_entry_row.addWidget(self.home_history_btn)
        hist_entry_row.addStretch(1)
        hm.addLayout(hist_entry_row)

        hm.addStretch(1)
        self.view_stack.addWidget(home_page)

        # ============ 独立页：最近扫描记录 ============
        history_page = QWidget()
        hl = QVBoxLayout(history_page)
        hl.setContentsMargins(48, 32, 48, 40)
        hl.setSpacing(16)

        hist_top = QHBoxLayout()
        hist_back = QPushButton(tr("← 返回主界面"))
        hist_back.setCursor(Qt.PointingHandCursor)
        hist_back.setStyleSheet(
            f"QPushButton{{background:transparent;border:1px solid {self._theme['border']};border-radius:10px;"
            f"padding:7px 14px;color:{self._theme['text_sub']};font-size:13px;}}"
            f"QPushButton:hover{{border-color:{self._theme['accent_deep']};color:{self._theme['accent']};}}")
        hist_back.clicked.connect(self._back_home)
        hist_title = QLabel(tr("最近扫描记录"))
        hist_title.setStyleSheet(
            f"font-size:22px;font-weight:800;color:{self._theme['text']};letter-spacing:2px;")
        hist_top.addWidget(hist_back)
        hist_top.addWidget(hist_title)
        hist_top.addStretch(1)
        self.history_clear_btn = QPushButton(tr("清空记录"))
        self.history_clear_btn.setCursor(Qt.PointingHandCursor)
        self.history_clear_btn.setStyleSheet(
            f"QPushButton{{background:transparent;border:1px solid {self._theme['border']};border-radius:10px;"
            f"padding:7px 14px;color:{self._theme['text_muted']};font-size:12px;}}"
            "QPushButton:hover{border-color:#d4a017;color:#f3c969;}")
        self.history_clear_btn.clicked.connect(self._clear_history)
        hist_top.addWidget(self.history_clear_btn)
        hl.addLayout(hist_top)

        self.history_list = QListWidget()
        self.history_list.setSelectionMode(QListWidget.NoSelection)
        self.history_list.setStyleSheet(
            "QListWidget{background:transparent;border:none;outline:none;}"
            f"QListWidget::item{{color:{self._theme['text_sub']};border-radius:12px;padding:10px 14px;}}"
            "QListWidget::item:hover{background:rgba(212,160,23,0.10);}")
        self.history_list.itemClicked.connect(self._rescan_history)
        hl.addWidget(self.history_list, stretch=1)
        self._history_page_index = self.view_stack.addWidget(history_page)

        # ============ 态 1：扫描目录模式页 ============
        path_page = QWidget()
        pp = QVBoxLayout(path_page)
        pp.setContentsMargins(24, 16, 24, 12)
        pp.setSpacing(12)

        path_head = QHBoxLayout()
        back_path_btn = QPushButton(tr("← 返回"))
        back_path_btn.setCursor(Qt.PointingHandCursor)
        back_path_btn.clicked.connect(self._back_home)
        path_title = QLabel(tr("扫描目录"))
        path_title.setStyleSheet(f"font-size:18px;font-weight:700;color:{self._theme['text_sub']};")
        path_head.addWidget(back_path_btn)
        path_head.addWidget(path_title)
        path_head.addStretch(1)
        pp.addLayout(path_head)

        toolbar = QFrame()
        toolbar.setObjectName("panel")
        tbi = QHBoxLayout(toolbar)
        tbi.setContentsMargins(14, 12, 14, 12)
        tbi.setSpacing(10)
        self.target_edit = QLineEdit()
        self.target_edit.setPlaceholderText(tr("选择要扫描的文件或目录…"))
        self.target_edit.returnPressed.connect(self.start_scan_path)
        browse_btn = QPushButton(tr("浏览…"))
        browse_btn.clicked.connect(self.browse)
        self.mode_combo = QComboBox()
        self.mode_combo.addItems(["standard", "fast", "deep"])
        self.mode_combo.setToolTip(tr("fast=仅规则；standard=规则+污点+跨函数；deep=放开 C 档规则"))
        self.mode_combo.setFixedWidth(120)
        clear_path_btn = QPushButton(tr("一键清空"))
        clear_path_btn.clicked.connect(self._clear_path)
        self.scan_path_btn = QPushButton(tr("开始扫描"))
        self.scan_path_btn.setObjectName("primary")
        self.scan_path_btn.clicked.connect(self.start_scan_path)
        tbi.addWidget(self.target_edit, stretch=1)
        tbi.addWidget(browse_btn)
        tbi.addWidget(self.mode_combo)
        tbi.addWidget(clear_path_btn)
        tbi.addWidget(self.scan_path_btn)
        pp.addWidget(toolbar)
        pp.addStretch(1)
        self._page_path = self.view_stack.addWidget(path_page)

        # ============ 态 1：粘贴代码模式页 ============
        code_page = QWidget()
        cp = QVBoxLayout(code_page)
        cp.setContentsMargins(24, 16, 24, 12)
        cp.setSpacing(12)

        code_head = QHBoxLayout()
        back_code_btn = QPushButton(tr("← 返回"))
        back_code_btn.setCursor(Qt.PointingHandCursor)
        back_code_btn.clicked.connect(self._back_home)
        code_title = QLabel(tr("粘贴代码即测"))
        code_title.setStyleSheet(f"font-size:18px;font-weight:700;color:{self._theme['text_sub']};")
        code_head.addWidget(back_code_btn)
        code_head.addWidget(code_title)
        code_head.addStretch(1)
        cp.addLayout(code_head)

        self.code_edit = QTextEdit()
        self.code_edit.setPlaceholderText(
            tr("在此粘贴 Python 代码，例如：") + "\n\n"
            "import subprocess\n"
            "def run(cmd):\n"
            "    subprocess.run(cmd, shell=True)\n")
        self.code_edit.setFont(QFont("Consolas", 11))
        code_bottom = QHBoxLayout()
        code_bottom.setSpacing(10)
        code_mode = QLabel(tr("模式"))
        self.code_mode_combo = QComboBox()
        self.code_mode_combo.addItems(["standard", "fast", "deep"])
        self.code_mode_combo.setFixedWidth(120)
        clear_code_btn = QPushButton(tr("一键清空"))
        clear_code_btn.clicked.connect(self._clear_code)
        self.scan_code_btn = QPushButton(tr("扫描这段代码"))
        self.scan_code_btn.setObjectName("primary")
        self.scan_code_btn.clicked.connect(self.start_scan_source)
        code_bottom.addWidget(code_mode)
        code_bottom.addWidget(self.code_mode_combo)
        code_bottom.addStretch(1)
        code_bottom.addWidget(clear_code_btn)
        code_bottom.addWidget(self.scan_code_btn)
        cp.addWidget(self.code_edit, stretch=1)
        cp.addLayout(code_bottom)
        self._page_code = self.view_stack.addWidget(code_page)

        # ---- 结果页：左右分栏（左发现项，右详情 + 污点路径）----
        from PySide6.QtWidgets import QScrollArea
        self.result_body = QWidget()
        body_outer = QVBoxLayout(self.result_body)
        body_outer.setContentsMargins(0, 0, 0, 0)
        # 页面级滚动：仪表盘与下方结果区作为上下两个独立块，整体可下滑查看
        result_scroll = QScrollArea()
        result_scroll.setWidgetResizable(True)
        result_scroll.setFrameShape(QFrame.NoFrame)
        result_scroll.setStyleSheet("QScrollArea{background:transparent;}")
        result_content = QWidget()
        body_layout = QVBoxLayout(result_content)
        body_layout.setContentsMargins(24, 8, 24, 16)
        body_layout.setSpacing(12)
        result_scroll.setWidget(result_content)
        body_outer.addWidget(result_scroll)

        result_head = QHBoxLayout()
        result_back_btn = QPushButton(tr("← 返回主界面"))
        result_back_btn.setCursor(Qt.PointingHandCursor)
        result_back_btn.clicked.connect(self._back_home)
        result_title = QLabel(tr("扫描结果"))
        result_title.setStyleSheet(f"font-size:18px;font-weight:700;color:{self._theme['text_sub']};")
        result_head.addWidget(result_back_btn)
        result_head.addWidget(result_title)
        result_head.addStretch(1)

        tree_btn = QPushButton(tr("文件风险树"))
        tree_btn.setCursor(Qt.PointingHandCursor)
        tree_btn.setStyleSheet(
            "QPushButton{background:rgba(212,160,23,0.12);border:1px solid rgba(212,160,23,0.4);"
            "border-radius:10px;padding:7px 14px;color:#c9b783;font-size:13px;}"
            "QPushButton:hover{background:rgba(212,160,23,0.22);color:#f3c969;}")
        tree_btn.clicked.connect(self._open_file_tree)
        result_head.addWidget(tree_btn)

        report_btn = QPushButton(tr("导出报告"))
        report_btn.setCursor(Qt.PointingHandCursor)
        report_btn.setStyleSheet(
            "QPushButton{background:qlineargradient(x1:0,y1:0,x2:1,y2:0,"
            "rgba(212,160,23,0.9),rgba(180,130,20,0.9));border:none;border-radius:10px;"
            "padding:7px 16px;color:#1a1405;font-size:13px;font-weight:700;}"
            "QPushButton:hover{background:rgba(212,160,23,1);}")
        report_btn.clicked.connect(self._export_report)
        result_head.addWidget(report_btn)

        body_layout.addLayout(result_head)

        # 概览仪表盘：问题总数 + 级别分布 + Top5 漏洞类型
        self._build_dashboard(body_layout)

        splitter = QSplitter(Qt.Horizontal)
        splitter.setHandleWidth(6)

        # 左侧列表
        left = QFrame()
        left_layout = QVBoxLayout(left)
        left_layout.setContentsMargins(0, 0, 0, 0)
        left_layout.setSpacing(8)
        left_header = QLabel(tr("发现项"))
        left_header.setStyleSheet(f"font-weight: 600; color: {self._theme['text_sub']};")
        left_layout.addWidget(left_header)

        # 过滤工具行：级别 / 类型 / 关键词
        filter_row = QHBoxLayout()
        filter_row.setSpacing(8)
        self.level_combo = QComboBox()
        for _lv in [("全部级别", "__all__"), ("严重", "严重"), ("高", "高"), ("中", "中"), ("低", "低")]:
            self.level_combo.addItem(tr(_lv[0]), _lv[1])
        self.level_combo.setFixedWidth(100)
        self.level_combo.currentTextChanged.connect(self._refresh_list)
        self.type_combo = QComboBox()
        self.type_combo.addItem(tr("全部类型"), "__all__")
        self.type_combo.currentTextChanged.connect(self._refresh_list)
        self.search_edit = QLineEdit()
        self.search_edit.setPlaceholderText(tr("搜索…"))
        self.search_edit.textChanged.connect(self._refresh_list)
        filter_row.addWidget(self.level_combo)
        filter_row.addWidget(self.type_combo, stretch=1)
        filter_row.addWidget(self.search_edit)
        left_layout.addLayout(filter_row)

        self.list_widget = QListWidget()
        self.list_widget.setUniformItemSizes(False)
        self.list_widget.setSpacing(2)
        self.list_widget.itemClicked.connect(self._on_result_item_clicked)
        left_layout.addWidget(self.list_widget, stretch=1)
        splitter.addWidget(left)

        # 右侧：详情（占满）+ 下方路径链↔源码对照区
        right = QFrame()
        right.setObjectName("panel")
        right_layout = QVBoxLayout(right)
        right_layout.setContentsMargins(12, 10, 12, 10)
        right_layout.setSpacing(8)

        detail_header = QLabel(tr("详情"))
        detail_header.setStyleSheet(f"font-weight: 600; color: {self._theme['text_sub']};")
        detail_btn_row = QHBoxLayout()
        detail_btn_row.setSpacing(8)
        detail_btn_row.addWidget(detail_header)
        self.pos_label = QLabel("")
        self.pos_label.setStyleSheet(f"color:{self._theme['text_muted']};font-size:12px;")
        detail_btn_row.addWidget(self.pos_label)
        detail_btn_row.addStretch(1)
        self.prev_btn = QPushButton(tr("← 上一条"))
        self.prev_btn.clicked.connect(lambda: self._goto_relative(-1))
        self.next_btn = QPushButton(tr("下一条 →"))
        self.next_btn.clicked.connect(lambda: self._goto_relative(1))
        detail_btn_row.addWidget(self.prev_btn)
        detail_btn_row.addWidget(self.next_btn)
        self.copy_code_btn = QPushButton(tr("复制代码"))
        self.copy_code_btn.clicked.connect(self._copy_code)
        self.copy_advice_btn = QPushButton(tr("复制建议"))
        self.copy_advice_btn.clicked.connect(self._copy_advice)
        detail_btn_row.addWidget(self.copy_code_btn)
        detail_btn_row.addWidget(self.copy_advice_btn)
        self.ignore_btn = QPushButton(tr("忽略此条"))
        self.ignore_btn.setCursor(Qt.PointingHandCursor)
        self.ignore_btn.clicked.connect(self._toggle_ignore_current)
        detail_btn_row.addWidget(self.ignore_btn)

        # 状态流转行：已修复 / 误报 / 恢复待处理
        status_row = QHBoxLayout()
        status_row.setSpacing(8)
        self.status_detail_label = QLabel("")
        self.status_detail_label.setStyleSheet(f"color:{self._theme['text_muted']};font-size:12px;")
        status_row.addWidget(self.status_detail_label)
        status_row.addStretch(1)
        self.fixed_btn = QPushButton(tr("标记已修复"))
        self.fixed_btn.clicked.connect(lambda: self._mark_status("fixed"))
        self.fp_btn = QPushButton(tr("标记误报"))
        self.fp_btn.clicked.connect(lambda: self._mark_status("false_positive"))
        self.reopen_btn = QPushButton(tr("恢复待处理"))
        self.reopen_btn.clicked.connect(lambda: self._mark_status("open"))
        status_row.addWidget(self.fixed_btn)
        status_row.addWidget(self.fp_btn)
        status_row.addWidget(self.reopen_btn)

        self.detail_text = QTextEdit()
        self.detail_text.setReadOnly(True)
        self.detail_text.setStyleSheet("font-size:13px;line-height:1.55;")
        # 详情正文不在自身内部滚动，随内容撑高，由右侧页面级滚动条统一上下滑动
        self.detail_text.setVerticalScrollBarPolicy(Qt.ScrollBarAlwaysOff)
        right_layout.addLayout(detail_btn_row)
        right_layout.addLayout(status_row)

        # 页面级滚动区：右侧按钮、状态、详情、对照整体作为一个长页面上下滑动
        from PySide6.QtWidgets import QScrollArea
        right_scroll = QScrollArea()
        right_scroll.setWidgetResizable(True)
        right_scroll.setFrameShape(QFrame.NoFrame)
        right_scroll.setStyleSheet("QScrollArea{background:transparent;}")
        right_content = QWidget()
        rc_lay = QVBoxLayout(right_content)
        rc_lay.setContentsMargins(0, 0, 0, 0)
        rc_lay.setSpacing(12)
        right_scroll.setWidget(right_content)
        right_layout.addWidget(right_scroll, stretch=1)

        # 第一部分：详情卡片（与下方污点追踪对照区为两个独立模块，互不捆绑）
        detail_card = QFrame()
        detail_card.setObjectName("panel")
        dc_lay = QVBoxLayout(detail_card)
        dc_lay.setContentsMargins(12, 12, 12, 12)
        dc_lay.addWidget(self.detail_text, stretch=1)
        rc_lay.addWidget(detail_card)

        # 污点路径 ↔ 源码对照：独立标签页，不再挤在详情长页面里
        self.path_panel = QWidget()
        pp_lay = QVBoxLayout(self.path_panel)
        pp_lay.setContentsMargins(12, 12, 12, 12)
        pp_lay.setSpacing(8)

        head_row = QHBoxLayout()
        head_row.setContentsMargins(0, 0, 0, 0)
        self.compare_note = QLabel("")
        self.compare_note.setWordWrap(True)
        self.compare_note.setStyleSheet(
            f"color:{self._theme['text_muted']};font-size:11px;line-height:1.5;")
        head_row.addWidget(self.compare_note, stretch=1)
        self.dag_zoom_btn = QPushButton(tr("🔍 路径大图"))
        self.dag_zoom_btn.setFlat(True)
        self.dag_zoom_btn.setCursor(Qt.PointingHandCursor)
        self.dag_zoom_btn.setStyleSheet(
            f"color:{self._theme['text_sub']};font-size:12px;padding:3px 10px;border:1px solid {self._theme['border']};border-radius:8px;")
        self.dag_zoom_btn.clicked.connect(self._open_path_dialog)
        head_row.addWidget(self.dag_zoom_btn)
        pp_lay.addLayout(head_row)

        # 路径图在左、源码对照在右，左右并排
        cmp_split = QSplitter(Qt.Horizontal)
        self.dag_view = DagView()
        self.dag_scene = QGraphicsScene()
        self.dag_view.setScene(self.dag_scene)
        self.dag_view.setRenderHint(QPainter.Antialiasing)
        self.dag_view.setDragMode(QGraphicsView.ScrollHandDrag)
        self.dag_view.setTransformationAnchor(QGraphicsView.AnchorUnderMouse)
        self.dag_view.nodeClicked.connect(self._on_dag_node_clicked)
        self.source_view = SourceView(self._theme)
        cmp_split.addWidget(self.dag_view)
        cmp_split.addWidget(self.source_view)
        cmp_split.setStretchFactor(0, 1)
        cmp_split.setStretchFactor(1, 2)
        cmp_split.setSizes([300, 560])
        cmp_split.setMinimumHeight(240)
        pp_lay.addWidget(cmp_split, stretch=1)

        splitter.addWidget(right)
        splitter.setStretchFactor(0, 2)
        splitter.setStretchFactor(1, 3)
        splitter.setSizes([380, 620])

        # 结果页内部标签：代码问题(SAST) / 依赖组件(SCA) 分开展示
        self.result_tabs = QTabWidget()
        self.result_tabs.addTab(splitter, tr("代码问题 (SAST)"))
        self.sca_panel = self._build_sca_panel()
        self.result_tabs.addTab(self.sca_panel, tr("依赖组件 (SCA)"))
        self.result_tabs.addTab(self.path_panel, tr("污点路径"))
        self.result_tabs.setMinimumHeight(440)
        body_layout.addWidget(self.result_tabs, stretch=1)

        self._page_result = self.view_stack.addWidget(self.result_body)

        # 状态栏
        self.status_label = QLabel(tr("就绪"))
        self.statusBar().addWidget(self.status_label)

        self._back_home()

    # ---------------- 扫描控制台（日志 + 精确进度） ----------------

    def _build_console(self, root):
        self.console_frame = QFrame()
        cf = QVBoxLayout(self.console_frame)
        cf.setContentsMargins(16, 6, 16, 10)
        cf.setSpacing(6)
        head = QHBoxLayout()
        head.setSpacing(8)
        self.console_toggle = QPushButton("▼")
        self.console_toggle.setFixedWidth(28)
        self.console_toggle.clicked.connect(self._toggle_console)
        head.addWidget(self.console_toggle)
        head.addWidget(QLabel(tr("扫描控制台")))
        self.console_progress_label = QLabel(tr("就绪"))
        self.console_progress_label.setStyleSheet(
            f"color:{self._theme['text_muted']};font-size:12px;")
        head.addWidget(self.console_progress_label)
        head.addStretch(1)
        self.console_progress = QProgressBar()
        self.console_progress.setFixedHeight(14)
        self.console_progress.setTextVisible(True)
        self.console_progress.setRange(0, 1)
        self.console_progress.setValue(0)
        head.addWidget(self.console_progress, stretch=1)
        cf.addLayout(head)
        self.console_log = QPlainTextEdit()
        self.console_log.setReadOnly(True)
        self.console_log.setFixedHeight(120)
        self.console_log.setStyleSheet(
            "font-family:Consolas,Menlo,monospace;font-size:12px;")
        cf.addWidget(self.console_log)
        # 控制台默认隐藏，仅扫描进行中显示，结束后自动收起
        self.console_frame.setVisible(False)
        root.addWidget(self.console_frame)

    def _toggle_console(self):
        vis = not self.console_log.isVisible()
        self.console_log.setVisible(vis)
        self.console_toggle.setText("▼" if vis else "▶")

    def _console_append(self, line):
        if not hasattr(self, "console_log"):
            return
        self.console_log.appendPlainText(line)

    def _console_clear(self):
        if hasattr(self, "console_log"):
            self.console_log.clear()
        if hasattr(self, "console_progress"):
            self.console_progress.setRange(0, 1)
            self.console_progress.setValue(0)
        if hasattr(self, "console_progress_label"):
            self.console_progress_label.setText(tr("就绪"))

    def _console_set_progress(self, done, total, msg=""):
        if not hasattr(self, "console_progress"):
            return
        if total and total > 0:
            self.console_progress.setRange(0, total)
            self.console_progress.setValue(min(done, total))
        else:
            self.console_progress.setRange(0, 1)
            self.console_progress.setValue(0)
        if msg:
            self.console_progress_label.setText(msg)

    def _on_sca_ready(self, sca):
        self._sca = sca or {"deps": [], "hits": []}
        self._refresh_sca_view()

    def _build_sca_panel(self):
        panel = QWidget()
        lay = QVBoxLayout(panel)
        lay.setContentsMargins(0, 4, 0, 0)
        lay.setSpacing(8)
        self.sca_summary_label = QLabel(tr("尚未扫描依赖组件"))
        self.sca_summary_label.setStyleSheet(
            f"font-size:13px;color:{self._theme['text_sub']};")
        lay.addWidget(self.sca_summary_label)
        self.sca_table = QTableWidget(0, 8)
        self.sca_table.setHorizontalHeaderLabels(
            [tr("包名"), tr("当前版本"), tr("状态"), tr("CVE"), tr("严重级别"),
             tr("修复版本"), tr("依赖文件"), tr("操作")])
        self.sca_table.verticalHeader().setVisible(False)
        self.sca_table.setEditTriggers(QTableWidget.NoEditTriggers)
        self.sca_table.setSelectionMode(QTableWidget.SingleSelection)
        self.sca_table.horizontalHeader().setStretchLastSection(False)
        widths = [140, 90, 80, 170, 80, 100, 180, 110]
        for i, w in enumerate(widths):
            self.sca_table.setColumnWidth(i, w)
        lay.addWidget(self.sca_table, stretch=1)
        return panel

    def _refresh_sca_view(self):
        if not hasattr(self, "sca_table"):
            return
        deps = self._sca.get("deps", [])
        hits = self._sca.get("hits", [])
        safe = len(deps) - len(hits)
        self.sca_summary_label.setText(
            tr("共解析 ") + str(len(deps)) + tr(" 个依赖 · 存在漏洞 ") + str(len(hits))
            + tr(" 个 · 安全 ") + str(safe) + tr(" 个"))
        self.sca_table.setRowCount(0)
        if not deps:
            row = self.sca_table.rowCount()
            self.sca_table.insertRow(row)
            self.sca_table.setItem(row, 0, QTableWidgetItem(
                tr("未解析到带精确版本的依赖清单（requirements.txt / Pipfile / poetry.lock）")))
            return
        for dep in deps:
            row = self.sca_table.rowCount()
            self.sca_table.insertRow(row)
            self.sca_table.setItem(row, 0, QTableWidgetItem(dep["name"]))
            self.sca_table.setItem(row, 1, QTableWidgetItem(dep.get("version") or "-"))
            self.sca_table.setItem(row, 6, QTableWidgetItem(dep.get("file", "")))
            if dep.get("vulnerable"):
                vuln = dep.get("vuln") or {}
                self.sca_table.setItem(row, 2, QTableWidgetItem(tr("漏洞")))
                self.sca_table.setItem(row, 3, QTableWidgetItem(vuln.get("cve", "")))
                self.sca_table.setItem(row, 4, QTableWidgetItem(vuln.get("severity", "")))
                self.sca_table.setItem(row, 5, QTableWidgetItem(vuln.get("fixed", "")))
                cmd = f"pip install {dep['name']}=={vuln.get('fixed', '')}"
                btn = QPushButton(tr("复制升级命令"))
                btn.setCursor(Qt.PointingHandCursor)
                btn.setStyleSheet(
                    "QPushButton{background:rgba(212,160,23,0.12);border:1px solid rgba(212,160,23,0.4);"
                    "border-radius:8px;padding:5px 10px;color:#c9b783;font-size:12px;}"
                    "QPushButton:hover{background:rgba(212,160,23,0.22);color:#f3c969;}")
                btn.clicked.connect(lambda _, c=cmd: self._copy_to_clipboard(c))
                self.sca_table.setCellWidget(row, 7, btn)
            else:
                self.sca_table.setItem(row, 2, QTableWidgetItem(tr("安全")))

    # ---------------- 概览仪表盘 ----------------

    def _build_dashboard(self, parent_layout):
        # 折叠标题栏（常驻）：点击展开/收起下方概览内容
        self.dashboard_header = QFrame()
        hdr = QHBoxLayout(self.dashboard_header)
        hdr.setContentsMargins(0, 0, 0, 0)
        hdr.setSpacing(8)
        self.dash_toggle = QPushButton(tr("▾ 概览仪表盘"))
        self.dash_toggle.setCursor(Qt.PointingHandCursor)
        self.dash_toggle.setStyleSheet(
            f"QPushButton{{border:none;background:transparent;text-align:left;"
            f"font-weight:600;font-size:13px;color:{self._theme['text_sub']};}}"
            f"QPushButton:hover{{color:{self._theme['text']};}}")
        self.dash_summary = QLabel("")
        self.dash_summary.setStyleSheet(
            f"font-size:12px;color:{self._theme['text_muted']};")
        hdr.addWidget(self.dash_toggle)
        hdr.addWidget(self.dash_summary)
        hdr.addStretch(1)
        parent_layout.addWidget(self.dashboard_header)

        self.dashboard_box = QFrame()
        db = QHBoxLayout(self.dashboard_box)
        db.setContentsMargins(0, 0, 0, 0)
        db.setSpacing(16)

        tot_wrap = QVBoxLayout()
        tot_wrap.setSpacing(2)
        self.dash_total = QLabel("0")
        self.dash_total.setAlignment(Qt.AlignCenter)
        self.dash_total.setStyleSheet(
            "font-size:26px;font-weight:800;color:#f3c969;")
        tot_label = QLabel(tr("问题总数"))
        tot_label.setAlignment(Qt.AlignCenter)
        tot_label.setStyleSheet(f"font-size:12px;color:{self._theme['text_muted']};")
        tot_wrap.addWidget(self.dash_total)
        tot_wrap.addWidget(tot_label)
        db.addLayout(tot_wrap)

        self.dash_levels = QHBoxLayout()
        self.dash_levels.setSpacing(8)
        db.addLayout(self.dash_levels, stretch=1)

        self.dash_top = QVBoxLayout()
        self.dash_top.setSpacing(4)
        db.addLayout(self.dash_top, stretch=1)

        parent_layout.addWidget(self.dashboard_box)
        self._dashboard_open = True
        self.dash_toggle.clicked.connect(self._toggle_dashboard)

    def _toggle_dashboard(self):
        """展开/收起概览仪表盘，腾出下方列表与详情空间。"""
        self._dashboard_open = not self._dashboard_open
        self.dashboard_box.setVisible(self._dashboard_open)
        self.dash_toggle.setText(
            tr("▾ 概览仪表盘") if self._dashboard_open else tr("▸ 概览仪表盘"))

    @staticmethod
    def _clear_layout(layout):
        while layout.count():
            item = layout.takeAt(0)
            w = item.widget()
            if w:
                w.deleteLater()
            elif item.layout():
                MainWindow._clear_layout(item.layout())

    def _render_dashboard(self, findings):
        if not hasattr(self, "dashboard_box"):
            return
        self.dash_total.setText(str(len(findings)))

        cnt = {lv: 0 for lv in ("严重", "高", "中", "低")}
        for f in findings:
            lv = f.get("level", "低")
            cnt[lv] = cnt.get(lv, 0) + 1
        self.dash_summary.setText(
            tr("共 ") + str(len(findings)) + tr(" 条 · 严重 ") + str(cnt['严重'])
            + tr("　高 ") + str(cnt['高']) + tr("　中 ") + str(cnt['中'])
            + tr("　低 ") + str(cnt['低']))
        max_lv = max(cnt.values(), default=1)
        self._clear_layout(self.dash_levels)
        for lv in ("严重", "高", "中", "低"):
            n = cnt[lv]
            block = QLabel(tr(lv) + "\n" + str(n))
            block.setAlignment(Qt.AlignCenter)
            col = LEVEL_COLORS[lv].name()
            block.setStyleSheet(
                f"background:{col};color:#fff;border-radius:8px;"
                f"padding:6px 12px;font-size:12px;font-weight:700;")
            # 高度按数量比例：基数 52px，最高 124px，底部对齐呈柱状
            ratio = n / max_lv if max_lv else 0
            block.setFixedHeight(int(52 + 72 * ratio))
            self.dash_levels.addWidget(block, 0, Qt.AlignBottom)

        vuln = {}
        for f in findings:
            v = f.get("vuln", "其他")
            vuln[v] = vuln.get(v, 0) + 1
        top = sorted(vuln.items(), key=lambda kv: -kv[1])[:5]
        maxc = max([c for _, c in top], default=1)
        self._clear_layout(self.dash_top)
        if not top:
            empty = QLabel(tr("暂无漏洞类型统计"))
            empty.setStyleSheet(f"color:{self._theme['text_muted']};font-size:12px;")
            self.dash_top.addWidget(empty)
            return
        total_all = len(findings) or 1
        for name, c in top:
            row = QHBoxLayout()
            row.setSpacing(8)
            lab = QLabel(name)
            lab.setFixedWidth(150)
            lab.setStyleSheet(f"font-size:12px;color:{self._theme['text_sub']};")
            bar = QLabel()
            bar.setFixedHeight(12)
            ratio = c / maxc if maxc else 0
            bar.setMinimumWidth(max(6, int(140 * ratio)))
            bar.setStyleSheet(
                "background:rgba(212,160,23,0.7);border-radius:4px;")
            pct = c / total_all * 100
            cntlab = QLabel(f"{c} · {pct:.1f}%")
            cntlab.setStyleSheet(f"font-size:12px;color:{self._theme['text_muted']};")
            row.addWidget(lab)
            row.addWidget(bar, stretch=1)
            row.addWidget(cntlab)
            wrap = QWidget()
            wrap.setLayout(row)
            self.dash_top.addWidget(wrap)

    def _enter_mode(self, idx):
        """从主界面进入指定模式页：0=扫描目录，1=粘贴代码。"""
        target = self._page_path if idx == 0 else self._page_code
        self.view_stack.setCurrentIndex(target)
        self.update()

    def _back_home(self):
        """返回主界面，隐藏当前模式/结果页。"""
        self.view_stack.setCurrentIndex(0)
        self._refresh_history_view()
        self.update()

    def _go_back(self):
        """按页面层级回退上一页；扫描进行中不回退。"""
        if getattr(self, "_scanning", False):
            return
        # 已在欢迎页：不再回退
        if getattr(self, "shell_stack", None) is not None \
                and self.shell_stack.currentIndex() == 0:
            return
        idx = self.view_stack.currentIndex()
        if idx == 0:
            # 主界面 → 欢迎页
            self.shell_stack.setCurrentIndex(0)
        else:
            # 模式页 / 结果页 → 主界面
            self._back_home()
        self.update()

    def keyPressEvent(self, event):
        if event.key() == Qt.Key_Escape:
            self._go_back()
            event.accept()
            return
        super().keyPressEvent(event)

    def _apply_theme(self):
        """按当前色板与字号重设全局样式并刷新背景与控件。"""
        app = QApplication.instance()
        px = FONT_SIZES.get(self._font_size, 14)
        if app is not None:
            app.setStyleSheet(build_qss(self._theme, px))
            f = app.font()
            f.setPointSize(max(8, round(px * 0.75)))
            app.setFont(f)
        self.update()

    def _rebuild_ui(self):
        """清空旧界面并按当前主题重建，使内联样式跟随新主题；保留导航页与结果数据。"""
        global _LANG
        _LANG = _load_lang()
        old_shell = getattr(self, "shell_stack", None)
        old_view = getattr(self, "view_stack", None)
        shell_idx = old_shell.currentIndex() if old_shell is not None else 0
        view_idx = old_view.currentIndex() if old_view is not None else 0
        had_findings = bool(getattr(self, "findings", None))

        old = self.centralWidget()
        if old is not None:
            old.deleteLater()
        sb = self.statusBar()
        for item in sb.findChildren(QLabel):
            item.deleteLater()
        self._build_ui()

        # 恢复重建前所在的导航页
        if shell_idx == 1:
            self.shell_stack.setCurrentIndex(1)
        if view_idx != 0 and hasattr(self, "view_stack"):
            self.view_stack.setCurrentIndex(view_idx)

        self._refresh_history_view()

        # 重建后若停留在结果页，用既有 findings 刷新列表与概览
        if had_findings and getattr(self, "_page_result", None) is not None \
                and self.view_stack.currentIndex() == self._page_result:
            active = [f for f in self.findings if f.get("status") == "open"]
            self._refresh_sca_view()
            self._render_dashboard(active)
            cnt = {lv: 0 for lv in ("严重", "高", "中", "低")}
            for f in active:
                cnt[f.get("level", "低")] = cnt.get(f.get("level", "低"), 0) + 1
            cand = len([f for f in active if f.get("candidate")])
            self._render_stat_badges(cnt, cand)
            self._refresh_list()

    def _set_theme_mode(self, mode):
        """切换主题模式并持久化、立即生效。"""
        self._theme_mode = mode
        self._theme = THEME_PALETTES[_resolve_base(mode)]
        _save_theme_mode(mode)
        self._apply_theme()
        self._rebuild_ui()

    def _set_font_size(self, fs):
        """切换字体档位并持久化、立即生效（重建界面使内联字号跟随）。"""
        if fs not in FONT_SIZES:
            fs = "standard"
        self._font_size = fs
        _set_font_size(fs)
        self._apply_theme()
        self._rebuild_ui()

    def _apply_lang(self, code):
        """切换界面语言并即时重建刷新，无需重启。"""
        if code not in ("zh", "en"):
            code = "zh"
        global _LANG
        _LANG = code
        _set_lang(code)
        self._apply_theme()
        self._rebuild_ui()

    def _set_incognito(self, flag):
        """切换无痕模式并持久化；开启后本次会话不写入本地历史/缓存/白名单/状态。"""
        self._incognito = bool(flag)
        _set_incognito(self._incognito)

    def _sound_wav_path(self, style=None):
        base = os.path.join(os.path.dirname(os.path.abspath(__file__)),
                            "assets", "sounds")
        wav = os.path.join(base, (style or self._sound_style) + ".wav")
        if not os.path.exists(wav):
            wav = os.path.join(base, "chime.wav")
        return wav if os.path.exists(wav) else ""

    def _play_wav(self, style=None):
        """加载并播放指定提示音；音频不可用时静默忽略。"""
        wav = self._sound_wav_path(style)
        if not wav:
            return
        try:
            from PySide6.QtMultimedia import QSoundEffect
            from PySide6.QtCore import QUrl
            if self._sound_effect is None:
                self._sound_effect = QSoundEffect(self)
            self._sound_effect.setSource(QUrl.fromLocalFile(wav))
            self._sound_effect.setVolume(0.8)
            self._sound_effect.play()
        except Exception:
            pass

    def _play_done_sound(self):
        """扫描完成后按开关播放提示音；关闭时不发声。"""
        if self._sound_enabled:
            self._play_wav()

    def _reset_to_defaults(self, dlg):
        """二次确认后把全部偏好重置为默认值并即时应用。"""
        ans = QMessageBox.question(
            dlg, tr("恢复默认设置"),
            tr("确定恢复全部设置为默认值？当前主题、背景、语言、字号、并发、规则库路径、无痕与提示音设置将被重置。"),
            QMessageBox.Yes | QMessageBox.No, QMessageBox.No)
        if ans != QMessageBox.Yes:
            return
        _reset_prefs()
        self._theme_mode = _load_theme_mode()
        self._theme = THEME_PALETTES[_resolve_base(self._theme_mode)]
        self._font_size = _load_font_size()
        self._workers = _load_workers()
        self._rules_path = _load_rules_path()
        self._incognito = _load_incognito()
        self._sound_enabled = _load_sound_enabled()
        self._sound_style = _load_sound_style()
        self._close_action = _load_close_action()
        self._custom_bg_dark = ""
        self._custom_bg_light = ""
        global _LANG
        _LANG = _load_lang()
        self._invalidate_matcher_cache()
        self._apply_theme()
        self._rebuild_ui()
        dlg.accept()

    # ---------- 历史记录 ----------
    def _load_history(self):
        """读取本地历史记录，损坏或缺失时返回空列表。"""
        try:
            import json
            if os.path.exists(self._history_path):
                with open(self._history_path, "r", encoding="utf-8") as f:
                    data = json.load(f)
                if isinstance(data, list):
                    return data[-100:]
        except Exception:
            pass
        return []

    def _save_history(self):
        """把历史记录写回本地文件；无痕模式下不落盘。异常不影响主流程。"""
        if self._incognito:
            return
        try:
            import json
            with open(self._history_path, "w", encoding="utf-8") as f:
                json.dump(self._history[-100:], f, ensure_ascii=False, indent=2)
        except Exception:
            pass

    def _append_history(self, target, mode, source_mode, total, confirmed, candidates):
        """扫描完成后追加一条记录，去重：同目标同模式置顶刷新。"""
        import datetime
        now = datetime.datetime.now().strftime("%Y-%m-%d %H:%M")
        if source_mode:
            label = "<粘贴代码>"
            preview = (target or "").strip().splitlines()[0][:40] if target else ""
            target_key = "__source__"
        else:
            label = target
            preview = ""
            target_key = target
        self._history = [h for h in self._history
                         if not (h.get("target_key") == target_key and h.get("mode") == mode)]
        self._history.append({
            "target_key": target_key,
            "label": label,
            "preview": preview,
            "mode": mode,
            "source_mode": source_mode,
            "time": now,
            "total": total,
            "confirmed": confirmed,
            "candidates": candidates,
        })
        self._history = self._history[-100:]
        self._save_history()

    def _refresh_history_view(self):
        """按当前历史记录刷新入口计数与历史页列表。"""
        if hasattr(self, "home_history_btn"):
            self.home_history_btn.setText(tr("🕘 最近扫描记录（") + str(len(self._history)) + tr("）"))
        if not hasattr(self, "history_list"):
            return
        self.history_list.clear()
        if not self._history:
            from PySide6.QtWidgets import QListWidgetItem
            empty = QListWidgetItem(tr("暂无扫描记录，选择目录或粘贴代码开始第一次扫描"))
            empty.setFlags(Qt.NoItemFlags)
            self.history_list.addItem(empty)
            return
        from PySide6.QtWidgets import QListWidgetItem
        from PySide6.QtGui import QBrush, QColor
        for h in reversed(self._history):
            label = h.get("label", "")
            preview = h.get("preview", "")
            mode = h.get("mode", "")
            t = h.get("time", "")
            total = h.get("total", 0)
            confirmed = h.get("confirmed", 0)
            cand = h.get("candidates", 0)
            title = preview if h.get("source_mode") and preview else label
            if len(title) > 42:
                title = title[:42] + "…"
            sub = (tr("模式 ") + str(mode) + " · " + str(t) + tr(" · 确证 ") + str(confirmed)
                   + tr(" · 候选 ") + str(cand) + tr(" · 共 ") + str(total) + tr(" 条"))
            item = QListWidgetItem(f"{title}\n{sub}")
            item.setData(Qt.UserRole, h)
            item.setSizeHint(QSize(0, 56))
            item.setForeground(QBrush(QColor("#c9d6ee")))
            self.history_list.addItem(item)

    def _clear_history(self):
        """清空本地历史记录并刷新。"""
        self._history = []
        self._save_history()
        self._refresh_history_view()

    def _open_history(self):
        """进入独立的历史记录页面。"""
        self._refresh_history_view()
        self.view_stack.setCurrentIndex(self._history_page_index)

    # ---------- 规则库 / 分类浏览 ----------
    def _collect_rules_for_browser(self):
        """聚合 JSON 污点规则与内置调用规则，返回 [{vuln, level, label, advice, source}]。"""
        rows = []
        try:
            rules = load_rules(self._rules_path or None)
            for section in ("sinks",):
                for r in rules.get(section, []):
                    rows.append({
                        "vuln": r.get("vuln", "其他"),
                        "level": r.get("level", "低"),
                        "label": r.get("label", r.get("id", "")),
                        "advice": r.get("advice", ""),
                        "source": "污点规则",
                    })
        except Exception:
            pass
        try:
            from engine import BUILTIN_CALL_RULES
            for r in BUILTIN_CALL_RULES:
                rows.append({
                    "vuln": r.get("vuln", "其他"),
                    "level": r.get("level", "低"),
                    "label": r.get("label", r.get("id", "")),
                    "advice": r.get("advice", ""),
                    "source": "内置检测器",
                })
        except Exception:
            pass
        return rows

    # ---------- 文件风险树弹窗 ----------

    def _open_file_tree(self):
        """独立非模态小窗口：可与主界面同时操作，支持置顶挂在最顶层。"""
        existing = getattr(self, "_file_tree_dialog", None)
        if existing is not None:
            existing.show()
            existing.raise_()
            existing.activateWindow()
            return
        from PySide6.QtGui import QBrush

        risk_by_file = {}
        for f in self.findings:
            risk_by_file.setdefault(f.get("file", ""), []).append(f)

        files = list(self._scan_files)
        for f in self.findings:
            fp = f.get("file", "")
            if fp and fp not in files:
                files.append(fp)
        files = sorted({x for x in files if x})

        dialog = QDialog(self)
        dialog.setWindowTitle(tr("文件风险树"))
        dialog.resize(740, 600)
        dialog.setStyleSheet(
            f"QDialog{{background:{self._theme['window']};}}"
            f"QTreeWidget{{background:{self._theme['panel']};border:1px solid {self._theme['border']};"
            "border-radius:12px;outline:none;padding:6px;}"
            "QTreeWidget::item{padding:5px 6px;border-radius:6px;}"
            "QTreeWidget::item:hover{background:rgba(212,160,23,0.08);}")

        root_lay = QVBoxLayout(dialog)
        root_lay.setContentsMargins(20, 18, 20, 18)
        root_lay.setSpacing(12)

        head = QLabel(tr("文件风险树　·　暖色/红点表示存在风险，灰色为无风险文件"))
        head.setStyleSheet(f"font-size:15px;font-weight:700;color:{self._theme['text']};")
        root_lay.addWidget(head)

        splitter = QSplitter(Qt.Horizontal)
        tree = QTreeWidget()
        tree.setColumnCount(2)
        tree.setHeaderLabels([tr("目录 / 文件"), tr("风险数")])
        tree.setColumnWidth(0, 420)
        detail = QTextEdit()
        detail.setReadOnly(True)
        detail.setStyleSheet(
            f"QTextEdit{{background:{self._theme['panel']};border:1px solid {self._theme['border']};"
            "border-radius:12px;padding:10px;font-size:12.5px;}}")
        splitter.addWidget(tree)
        splitter.addWidget(detail)
        splitter.setStretchFactor(0, 3)
        splitter.setStretchFactor(1, 2)
        root_lay.addWidget(splitter, stretch=1)

        # 以全集文件搭目录骨架，风险挂到对应文件节点
        root_node = {"dirs": {}, "files": {}}
        for rel in files:
            parts = [p for p in rel.replace("\\", "/").split("/") if p]
            node = root_node
            if len(parts) > 1:
                for d in parts[:-1]:
                    node = node["dirs"].setdefault(d, {"dirs": {}, "files": {}})
                node["files"][parts[-1]] = rel
            else:
                node["files"][parts[0] if parts else tr("未知文件")] = rel

        def _count(node):
            n = sum(len(risk_by_file.get(r, [])) for r in node["files"].values())
            for c in node["dirs"].values():
                n += _count(c)
            return n

        def _levels(node):
            lv = [f.get("level", "低") for r in node["files"].values()
                  for f in risk_by_file.get(r, [])]
            for c in node["dirs"].values():
                lv.extend(_levels(c))
            return lv

        @staticmethod
        def _max_lv(levels):
            if not levels:
                return None
            return min(levels, key=lambda lv: LEVEL_RANK.get(lv, 9))

        def _fill(parent, node, rel_dir):
            for dname in sorted(node["dirs"].keys()):
                child = node["dirs"][dname]
                child_rel = f"{rel_dir}/{dname}" if rel_dir else dname
                n = _count(child)
                item = QTreeWidgetItem(parent)
                item.setText(0, f"📁 {dname}")
                item.setText(1, str(n))
                item.setData(0, Qt.UserRole, "dir")
                item.setData(0, Qt.UserRole + 1, child_rel)
                if n > 0:
                    lv = _max_lv(_levels(child))
                    col = LEVEL_COLORS.get(lv, QColor("#ea580c"))
                    item.setForeground(0, QBrush(col))
                    item.setForeground(1, QBrush(col))
                    fnt = item.font(0)
                    fnt.setBold(True)
                    item.setFont(0, fnt)
                else:
                    muted = QColor(self._theme["text_muted"])
                    item.setForeground(0, QBrush(muted))
                    item.setForeground(1, QBrush(muted))
                _fill(item, child, child_rel)
            for fname in sorted(node["files"].keys()):
                rel = node["files"][fname]
                items = risk_by_file.get(rel, [])
                item = QTreeWidgetItem(parent)
                item.setText(0, f"📄 {fname}")
                item.setText(1, str(len(items)))
                item.setData(0, Qt.UserRole, "file")
                item.setData(0, Qt.UserRole + 1, rel)
                if items:
                    lv = _max_lv([f.get("level", "低") for f in items])
                    col = LEVEL_COLORS.get(lv, QColor("#ea580c"))
                    item.setForeground(0, QBrush(col))
                    item.setForeground(1, QBrush(col))
                    fnt = item.font(0)
                    fnt.setBold(True)
                    item.setFont(0, fnt)
                else:
                    muted = QColor(self._theme["text_muted"])
                    item.setForeground(0, QBrush(muted))
                    item.setForeground(1, QBrush(muted))

        top = QTreeWidgetItem(tree)
        top.setText(0, tr("扫描范围"))
        top.setData(0, Qt.UserRole, "root")
        _fill(top, root_node, "")
        tree.expandItem(top)
        tree.expandAll()

        def _show_file(rel):
            items = risk_by_file.get(rel, [])
            if not items:
                detail.setHtml(
                    f'<div style="color:{self._theme["text_muted"]};">{tr("该文件未检出风险。")}</div>')
                return
            parts = [f'<div style="font-weight:700;color:{self._theme["text"]};margin-bottom:6px;">'
                     f'{rel}　·　{tr("共 ")}{len(items)}{tr(" 条")}</div>']
            for f in items:
                lv = f.get("level", "低")
                col = LEVEL_COLORS.get(lv, QColor("#64748b")).name()
                parts.append(
                    f'<div style="margin:6px 0;padding:8px 10px;border-left:3px solid {col};'
                    f'background:{self._theme["card"]};border-radius:8px;">'
                    f'<div style="color:{col};font-weight:700;">[{lv}] {self._esc(f.get("vuln", ""))} '
                    f'<span style="color:{self._theme["text_muted"]};font-weight:400;">行 {f.get("line", "-")}</span></div>'
                    f'<div style="color:{self._theme["text_sub"]};margin-top:3px;">{self._esc(f.get("label", ""))}</div>'
                    f'<div style="color:{self._theme["text_muted"]};margin-top:2px;font-size:12px;">'
                    f'{tr("建议：")}{self._esc(f.get("advice", "") or "—")}</div></div>')
            detail.setHtml("".join(parts))

        def _on_current(cur, _prev):
            if cur is None:
                return
            if cur.data(0, Qt.UserRole) == "file":
                _show_file(cur.data(0, Qt.UserRole + 1))

        tree.currentItemChanged.connect(_on_current)

        close_btn = QPushButton(tr("关闭"))
        # 底部：置顶挂起 + 关闭
        bottom = QHBoxLayout()
        bottom.addStretch(1)
        pin_btn = QPushButton(tr("📌 置顶"))
        pin_btn.setCheckable(True)
        pin_btn.setCursor(Qt.PointingHandCursor)
        pin_btn.setStyleSheet(
            "QPushButton{background:rgba(212,160,23,0.12);border:1px solid rgba(212,160,23,0.4);"
            "border-radius:10px;padding:7px 14px;color:#c9b783;font-size:13px;}"
            "QPushButton:hover{background:rgba(212,160,23,0.22);color:#f3c969;}"
            "QPushButton:checked{background:rgba(212,160,23,0.28);color:#f3c969;}")

        def _toggle_pin(checked):
            flags = dialog.windowFlags()
            if checked:
                flags |= Qt.WindowStaysOnTopHint
            else:
                flags &= ~Qt.WindowStaysOnTopHint
            dialog.setWindowFlags(flags)
            dialog.show()

        pin_btn.toggled.connect(_toggle_pin)
        bottom.addWidget(pin_btn)

        close_btn = QPushButton(tr("关闭"))
        close_btn.setCursor(Qt.PointingHandCursor)
        close_btn.setStyleSheet(
            "QPushButton{background:rgba(212,160,23,0.16);border:1px solid #d4a017;"
            "border-radius:10px;padding:8px 18px;color:#f3c969;font-weight:700;}")
        close_btn.clicked.connect(dialog.reject)
        bottom.addWidget(close_btn)
        root_lay.addLayout(bottom)

        # 非模态：弹窗与主界面可同时操作；关闭后释放引用
        self._file_tree_dialog = dialog
        dialog.finished.connect(
            lambda *_: setattr(self, "_file_tree_dialog", None))
        dialog.show()

    def _export_report(self):
        """结果页「导出报告」入口：打开导出中心对话框。"""
        self._open_export_center()

    def _open_export_center(self):
        """导出中心：勾选导出范围与格式后再落盘。"""
        active = [f for f in self.findings if self._is_active(f)]
        if not active:
            QMessageBox.information(self, tr("导出报告"), tr("当前没有可导出的风险项（全部已归档）。"))
            return

        dlg = QDialog(self)
        dlg.setWindowTitle(tr("导出中心"))
        lay = QVBoxLayout(dlg)
        lay.setSpacing(12)

        rng = QGroupBox(tr("导出范围"))
        rl = QVBoxLayout(rng)
        self._rng_all = QRadioButton(tr("全部未归档问题"))
        self._rng_all.setChecked(True)
        self._rng_high = QRadioButton(tr("仅高危及以上（严重 / 高）"))
        self._rng_filter = QRadioButton(tr("当前过滤结果"))
        rl.addWidget(self._rng_all)
        rl.addWidget(self._rng_high)
        rl.addWidget(self._rng_filter)
        lay.addWidget(rng)

        fmt = QGroupBox(tr("导出格式"))
        fl = QVBoxLayout(fmt)
        self._fmt_html = QRadioButton(tr("HTML 富报告"))
        self._fmt_html.setChecked(True)
        self._fmt_sarif = QRadioButton(tr("SARIF 2.1.0（供 CI/CD 集成）"))
        self._fmt_json = QRadioButton(tr("结构化 JSON"))
        self._fmt_csv = QRadioButton(tr("CSV 表格"))
        fl.addWidget(self._fmt_html)
        fl.addWidget(self._fmt_sarif)
        fl.addWidget(self._fmt_json)
        fl.addWidget(self._fmt_csv)
        lay.addWidget(fmt)

        btns = QHBoxLayout()
        btns.addStretch(1)
        cancel = QPushButton(tr("取消"))
        cancel.clicked.connect(dlg.reject)
        exp = QPushButton(tr("导出"))
        exp.setObjectName("primary")
        exp.clicked.connect(lambda: self._do_export(dlg))
        btns.addWidget(cancel)
        btns.addWidget(exp)
        lay.addLayout(btns)
        dlg.exec()

    def _do_export(self, dlg):
        active = [f for f in self.findings if self._is_active(f)]
        if self._rng_filter.isChecked():
            rows = [f for _, f in self._filtered_findings()]
        elif self._rng_high.isChecked():
            rows = [f for f in active if f.get("level") in ("严重", "高")]
        else:
            rows = active
        if not rows:
            QMessageBox.information(self, tr("导出中心"), tr("所选范围下没有可导出的问题。"))
            return

        ctx = getattr(self, "_scan_ctx", {}) or {}
        mode = ctx.get("mode", "standard")
        target = ctx.get("target", tr("未命名目标"))
        import datetime
        stamp = datetime.datetime.now().strftime("%Y%m%d_%H%M%S")

        if self._fmt_sarif.isChecked():
            fmt, ext, filt = "sarif", "sarif", "SARIF (*.sarif)"
            from renderer import render_sarif
            renderer_fn = render_sarif
        elif self._fmt_json.isChecked():
            fmt, ext, filt = "json", "json", "JSON (*.json)"
            from renderer import render_json
            renderer_fn = render_json
        elif self._fmt_csv.isChecked():
            fmt, ext, filt = "csv", "csv", "CSV (*.csv)"
            from renderer import render_csv
            renderer_fn = render_csv
        else:
            fmt, ext, filt = "html", "html", tr("HTML 报告 (*.html)")
            from renderer import render_report
            renderer_fn = render_report

        default_name = f"mashield_report_{stamp}.{ext}"
        path, _ = QFileDialog.getSaveFileName(self, tr("导出报告"), default_name, filt)
        if not path:
            return
        try:
            if fmt == "html":
                doc = renderer_fn(rows, mode, target, scanned_files=self._scan_files)
            else:
                doc = renderer_fn(rows, mode, target)
            with open(path, "w", encoding="utf-8") as f:
                f.write(doc)
            self.status_label.setText(tr("报告已导出：") + path)
            QMessageBox.information(self, tr("导出成功"), tr("报告已保存到：") + path)
            dlg.accept()
        except Exception as e:
            QMessageBox.critical(self, tr("导出失败"), str(e))

    def _open_rules_browser(self):
        """打开规则库分类浏览弹窗：左侧分类筛选，右侧规则条目。"""
        rows = self._collect_rules_for_browser()
        dialog = QDialog(self)
        dialog.setWindowTitle(tr("规则库 / 分类浏览"))
        dialog.resize(860, 600)
        dialog.setStyleSheet(
            f"QDialog{{background:{self._theme['window']};}}"
            f"QComboBox{{background:{self._theme['input']};border:1px solid {self._theme['border']};border-radius:8px;"
            f"padding:6px 10px;color:{self._theme['text']};}}"
            f"QComboBox QAbstractItemView{{background:{self._theme['panel']};color:{self._theme['text']};border:1px solid {self._theme['border']};}}")
        dl = QVBoxLayout(dialog)
        dl.setContentsMargins(20, 18, 20, 18)
        dl.setSpacing(12)

        head = QLabel(tr("共收录 ") + str(len(rows)) + tr(" 条检测规则，按漏洞分类浏览"))
        head.setStyleSheet(f"font-size:15px;font-weight:700;color:{self._theme['text']};")
        dl.addWidget(head)

        # 分类筛选下拉
        cats = sorted({r["vuln"] for r in rows})
        cat_combo = QComboBox()
        cat_combo.addItem(tr("全部分类"), "__all__")
        for v in cats:
            cat_combo.addItem(tr(v), v)
        cat_combo.setStyleSheet("max-width:260px;")
        dl.addWidget(cat_combo)

        # 规则列表：滚动区 + 自适应高度卡片，说明完整换行不裁切
        from PySide6.QtWidgets import QScrollArea
        scroll = QScrollArea()
        scroll.setWidgetResizable(True)
        scroll.setFrameShape(QFrame.NoFrame)
        scroll.setStyleSheet("QScrollArea{background:transparent;}")
        container = QWidget()
        clay = QVBoxLayout(container)
        clay.setContentsMargins(4, 4, 4, 4)
        clay.setSpacing(10)
        scroll.setWidget(container)
        dl.addWidget(scroll, stretch=1)

        level_color = {"严重": "#e05656", "高": "#e8893c", "中": "#f3c969", "低": "#8fa3c8"}

        def render(cat):
            while clay.count():
                it = clay.takeAt(0)
                w = it.widget()
                if w is not None:
                    w.deleteLater()
            data = [r for r in rows if cat == "__all__" or r["vuln"] == cat]
            for r in data:
                col = level_color.get(r["level"], "#8fa3c8")
                card = QFrame()
                card.setObjectName("ruleCard")
                card.setStyleSheet(
                    "QFrame#ruleCard{"
                    f"background:{self._theme['card']};border:1px solid {self._theme['border']};"
                    "border-radius:12px;}")
                cl = QVBoxLayout(card)
                cl.setContentsMargins(14, 12, 14, 12)
                cl.setSpacing(4)

                title_row = QHBoxLayout()
                title_row.setSpacing(8)
                badge = QLabel("[" + tr(r['level']) + "]")
                badge.setStyleSheet(f"border:none;background:transparent;color:{col};font-size:13px;font-weight:700;")
                name = QLabel(r["label"])
                name.setStyleSheet(f"border:none;background:transparent;color:{self._theme['text']};font-size:14px;font-weight:700;")
                title_row.addWidget(badge)
                title_row.addWidget(name, stretch=1)
                cl.addLayout(title_row)

                meta = QLabel(tr("分类：") + r["vuln"] + " · " + tr("来源：") + r["source"])
                meta.setStyleSheet(f"border:none;background:transparent;color:{self._theme['text_muted']};font-size:12px;")
                cl.addWidget(meta)

                adv = QLabel(r["advice"] or "—")
                adv.setWordWrap(True)
                adv.setStyleSheet(f"border:none;background:transparent;color:{self._theme['text_sub']};font-size:12px;")
                cl.addWidget(adv)

                clay.addWidget(card)
            clay.addStretch()

        cat_combo.currentIndexChanged.connect(
            lambda _: render(cat_combo.itemData(cat_combo.currentIndex())))
        render("__all__")

        close_btn = QPushButton(tr("关闭"))
        close_btn.setCursor(Qt.PointingHandCursor)
        close_btn.setStyleSheet(
            "QPushButton{background:rgba(212,160,23,0.16);border:1px solid #d4a017;"
            "border-radius:10px;padding:8px 18px;color:#f3c969;font-weight:700;}"
            "QPushButton:hover{background:rgba(212,160,23,0.28);}")
        close_btn.clicked.connect(dialog.accept)
        dl.addWidget(close_btn, alignment=Qt.AlignRight)

        dialog.exec()

    # ---------- 自定义规则管理 ----------

    def _open_custom_rules(self):
        """管理用户自定义规则：新增 / 编辑 / 删除 / 启停 / 导入导出 JSON。"""
        dialog = QDialog(self)
        dialog.setWindowTitle(tr("自定义规则管理"))
        dialog.resize(920, 580)
        dialog.setStyleSheet(f"QDialog{{background:{self._theme['window']};}}")
        dl = QVBoxLayout(dialog)
        dl.setContentsMargins(20, 18, 20, 18)
        dl.setSpacing(12)

        head = QLabel(tr("自定义规则：为内部 RPC 框架 / 自研库补充检测规则"))
        head.setStyleSheet(f"font-size:15px;font-weight:700;color:{self._theme['text']};")
        dl.addWidget(head)
        note = QLabel(tr("污点 sink 型：需外部可控输入流到该调用才出风险；命中即报型：出现该自研库/RPC 调用即告警。规则仅保存在本机用户目录。"))
        note.setWordWrap(True)
        note.setStyleSheet(f"color:{self._theme['text_muted']};font-size:12px;")
        dl.addWidget(note)

        body = QHBoxLayout()
        body.setSpacing(12)
        dl.addLayout(body, stretch=1)

        left = QListWidget()
        left.setStyleSheet(
            f"QListWidget{{background:{self._theme['panel']};border:1px solid {self._theme['border']};"
            "border-radius:12px;outline:none;padding:6px;}")
        body.addWidget(left, stretch=1)

        right = QVBoxLayout()
        right.setSpacing(10)
        body.addLayout(right, stretch=1)

        def _row(label, widget):
            r = QHBoxLayout()
            lab = QLabel(label)
            lab.setFixedWidth(96)
            lab.setStyleSheet(f"color:{self._theme['text_sub']};font-size:12.5px;")
            r.addWidget(lab)
            r.addWidget(widget, stretch=1)
            return r

        kind_combo = QComboBox()
        kind_combo.addItem(tr("污点 sink 型（需可控输入到达）"))
        kind_combo.addItem(tr("命中即报型（出现调用即告警）"))
        vuln_edit = QComboBox()
        vuln_edit.setEditable(True)
        vuln_edit.addItems(["命令注入", "反序列化", "SSTI", "SQL注入", "SSRF",
                            "路径穿越", "XXE", "XSS", "密码学误用", "弱随机数", "代码注入", "其他"])
        level_combo = QComboBox()
        level_combo.addItems(["严重", "高", "中", "低"])
        pattern_edit = QLineEdit()
        pattern_edit.setPlaceholderText(tr("被匹配的调用名，如 internal_rpc.invoke 或 loads"))
        label_edit = QLineEdit()
        label_edit.setPlaceholderText(tr("规则显示名称，如：内部 RPC 下发执行"))
        advice_edit = QTextEdit()
        advice_edit.setPlaceholderText(tr("修复建议 / 处置说明"))
        conf_combo = QComboBox()
        conf_combo.addItems(["A", "B", "C"])

        right.addLayout(_row(tr("规则类型"), kind_combo))
        right.addLayout(_row(tr("风险类别"), vuln_edit))
        right.addLayout(_row(tr("风险级别"), level_combo))
        right.addLayout(_row(tr("调用名"), pattern_edit))
        right.addLayout(_row(tr("规则名称"), label_edit))
        right.addLayout(_row(tr("置信度"), conf_combo))
        right.addWidget(QLabel(tr("修复建议")))
        right.addWidget(advice_edit, stretch=1)

        btns = QHBoxLayout()
        btns.setSpacing(8)
        right.addLayout(btns)

        sel = {"index": -1}

        def refresh_list():
            left.clear()
            for r in self._custom_rules:
                tag = "sink" if r.get("kind") == "sink" else "alert"
                state = tr("启用") if r.get("enabled", True) else tr("停用")
                left.addItem("[" + tr(r.get('level', '中')) + "] "
                             + r.get('label', r.get('pattern', '')) + "  · " + tag + " · " + state)

        def load_form(idx):
            sel["index"] = idx
            if idx < 0:
                kind_combo.setCurrentIndex(0)
                vuln_edit.setCurrentText("命令注入")
                level_combo.setCurrentIndex(1)
                pattern_edit.clear(); label_edit.clear(); advice_edit.clear()
                conf_combo.setCurrentIndex(1)
                return
            r = self._custom_rules[idx]
            kind_combo.setCurrentIndex(0 if r.get("kind") == "sink" else 1)
            vuln_edit.setCurrentText(r.get("vuln", "其他"))
            level_combo.setCurrentText(r.get("level", "中"))
            pattern_edit.setText(r.get("pattern", ""))
            label_edit.setText(r.get("label", ""))
            advice_edit.setPlainText(r.get("advice", ""))
            conf_combo.setCurrentText(r.get("confidence", "B"))

        left.currentRowChanged.connect(load_form)

        def collect_form():
            return {
                "kind": "sink" if kind_combo.currentIndex() == 0 else "alert",
                "vuln": vuln_edit.currentText().strip() or "其他",
                "level": level_combo.currentText(),
                "pattern": pattern_edit.text().strip(),
                "label": label_edit.text().strip() or pattern_edit.text().strip(),
                "advice": advice_edit.toPlainText().strip(),
                "confidence": conf_combo.currentText(),
            }

        def save_current():
            data = collect_form()
            if not data["pattern"]:
                QMessageBox.warning(dialog, tr("提示"), tr("请填写要匹配的调用名（pattern）"))
                return
            if sel["index"] >= 0:
                self._custom_rules[sel["index"]].update(data)
            else:
                import time
                rid = f"custom.{data['pattern'].split('.')[-1]}.{int(time.time()*1000) % 100000}"
                data["id"] = rid
                data["enabled"] = True
                data["created_at"] = time.strftime("%Y-%m-%d %H:%M:%S")
                self._custom_rules.append(data)
            _save_json_list(CUSTOM_RULES_PATH, self._custom_rules)
            self._invalidate_matcher_cache()
            refresh_list()
            QMessageBox.information(dialog, tr("已保存"), tr("自定义规则已保存，下次扫描生效。"))

        def delete_current():
            if sel["index"] < 0:
                return
            del self._custom_rules[sel["index"]]
            _save_json_list(CUSTOM_RULES_PATH, self._custom_rules)
            self._invalidate_matcher_cache()
            refresh_list()
            load_form(-1)

        def toggle_enabled():
            if sel["index"] < 0:
                return
            r = self._custom_rules[sel["index"]]
            r["enabled"] = not r.get("enabled", True)
            _save_json_list(CUSTOM_RULES_PATH, self._custom_rules)
            self._invalidate_matcher_cache()
            refresh_list()

        def export_rules():
            path, _ = QFileDialog.getSaveFileName(dialog, tr("导出自定义规则"), "custom_rules.json", "JSON (*.json)")
            if path:
                _save_json_list(path, self._custom_rules)

        def import_rules():
            path, _ = QFileDialog.getOpenFileName(dialog, tr("导入自定义规则"), "", "JSON (*.json)")
            if not path:
                return
            data = _load_json_list(path)
            if not data:
                QMessageBox.warning(dialog, tr("提示"), tr("文件中没有可导入的规则数组"))
                return
            self._custom_rules.extend(data)
            _save_json_list(CUSTOM_RULES_PATH, self._custom_rules)
            self._invalidate_matcher_cache()
            refresh_list()

        btn_save = QPushButton(tr("保存规则"))
        btn_save.setStyleSheet("QPushButton{background:rgba(212,160,23,0.16);border:1px solid #d4a017;border-radius:10px;padding:8px 16px;color:#f3c969;font-weight:700;}")
        btn_save.clicked.connect(save_current)
        btn_del = QPushButton(tr("删除选中"))
        btn_toggle = QPushButton(tr("启用/停用"))
        btn_export = QPushButton(tr("导出 JSON"))
        btn_import = QPushButton(tr("导入 JSON"))
        for b in (btn_del, btn_toggle, btn_export, btn_import):
            b.setStyleSheet(
                f"QPushButton{{background:{self._theme['input']};border:1px solid {self._theme['border']};"
                f"border-radius:10px;padding:8px 14px;color:{self._theme['text']};}}")
        btn_del.clicked.connect(delete_current)
        btn_toggle.clicked.connect(toggle_enabled)
        btn_export.clicked.connect(export_rules)
        btn_import.clicked.connect(import_rules)
        btns.addWidget(btn_save)
        btns.addWidget(btn_toggle)
        btns.addWidget(btn_del)
        btns.addStretch(1)
        btns.addWidget(btn_import)
        btns.addWidget(btn_export)

        refresh_list()
        load_form(-1)
        dialog.exec()

    # ---------- 白名单管理 ----------

    def _open_whitelist(self):
        """查看 / 撤销已忽略的命中项。"""
        dialog = QDialog(self)
        dialog.setWindowTitle(tr("白名单管理"))
        dialog.resize(860, 560)
        dialog.setStyleSheet(f"QDialog{{background:{self._theme['window']};}}")
        dl = QVBoxLayout(dialog)
        dl.setContentsMargins(20, 18, 20, 18)
        dl.setSpacing(12)

        head = QLabel(tr("白名单（已忽略的命中项）"))
        head.setStyleSheet(f"font-size:15px;font-weight:700;color:{self._theme['text']};")
        dl.addWidget(head)
        note = QLabel(tr("被忽略的命中不计入风险统计，但仍可在结果列表中置灰查看；在此删除即可恢复为正常风险项。"))
        note.setWordWrap(True)
        note.setStyleSheet(f"color:{self._theme['text_muted']};font-size:12px;")
        dl.addWidget(note)

        wl_list = QListWidget()
        wl_list.setStyleSheet(
            f"QListWidget{{background:{self._theme['panel']};border:1px solid {self._theme['border']};"
            "border-radius:12px;outline:none;padding:6px;}")
        dl.addWidget(wl_list, stretch=1)

        def refresh():
            wl_list.clear()
            for w in self._whitelist:
                loc = f"{w.get('file', '')}:{w.get('line', '-')}"
                reason = w.get("reason", "") or "—"
                wl_list.addItem(
                    f"{w.get('label', '')}\n" + tr("规则：") + w.get('rule_id', '') + "　"
                    + tr("位置：") + loc + "\n"
                    + tr("代码：") + w.get('code', '') + "\n"
                    + tr("理由：") + reason + "　" + tr("加入时间：") + w.get('added_at', ''))

        def remove_selected():
            row = wl_list.currentRow()
            if row < 0:
                return
            w = self._whitelist[row]
            self._remove_whitelist(w["id"])
            refresh()
            self._refresh_list()

        def clear_all():
            self._whitelist = []
            _save_json_list(WHITELIST_PATH, self._whitelist)
            refresh()
            self._refresh_list()

        btns = QHBoxLayout()
        btns.addStretch(1)
        btn_del = QPushButton(tr("撤销选中（恢复）"))
        btn_clear = QPushButton(tr("清空全部"))
        btn_close = QPushButton(tr("关闭"))
        for b in (btn_del, btn_clear):
            b.setStyleSheet(
                f"QPushButton{{background:{self._theme['input']};border:1px solid {self._theme['border']};"
                f"border-radius:10px;padding:8px 14px;color:{self._theme['text']};}}")
        btn_close.setStyleSheet(
            "QPushButton{background:rgba(212,160,23,0.16);border:1px solid #d4a017;"
            "border-radius:10px;padding:8px 18px;color:#f3c969;font-weight:700;}")
        btn_del.clicked.connect(remove_selected)
        btn_clear.clicked.connect(clear_all)
        btn_close.clicked.connect(dialog.accept)
        btns.addWidget(btn_del)
        btns.addWidget(btn_clear)
        btns.addWidget(btn_close)
        dl.addLayout(btns)

        refresh()
        dialog.exec()

    # ---------- 使用教程 ----------
    def _open_tutorial(self):
        """打开详细使用教程弹窗：扫描方式、模式区别、结果解读、历史记录与规则库。"""
        dialog = QDialog(self)
        dialog.setWindowTitle(tr("使用教程"))
        dialog.resize(780, 580)
        dialog.setStyleSheet(f"QDialog{{background:{self._theme['window']};}}")
        dl = QVBoxLayout(dialog)
        dl.setContentsMargins(20, 18, 20, 18)
        dl.setSpacing(12)

        head = QLabel(tr("使用教程"))
        head.setStyleSheet(f"font-size:18px;font-weight:800;color:{self._theme['accent']};letter-spacing:2px;")
        dl.addWidget(head)

        browser = QTextBrowser()
        browser.setOpenExternalLinks(False)
        browser.setStyleSheet(
            f"QTextBrowser{{background:{self._theme['panel']};border:1px solid {self._theme['border']};border-radius:12px;"
            f"color:{self._theme['text']};}}")
        html_zh = """
        <style>
          h2{color:#f3c969;font-size:15px;margin:14px 0 6px 0;}
          p{margin:4px 0;line-height:1.6;}
          li{margin:3px 0;line-height:1.6;}
          .sub{color:#8fa3c8;font-size:12px;}
          b.k{color:#e6ecf7;}
        </style>
        <h2>一、两种扫描方式</h2>
        <p><b class="k">扫描目录：</b>选择本地文件夹或单个 <span style="color:#aebfe0;">.py</span> 文件，批量扫描其中所有源码文件，适合对整个项目做一次整体体检。</p>
        <p><b class="k">粘贴代码：</b>直接把一段 Python 代码粘贴进输入框即时检测，适合临时查看某一段片段；源码不会被保存到本机历史记录。</p>

        <h2>二、三种扫描模式的区别</h2>
        <p class="sub">模式在扫描页的下拉框中选择，三者的检测深度和速度不同：</p>
        <ul>
          <li><b class="k">fast（快速）：</b>只做规则关键字匹配，不运行污点追踪。速度最快，适合粗略过一遍；结果以疑似候选项为主，可能存在遗漏。</li>
          <li><b class="k">standard（标准，推荐）：</b>规则匹配 + 单函数内传播 + 跨函数查表追踪。既能确认污点从来源到危险落点的完整链路，又保持较好速度，日常使用选这个。</li>
          <li><b class="k">deep（深度）：</b>在标准基础上，额外收集字符串常量、解析 getattr / 别名调用，并放开低置信度（C 档）规则。覆盖最全，疑似候选会多一些，适合上线前的重点复查。</li>
        </ul>

        <h2>三、如何查看扫描结果</h2>
        <ul>
          <li>左侧列表每条是一个风险项；级别分为 <span style="color:#e05656;">严重</span> / <span style="color:#e8893c;">高</span> / <span style="color:#f3c969;">中</span> / <span style="color:#8fa3c8;">低</span>。</li>
          <li><b class="k">确证：</b>污点链路完整，可控数据确实到达了危险落点；<b class="k">候选：</b>疑似风险，需要人工再复核。</li>
          <li>右侧详情展示漏洞类型、代码位置和修复建议；下方「路径链 ↔ 源码」对照区会标出数据从哪里流入、经过哪些函数、最终到达哪个危险函数，点击路径节点即可在源码中定位并高亮对应行。</li>
        </ul>

        <h2>四、最近扫描记录与「清空记录」</h2>
        <ul>
          <li>主界面点击「🕘 最近扫描记录」进入独立的历史页面，这里自动保存最近 100 次扫描，包含目标路径、所用模式、时间、确证与候选数量；点击某一条可按原目标重新扫描。</li>
          <li><b class="k">「清空记录」按钮：</b>只清除本机保存的历史列表，<b class="k">不会删除任何源码，也不会改动引擎规则</b>；下次扫描会重新生成记录。</li>
          <li>粘贴代码的片段不会被持久化保存，历史记录里只保留摘要信息。</li>
        </ul>

        <h2>五、规则库 / 分类浏览</h2>
        <p>顶部右侧的「规则库 / 分类浏览」可查看全部内置检测规则，按漏洞分类筛选，了解每条规则检测什么、属于哪个级别、建议如何修复。</p>
        """
        html_en = """
        <style>
          h2{color:#f3c969;font-size:15px;margin:14px 0 6px 0;}
          p{margin:4px 0;line-height:1.6;}
          li{margin:3px 0;line-height:1.6;}
          .sub{color:#8fa3c8;font-size:12px;}
          b.k{color:#e6ecf7;}
        </style>
        <h2>1. Two Scan Modes</h2>
        <p><b class="k">Scan Directory:</b> pick a local folder or a single <span style="color:#aebfe0;">.py</span> file to batch-scan all source files; ideal for a full project checkup.</p>
        <p><b class="k">Paste Code:</b> paste a Python snippet into the box for instant detection; good for quick review of a fragment. The source is not saved to local history.</p>

        <h2>2. Three Scan Modes</h2>
        <p class="sub">Choose the mode from the dropdown on the scan page; they differ in depth and speed:</p>
        <ul>
          <li><b class="k">fast:</b> keyword/rule matching only, no taint tracking. Fastest, for a rough pass; results are mostly suspected candidates and may miss things.</li>
          <li><b class="k">standard (recommended):</b> rule matching + intra-function propagation + cross-function lookup. Confirms the full taint chain from source to sink while staying reasonably fast; use this daily.</li>
          <li><b class="k">deep:</b> on top of standard, collects string constants, resolves getattr / alias calls, and enables low-confidence (tier-C) rules. Broadest coverage, more suspected candidates; for thorough pre-release review.</li>
        </ul>

        <h2>3. Reading the Results</h2>
        <ul>
          <li>Each row in the left list is a finding; levels are <span style="color:#e05656;">Critical</span> / <span style="color:#e8893c;">High</span> / <span style="color:#f3c969;">Medium</span> / <span style="color:#8fa3c8;">Low</span>.</li>
          <li><b class="k">Confirmed:</b> a complete taint chain where controlled data reaches a sink; <b class="k">Candidate:</b> a suspected risk needing manual review.</li>
          <li>The right panel shows the vulnerability type, code location and fix advice. The "Path ↔ Source" area below traces where data enters, which functions it passes through, and the final dangerous function; click a path node to locate and highlight the line in the source.</li>
        </ul>

        <h2>4. Recent Scans and "Clear History"</h2>
        <ul>
          <li>Click "🕘 Recent Scans" on the home page to open the history page. The last 100 scans are saved automatically, with target path, mode, time, confirmed and candidate counts; click an entry to rescan the same target.</li>
          <li><b class="k">"Clear History":</b> removes only the locally saved history list; <b class="k">it deletes no source code and does not change engine rules</b>; records are regenerated on the next scan.</li>
          <li>Pasted snippets are not persisted; only summary info is kept in history.</li>
        </ul>

        <h2>5. Rules / Browse</h2>
        <p>"Rules / Browse" at the top right lists all built-in detection rules, filterable by vulnerability category, showing what each rule detects, its level, and suggested fixes.</p>
        """
        html = html_en if _LANG == "en" else html_zh
        browser.setHtml(html)
        dl.addWidget(browser, stretch=1)

        close_btn = QPushButton(tr("关闭"))
        close_btn.setCursor(Qt.PointingHandCursor)
        close_btn.setStyleSheet(
            "QPushButton{background:rgba(212,160,23,0.16);border:1px solid #d4a017;"
            "border-radius:10px;padding:8px 18px;color:#f3c969;font-weight:700;}"
            "QPushButton:hover{background:rgba(212,160,23,0.28);}")
        close_btn.clicked.connect(dialog.accept)
        dl.addWidget(close_btn, alignment=Qt.AlignRight)

        dialog.exec()

    # ---------------- 设置模块（主题外观 + 自定义背景） ----------------

    def _save_bg_prefs(self):
        prefs = _load_theme_prefs()
        prefs["bg_dark"] = self._custom_bg_dark
        prefs["bg_light"] = self._custom_bg_light
        _save_theme_prefs(prefs)

    def _pick_bg(self):
        path, _ = QFileDialog.getOpenFileName(
            self, tr("选择背景图"), "", "图片 (*.png *.jpg *.jpeg *.bmp)")
        if not path:
            return
        self._custom_bg_dark = path
        self._custom_bg_light = path
        self._save_bg_prefs()
        self._apply_theme()

    def _reset_bg(self):
        self._custom_bg_dark = ""
        self._custom_bg_light = ""
        self._save_bg_prefs()
        self._apply_theme()

    def _apply_preset(self, fname):
        """选用内置背景候选图，深/浅主题共用同一张并即时应用。"""
        path = os.path.join(PRESET_DIR, fname)
        if not os.path.exists(path):
            return
        self._custom_bg_dark = path
        self._custom_bg_light = path
        self._save_bg_prefs()
        self._apply_theme()

    def _build_preset_grid(self):
        """内置背景缩略图全量网格，点击即应用并高亮选中。"""
        container = QWidget()
        grid = QGridLayout(container)
        grid.setContentsMargins(0, 0, 0, 0)
        grid.setSpacing(8)
        cols = 5
        buttons = []

        def _refresh():
            current = self._custom_bg_dark
            for btn, path in buttons:
                sel = current == path
                border = "#d4a017" if sel else self._theme["text_muted"]
                btn.setStyleSheet(
                    f"QPushButton{{border:2px solid {border};border-radius:6px;padding:0px;}}"
                    f"QPushButton:hover{{border-color:#d4a017;}}")

        for fname, _g in PRESET_BGS:
            path = os.path.join(PRESET_DIR, fname)
            btn = QPushButton()
            btn.setFixedSize(84, 56)
            btn.setCursor(Qt.PointingHandCursor)
            pm = QPixmap(path)
            if not pm.isNull():
                pm = pm.scaled(84, 56, Qt.KeepAspectRatioByExpanding,
                               Qt.SmoothTransformation)
                btn.setIcon(QIcon(pm))
                btn.setIconSize(pm.size())
            buttons.append((btn, path))
            btn.clicked.connect(
                lambda _=False, f=fname: (self._apply_preset(f), _refresh()))
            r, c = divmod(len(buttons) - 1, cols)
            grid.addWidget(btn, r, c)
        _refresh()
        return container

    def _open_settings(self):
        from PySide6.QtWidgets import QScrollArea
        dlg = QDialog(self)
        dlg.setWindowTitle(tr("设置"))
        root_lay = QVBoxLayout(dlg)
        root_lay.setSpacing(12)

        # 滚动区：设置项超出高度时可上下滑动，底部按钮栏固定在滚动区外
        scroll = QScrollArea()
        scroll.setWidgetResizable(True)
        scroll.setFrameShape(QFrame.NoFrame)
        scroll.setStyleSheet("QScrollArea{background:transparent;}")
        scroll_content = QWidget()
        s_lay = QVBoxLayout(scroll_content)
        s_lay.setContentsMargins(4, 4, 4, 4)
        s_lay.setSpacing(12)
        scroll.setWidget(scroll_content)
        root_lay.addWidget(scroll, stretch=1)

        def _collapsible(title, default_open=False):
            """可折叠小节：标题为入口，点击展开/收起内部表单。"""
            box = QFrame()
            v = QVBoxLayout(box)
            v.setContentsMargins(0, 0, 0, 0)
            v.setSpacing(0)
            head = QPushButton(("▾ " if default_open else "▸ ") + title)
            head.setFlat(True)
            head.setCursor(Qt.PointingHandCursor)
            head.setStyleSheet(
                "text-align:left;font-weight:600;padding:6px 2px;border:none;")
            body = QWidget()
            body_l = QVBoxLayout(body)
            body_l.setContentsMargins(8, 4, 8, 8)
            body_l.setSpacing(10)
            body.setVisible(default_open)
            open_state = default_open

            def _toggle():
                nonlocal open_state
                open_state = not open_state
                body.setVisible(open_state)
                head.setText(("▾ " if open_state else "▸ ") + title)

            head.clicked.connect(_toggle)
            v.addWidget(head)
            v.addWidget(body)
            return box, body_l

        # ===== 小节 A：外观与语言（即时生效）=====
        fast_box, fast_body_l = _collapsible(tr("外观与语言"), True)
        form_fast = QFormLayout()
        form_fast.setLabelAlignment(Qt.AlignLeft)
        fast_body_l.addLayout(form_fast)
        s_lay.addWidget(fast_box)

        theme_combo = QComboBox()
        theme_combo.setFixedWidth(180)
        theme_combo.addItem(tr("跟随时间（白天浅色 / 夜晚深色）"), "system")
        theme_combo.addItem(tr("浅色"), "light")
        theme_combo.addItem(tr("深色"), "dark")
        for i in range(theme_combo.count()):
            if theme_combo.itemData(i) == self._theme_mode:
                theme_combo.setCurrentIndex(i)
                break
        theme_combo.currentIndexChanged.connect(
            lambda: self._set_theme_mode(theme_combo.itemData(
                theme_combo.currentIndex())))
        form_fast.addRow(tr("外观主题"), theme_combo)

        fs_combo = QComboBox()
        fs_combo.setFixedWidth(180)
        for label, code in ((tr("小"), "small"), (tr("标准"), "standard"),
                            (tr("大"), "large"), (tr("特大"), "xlarge")):
            fs_combo.addItem(label, code)
        for i in range(fs_combo.count()):
            if fs_combo.itemData(i) == self._font_size:
                fs_combo.setCurrentIndex(i)
                break
        fs_combo.currentIndexChanged.connect(
            lambda: self._set_font_size(fs_combo.itemData(fs_combo.currentIndex())))
        form_fast.addRow(tr("字体大小"), fs_combo)

        inc_chk = QCheckBox(tr("无痕模式：本次会话不保存历史、缓存与忽略记录"))
        inc_chk.setChecked(self._incognito)
        inc_chk.toggled.connect(self._set_incognito)
        form_fast.addRow(tr("隐私"), inc_chk)

        # 提示音样式下拉 + 试听
        sound_row = QHBoxLayout()
        sound_combo = QComboBox()
        sound_combo.setFixedWidth(180)
        for code, zh, en in SOUND_STYLES:
            sound_combo.addItem(zh if _LANG == "zh" else en, code)
        for i in range(sound_combo.count()):
            if sound_combo.itemData(i) == self._sound_style:
                sound_combo.setCurrentIndex(i)
                break

        def _on_sound_style(idx):
            code = sound_combo.itemData(idx)
            self._sound_style = code
            _set_sound_style(code)

        sound_combo.currentIndexChanged.connect(_on_sound_style)
        sound_test_btn = QPushButton(tr("试听"))
        sound_test_btn.clicked.connect(
            lambda: self._play_wav(sound_combo.itemData(sound_combo.currentIndex())))
        sound_row.addWidget(sound_combo)
        sound_row.addWidget(sound_test_btn)
        sound_row.addStretch(1)
        sound_combo.setEnabled(self._sound_enabled)
        sound_test_btn.setEnabled(self._sound_enabled)

        sound_chk = QCheckBox(tr("提示音：扫描完成后播放提示音"))
        sound_chk.setChecked(self._sound_enabled)

        def _on_sound_toggle(flag):
            self._sound_enabled = bool(flag)
            _set_sound_enabled(flag)
            sound_combo.setEnabled(flag)
            sound_test_btn.setEnabled(flag)

        sound_chk.toggled.connect(_on_sound_toggle)
        form_fast.addRow(tr("提示音"), sound_chk)
        form_fast.addRow(tr("提示音样式"), sound_row)

        # 关闭主面板行为：最小化到托盘（默认）或直接退出程序
        close_box = QVBoxLayout()
        close_box.setSpacing(4)
        self._close_tray_radio = QRadioButton(tr("最小化到托盘，不退出程序"))
        self._close_quit_radio = QRadioButton(tr("退出程序"))
        close_box.addWidget(self._close_tray_radio)
        close_box.addWidget(self._close_quit_radio)
        if self._close_action == "quit":
            self._close_quit_radio.setChecked(True)
        else:
            self._close_tray_radio.setChecked(True)

        def _on_close_action():
            self._close_action = "quit" if self._close_quit_radio.isChecked() else "tray"
            _set_close_action(self._close_action)

        self._close_tray_radio.toggled.connect(_on_close_action)
        self._close_quit_radio.toggled.connect(_on_close_action)
        form_fast.addRow(tr("关闭主面板"), close_box)

        lang_combo = QComboBox()
        lang_combo.setFixedWidth(180)
        # 填充与恢复选中期间阻断信号，避免构造期误触发语言切换
        lang_combo.blockSignals(True)
        lang_combo.addItem(tr("中文"), "zh")
        lang_combo.addItem(tr("English"), "en")
        for i in range(lang_combo.count()):
            if lang_combo.itemData(i) == _LANG:
                lang_combo.setCurrentIndex(i)
                break
        lang_combo.blockSignals(False)
        lang_combo.currentIndexChanged.connect(
            lambda: self._apply_lang(
                lang_combo.itemData(lang_combo.currentIndex())))
        form_fast.addRow(tr("语言"), lang_combo)

        # ===== 小节 B：高级选项（重启后生效）=====
        rest_box, rest_body_l = _collapsible(tr("高级选项（重启后生效）"), False)
        form_rest = QFormLayout()
        form_rest.setLabelAlignment(Qt.AlignLeft)
        rest_body_l.addLayout(form_rest)
        s_lay.addWidget(rest_box)
        restart_changed = False

        workers_spin = QSpinBox()
        workers_spin.setRange(1, 8)
        workers_spin.setValue(self._workers)

        def _on_workers(v):
            nonlocal restart_changed
            self._workers = v
            _set_workers(v)
            restart_changed = True

        workers_spin.valueChanged.connect(_on_workers)
        form_rest.addRow(tr("并发进程数"), workers_spin)

        path_row = QHBoxLayout()
        rules_edit = QLineEdit()
        rules_edit.setText(self._rules_path)
        rules_edit.setPlaceholderText(tr("未选择（使用内置规则库）"))
        browse_btn = QPushButton(tr("浏览…"))

        def _browse_rules():
            p, _ = QFileDialog.getOpenFileName(
                dlg, tr("规则库路径"), "", tr("规则库文件 (*.json)"))
            if p:
                rules_edit.setText(p)

        def _on_rules_path():
            nonlocal restart_changed
            p = rules_edit.text().strip()
            self._rules_path = p
            _set_rules_path(p)
            self._invalidate_matcher_cache()
            restart_changed = True

        browse_btn.clicked.connect(_browse_rules)
        rules_edit.editingFinished.connect(_on_rules_path)
        path_row.addWidget(rules_edit)
        path_row.addWidget(browse_btn)
        form_rest.addRow(tr("规则库路径"), path_row)

        # ===== 自定义背景（折叠，默认收起，展开后才显示预设图）=====
        bg_toggle = QPushButton(tr("▸ 自定义背景"))
        bg_toggle.setFlat(True)
        bg_toggle.setCursor(Qt.PointingHandCursor)
        bg_toggle.setStyleSheet(
            f"text-align:left;font-weight:600;color:{self._theme['text_sub']};border:none;")
        bg_body = QWidget()
        body_l = QVBoxLayout(bg_body)
        body_l.setContentsMargins(0, 4, 0, 0)
        body_l.setSpacing(12)

        bg_lab = QLabel(self._custom_bg_dark or tr("默认（纯色：深色纯黑 / 浅色纯白）"))
        bg_lab.setWordWrap(True)
        bg_lab.setStyleSheet(f"color:{self._theme['text_muted']};font-size:12px;")
        bg_btn_row = QHBoxLayout()
        bg_pick = QPushButton(tr("选择图片…"))
        bg_reset = QPushButton(tr("恢复默认"))
        bg_pick.clicked.connect(self._pick_bg)
        bg_reset.clicked.connect(self._reset_bg)
        bg_btn_row.addWidget(bg_pick)
        bg_btn_row.addWidget(bg_reset)
        bg_btn_row.addStretch(1)
        body_l.addWidget(bg_lab)
        body_l.addLayout(bg_btn_row)
        body_l.addWidget(self._build_preset_grid())

        bg_open = False
        bg_body.setVisible(False)

        def _toggle_bg():
            nonlocal bg_open
            bg_open = not bg_open
            bg_body.setVisible(bg_open)
            bg_toggle.setText(tr("▾ 自定义背景") if bg_open else tr("▸ 自定义背景"))

        bg_toggle.clicked.connect(_toggle_bg)
        s_lay.addWidget(bg_toggle)
        s_lay.addWidget(bg_body)
        s_lay.addStretch(1)

        bottom = QHBoxLayout()
        reset_btn = QPushButton(tr("恢复默认设置"))
        reset_btn.clicked.connect(lambda: self._reset_to_defaults(dlg))
        bottom.addWidget(reset_btn)
        bottom.addStretch(1)
        close = QPushButton(tr("关闭"))
        close.setObjectName("primary")

        def _accept():
            if restart_changed:
                QMessageBox.information(dlg, tr("提示"),
                                        tr("以下设置将在重启软件后生效。"))
            dlg.accept()

        close.clicked.connect(_accept)
        bottom.addWidget(close)
        root_lay.addLayout(bottom)
        dlg.resize(600, 560)
        dlg.exec()

    def _open_workspace(self):
        """项目工作区：列出最近扫描过的目录项目，可切换并重新扫描。"""
        dlg = QDialog(self)
        dlg.setWindowTitle(tr("项目工作区"))
        lay = QVBoxLayout(dlg)
        lay.setSpacing(10)
        tip = QLabel(tr("以下为最近扫描过的项目目录，选中后可切换并重新扫描。"))
        tip.setStyleSheet(f"color:{self._theme['text_muted']};font-size:12px;")
        lay.addWidget(tip)

        lst = QListWidget()
        lst.setSpacing(4)
        projects = [h for h in reversed(self._history) if not h.get("source_mode")]
        if not projects:
            empty = QListWidgetItem(tr("暂无已保存的项目，先选择目录或粘贴代码开始扫描。"))
            empty.setFlags(Qt.NoItemFlags)
            lst.addItem(empty)
        for h in projects:
            title = h.get("label", "")
            sub = (tr("模式 ") + str(h.get('mode', '')) + " · " + str(h.get('time', ''))
                   + tr(" · 确证 ") + str(h.get('confirmed', 0)) + tr(" · 候选 ")
                   + str(h.get('candidates', 0)) + tr(" · 共 ") + str(h.get('total', 0)) + tr(" 条"))
            item = QListWidgetItem(f"{title}\n{sub}")
            item.setData(Qt.UserRole, h)
            item.setSizeHint(QSize(0, 56))
            lst.addItem(item)
        lay.addWidget(lst, stretch=1)

        btns = QHBoxLayout()
        btns.addStretch(1)
        close = QPushButton(tr("关闭"))
        close.clicked.connect(dlg.reject)
        open_btn = QPushButton(tr("打开并扫描"))
        open_btn.setObjectName("primary")

        def _open():
            cur = lst.currentItem()
            if cur and cur.data(Qt.UserRole):
                self._rescan_history(cur)
                dlg.accept()

        open_btn.clicked.connect(_open)
        lst.itemDoubleClicked.connect(
            lambda it: (self._rescan_history(it), dlg.accept()))
        btns.addWidget(close)
        btns.addWidget(open_btn)
        lay.addLayout(btns)
        dlg.resize(640, 420)
        dlg.exec()

    def _rescan_history(self, item):
        """点击记录：按历史目标重新进入对应模式并触发扫描。"""
        h = item.data(Qt.UserRole)
        if not h:
            return
        if h.get("source_mode"):
            # 粘贴代码记录：源码不持久化，回到粘贴页提示重新粘贴
            self._enter_mode(1)
            QMessageBox.information(self, tr("提示"), tr("粘贴代码的历史不再保留源码，请重新粘贴后扫描。"))
            return
        target = h.get("label", "")
        if not os.path.exists(target):
            QMessageBox.warning(self, tr("提示"), tr("目标已不存在：") + target)
            return
        self.target_edit.setText(target)
        self._enter_mode(0)
        self.start_scan_path()

    def _clear_path(self):
        self.target_edit.clear()

    def _clear_code(self):
        self.code_edit.clear()

    def browse(self):
        path = QFileDialog.getExistingDirectory(self, tr("选择目录"))
        if not path:
            file, _ = QFileDialog.getOpenFileName(self, tr("选择 Python 文件"), "", "Python (*.py)")
            path = file
        if path:
            self.target_edit.setText(path)

    def start_scan_path(self):
        target = self.target_edit.text().strip()
        if not target:
            QMessageBox.warning(self, tr("提示"), tr("请先选择目标文件或目录"))
            return
        if not os.path.exists(target):
            QMessageBox.warning(self, tr("提示"), tr("目标不存在：") + target)
            return
        self._launch_scan(target, self.mode_combo.currentText(), source_mode=False)

    def start_scan_source(self):
        code = self.code_edit.toPlainText().strip()
        if not code:
            QMessageBox.warning(self, tr("提示"), tr("请先粘贴要检测的 Python 代码"))
            return
        self._launch_scan(code, self.code_mode_combo.currentText(), source_mode=True)

    def _set_scanning_ui(self, scanning):
        """扫描进行中禁用触发控件，避免重复触发与线程堆积。"""
        self._scanning = scanning
        self.scan_path_btn.setEnabled(not scanning)
        self.scan_code_btn.setEnabled(not scanning)
        self.mode_combo.setEnabled(not scanning)
        self.code_mode_combo.setEnabled(not scanning)
        self.target_edit.setEnabled(not scanning)
        self.code_edit.setEnabled(not scanning)
        # 控制台只在扫描进行中露出，结束后自动隐藏，平时不占位
        if hasattr(self, "console_frame"):
            self.console_frame.setVisible(scanning)

    def _set_busy(self, busy):
        """忙碌指示：等待光标 + 主按钮文案，让用户明确知道任务在跑。"""
        from PySide6.QtCore import Qt as _Qt
        if busy:
            self.setCursor(_Qt.WaitCursor)
            self.scan_code_btn.setText(tr("扫描中…"))
            self.scan_path_btn.setText(tr("扫描中…"))
        else:
            self.unsetCursor()
            self.scan_code_btn.setText(tr("扫描这段代码"))
            self.scan_path_btn.setText(tr("开始扫描"))

    def _launch_scan(self, target, mode, source_mode):
        # 上一次扫描尚未结束：直接拒绝重复触发，避免多线程堆积与对象悬空。
        if self._scanning:
            self.status_label.setText(tr("上一次扫描尚未完成，请稍候…"))
            return

        # 记录本次扫描上下文，供完成后写入历史
        self._scan_ctx = {"target": target, "mode": mode, "source_mode": source_mode}

        self.status_label.setText(tr("准备扫描…"))
        self.list_widget.clear()
        self.detail_text.clear()
        self.dag_scene.clear()
        self.source_view.clear()
        self.findings = []
        self._sca = {"deps": [], "hits": []}
        self._scan_files = []
        self._pending_nodes = []
        self._visible_rows = []
        self.stats_bar.setText(tr("就绪"))
        self._console_clear()
        self._console_set_progress(0, 0, tr("准备扫描…"))
        for w in self._stat_badges:
            self.badge_row.removeWidget(w)
            w.deleteLater()
        self._stat_badges = []
        self.search_edit.clear()
        self.level_combo.blockSignals(True)
        self.level_combo.setCurrentText("全部级别")
        self.level_combo.blockSignals(False)

        self._set_scanning_ui(True)
        self._set_busy(True)

        matcher = self._get_matcher(mode)
        alerts = self._active_custom_alerts()
        # 旧线程引用先解绑信号，避免悬挂槽函数
        self._detach_worker()
        self.worker = ScanWorker(target, mode, matcher, source_mode=source_mode,
                                 custom_alerts=alerts, incognito=self._incognito,
                                 rules_path=self._rules_path)
        self.worker.scaReady.connect(self._on_sca_ready)
        self.worker.logReady.connect(self._console_append)
        self.worker.progressReady.connect(self._console_set_progress)
        self.worker.finished.connect(self.on_scan_done)
        self.worker.start()

    def _detach_worker(self):
        """断开旧 worker 的信号连接并释放引用，不等待其退出。"""
        if self.worker is not None:
            try:
                self.worker.scaReady.disconnect()
                self.worker.logReady.disconnect()
                self.worker.progressReady.disconnect()
                self.worker.finished.disconnect()
            except (RuntimeError, TypeError):
                pass
            self.worker = None

    def _cleanup_worker(self):
        """线程收尾：释放引用并恢复控件，幂等可重复调用。"""
        self._detach_worker()
        self._set_scanning_ui(False)
        self._set_busy(False)

    def on_scan_done(self, findings, error, files=None):
        # 防重入：线程信号重复触发时只处理一次
        self._cleanup_worker()

        if error:
            # 出错时清空上一次残留的结果，避免旧列表 / 详情 / 路径误导本次判断
            self.findings = []
            self._scan_files = []
            self._visible_rows = []
            self.detail_text.clear()
            self._reset_compare()
            self._refresh_list()
            self._render_stat_badges({lv: 0 for lv in ("严重", "高", "中", "低")}, 0)
            self.status_label.setText(tr("扫描出错：") + error)
            QMessageBox.critical(self, tr("扫描出错"), error)
            return

        findings = findings or []
        for f in findings:
            f["ignored"] = self._is_whitelisted(f)
            f["status"] = self._status_of(f)
        self.findings = findings
        self._scan_files = files or []
        self._refresh_sca_view()
        self.view_stack.setCurrentIndex(self._page_result)
        active = [f for f in findings if f.get("status") == "open"]
        ignored_n = len(findings) - len(active)
        confirmed = [f for f in active if not f.get("candidate")]
        candidates = [f for f in active if f.get("candidate")]
        # 写入历史记录（不计已忽略项）
        ctx = getattr(self, "_scan_ctx", None)
        if ctx:
            self._append_history(ctx["target"], ctx["mode"], ctx["source_mode"],
                                 len(active), len(confirmed), len(candidates))
        ignore_tail = tr("，已忽略 ") + str(ignored_n) + tr(" 条") if ignored_n else ""
        self.status_label.setText(
            tr("完成：") + tr("确证 ") + str(len(confirmed)) + tr(" 条，候选 ")
            + str(len(candidates)) + tr(" 条，共 ") + str(len(active)) + tr(" 条") + ignore_tail)
        # 扫描成功完成：按设置播放提示音
        self._play_done_sound()

        # 刷新类型下拉选项（去重，保持“全部类型”在首位）
        types = sorted({f.get("vuln", "") for f in active if f.get("vuln")})
        self.type_combo.blockSignals(True)
        self.type_combo.clear()
        self.type_combo.addItem(tr("全部类型"), "__all__")
        for v in types:
            self.type_combo.addItem(tr(v), v)
        self.type_combo.blockSignals(False)

        # 统计概览：彩色级别徽章（不计已忽略项）
        cnt = {lv: 0 for lv in ("严重", "高", "中", "低")}
        for f in active:
            cnt[f.get("level", "低")] = cnt.get(f.get("level", "低"), 0) + 1
        cand = len(candidates)
        self._render_stat_badges(cnt, cand)
        self._render_dashboard(active)

        if not findings:
            self.detail_text.setHtml(
                '<div style="color:#8fa3c8;text-align:center;padding:48px 24px;font-size:13px;">'
                '<div style="font-weight:600;margin-bottom:6px;">' + tr("未检测到风险项") + '</div>'
                '<div style="font-size:12px;color:#5a6b8c;">' + tr("当前目标未命中任何规则，请检查扫描范围与模式") + '</div>'
                '</div>')
            self._reset_compare()
            self._refresh_list()
            return

        self._refresh_list()
        # 自动展开首条（确证优先）；若全部被过滤/忽略，则清空旧详情与路径，避免残留
        if self._visible_rows:
            self._show_detail_by_idx(self._visible_rows[0])
        else:
            self.detail_text.setHtml(
                '<div style="color:#8fa3c8;text-align:center;padding:48px 24px;font-size:13px;">'
                '<div style="font-weight:600;margin-bottom:6px;">' + tr("无匹配结果") + '</div>'
                '<div style="font-size:12px;color:#5a6b8c;">' + tr("调整级别、类型或搜索关键词") + '</div>'
                '</div>')
            self._reset_compare()
            self._current_finding = None
            self._current_idx = None

    def _render_stat_badges(self, cnt, cand):
        """顶部统计：按级别渲染彩色计数徽章，无命中的级别不显示。"""
        # 清理旧徽章
        for w in self._stat_badges:
            self.badge_row.removeWidget(w)
            w.deleteLater()
        self._stat_badges = []
        order = ("严重", "高", "中", "低")
        for lv in order:
            n = cnt.get(lv, 0)
            if n <= 0:
                continue
            fg, bg = LEVEL_BADGE.get(lv, ("#94a3b8", "#1e2430"))
            badge = QLabel(tr(lv) + " " + str(n))
            badge.setAlignment(Qt.AlignCenter)
            badge.setStyleSheet(
                f"background-color:{bg};color:{fg};border-radius:6px;"
                f"padding:3px 10px;font-size:12px;font-weight:700;")
            self.badge_row.addWidget(badge)
            self._stat_badges.append(badge)
        if cand > 0:
            badge = QLabel(tr("候选 ") + str(cand))
            badge.setAlignment(Qt.AlignCenter)
            badge.setStyleSheet(
                "background-color:#1e2430;color:#94a3b8;border-radius:6px;"
                "padding:3px 10px;font-size:12px;font-weight:600;")
            self.badge_row.addWidget(badge)
            self._stat_badges.append(badge)

    # ---------- 过滤与列表重建 ----------

    def _filtered_findings(self):
        """按级别 / 类型 / 关键词过滤，返回 (原始索引, finding) 列表。"""
        level = self.level_combo.currentData()
        vuln = self.type_combo.currentData()
        kw = self.search_edit.text().strip().lower()
        out = []
        for idx, f in enumerate(self.findings):
            if level != "__all__" and f.get("level", "低") != level:
                continue
            if vuln != "__all__" and f.get("vuln", "") != vuln:
                continue
            if kw:
                blob = " ".join(str(f.get(k, "")) for k in
                                ("label", "code", "file", "vuln", "advice")).lower()
                if kw not in blob:
                    continue
            out.append((idx, f))
        return out

    # ---------- 结果文件列表 ----------

    @staticmethod
    def _max_level(levels):
        if not levels:
            return "低"
        return min(levels, key=lambda lv: LEVEL_RANK.get(lv, 9))

    @staticmethod
    def _is_cross_file(f):
        """该 finding 是否为跨文件 / 跨函数链路：判定来自跨函数确证，或路径含 cross 节点。"""
        if "跨函数" in str(f.get("provenance", "")):
            return True
        return any(n.get("kind") == "cross" for n in (f.get("path") or []))

    def _file_status(self, rel):
        """聚合某文件下所有 finding 的状态，返回 (标签, 颜色, 是否归档)。"""
        statuses = [f.get("status", "open") for f in self.findings
                    if f.get("file", "") == rel]
        if not statuses:
            return "", None, False
        if all(s == "open" for s in statuses):
            return "", None, False
        if all(s == "fixed" for s in statuses):
            return "已修复", STATUS_COLORS["fixed"], True
        if all(s == "false_positive" for s in statuses):
            return "误报", STATUS_COLORS["false_positive"], True
        if all(s == "ignored" for s in statuses):
            return "已忽略", STATUS_COLORS["ignored"], True
        # 混合归档：按 已修复 > 误报 > 已忽略 取代表标签
        for s, label, color in (
                ("fixed", "已修复", STATUS_COLORS["fixed"]),
                ("false_positive", "误报", STATUS_COLORS["false_positive"]),
                ("ignored", "已忽略", STATUS_COLORS["ignored"])):
            if s in statuses:
                return label, color, True
        return "", None, False

    def _group_row(self, depth, arrow, icon, name, count, level, name_color,
                   archived=False, tag_text="", tag_color=None, cross=False):
        """目录/文件分组行：缩进 + 箭头 + 图标 + 名称 + 状态徽章 + 级别色点 + 计数。"""
        row = QWidget()
        lay = QHBoxLayout(row)
        lay.setContentsMargins(10 + depth * 16, 4, 10, 4)
        lay.setSpacing(6)
        tm = self._theme
        if arrow:
            ar = QLabel(arrow)
            ar.setStyleSheet(
                f"color:{tm['text_muted']};font-size:11px;background:transparent;")
            lay.addWidget(ar)
        ic = QLabel(icon)
        ic.setStyleSheet("background:transparent;")
        lay.addWidget(ic)
        nm = QLabel(name)
        nm.setMinimumWidth(0)
        nm.setSizePolicy(QSizePolicy.Preferred, QSizePolicy.Fixed)
        nm.setToolTip(name)
        nm_color = tm["text_muted"] if archived else name_color
        nm.setStyleSheet(
            f"color:{nm_color};font-size:12.5px;font-weight:600;background:transparent;")
        lay.addWidget(nm, stretch=1)
        if tag_text:
            tc = tag_color or tm["text_muted"]
            tag = QLabel(tag_text)
            tag.setStyleSheet(
                f"color:{tc};font-size:10.5px;font-weight:700;"
                f"border:1px solid {tc}80;border-radius:6px;"
                f"padding:2px 8px;background:{tc}26;")
            lay.addWidget(tag)
        if cross:
            ctag = QLabel(tr("跨文件"))
            ctag.setStyleSheet(
                "color:#d97706;font-size:10.5px;font-weight:700;"
                "border:1px solid #d9770680;border-radius:6px;"
                "padding:2px 8px;background:#d9770626;")
            lay.addWidget(ctag)
        lv_color = LEVEL_COLORS.get(level, QColor("#64748b")).name()
        dot = QLabel("●")
        dot.setStyleSheet(f"color:{lv_color};font-size:9px;background:transparent;")
        lay.addWidget(dot)
        ct = QLabel(str(count))
        ct.setStyleSheet(
            f"color:{tm['text_muted']};font-size:11.5px;font-weight:700;background:transparent;")
        lay.addWidget(ct)
        return row

    def _append_node(self, node):
        """向列表追加一个文件节点。"""
        kind = node[0]
        if kind == "file":
            _, depth, name, count, maxlv, rel, archived, tag_text, tag_color, has_cross = node
            name_color = LEVEL_COLORS.get(maxlv, QColor("#64748b")).name()
            file_widget = self._group_row(
                depth, "", "📄", name, count, maxlv, name_color,
                archived=archived, tag_text=tag_text, tag_color=tag_color,
                cross=has_cross)
            file_item = QListWidgetItem()
            file_item.setSizeHint(file_widget.sizeHint())
            file_item.setData(Qt.UserRole, "file")
            file_item.setData(Qt.UserRole + 1, rel)
            self.list_widget.addItem(file_item)
            self.list_widget.setItemWidget(file_item, file_widget)

    def _pump_list(self):
        """分批把待渲染节点追加到列表，避免一次性长阻塞主线程。"""
        if not self._pending_nodes:
            for i in range(self.list_widget.count()):
                it = self.list_widget.item(i)
                if it.data(Qt.UserRole) == "file":
                    self._show_file_findings(it.data(Qt.UserRole + 1))
                    break
            return
        batch = self._pending_nodes[:30]
        del self._pending_nodes[:30]
        for node in batch:
            self._append_node(node)
        QTimer.singleShot(0, self._pump_list)

    def _refresh_list(self):
        """按当前过滤条件，平铺重建左侧结果列表：只列有风险的文件。"""
        self.list_widget.blockSignals(True)
        self.list_widget.clear()
        self._pending_nodes = []
        rows = self._filtered_findings()
        # 已确证项排在候选之前；同级按严重程度排序，便于优先查看真实风险
        rows.sort(key=lambda ix_f: (1 if ix_f[1].get("candidate") else 0,
                                    LEVEL_RANK.get(ix_f[1].get("level", "低"), 9)))
        self._visible_rows = [idx for idx, _ in rows]

        if not self.findings:
            self._add_empty_item(tr("暂无发现项"), tr("选择文件或目录后开始扫描"))
            self.list_widget.blockSignals(False)
            return

        if not rows:
            self._add_empty_item(tr("无匹配结果"), tr("调整级别、类型或搜索关键词"))
            self.list_widget.blockSignals(False)
            return

        # 按文件路径聚合，每个文件一条记录
        groups = {}
        for idx, f in rows:
            rel = f.get("file", "")
            groups.setdefault(rel, []).append((idx, f))

        nodes = []
        for rel, items in groups.items():
            fname = rel.split("/")[-1] if rel else tr("未知文件")
            maxlv = self._max_level([f.get("level", "低") for _, f in items])
            tag_text, tag_color, archived = self._file_status(rel)
            has_cross = any(self._is_cross_file(f) for _, f in items)
            nodes.append(("file", 0, fname, len(items), maxlv, rel,
                          archived, tag_text, tag_color, has_cross))
        # 严重级别靠前，同级按文件名排序
        nodes.sort(key=lambda n: (LEVEL_RANK.get(n[4], 9), n[2]))
        self._pending_nodes = nodes
        self.list_widget.blockSignals(False)
        QTimer.singleShot(0, self._pump_list)

    def _on_result_item_clicked(self, item):
        """文件条目点击：加载右侧详情。"""
        if item is None:
            return
        if item.data(Qt.UserRole) == "file":
            self._show_file_findings(item.data(Qt.UserRole + 1))

    def _show_file_findings(self, rel):
        """点击文件节点：优先展示该文件下的已确证风险，其次才是候选。"""
        matched = [idx for idx in self._visible_rows
                   if self.findings[idx].get("file", "") == rel]
        if not matched:
            return
        confirmed = [i for i in matched if not self.findings[i].get("candidate")]
        pick = confirmed[0] if confirmed else matched[0]
        self._show_detail_by_idx(pick)

    def _sync_list_selection(self, src_idx):
        """左侧列表高亮并滚动到当前详情所属文件条目（屏蔽点击信号，避免回环）。"""
        target_rel = ""
        if src_idx is not None and 0 <= src_idx < len(self.findings):
            target_rel = self.findings[src_idx].get("file", "")
        self.list_widget.blockSignals(True)
        found = None
        for i in range(self.list_widget.count()):
            it = self.list_widget.item(i)
            if it.data(Qt.UserRole) == "file" and it.data(Qt.UserRole + 1) == target_rel:
                found = it
                break
        if found is not None:
            self.list_widget.setCurrentItem(found)
            self.list_widget.scrollToItem(found)
        else:
            self.list_widget.clearSelection()
        self.list_widget.blockSignals(False)

    def _refresh_row_after_status(self, rel):
        """局部刷新单个文件条目的状态徽章/置灰，保留滚动位置与选中。"""
        if not rel:
            return
        tag_text, tag_color, archived = self._file_status(rel)
        levels = [f.get("level", "低") for f in self.findings if f.get("file", "") == rel]
        maxlv = self._max_level(levels)
        name_color = LEVEL_COLORS.get(maxlv, QColor("#64748b")).name()
        count = sum(1 for f in self.findings if f.get("file", "") == rel)
        has_cross = any(self._is_cross_file(f) for f in self.findings
                        if f.get("file", "") == rel)
        fname = rel.split("/")[-1] if rel else "未知文件"
        w = self._group_row(
            0, "", "📄", fname, count, maxlv, name_color,
            archived=archived, tag_text=tag_text, tag_color=tag_color,
            cross=has_cross)
        for i in range(self.list_widget.count()):
            it = self.list_widget.item(i)
            if it.data(Qt.UserRole) == "file" and it.data(Qt.UserRole + 1) == rel:
                it.setSizeHint(w.sizeHint())
                self.list_widget.setItemWidget(it, w)
                return

    def _refresh_active_summary(self):
        """按最新状态重算顶部摘要文字与级别计数徽章。"""
        active = [f for f in self.findings if f.get("status") == "open"]
        ignored_n = len(self.findings) - len(active)
        confirmed = [f for f in active if not f.get("candidate")]
        candidates = [f for f in active if f.get("candidate")]
        ignore_tail = tr("，已忽略 ") + str(ignored_n) + tr(" 条") if ignored_n else ""
        self.status_label.setText(
            tr("完成：") + tr("确证 ") + str(len(confirmed)) + tr(" 条，候选 ")
            + str(len(candidates)) + tr(" 条，共 ") + str(len(active)) + tr(" 条") + ignore_tail)
        cnt = {lv: 0 for lv in ("严重", "高", "中", "低")}
        for f in active:
            cnt[f.get("level", "低")] = cnt.get(f.get("level", "低"), 0) + 1
        self._render_stat_badges(cnt, len(candidates))

    def _add_empty_item(self, title, sub):
        """列表空态：居中标题 + 副标题提示。"""
        holder = QWidget()
        lay = QVBoxLayout(holder)
        lay.setContentsMargins(16, 40, 16, 40)
        lay.setSpacing(6)
        t = QLabel(title)
        t.setAlignment(Qt.AlignCenter)
        t.setStyleSheet("font-size:13px;font-weight:600;color:#8fa3c8;background:transparent;")
        s = QLabel(sub)
        s.setAlignment(Qt.AlignCenter)
        s.setStyleSheet("font-size:12px;color:#5a6b8c;background:transparent;")
        lay.addWidget(t)
        lay.addWidget(s)
        item = QListWidgetItem()
        item.setSizeHint(holder.sizeHint())
        self.list_widget.addItem(item)
        self.list_widget.setItemWidget(item, holder)

    def closeEvent(self, event):
        """关闭主面板：按偏好最小化到托盘，或退出程序；退出前收尾后台线程。"""
        if self._close_action == "tray":
            # 最小化到托盘：不关闭进程，仅隐藏主窗口
            event.ignore()
            self.hide()
            self._show_tray_notice()
            return
        # 退出程序：请求后台线程停止并等待收尾，避免线程残留
        if self.worker is not None:
            self.worker.request_stop()
            if self.worker.isRunning():
                self.worker.wait(1500)
            if self.worker.isRunning():
                self.worker.wait(1500)
            self.worker.deleteLater()
            self.worker = None
        super().closeEvent(event)

    def _setup_tray(self):
        """创建系统托盘图标与右键菜单；环境不支持时静默降级。"""
        self._tray = None
        try:
            from PySide6.QtWidgets import QSystemTrayIcon, QMenu
            if not QSystemTrayIcon.isSystemTrayAvailable():
                return
            self._tray = QSystemTrayIcon(self)
            self._tray.setToolTip(tr("码盾 Mashield"))
            menu = QMenu()
            act_show = menu.addAction(tr("打开主面板"))
            act_show.triggered.connect(self._show_from_tray)
            act_quit = menu.addAction(tr("退出程序"))
            act_quit.triggered.connect(self._quit_from_tray)
            self._tray.setContextMenu(menu)
            self._tray.activated.connect(self._on_tray_activated)
            self._tray.show()
        except Exception:
            self._tray = None

    def _show_from_tray(self):
        """从托盘恢复主窗口并置顶。"""
        self.showNormal()
        self.raise_()
        self.activateWindow()

    def _on_tray_activated(self, reason):
        """单击 / 双击托盘图标恢复主窗口。"""
        from PySide6.QtWidgets import QSystemTrayIcon
        if reason in (QSystemTrayIcon.Trigger, QSystemTrayIcon.DoubleClick):
            self._show_from_tray()

    def _quit_from_tray(self):
        """托盘菜单退出：临时按退出流程关闭主窗口。"""
        self._close_action = "quit"
        self.close()

    def _show_tray_notice(self):
        """最小化到托盘后给一次轻提示；无托盘环境静默。"""
        if getattr(self, "_tray", None) is not None:
            try:
                self._tray.showMessage(
                    tr("码盾"), tr("已最小化到托盘，程序仍在后台运行。"))
            except Exception:
                pass

    def show_detail(self, row):
        """兼容旧的按行号调用：映射到当前可见行。"""
        if 0 <= row < len(self._visible_rows):
            self._show_detail_by_idx(self._visible_rows[row])

    def _show_detail_by_idx(self, src_idx):
        if src_idx is None or src_idx >= len(self.findings):
            return
        f = self.findings[src_idx]
        if not f:
            return
        level = f.get("level", "-")
        level_color = LEVEL_COLORS.get(level, "#64748b").name()
        provenance = f.get("provenance", "")
        candidate = tr("候选（污点未到达）") if f.get("candidate") else tr("确证")
        status = f.get("status", "open")

        def _row(k, v):
            return f'<div style="margin:3px 0;"><span style="color:#8fa3c8;">{k}</span>　<span style="color:#e6ecf7;">{v}</span></div>'

        badge_color = STATUS_COLORS.get(status, "#64748b")
        badge = (f'<span style="margin:0 8px 0 0;padding:2px 10px;border-radius:10px;'
                 f'font-size:11px;font-weight:700;color:{badge_color};'
                 f'background:{badge_color}26;border:1px solid {badge_color}80;">'
                 f'{tr(STATUS_LABELS.get(status, status))}</span>')
        cross_badge = ""
        if self._is_cross_file(f):
            cross_badge = ('<span style="margin:0 8px 0 0;padding:2px 10px;border-radius:10px;'
                           'font-size:11px;font-weight:700;color:#d97706;'
                           'background:#d9770626;border:1px solid #d9770680;">'
                           + tr("跨文件") + '</span>')
        badge_row = f'<div style="margin-top:6px;">{badge}{cross_badge}</div>' if (badge or cross_badge) else ""
        html = [
            f'<div style="font-size:15px;font-weight:700;color:{level_color};">● [{level}] {f.get("vuln", "")}</div>',
            badge_row,
            f'<div style="color:#8fa3c8;margin-top:2px;">{f.get("label", "")}</div>',
            '<div style="margin:12px 0 4px;color:#c3d2ea;font-weight:600;font-size:12px;">' + tr("基本信息") + '</div>',
            _row(tr("规则"), f.get("rule_id", "")),
            _row(tr("位置"), f"{f.get('file', '')} : {f.get('line', '-')}"),
            _row(tr("判定"), f"{provenance} ({candidate})"),
            _row(tr("档位"), f.get("confidence", "-")),
            _row(tr("状态"), tr(STATUS_LABELS.get(status, status))),
            '<div style="margin:12px 0 4px;color:#c3d2ea;font-weight:600;font-size:12px;">' + tr("代码") + '</div>',
            f'<div style="background:#131b2c;border:1px solid #2c3e5e;border-left:3px solid {level_color};padding:9px 11px;border-radius:8px;color:#e6ecf7;font-family:Consolas,monospace;font-size:12.5px;line-height:1.55;">{self._esc(f.get("code", ""))}</div>',
            '<div style="margin:12px 0 4px;color:#c3d2ea;font-weight:600;font-size:12px;">' + tr("修复建议") + '</div>',
            f'<div style="color:#aebfe0;line-height:1.6;">{self._esc(f.get("advice", "")) or "—"}</div>',
        ]
        self.detail_text.setHtml("".join(html))
        self._sync_detail_height()
        self._show_compare(f)
        self._current_finding = f
        self._current_idx = src_idx
        self._refresh_detail_nav()
        self._update_ignore_btn()
        self._sync_list_selection(src_idx)

    def _sync_detail_height(self):
        """详情正文关闭内部滚动后，按文档内容高度自适应撑高，交由页面级滚动浏览。"""
        try:
            doc = self.detail_text.document()
            h = doc.size().height()
            self.detail_text.setFixedHeight(max(120, int(h) + 18))
        except Exception:
            pass

    def _refresh_detail_nav(self):
        """刷新上一条/下一条可用性、位置标签与状态按钮态。"""
        rows = self._visible_rows
        if self._current_idx is not None and rows:
            try:
                pos = rows.index(self._current_idx) + 1
                self.pos_label.setText(f"{pos}/{len(rows)}")
            except ValueError:
                self.pos_label.setText(f"-/{len(rows)}")
            self.prev_btn.setEnabled(True)
            self.next_btn.setEnabled(True)
        else:
            self.pos_label.setText("")
            self.prev_btn.setEnabled(False)
            self.next_btn.setEnabled(False)
        f = self._current_finding
        if not f:
            self.status_detail_label.setText("")
            for b in (self.fixed_btn, self.fp_btn, self.reopen_btn):
                b.setEnabled(False)
            return
        status = f.get("status", "open")
        sc = STATUS_COLORS.get(status, "#64748b")
        self.status_detail_label.setStyleSheet(f"color:{sc};font-size:12px;font-weight:600;")
        self.status_detail_label.setText(tr("当前状态：") + tr(STATUS_LABELS.get(status, status)))
        self.fixed_btn.setEnabled(status != "fixed")
        self.fp_btn.setEnabled(status != "false_positive")
        self.reopen_btn.setEnabled(status != "open")

    def _goto_relative(self, delta):
        """在当前可见列表内上下切换，边界回绕。"""
        rows = self._visible_rows
        if not rows or self._current_idx is None:
            return
        try:
            pos = rows.index(self._current_idx)
        except ValueError:
            pos = 0
        nxt = (pos + delta) % len(rows)
        self._show_detail_by_idx(rows[nxt])

    def _mark_status(self, status):
        f = self._current_finding
        if not f:
            return
        self._set_status(f, status)
        # 忽略态与白名单联动：标记非忽略状态时若在白名单则移除
        if status != "ignored" and f.get("ignored"):
            for w in list(self._whitelist):
                if self._wl_match(f, w):
                    self._remove_whitelist(w["id"])
            f["ignored"] = False
        self._refresh_row_after_status(f.get("file", ""))
        self._refresh_active_summary()
        self._refresh_detail_nav()
        self._update_ignore_btn()

    def _update_ignore_btn(self):
        f = self._current_finding
        if not f:
            self.ignore_btn.setEnabled(False)
            return
        self.ignore_btn.setEnabled(True)
        self.ignore_btn.setText(tr("恢复此条") if f.get("ignored") else tr("忽略此条"))

    def _toggle_ignore_current(self):
        f = self._current_finding
        if not f:
            return
        if f.get("ignored"):
            for w in list(self._whitelist):
                if self._wl_match(f, w):
                    self._remove_whitelist(w["id"])
            f["ignored"] = False
            self._set_status(f, "open")
        else:
            from PySide6.QtWidgets import QInputDialog
            reason, ok = QInputDialog.getText(
                self, tr("忽略此条"), tr("可填写忽略理由（可选，将记录到白名单）："))
            self._add_whitelist(f, reason.strip())
            f["ignored"] = True
            self._set_status(f, "ignored")
        self._refresh_row_after_status(f.get("file", ""))
        self._refresh_active_summary()
        self._refresh_detail_nav()
        self._update_ignore_btn()

    def _copy_to_clipboard(self, text):
        from PySide6.QtWidgets import QApplication as _QA
        _QA.clipboard().setText(text or "")

    def _copy_code(self):
        if self._current_finding:
            self._copy_to_clipboard(self._current_finding.get("code", ""))

    def _copy_advice(self):
        if self._current_finding:
            self._copy_to_clipboard(self._current_finding.get("advice", ""))

    @staticmethod
    def _esc(s):
        return _esc_html(s)

    # ---------- 污点路径 ↔ 源码对照 ----------

    def _reset_compare(self):
        """清空路径对照面板。"""
        self.dag_scene.clear()
        self.source_view.clear()
        self.compare_note.setText("")
        self._dag_node_items = []

    def _show_compare(self, f):
        """根据当前漏洞加载路径链与源码对照。"""
        path = f.get("path", []) or []
        if not path:
            self._reset_compare()
            return

        self._render_dag(path)

        # 定位行：优先 sink 节点，其次漏洞自身行号
        target_line = f.get("line")
        for n in path:
            if n.get("kind") == "sink":
                target_line = n.get("line") or target_line
                break

        code, err = self._read_source(f)
        if err:
            self.source_view.setPlainText(err)
        elif code:
            self.source_view.load_code(code, target_line)
        else:
            self.source_view.setPlainText(tr("（无可显示的源码）"))

        has_cross = any(n.get("kind") == "cross" for n in path)
        if has_cross:
            self.compare_note.setText(
                tr("橙色 cross 节点表示函数间调用；当前已支持项目内模块 / 文件间的污点传播，"
                   "但反射调用、动态导入、回调注册等间接调用未纳入追踪。"))
        else:
            self.compare_note.setText(
                tr("污点路径限定在当前文件内分析。"))

    def _render_dag(self, path):
        """绘制路径节点链，保存节点引用供点击选中。"""
        self.dag_scene.clear()
        self.dag_view.resetTransform()
        self._dag_node_items = self._paint_dag(self.dag_scene, self.dag_view, path)
        self.dag_view.setSceneRect(self.dag_scene.itemsBoundingRect())

    @staticmethod
    def _paint_dag(scene, view, path):
        """把一条路径链绘制到指定场景，返回节点项列表（主视图与大图弹窗复用）。"""
        y = 0
        items = []
        for node in path:
            item = PathNodeItem(node, x=20, y=y)
            scene.addItem(item)
            items.append(item)
            y += 80
        for a, b in zip(items, items[1:]):
            scene.addLine(
                a.x() + a.w / 2, a.y() + a.h,
                b.x() + b.w / 2, b.y(),
                QPen(QColor("#cbd5e1"), 1.5),
            )
        return items

    def _open_path_dialog(self):
        """独立大图窗口：把当前污点路径链放大展示，可缩放、平移。"""
        path = (self._current_finding or {}).get("path", []) or []
        if not path:
            return
        existing = getattr(self, "_path_dialog", None)
        if existing is not None:
            existing.show()
            existing.raise_()
            existing.activateWindow()
            return
        dialog = QDialog(self)
        dialog.setWindowTitle(tr("污点路径 · 大图"))
        dialog.resize(720, 560)
        dialog.setStyleSheet(f"QDialog{{background:{self._theme['window']};}}")
        lay = QVBoxLayout(dialog)
        lay.setContentsMargins(16, 14, 16, 16)
        note = QLabel(tr("Ctrl + 滚轮缩放，按住拖拽平移；点击节点可在源码中定位。"))
        note.setStyleSheet(f"color:{self._theme['text_muted']};font-size:11px;")
        lay.addWidget(note)
        view = DagView()
        scene = QGraphicsScene()
        view.setScene(scene)
        view.setRenderHint(QPainter.Antialiasing)
        view.setDragMode(QGraphicsView.ScrollHandDrag)
        view.setTransformationAnchor(QGraphicsView.AnchorUnderMouse)
        view.nodeClicked.connect(self._on_dag_node_clicked)
        self._paint_dag(scene, view, path)
        view.setSceneRect(scene.itemsBoundingRect())
        view.fitInView(scene.itemsBoundingRect(), Qt.KeepAspectRatio)
        lay.addWidget(view, stretch=1)
        self._path_dialog = dialog
        dialog.show()

    def _on_dag_node_clicked(self, node):
        """点击路径节点：选中并在源码面板定位到对应行。"""
        for item in self._dag_node_items:
            item.selected = item.node is node
            item.update()
        self.source_view.goto_line(node.get("line"))

    def _read_source(self, finding):
        """读取漏洞对应源码：粘贴模式取缓存源码；文件模式回磁盘读取。"""
        ctx = getattr(self, "_scan_ctx", None) or {}
        if ctx.get("source_mode"):
            return ctx.get("target", ""), None
        target = ctx.get("target", "") or ""
        rel = str(finding.get("file", "")).replace("/", os.sep)
        root = os.path.dirname(target) if os.path.isfile(target) else target
        path = os.path.join(root, rel) if root else rel
        try:
            with open(path, "r", encoding="utf-8", errors="replace") as fh:
                return fh.read(), None
        except Exception:
            return None, f"无法读取源码：{finding.get('file', '')}（文件可能已移动或删除）"


# =========================================================
# 入口
# =========================================================

def _install_excepthook(app, win):
    """全局未捕获异常兜底：写入 stderr 并弹窗提示，避免静默闪退。"""
    import traceback

    def _handler(exc_type, exc_value, exc_tb):
        if issubclass(exc_type, KeyboardInterrupt):
            sys.__excepthook__(exc_type, exc_value, exc_tb)
            return
        traceback.print_exception(exc_type, exc_value, exc_tb)
        try:
            QMessageBox.critical(
                win, tr("程序异常"),
                tr("出现未处理的异常：") + f"{exc_type.__name__}: {exc_value}\n"
                + tr("详情已输出到终端，本次操作已终止，其余功能不受影响。"))
        except Exception:
            pass

    sys.excepthook = _handler


def main(argv=None):
    if not PYSIDE_AVAILABLE:
        print("未安装 PySide6。请先执行：pip install PySide6", file=sys.stderr)
        return 2
    app = QApplication(argv or sys.argv)
    # 选中高亮用蓝金色系，覆盖 Qt 默认饱和蓝
    from PySide6.QtGui import QPalette
    pal = app.palette()
    pal.setBrush(QPalette.Highlight, QColor("#2a3654"))
    pal.setBrush(QPalette.HighlightedText, QColor("#f3c969"))
    app.setPalette(pal)
    _mode = _load_theme_mode()
    _base = THEME_PALETTES[_resolve_base(_mode)]
    app.setStyleSheet(build_qss(_base))
    initial = sys.argv[1] if len(sys.argv) > 1 else None
    win = MainWindow(initial)
    _install_excepthook(app, win)
    win.show()
    return app.exec()


if __name__ == "__main__":
    sys.exit(main())
