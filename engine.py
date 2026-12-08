# -*- coding: utf-8 -*-
"""
码盾 CLI 版 —— AST 污点审计引擎核心

模块职责：
    TaintPath           污点传播链（可解释性数据基础）
    RuleMatcher         规则加载、按节点类型索引、置信度过滤
    build_function_table
                        第一遍收集：函数定义表（形参/返回值/调用边），支撑多层跨函数传播
    TaintTracker        第二遍：单函数内污点传播 + 跨函数递归查表
    AuditEngine         对外入口，产出带 path 的 finding
    纯规则型检测器      弱哈希/弱随机/凭证正则/安全配置/裸except/assert，
                        不依赖污点，命中即出 finding（BUILTIN_CALL_RULES 等）

分析边界（报告头部需注明）：
    限定深度污点分析；跨函数传播沿本地函数封装链递归查表（深度上限 6，防环），
    支持形参传递与返回值回传，并覆盖项目内模块 / 文件间的函数级传播；
    未覆盖反射调用、动态导入、回调注册等间接调用，不做完整调用图与上下文敏感分析。
"""

import ast
import os
import re
from collections import defaultdict


# =========================================================
#  常量
# =========================================================

# 跳过的目录（与原版一致）
SKIP_DIRS = {
    '.git', '.svn', '.hg',
    '__pycache__', '.pytest_cache', '.mypy_cache', '.tox', '.ruff_cache',
    'node_modules', 'bower_components',
    '.venv', 'venv', 'env', '.env',
    'site-packages', 'dist-packages',
    '.idea', '.vscode', '.vs',
    'dist', 'build', '.eggs',
    '.next', '.nuxt', 'target', 'out',
    'coverage', 'htmlcov',
    '.ipynb_checkpoints',
}

# 置信度档位 -> 数值，数值越小越严格
CONF_RANK = {"A": 0, "B": 1, "C": 2}

# 软件版本（单一来源，renderer / CLI / 打包说明统一引用）
VERSION = "1.0.0"

# 分析边界说明（报告头部统一口径）
ANALYSIS_BOUNDARY = (
    "污点分析沿函数封装链递归查表（深度上限 6、防环），支持形参传递、返回值回传，"
    "并覆盖项目内模块 / 文件间的函数级传播；"
    "未覆盖反射调用、动态导入、回调注册等间接调用，不做完整调用图与上下文敏感分析。"
)

# 严重级别排序
LEVEL_ORDER = {"严重": 4, "高": 3, "中": 2, "低": 1, "安全": 0}


# =========================================================
#  纯规则型检测器（不依赖污点追踪）
#  覆盖：弱哈希 / 弱随机 / 硬编码凭证 / 安全配置 / 健壮性写法
#  这类规则与污点链路无关，命中即出 finding，不走 candidate 升级。
# =========================================================

# 弱哈希 / 弱随机：pattern 为调用全限定名（短名兜底由 _builtin_call_match 处理）
BUILTIN_CALL_RULES = [
    # 弱哈希
    {"id": "weak.hash.md5", "vuln": "弱哈希", "pattern": "hashlib.md5",
     "level": "中", "label": "MD5 弱哈希算法",
     "advice": "MD5 已不具备抗碰撞能力，安全场景请改用 SHA-256。"},
    {"id": "weak.hash.sha1", "vuln": "弱哈希", "pattern": "hashlib.sha1",
     "level": "中", "label": "SHA-1 弱哈希算法",
     "advice": "SHA-1 已被破解，安全场景请改用 SHA-256。"},
    {"id": "weak.hash.sha224", "vuln": "弱哈希", "pattern": "hashlib.sha224",
     "level": "低", "label": "SHA-224 摘要长度偏短",
     "advice": "安全场景建议改用 SHA-256。"},
    {"id": "weak.hash.blake2b", "vuln": "弱哈希", "pattern": "hashlib.blake2b",
     "level": "低", "label": "blake2b 用于口令哈希强度不足",
     "advice": "口令存储应使用 bcrypt/argon2/scrypt 等慢哈希，而非普通摘要算法。"},
    # 弱随机（random 模块为伪随机，不可用于安全令牌）
    {"id": "weak.random.random", "vuln": "弱随机数", "pattern": "random.random",
     "level": "中", "label": "random.random 伪随机",
     "advice": "安全令牌/验证码场景应使用 secrets 模块生成随机数。"},
    {"id": "weak.random.randint", "vuln": "弱随机数", "pattern": "random.randint",
     "level": "中", "label": "random.randint 伪随机",
     "advice": "安全令牌/验证码场景应使用 secrets 模块。"},
    {"id": "weak.random.randrange", "vuln": "弱随机数", "pattern": "random.randrange",
     "level": "中", "label": "random.randrange 伪随机",
     "advice": "安全令牌/验证码场景应使用 secrets 模块。"},
    {"id": "weak.random.choice", "vuln": "弱随机数", "pattern": "random.choice",
     "level": "中", "label": "random.choice 伪随机选择",
     "advice": "安全令牌/验证码场景应使用 secrets 模块。"},
    {"id": "weak.random.sample", "vuln": "弱随机数", "pattern": "random.sample",
     "level": "中", "label": "random.sample 伪随机采样",
     "advice": "安全场景应使用 secrets 模块。"},
    {"id": "weak.random.getrandbits", "vuln": "弱随机数", "pattern": "random.getrandbits",
     "level": "中", "label": "random.getrandbits 伪随机位",
     "advice": "安全令牌应使用 secrets.randbits。"},
    {"id": "weak.random.uniform", "vuln": "弱随机数", "pattern": "random.uniform",
     "level": "低", "label": "random.uniform 伪随机浮点",
     "advice": "安全场景应使用 secrets 模块。"},
    # 代码注入：动态执行字符串
    {"id": "code.eval", "vuln": "代码注入", "pattern": "eval",
     "level": "高", "label": "eval 动态执行字符串",
     "advice": "避免对不可信字符串使用 eval；表达式解析请用 ast.literal_eval。"},
    {"id": "code.exec", "vuln": "代码注入", "pattern": "exec",
     "level": "高", "label": "exec 动态执行代码",
     "advice": "禁止执行不可信来源的代码字符串。"},
    {"id": "code.compile", "vuln": "代码注入", "pattern": "compile",
     "level": "中", "label": "compile 动态编译源码",
     "advice": "编译源码来源不可信时存在代码注入风险。"},
    # 废弃 / 弱加密算法（密码学误用）
    {"id": "crypto.des", "vuln": "密码学误用", "pattern": "Crypto.Cipher.DES",
     "level": "高", "label": "DES 分组密码（密钥仅 56 位，已被破解）",
     "advice": "DES 强度不足，请改用 AES-128/256；如需兼容老系统用 3DES 过渡并尽快迁移。"},
    {"id": "crypto.des3", "vuln": "密码学误用", "pattern": "Crypto.Cipher.DES3",
     "level": "中", "label": "3DES 分组密码（已被逐步淘汰）",
     "advice": "3DES 实际安全强度有限，建议迁移到 AES。"},
    {"id": "crypto.arc4", "vuln": "密码学误用", "pattern": "Crypto.Cipher.ARC4",
     "level": "高", "label": "RC4/ARC4 流密码（存在偏置与密钥流泄露）",
     "advice": "RC4 已被证明存在严重弱点，禁止用于 TLS/加密存储，请改用 AES-GCM 等认证加密。"},
    {"id": "crypto.blowfish", "vuln": "密码学误用", "pattern": "Crypto.Cipher.Blowfish",
     "level": "中", "label": "Blowfish 分组密码（分组长度仅 64 位）",
     "advice": "Blowfish 64 位分组易受生日攻击，建议改用 AES。"},
    {"id": "crypto.dsa", "vuln": "密码学误用", "pattern": "Crypto.PublicKey.DSA",
     "level": "中", "label": "DSA 签名算法（不推荐用于新系统）",
     "advice": "新系统建议使用 ECDSA 或 Ed25519；DSA 签名随机性要求严格且生态在收缩。"},
]

# 硬编码凭证：变量名关键字
SECRET_NAME_KEYS = (
    "password", "passwd", "pwd", "secret", "token",
    "api_key", "apikey", "access_key", "secret_key",
    "private_key", "access_token", "secret_token",
    "client_secret", "auth_token", "session_key", "db_password",
    "encryption_key", "signing_key", "webhook_secret",
)

# 硬编码凭证特征正则（与变量名无关，独立匹配字符串字面量）
# 每条：(编译正则, 中文标签)；只收录有明确前缀/结构、误报可控的格式
SECRET_PATTERNS = [
    # —— 云厂商 ——
    (re.compile(r"AKIA[0-9A-Z]{16}"), "AWS Access Key ID"),
    (re.compile(r"ASIA[0-9A-Z]{16}"), "AWS 临时 STS 凭证"),
    (re.compile(r"LTAI[0-9A-Za-z]{12,}"), "阿里云 AccessKey ID"),
    (re.compile(r"AKID[0-9A-Za-z]{13,}"), "腾讯云 SecretId"),
    (re.compile(r"\bAIza[0-9A-Za-z\-_]{35,}"), "Google API Key"),
    (re.compile(r"\bGOCSPX-[A-Za-z0-9_\-]{20,}\b"), "Google OAuth Client Secret"),
    # —— 代码托管 / 供应链 ——
    (re.compile(r"(ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9_]{36}"), "GitHub 令牌"),
    (re.compile(r"github_pat_[A-Za-z0-9_]{50,}"), "GitHub 细粒度令牌"),
    (re.compile(r"\bglpat-[A-Za-z0-9_\-]{20,}\b"), "GitLab 个人访问令牌"),
    (re.compile(r"\bnpm_[A-Za-z0-9]{36,}\b"), "npm 访问令牌"),
    (re.compile(r"\bpypi-[A-Za-z0-9_\-]{40,}\b"), "PyPI API 令牌"),
    # —— 支付 / 平台密钥 ——
    (re.compile(r"\bsk_live_[A-Za-z0-9]{24,}\b"), "Stripe 生产密钥"),
    (re.compile(r"\bsk_test_[A-Za-z0-9]{24,}\b"), "Stripe 测试密钥"),
    (re.compile(r"\brk_live_[A-Za-z0-9]{24,}\b"), "Stripe 受限密钥"),
    (re.compile(r"\bsk-ant-api03-[A-Za-z0-9_\-]{40,}\b"), "Anthropic API 密钥"),
    (re.compile(r"\bsk-proj-[A-Za-z0-9_\-]{40,}\b"), "OpenAI 项目密钥"),
    (re.compile(r"\bhf_[A-Za-z0-9]{30,}\b"), "Hugging Face 访问令牌"),
    (re.compile(r"\bdop_v1_[0-9a-f]{64}\b"), "DigitalOcean API 令牌"),
    # —— 消息 / 协作 ——
    (re.compile(r"xox[baprs]-[A-Za-z0-9-]{10,}"), "Slack 令牌"),
    (re.compile(r"\b[0-9]{8,10}:[A-Za-z0-9_-]{35,}"), "Telegram Bot 令牌"),
    (re.compile(r"\b[MN][A-Za-z0-9\-_]{23,28}\.[A-Za-z0-9\-_]{6}\.[A-Za-z0-9\-_]{27,}\b"), "Discord Bot 令牌"),
    (re.compile(r"\bSG\.[0-9A-Za-z_\-]{20,}\.[0-9A-Za-z_\-]{20,}"), "SendGrid API 密钥"),
    # —— 私钥 / 令牌结构 ——
    (re.compile(r"-----BEGIN (RSA|OPENSSH|EC|DSA|PGP|PRIVATE KEY) PRIVATE KEY-----"), "私钥内容"),
    (re.compile(r"eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}"), "JWT 令牌"),
    # —— 数据库 / 中间件连接串（内嵌账号密码）——
    (re.compile(r"(mongodb(\+srv)?|mysql|redis|postgresql|postgres)://[^/\s:@]+:[^/\s:@]+@"), "数据库连接串内嵌账号密码"),
]


def _builtin_call_match(rule, full_name, short_name):
    """内置调用规则匹配：全名精确、包前缀包含，或规则不带点时按短名匹配。"""
    pattern = rule["pattern"]
    if not full_name:
        return pattern == short_name
    if pattern == full_name:
        return True
    # DES.new / AES.new 这类构造方法：规则库名是 full 按段前缀
    if "." in pattern and full_name.startswith(pattern + "."):
        return True
    if "." not in pattern and pattern == short_name:
        return True
    return False


def _is_bytes_literal(node):
    """判断是否为字节串/字符串字面量（含 b'' / bytes() 简单形态这里只认字面量）。"""
    return isinstance(node, ast.Constant) and isinstance(node.value, (str, bytes))


def _literal_byte_len(node):
    """返回字面量按 UTF-8 计算的字节长度；非字面量返回 None。"""
    if not isinstance(node, ast.Constant):
        return None
    val = node.value
    if isinstance(val, bytes):
        return len(val)
    if isinstance(val, str):
        return len(val.encode("utf-8"))
    return None


# =========================================================
#  TaintPath —— 污点传播链
# =========================================================

class TaintPath:
    """
    一条污点路径，链式追加节点。

    用法：
        path = TaintPath().add(line, code, name, kind)
    kind 取值：source / prop / assign / cross / sink

    注意：不要在 __init__ 里接业务参数（上一版因此 TypeError 崩过）。
    """

    __slots__ = ("nodes",)

    def __init__(self):
        self.nodes = []

    def add(self, line, code, name, kind):
        self.nodes.append({
            "line": line,
            "code": (code or "").strip(),
            "name": name,
            "kind": kind,
        })
        return self

    def clone(self):
        new = TaintPath()
        new.nodes = list(self.nodes)
        return new

    def as_list(self):
        return list(self.nodes)

    def __len__(self):
        return len(self.nodes)

    def __bool__(self):
        return bool(self.nodes)


# =========================================================
#  名称解析辅助
# =========================================================

def _collect_imports(tree):
    """收集 import 别名映射：别名 -> 完整模块/函数名。"""
    imports = {}
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                imports[alias.asname or alias.name] = alias.name
        elif isinstance(node, ast.ImportFrom):
            module = node.module or ""
            for alias in node.names:
                full = f"{module}.{alias.name}" if module else alias.name
                imports[alias.asname or alias.name] = full
    return imports


def _collect_string_vars(tree):
    """收集常量字符串变量名 -> 字符串字面量（deep 模式用于 getattr/别名解析）。"""
    string_vars = {}
    assigns = [n for n in ast.walk(tree) if isinstance(n, ast.Assign)]
    # 迭代收敛：允许常量引用另一个常量
    for _ in range(3):
        changed = False
        for node in assigns:
            val = _try_eval_string(node.value, string_vars)
            if val is not None:
                for target in node.targets:
                    if isinstance(target, ast.Name):
                        if string_vars.get(target.id) != val:
                            string_vars[target.id] = val
                            changed = True
        if not changed:
            break
    return string_vars


def _try_eval_string(node, string_vars):
    """尝试把节点求值成静态字符串常量。"""
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
        left = _try_eval_string(node.left, string_vars)
        right = _try_eval_string(node.right, string_vars)
        if left is not None and right is not None:
            return left + right
    if isinstance(node, ast.Name):
        return string_vars.get(node.id)
    return None


def attr_path(node):
    """把 ast.Attribute / ast.Name 解析成 'a.b.c' 形式。解析不了返回 None。"""
    parts = []
    cur = node
    while isinstance(cur, (ast.Attribute, ast.Subscript)):
        if isinstance(cur, ast.Attribute):
            parts.append(cur.attr)
        cur = cur.value
    if isinstance(cur, ast.Name):
        parts.append(cur.id)
        return ".".join(reversed(parts))
    return None


def _resolve_name(node, imports, string_vars):
    """
    解析调用对象的全限定名。
    优先级：imports 高于 string_vars（修原版「变量名与 import 别名冲突时走偏」）。
    getattr(x, "loads") 这类第二参数是字符串常量时拼接；是变量时静默返回 None。
    """
    if isinstance(node, ast.Name):
        if node.id in imports:
            return imports[node.id]
        if node.id in string_vars:
            return string_vars[node.id]
        return node.id
    if isinstance(node, ast.Attribute):
        base = _resolve_name(node.value, imports, string_vars)
        if base:
            return f"{base}.{node.attr}"
        return node.attr
    if isinstance(node, ast.Call):
        # __import__("os") / getattr(obj, "system")
        if isinstance(node.func, ast.Name):
            if node.func.id == "__import__" and node.args:
                if isinstance(node.args[0], ast.Constant):
                    return node.args[0].value
            if node.func.id == "getattr" and len(node.args) >= 2:
                obj = _resolve_name(node.args[0], imports, string_vars)
                attr = _resolve_name(node.args[1], imports, string_vars)
                if obj and attr:
                    return f"{obj}.{attr}"
        return None
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    return None


# =========================================================
#  RuleMatcher —— 规则索引
# =========================================================

class RuleMatcher:
    """
    规则表（rules.json）加载与查询。

    规则结构：
    {
      "sources": [ {"id","kind","pattern","confidence","label"}, ... ],
      "sinks":   [ {"id","vuln","pattern","confidence","label","level","advice"}, ... ],
      "sanitizers": [ {"id","pattern","confidence","label"}, ... ]
    }

    索引：按 pattern 的最后一段（短名）建表，避免 O(节点数 × 规则数) 全表扫。
    """

    def __init__(self, rules, min_conf="B"):
        self.rules = rules or {}
        self.min_conf = min_conf
        self._sink_by_short = defaultdict(list)
        self._source_by_short = defaultdict(list)
        self._sanitizer_by_short = defaultdict(list)
        self._index()

    def set_min_confidence(self, level):
        self.min_conf = level
        self._index()

    @staticmethod
    def _short(pattern):
        return pattern.split(".")[-1]

    def _index(self):
        self._sink_by_short = defaultdict(list)
        self._source_by_short = defaultdict(list)
        self._sanitizer_by_short = defaultdict(list)
        for r in self.rules.get("sinks", []):
            self._sink_by_short[self._short(r["pattern"])].append(r)
        for r in self.rules.get("sources", []):
            self._source_by_short[self._short(r["pattern"])].append(r)
        for r in self.rules.get("sanitizers", []):
            self._sanitizer_by_short[self._short(r["pattern"])].append(r)

    def _enabled(self, rule):
        return CONF_RANK.get(rule.get("confidence", "B"), 1) <= CONF_RANK[self.min_conf]

    @staticmethod
    def _match(pattern, full_name, short_name):
        if pattern == full_name:
            return True
        # 短名兜底：pattern 本身不带点（如 eval、exec）时按短名匹配
        if "." not in pattern and pattern == short_name:
            return True
        return False

    def lookup_sink(self, full_name, short_name, is_bare=False):
        return self._lookup(self._sink_by_short, full_name, short_name, is_bare)

    def lookup_source(self, full_name, short_name, is_bare=False):
        # source 侧收紧：带点的属性型规则（如 request.text）不参与裸名兜底，
        # 避免裸调用 text() 被误挂到同名属性 source；sink/sanitizer 维持原兜底。
        return self._lookup(self._source_by_short, full_name, short_name,
                            is_bare, restrict_dot=True)

    def lookup_sanitizer(self, full_name, short_name, is_bare=False):
        return self._lookup(self._sanitizer_by_short, full_name, short_name, is_bare)

    def _lookup(self, index, full_name, short_name, is_bare=False, restrict_dot=False):
        if not full_name:
            return None
        rules = index.get(short_name, [])
        # 优先全名精确匹配
        for rule in rules:
            if self._enabled(rule) and self._match(rule["pattern"], full_name, short_name):
                return rule
        # 兜底：
        #   裸调用 eval(...)：短名规则唯一即命中；
        #   属性调用 obj.method(...)：仅当规则显式标记 instance_method（实例方法，
        #   如 env.from_string）才按短名唯一兜底；模块级函数（subprocess.run、
        #   requests.get）必须全名精确，避免跨类别短名误挂。
        enabled = [r for r in rules if self._enabled(r)]
        if len(enabled) != 1:
            return None
        rule = enabled[0]
        if restrict_dot and "." in rule["pattern"] and not rule.get("instance_method"):
            return None
        if is_bare or rule.get("instance_method"):
            return rule
        return None


# =========================================================
#  函数定义表：跨函数多层传播的依据
# =========================================================

def _func_param_names(func_node):
    return [a.arg for a in func_node.args.args]


def build_function_table(tree, matcher, imports, string_vars):
    """
    遍历模块内所有函数（含类内方法），建立跨函数多层传播所需的静态信息：

    { 函数名: {
        "node": FunctionDef,
        "params": [业务形参名...],          # 类方法已剔除 self/cls
        "self_param": self/cls 名或 None,
        "param_sinks": {形参名: [sink 调用节点...]},
        "param_calls": {形参名: [本地被调函数名...]},
        "return_taints": {变量名: True},
        "calls": [本地被调函数名...],
    } }
    """
    # 父节点映射，用于判断函数是否定义在类体内
    parent = {}
    for node in ast.walk(tree):
        for child in ast.iter_child_nodes(node):
            parent[child] = node

    # 先收集模块内定义的函数名；跨函数边只连本地定义函数，不连外部库调用
    local_names = {n.name for n in ast.walk(tree)
                   if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))}

    table = {}
    for func in ast.walk(tree):
        if not isinstance(func, (ast.FunctionDef, ast.AsyncFunctionDef)):
            continue
        raw_params = _func_param_names(func)
        in_class = isinstance(parent.get(func), ast.ClassDef)
        self_param = raw_params[0] if (in_class and raw_params and raw_params[0] in ("self", "cls")) else None
        biz_params = raw_params[1:] if self_param is not None else raw_params
        info = {
            "node": func,
            "params": biz_params,
            "self_param": self_param,
            "param_sinks": {},
            "param_calls": {},
            "return_taints": {},
            "calls": [],
        }
        param_set = set(biz_params)

        for call in [n for n in ast.walk(func) if isinstance(n, ast.Call)]:
            full = _resolve_name(call.func, imports, string_vars)
            short = full.split(".")[-1] if full else None

            # sink 调用：记录哪些形参出现在实参里
            if matcher.lookup_sink(full, short, is_bare=isinstance(call.func, ast.Name)):
                for arg in call.args:
                    for var in _names_in(arg, param_set):
                        info["param_sinks"].setdefault(var, []).append(call)
                for kw in call.keywords:
                    for var in _names_in(kw.value, param_set):
                        info["param_sinks"].setdefault(var, []).append(call)
                continue

            # 本地函数调用：记录被调名、上层形参在实参中的位置/关键字名（仅模块内定义函数，排除自身）
            callee = short
            if callee and callee in local_names and callee != func.name:
                info["calls"].append(callee)
                for idx, arg in enumerate(call.args):
                    for var in _names_in(arg, param_set):
                        info["param_calls"].setdefault(var, []).append(
                            {"callee": callee, "call": call,
                             "arg_pos": idx, "arg_kw": None})
                for kw in call.keywords:
                    for var in _names_in(kw.value, param_set):
                        info["param_calls"].setdefault(var, []).append(
                            {"callee": callee, "call": call,
                             "arg_pos": None, "arg_kw": kw.arg})

        # return 语句：仅当返回表达式命中 source，或返回的形参在本函数内
        # 已确认流向 sink / 污染下一层函数时，才标记为返回值带污点；
        # 普通形参原样返回（如 return a + b）不算污染，避免负例误报。
        for ret in [n for n in ast.walk(func) if isinstance(n, ast.Return)]:
            if ret.value is None:
                continue
            if _expr_has_source(ret.value, matcher, imports, string_vars):
                info["return_taints"]["<return>"] = True
            for var in _names_in(ret.value, param_set):
                if var in info["param_sinks"] or var in info["param_calls"]:
                    info["return_taints"][var] = True

        table[func.name] = info
    return table


def build_global_index(files, base_dir, matcher, mode="standard"):
    """
    第一遍全量解析：收集项目内所有文件的函数静态信息，供跨文件污点传播查表。

    返回:
        {
          "by_name": {短名: [ {"module","file","info"}, ... ]},
          "by_mf":   {"模块.函数": {"module","file","info"}, ...},
        }
    单个文件解析失败则跳过，不影响其余文件索引。
    """
    by_name = defaultdict(list)
    by_mf = {}
    for path in files:
        try:
            with open(path, "r", encoding="utf-8", errors="replace") as f:
                code = f.read()
            tree = ast.parse(code)
            attach_source_segments(tree, code)
            imports = _collect_imports(tree)
            string_vars = _collect_string_vars(tree) if mode == "deep" else {}
            table = build_function_table(tree, matcher, imports, string_vars)
            rel = normalize_rel(path, base_dir)
            module = rel[:-3].replace("/", ".")
            for fname, info in table.items():
                entry = {"module": module, "file": rel, "info": info}
                by_name[fname].append(entry)
                by_mf[f"{module}.{fname}"] = entry
        except Exception:
            continue
    return {"by_name": dict(by_name), "by_mf": by_mf}


def _names_in(node, target_names):
    """递归收集节点里属于 target_names 的变量名。"""
    out = set()
    for sub in ast.walk(node):
        if isinstance(sub, ast.Name) and sub.id in target_names:
            out.add(sub.id)
    return out


def _expr_has_source(node, matcher, imports, string_vars):
    """判断表达式是否命中 source 规则（沿属性/下标链）。"""
    if node is None:
        return False
    if isinstance(node, ast.Call):
        full = _resolve_name(node.func, imports, string_vars)
        short = full.split(".")[-1] if full else None
        if matcher.lookup_source(full, short, is_bare=isinstance(node.func, ast.Name)):
            return True
    cur = node
    while isinstance(cur, (ast.Attribute, ast.Subscript, ast.Name)):
        if isinstance(cur, ast.Attribute):
            full = attr_path(cur)
            if full:
                short = full.split(".")[-1]
                if matcher.lookup_source(full, short, is_bare=False):
                    return True
        if isinstance(cur, ast.Name):
            break
        cur = cur.value
    return False


# =========================================================
#  TaintTracker —— 第二遍污点传播
# =========================================================

class TaintTracker(ast.NodeVisitor):
    """
    污点追踪器。

    tainted: 变量名 -> TaintPath（当前作用域层）。
    作用域栈：进入 FunctionDef 时快照当前层，函数内新增污染挂在当前层，
    查找时从内向外；退出函数恢复快照。修原版「visit_FunctionDef 清空 tainted」导致
    模块级污染变量在闭包里漏报的问题。
    """

    def __init__(self, matcher, imports, string_vars, func_table, mode="standard",
                 custom_alerts=None, global_index=None):
        self.matcher = matcher
        self.imports = imports
        self.string_vars = string_vars
        self.func_table = func_table
        self.mode = mode
        self.custom_alerts = custom_alerts or []
        self.global_index = global_index or {}
        # 作用域栈：每一层是 dict{var: TaintPath}
        self._scope_stack = [{}]
        self.findings = []
        self._cross_visited = set()

    # ---------- 作用域 ----------

    def _current(self):
        return self._scope_stack[-1]

    def _lookup(self, name):
        """从内向外查污点路径。"""
        for scope in reversed(self._scope_stack):
            if name in scope:
                return scope[name]
        return None

    def _mark(self, name, path):
        self._current()[name] = path

    def visit_FunctionDef(self, node):
        # 快照 + 恢复，不清空外层污染
        saved = self._scope_stack[-1]
        self._scope_stack.append(dict(saved))
        self.generic_visit(node)
        self._scope_stack.pop()

    visit_AsyncFunctionDef = visit_FunctionDef

    def visit_For(self, node):
        # 可迭代对象带污点时，迭代变量继承污点（粗粒度，不做元素级流分析）
        iter_path = self._expr_taint(node.iter)
        if iter_path:
            self._assign_target(node.target, iter_path, False, None)
        self.generic_visit(node)

    visit_AsyncFor = visit_For

    # ---------- 赋值传播 ----------

    def visit_Assign(self, node):
        value_path = self._expr_taint(node.value)

        # 覆盖语义：右边是干净常量，或经过已知净化器处理 -> 左边变量旧污点被杀死
        right_clean = self._is_clean_constant(node.value) or self._is_sanitizer_call(node.value)
        rhs_tuple = node.value if isinstance(node.value, ast.Tuple) else None

        for target in node.targets:
            self._assign_target(target, value_path, right_clean, rhs_tuple)
        self.generic_visit(node)

    def visit_AnnAssign(self, node):
        value_path = self._expr_taint(node.value) if node.value else None
        right_clean = node.value is not None and (
            self._is_clean_constant(node.value) or self._is_sanitizer_call(node.value))
        self._assign_target(node.target, value_path, right_clean, None)
        self.generic_visit(node)

    def visit_AugAssign(self, node):
        # += 之类：污点并集（旧污点 + 右表达式污点）
        old = self._lookup(_target_name(node.target))
        right = self._expr_taint(node.value)
        merged = self._merge_paths(old, right)
        if merged:
            self._assign_target(node.target, merged, False, None)
        self.generic_visit(node)

    def _assign_target(self, target, value_path, right_clean, rhs_tuple=None):
        if isinstance(target, ast.Name):
            if value_path:
                self._mark(target.id, value_path.clone().add(
                    target.lineno, _source_line(target), target.id, "assign"))
            elif right_clean:
                # 干净赋值覆盖：移除旧污点
                self._current().pop(target.id, None)
        elif isinstance(target, ast.Attribute):
            # self.password = "xxx" 这类属性赋值也传播污点
            base = attr_path(target)
            if value_path and base:
                self._mark(base, value_path.clone().add(
                    target.lineno, _source_line(target), base, "assign"))
            elif right_clean and base:
                self._current().pop(base, None)
        elif isinstance(target, ast.Subscript):
            # lst[idx] = tainted / d["k"] = tainted：下标容器视为可能带污点（粗粒度）
            if value_path:
                self._mark(_target_name(target.value), value_path.clone().add(
                    target.lineno, _source_line(target), _target_name(target.value), "assign"))
        elif isinstance(target, ast.NamedExpr):
            # 海象赋值：污染目标变量
            if value_path:
                self._mark(target.target.id, value_path.clone().add(
                    target.lineno, _source_line(target), target.target.id, "assign"))
        elif isinstance(target, (ast.Tuple, ast.List)):
            # 元组/列表解包赋值：右边是元组时按位置对应，否则整体传播
            for i, elt in enumerate(target.elts):
                if rhs_tuple and i < len(rhs_tuple.elts):
                    elt_path = self._expr_taint(rhs_tuple.elts[i])
                else:
                    elt_path = value_path
                self._assign_target(elt, elt_path, right_clean, None)

    @staticmethod
    def _is_clean_constant(node):
        if node is None:
            return False
        if isinstance(node, ast.Constant):
            return True
        if isinstance(node, (ast.List, ast.Tuple, ast.Set)):
            return all(TaintTracker._is_clean_constant(e) for e in node.elts)
        if isinstance(node, ast.Dict):
            return all(TaintTracker._is_clean_constant(v) for v in node.values)
        return False

    def _is_sanitizer_call(self, node):
        """右值是否为已知净化器调用（其结果视为干净，可覆盖目标旧污点）。"""
        if not isinstance(node, ast.Call):
            return False
        full = _resolve_name(node.func, self.imports, self.string_vars)
        short = short_name(full) if full else None
        return self.matcher.lookup_sanitizer(
            full, short, is_bare=isinstance(node.func, ast.Name)) is not None

    @staticmethod
    def _merge_paths(a, b):
        if a and b:
            merged = a.clone()
            for n in b.nodes:
                if n not in merged.nodes:
                    merged.nodes.append(n)
            return merged
        return a or b

    # ---------- 表达式污点递归 ----------

    def _expr_taint(self, node):
        """
        递归求一个表达式的污点路径。
        返回 TaintPath（可能为空）或 None（干净/被 sanitizer 杀死）。
        """
        if node is None:
            return None

        # 1. 调用表达式：source 产生污点；sanitizer 杀死污点；其他调用聚合实参污点
        if isinstance(node, ast.Call):
            return self._eval_call(node)

        # source 回溯：沿属性/下标链收集所有路径段，任一命中 source 即带污点
        src = self._match_source_chain(node)
        if src:
            return src

        # 1b. 属性访问：request.data / request.json 这类属性型 source
        if isinstance(node, ast.Attribute):
            base = attr_path(node)
            if base:
                hit = self._lookup(base)
                if hit:
                    return hit
            return self._expr_taint(node.value)

        # 2. 名字：查当前污点表
        if isinstance(node, ast.Name):
            return self._lookup(node.id)

        # 4. 下标：容器污点传播
        if isinstance(node, ast.Subscript):
            return self._expr_taint(node.value)

        # 5. 容器字面量：聚合元素污点
        if isinstance(node, (ast.List, ast.Tuple, ast.Set)):
            return self._aggregate([self._expr_taint(e) for e in node.elts])
        if isinstance(node, ast.Dict):
            # 值与键都参与聚合（键名若来自 source 也视为污染，粗粒度）
            return self._aggregate(
                [self._expr_taint(v) for v in node.values]
                + [self._expr_taint(k) for k in node.keys])

        # 5b. 推导式：聚合输出元素（ListComp/SetComp/GeneratorExp/DictComp）
        if isinstance(node, (ast.ListComp, ast.SetComp, ast.GeneratorExp)):
            return self._aggregate([self._expr_taint(node.elt)])
        if isinstance(node, ast.DictComp):
            return self._aggregate([self._expr_taint(node.value)])

        # 5c. 海象表达式（NamedExpr）：污染目标与右值
        if isinstance(node, ast.NamedExpr):
            return self._expr_taint(node.value)

        # 6. 二元/拼接：聚合两边
        if isinstance(node, ast.BinOp):
            return self._aggregate([self._expr_taint(node.left), self._expr_taint(node.right)])

        # 7. f-string：聚合内部插值（FormattedValue.value 才是被插值表达式）
        if isinstance(node, ast.JoinedStr):
            return self._aggregate([
                self._expr_taint(v.value) for v in node.values
                if isinstance(v, ast.FormattedValue)
            ])

        # 8. 一元运算、布尔运算、比较：聚合子节点
        if isinstance(node, (ast.UnaryOp, ast.BoolOp, ast.Compare)):
            children = [c for c in ast.iter_child_nodes(node)]
            return self._aggregate([self._expr_taint(c) for c in children])

        # 9. 三元表达式：聚合两个分支（条件本身不携带污点）
        if isinstance(node, ast.IfExp):
            return self._aggregate([
                self._expr_taint(node.body), self._expr_taint(node.orelse)])

        return None

    def _eval_call(self, node):
        full = _resolve_name(node.func, self.imports, self.string_vars)
        short = full.split(".")[-1] if full else None

        # 对象方法调用链回溯：如 request.files["f"].read()，沿链找 source
        chain_src = self._match_source_chain(node.func)
        if chain_src:
            return chain_src

        # source：产生新污点路径
        src_rule = self.matcher.lookup_source(full, short, is_bare=isinstance(node.func, ast.Name))
        if src_rule:
            path = TaintPath().add(
                node.lineno, _source_line(node), short or full, "source")
            return path

        # sanitizer：杀死传入污点（粗粒度，不按漏洞类型细分）
        if self.matcher.lookup_sanitizer(full, short, is_bare=isinstance(node.func, ast.Name)):
            return None

        # 普通调用：聚合所有实参污点
        arg_paths = [self._expr_taint(a) for a in node.args]
        for kw in node.keywords:
            arg_paths.append(self._expr_taint(kw.value))
            # 关键字参数的属性/下标链也回溯 source（如 data={"x": request.data}）
            kw_chain = self._match_source_chain(kw.value)
            if kw_chain:
                arg_paths.append(kw_chain)
        # 方法调用：继承接收对象（self）的污点，如 c.strip() / c.upper()
        if isinstance(node.func, ast.Attribute):
            arg_paths.append(self._expr_taint(node.func.value))
            base_chain = self._match_source_chain(node.func.value)
            if base_chain:
                arg_paths.append(base_chain)
        aggregated = self._aggregate(arg_paths)

        # 变更型集合方法：append/extend/add/insert 若实参带污点，把容器本身标记为污染
        if isinstance(node.func, ast.Attribute) and short in (
                "append", "extend", "add", "insert", "update") and aggregated:
            base = _target_name(node.func.value)
            if base:
                self._mark(base, aggregated.clone().add(
                    node.lineno, _source_line(node), base, "assign"))

        # 本地函数返回值带污点（内部 source 或污染形参回传）：调用结果视为污染
        callee = self.func_table.get(short) if short else None
        if callee and callee["return_taints"] and not aggregated:
            aggregated = TaintPath().add(
                node.lineno, _source_line(node), f"{short}() 返回", "cross")
        return aggregated

    def _match_source_chain(self, node):
        """沿 Attribute/Subscript 链收集路径段，任一命中 source 规则即返回污点路径。"""
        cur = node
        while isinstance(cur, (ast.Attribute, ast.Subscript, ast.Name)):
            if isinstance(cur, ast.Attribute):
                full = attr_path(cur)
                if full:
                    short = full.split(".")[-1]
                    if self.matcher.lookup_source(full, short, is_bare=False):
                        return TaintPath().add(
                            cur.lineno, _source_line(cur), short or full, "source")
            if isinstance(cur, ast.Name):
                break
            # Attribute -> value；Subscript -> value（下标层继续向内回溯）
            cur = cur.value
        return None

    def _aggregate(self, paths):
        non_empty = [p for p in paths if p]
        if not non_empty:
            return None
        merged = non_empty[0].clone()
        for p in non_empty[1:]:
            for n in p.nodes:
                if n not in merged.nodes:
                    merged.nodes.append(n)
        return merged

    # ---------- sink 检查 ----------

    def visit_Call(self, node):
        full = _resolve_name(node.func, self.imports, self.string_vars)
        short = full.split(".")[-1] if full else None
        sink_rule = self.matcher.lookup_sink(full, short, is_bare=isinstance(node.func, ast.Name))

        if sink_rule:
            self._check_sink(node, full, sink_rule)
            # 污点到达 sink 后不再继续向下传播（sink 是终点）
        else:
            self._check_builtin_call(node, full, short)
            # 独立语句形式的变更型集合方法：把带污点实参写回容器
            self._propagate_mutation(node, short)
        # 配置项检查与 sink 命中无关，独立执行（verify=False / debug=True）
        self._check_config_keywords(node)
        # 密码学参数误用：ECB 模式 / 硬编码 IV / 硬编码盐 / 弱密钥长度
        self._check_crypto_params(node)
        # Cookie 安全标志缺失（HttpOnly / Secure / SameSite）
        self._check_cookie_flags(node)
        self.generic_visit(node)

    def _check_builtin_call(self, node, full, short):
        """弱哈希 / 弱随机等纯规则型调用：命中即出 finding，不依赖污点。"""
        for rule in BUILTIN_CALL_RULES:
            if _builtin_call_match(rule, full, short):
                self._emit_builtin(rule, node)
        # 自定义「命中即报型」规则（安全团队为内部 RPC / 自研库配置）
        for rule in self.custom_alerts:
            if _builtin_call_match(rule, full, short):
                self._emit_builtin(rule, node)

    def _propagate_mutation(self, node, short):
        """独立语句形式的变更型集合方法：带污点实参写回容器变量。"""
        if not isinstance(node.func, ast.Attribute):
            return
        if short not in ("append", "extend", "add", "insert", "update"):
            return
        arg_paths = [self._expr_taint(a) for a in node.args]
        for kw in node.keywords:
            arg_paths.append(self._expr_taint(kw.value))
        aggregated = self._aggregate(arg_paths)
        if not aggregated:
            return
        base = _target_name(node.func.value)
        if base:
            self._mark(base, aggregated.clone().add(
                node.lineno, _source_line(node), base, "assign"))

    def _check_config_keywords(self, node):
        """安全配置项：verify=False / debug=True 这类关键字参数风险。"""
        for kw in node.keywords:
            if kw.arg == "verify" and isinstance(kw.value, ast.Constant) \
                    and kw.value.value is False:
                rule = {"id": "config.verify_false", "vuln": "安全配置",
                        "level": "中", "label": "关闭 TLS 证书校验（verify=False）",
                        "advice": "生产环境应开启证书校验，避免中间人攻击。"}
                self._emit_builtin(rule, node)
            elif kw.arg == "debug" and isinstance(kw.value, ast.Constant) \
                    and kw.value.value is True:
                rule = {"id": "config.debug_true", "vuln": "安全配置",
                        "level": "中", "label": "开启调试模式（debug=True）",
                        "advice": "生产环境必须关闭调试模式，避免泄露堆栈与内部信息。"}
                self._emit_builtin(rule, node)

    # 加密构造调用名特征：仅对加密相关构造展开参数检查，避免误伤普通函数
    _CRYPTO_CALL_HINT = ("cipher", "aes", "des", "arc4", "blowfish", "chacha", "rsa", "kdf", "pbkdf", "hkdf", "scrypt", "argon", "new")

    def _check_crypto_params(self, node):
        full = _resolve_name(node.func, self.imports, self.string_vars) or ""
        low = full.lower()
        if not any(h in low for h in self._CRYPTO_CALL_HINT):
            return
        # 1) ECB 模式：模式参数取值为 MODE_ECB / ECB 字面量
        for kw in node.keywords:
            if kw.arg == "mode":
                mode_name = _resolve_name(kw.value, self.imports, self.string_vars)
                mode_val = mode_name or (kw.value.value
                                         if isinstance(kw.value, ast.Constant) else None)
                if isinstance(mode_val, str) and mode_val.upper().endswith("ECB"):
                    self._emit_builtin({
                        "id": "crypto.mode.ecb", "vuln": "密码学误用",
                        "level": "高", "label": "使用 ECB 模式加密",
                        "advice": "ECB 相同明文分组产生相同密文，泄露数据模式；请改用 CBC/GCM，GCM 优先。"}, node)
        # 2) 硬编码 IV / 盐：iv / nonce / salt 取值为字节或字符串字面量
        for kw in node.keywords:
            if kw.arg in ("iv", "nonce", "salt") and _is_bytes_literal(kw.value):
                self._emit_builtin({
                    "id": f"crypto.hardcoded_{kw.arg}", "vuln": "密码学误用",
                    "level": "中", "label": f"硬编码 {kw.arg}（写死在源码中）",
                    "advice": "IV/nonce 应每次随机生成且不得复用；盐应按用户随机生成并与密文一并存储，避免静态固定值。"}, node)
        # 3) 弱密钥长度：首位置密钥为字面量且长度 < 16 字节（AES 最低 16）
        if node.args and _is_bytes_literal(node.args[0]):
            keylen = _literal_byte_len(node.args[0])
            if keylen is not None and keylen < 16:
                self._emit_builtin({
                    "id": "crypto.weak_key_len", "vuln": "密码学误用",
                    "level": "中", "label": f"密钥长度仅 {keylen} 字节（不足 16）",
                    "advice": "对称加密密钥长度应满足 AES-128（16 字节）及以上，密钥应经密钥派生函数生成。"}, node)

    def _check_cookie_flags(self, node):
        """set_cookie 调用缺失 HttpOnly / Secure / SameSite 安全标志。"""
        full = _resolve_name(node.func, self.imports, self.string_vars) or ""
        short = full.split(".")[-1] if full else ""
        if short != "set_cookie":
            return
        kw = {k.arg: k.value for k in node.keywords if k.arg}

        def _flag_true(name):
            v = kw.get(name)
            return isinstance(v, ast.Constant) and v.value is True

        def _samesite_set():
            v = kw.get("samesite")
            return v is not None and not (
                isinstance(v, ast.Constant) and v.value in (None, "", "None"))

        missing = []
        if not _flag_true("httponly"):
            missing.append("HttpOnly")
        if not _flag_true("secure"):
            missing.append("Secure")
        if not _samesite_set():
            missing.append("SameSite")
        if missing:
            self._emit_builtin({
                "id": "auth.cookie_flags", "vuln": "认证会话缺陷",
                "level": "中",
                "label": f"Cookie 缺少安全标志：{', '.join(missing)}",
                "advice": "会话/认证 Cookie 应设置 httponly=True（防 JS 读取）、secure=True（仅 HTTPS）、samesite='Lax' 或 'Strict'。"}, node)

    def _emit_builtin(self, rule, node):
        """登记一条纯规则型 finding（非 candidate，不参与污点升级）。"""
        self.findings.append({
            "vuln": rule.get("vuln", ""),
            "rule_id": rule.get("id", ""),
            "label": rule.get("label", ""),
            "level": rule.get("level", "中"),
            "advice": rule.get("advice", ""),
            "line": node.lineno,
            "code": _source_line(node),
            "provenance": "规则命中",
            "path": [],
            "confidence": "A",
        })

    @staticmethod
    def _is_subprocess_rule(rule):
        rid = rule.get("id", "")
        return rid.startswith("cmd.subprocess") or "create_subprocess_exec" in rid

    @staticmethod
    def _is_safe_subprocess(node):
        """subprocess 安全形式：首参为参数列表字面量，或显式 shell=False。"""
        if node.args and isinstance(node.args[0], ast.List):
            return True
        for kw in node.keywords:
            if kw.arg == "shell" and isinstance(kw.value, ast.Constant) \
                    and kw.value.value is False:
                return True
        return False

    def _check_sink(self, node, full, rule):
        # SQL 注入单独判定：参数化查询中占位符绑定值不构成注入，只看 SQL 语句串是否被污染
        if rule.get("vuln") == "SQL注入":
            self._check_sql_sink(node, full, rule)
            return

        # subprocess 安全形式：参数列表 / 显式 shell=False 不经 shell 解析，不构成命令注入
        if self._is_subprocess_rule(rule) and self._is_safe_subprocess(node):
            self._emit(rule, node, None, provenance="安全调用形式（参数列表/shell=False）")
            return

        # 聚合实参污点
        arg_paths = [self._expr_taint(a) for a in node.args]
        for kw in node.keywords:
            arg_paths.append(self._expr_taint(kw.value))
        taint = self._aggregate(arg_paths)

        if taint:
            taint.add(node.lineno, _source_line(node), short_name(full), "sink")
            self._emit(rule, node, taint, provenance="单函数内确证")
        else:
            # 规则命中但污点未到达：候选（低置信），不升级为确证
            self._emit(rule, node, None, provenance="规则命中·污点未到达")

    def _check_sql_sink(self, node, full, rule):
        """
        SQL 注入判定：execute/executemany 的第一个实参是 SQL 语句串，
        其后的位置实参与关键字（parameters/params/values/seq 等）是占位符绑定值。
        仅当语句串本身被污点拼接才确证；语句干净时，绑定值带污点属于安全参数化。
        """
        stmt_node = node.args[0] if node.args else None
        stmt_taint = self._expr_taint(stmt_node) if stmt_node else None

        # 全关键字传参：尝试从语句类关键字取值，找不到再按聚合兜底
        if stmt_taint is None:
            stmt_kw = next((kw for kw in node.keywords
                            if kw.arg in ("sql", "statement", "query", "text")), None)
            if stmt_kw:
                stmt_taint = self._expr_taint(stmt_kw.value)

        if stmt_taint:
            stmt_taint.add(node.lineno, _source_line(node), short_name(full), "sink")
            self._emit(rule, node, stmt_taint, provenance="单函数内确证")
        else:
            # 语句串干净：占位符绑定值的污点不构成 SQL 注入，只保留低置信候选
            self._emit(rule, node, None, provenance="参数化查询·绑定值安全")

    # 跨函数递归最大深度：防止环与过度展开
    _MAX_CROSS_DEPTH = 6

    def _resolve_external(self, full, short):
        """本地函数表未命中时，到全局索引按全名 / 短名定位被调外部函数。"""
        if not self.global_index:
            return None
        if full and full in self.global_index.get("by_mf", {}):
            return self.global_index["by_mf"][full]
        entries = self.global_index.get("by_name", {}).get(short, [])
        if len(entries) == 1:
            return entries[0]
        return None

    def _check_cross(self, node, full):
        """
        跨函数多层传播：调用点实参带污点时，沿形参链向下追被调函数，
        直到命中 sink（形参直落 sink / 经下一层函数 / 返回值回传）。
        带访问集合与深度上限，避免递归成环。本地表未命中时回退到跨文件索引。
        """
        callee_name = short_name(full)
        info = self.func_table.get(callee_name)
        ext_file = None
        if not info:
            ext = self._resolve_external(full, callee_name)
            if ext:
                info = ext["info"]
                ext_file = ext.get("file")
        if not info:
            return

        # 收集调用点上「实参 -> 被调形参」的污点映射（位置/关键字）
        param_names = info["params"]
        tainted = {}
        for i, arg in enumerate(node.args):
            arg_path = self._expr_taint(arg) or self._match_source_chain(arg)
            if arg_path and i < len(param_names):
                tainted[param_names[i]] = arg_path.clone()
        for kw in node.keywords:
            arg_path = self._expr_taint(kw.value) or self._match_source_chain(kw.value)
            if arg_path and kw.arg in param_names:
                tainted[kw.arg] = arg_path.clone()

        if not tainted:
            # 无污点实参：再看被调函数是否把自身 source / 返回值污点传出
            self._propagate_return(node, callee_name, info)
            return

        for param, arg_path in tainted.items():
            base_path = arg_path.clone()
            base_path.add(node.lineno, _source_line(node),
                          f"{callee_name}({param})", "cross")
            self._follow_param(node, callee_name, param, base_path,
                               depth=1, visited={(callee_name, param)},
                               ext_file=ext_file)

    def _follow_param(self, call_node, func_name, param, path, depth, visited, ext_file=None):
        """沿形参在被调函数内的流向递归：直落 sink -> 传入下一层 -> 返回值回传。"""
        if depth > self._MAX_CROSS_DEPTH:
            return
        info = self.func_table.get(func_name)
        if not info:
            ext = self._resolve_external(None, func_name)
            if ext:
                info = ext["info"]
                ext_file = ext.get("file")
        if not info:
            return

        # 1) 该形参直接流入本函数 sink
        for sink_node in info["param_sinks"].get(param, []):
            sink_full = _resolve_name(sink_node.func, self.imports, self.string_vars)
            sink_short = short_name(sink_full)
            rule = self.matcher.lookup_sink(
                sink_full, sink_short, is_bare=isinstance(sink_node.func, ast.Name))
            emitted = path.clone()
            emitted.add(sink_node.lineno, _source_line(sink_node), sink_short, "sink")
            vuln = rule["vuln"] if rule else "跨函数污点"
            self._emit_cross(rule, sink_node, emitted, vuln,
                             f"跨函数污点 -> {func_name}({param})", call_node,
                             sink_file=ext_file)

        # 2) 该形参传入下一层本地函数：按其在调用实参中的位置/关键字，定位唯一对应的下一层形参
        for edge in info["param_calls"].get(param, []):
            next_name = edge["callee"]
            call = edge["call"]
            next_info = self.func_table.get(next_name)
            next_ext_file = None
            if not next_info:
                ext = self._resolve_external(None, next_name)
                if ext:
                    next_info = ext["info"]
                    next_ext_file = ext.get("file")
            if not next_info:
                continue
            next_params = next_info["params"]
            next_param = None
            if edge["arg_kw"] is not None and edge["arg_kw"] in next_params:
                next_param = edge["arg_kw"]
            elif edge["arg_pos"] is not None and edge["arg_pos"] < len(next_params):
                next_param = next_params[edge["arg_pos"]]
            if next_param is None:
                continue

            edge_key = (next_name, next_param)
            if edge_key in visited:
                continue
            nxt = path.clone()
            nxt.add(call.lineno, _source_line(call),
                    f"{next_name}({next_param})", "cross")
            visited.add(edge_key)
            self._follow_param(call, next_name, next_param, nxt,
                               depth + 1, visited, ext_file=next_ext_file)
            visited.discard(edge_key)

        # 3) 该形参经 return 回传到调用点变量，再由外层继续传（由调用点表达式承接）
        if param in info["return_taints"]:
            self._return_sink(call_node, func_name, info, path)

    def _return_sink(self, call_node, func_name, info, path):
        """被调函数 return 带污点：在调用点若结果再进 sink，由外层 sink 检查兜底；
        这里补一条跨函数返回值链路记录。"""
        if "<return>" in info["return_taints"]:
            emitted = path.clone()
            emitted.add(call_node.lineno, _source_line(call_node),
                        f"{func_name}() 返回", "cross")
            self._emit_cross(None, call_node, emitted, "跨函数污点",
                             f"跨函数返回值 -> {func_name}()", call_node)

    def _propagate_return(self, node, func_name, info):
        """被调函数自身 source/污染形参经 return 外泄，调用点结果可能带污点。"""
        if info["return_taints"]:
            path = TaintPath().add(
                node.lineno, _source_line(node), f"{func_name}() 返回", "cross")
            self._emit_cross(None, node, path, "跨函数污点",
                             f"跨函数返回值 -> {func_name}()", node)

    def _emit_cross(self, rule, sink_node, path, vuln, label, call_node, sink_file=None):
        """登记一条跨函数确证 finding。"""
        level = rule["level"] if rule else "高"
        advice = rule.get("advice", "外部污点经函数封装传入危险 sink，需在边界处净化。") if rule else \
            "外部污点经函数封装传递，需在边界处净化。"
        finding = {
            "vuln": vuln,
            "rule_id": f"cross:{short_name(_resolve_name(call_node.func, self.imports, self.string_vars))}",
            "label": label,
            "level": level,
            "advice": advice,
            "line": sink_node.lineno,
            "code": _source_line(sink_node),
            "provenance": "跨函数多层确证",
            "path": path.as_list(),
            "confidence": "B",
        }
        if sink_file:
            finding["sink_file"] = sink_file
        self.findings.append(finding)

    def _emit(self, rule, node, taint_path, provenance):
        # 防护项（level=安全）只作对照记录，不作为风险 finding 输出
        if rule.get("level") == "安全":
            return
        finding = {
            "vuln": rule.get("vuln", ""),
            "rule_id": rule.get("id", ""),
            "label": rule.get("label", rule["pattern"]),
            "level": rule.get("level", "中"),
            "advice": rule.get("advice", ""),
            "line": node.lineno,
            "code": _source_line(node),
            "provenance": provenance,
            "path": taint_path.as_list() if taint_path else [],
            "confidence": rule.get("confidence", "B"),
        }
        if taint_path:
            self.findings.append(finding)
        else:
            # 候选也保留，交给引擎按模式决定是否输出
            finding["candidate"] = True
            self.findings.append(finding)

    # visit_Call 里挂跨函数检查
    def generic_visit(self, node):
        if isinstance(node, ast.Call):
            full = _resolve_name(node.func, self.imports, self.string_vars)
            self._check_cross(node, full)
        super().generic_visit(node)


# =========================================================
#  AuditEngine —— 对外入口
# =========================================================

class AuditEngine:
    """
    单文件审计入口。

    mode:
        fast      只做规则匹配，不跑污点追踪
        standard  规则 + 单函数传播 + 跨函数查表
        deep      standard + 收集字符串常量（getattr/别名解析）+ 启用低置信度规则
    """

    def __init__(self, matcher, mode="standard", custom_alerts=None, global_index=None):
        self.matcher = matcher
        self.mode = mode
        self.custom_alerts = custom_alerts or []
        self.global_index = global_index or {}
        self._static_imports = {}
        self.string_vars = {}
        # deep 放开 C 档；standard/fast 到 B 档
        self.matcher.set_min_confidence("C" if mode == "deep" else "B")

    def analyze_source(self, code, filename="<string>"):
        findings = []
        try:
            tree = ast.parse(code)
            attach_source_segments(tree, code)
        except SyntaxError as e:
            pos = f"第 {e.lineno or 1} 行"
            if e.offset:
                pos += f" 第 {e.offset} 列"
            return [{
                "vuln": "语法错误",
                "rule_id": "syntax",
                "label": f"代码无法解析（{pos}）：{e.msg}",
                "level": "低",
                "advice": "粘贴的代码片段不完整或存在语法错误，请补全为可解析的 Python 代码后再扫描。",
                "line": e.lineno or 1,
                "code": "",
                "provenance": "解析失败",
                "path": [],
                "confidence": "A",
                "candidate": True,
            }]

        try:
            return self._analyze_tree(tree, filename)
        except Exception as e:  # 单文件分析异常不得拖垮整批扫描
            return [{
                "vuln": "分析异常",
                "rule_id": "engine",
                "label": f"该文件分析过程中出现异常：{type(e).__name__}: {e}",
                "level": "低",
                "advice": "请检查代码结构；该异常已被隔离，不影响其他文件扫描。",
                "line": 1,
                "code": "",
                "provenance": "分析异常",
                "path": [],
                "confidence": "-",
                "candidate": True,
                "file": filename,
            }]

    def _analyze_tree(self, tree, filename):
        findings = []
        imports = _collect_imports(tree)
        string_vars = _collect_string_vars(tree) if self.mode == "deep" else {}

        # 第一遍：构建函数定义表（形参/返回值/调用边），供跨函数多层传播查表
        func_table = {}
        if self.mode in ("standard", "deep"):
            func_table = build_function_table(tree, self.matcher, imports, string_vars)

        tracker = TaintTracker(self.matcher, imports, string_vars,
                               func_table, mode=self.mode,
                               custom_alerts=self.custom_alerts,
                               global_index=self.global_index)
        tracker.visit(tree)

        for f in tracker.findings:
            f["file"] = f.get("sink_file") or filename
            findings.append(f)

        # 纯规则型检测器：赋值凭证、裸 except、assert 校验
        findings.extend(self._builtin_static_checks(tree, filename, imports))

        # fast 模式：只保留规则命中候选；standard/deep 按 provenance 过滤候选
        if self.mode == "fast":
            findings = [f for f in findings if f.get("candidate")]
        else:
            # 污点未到达的候选降级为「低」，仍输出但标注
            for f in findings:
                if f.get("candidate"):
                    f["level"] = "低"

        return _dedupe(findings)

    # ---------- 纯规则型静态检查 ----------

    def _builtin_static_checks(self, tree, filename, imports=None):
        out = []
        self._static_imports = imports or {}
        for node in ast.walk(tree):
            if isinstance(node, ast.Assign):
                out.extend(self._check_secret_assign(node, filename))
            elif isinstance(node, ast.ExceptHandler):
                if node.type is None:
                    out.append(_static_finding(
                        "robust.bare_except", "代码健壮性", "裸 except 吞噬异常",
                        "低", "应捕获具体异常类型并记录日志，避免掩盖真实错误。",
                        node, filename))
            elif isinstance(node, ast.Assert):
                out.append(_static_finding(
                    "robust.assert", "代码健壮性", "使用 assert 做校验",
                    "低", "assert 在优化模式（-O）下会被移除，安全校验请使用显式条件判断与异常抛出。",
                    node, filename))
            elif isinstance(node, ast.Compare):
                out.extend(self._check_password_compare(node, filename))
            elif isinstance(node, ast.Call):
                out.extend(self._check_tls_weak(node, filename))
        # 常量字符串扫描：硬编码 IP 等
        for node in ast.walk(tree):
            if isinstance(node, ast.Assign):
                out.extend(self._check_hardcoded_ip(node, filename))
        return out

    # IPv4 正则（粗粒度，避免误抓版本号/端口）
    _IPV4_RE = __import__("re").compile(
        r"\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b")

    def _check_hardcoded_ip(self, node, filename):
        """赋值右值为字符串字面量时，检查是否硬编码了 IP 地址（私网/回环给出提示）。"""
        out = []
        if not isinstance(node.value, ast.Constant) or not isinstance(node.value.value, str):
            return out
        for m in self._IPV4_RE.findall(node.value.value):
            ip = m.group() if hasattr(m, "group") else m
            if self._is_private_ip(ip):
                out.append(_static_finding(
                    "net.hardcoded_ip", "硬编码地址", f"硬编码 IP 地址 {ip}",
                    "低", "内网/调试 IP 写死在源码中不利于环境迁移，建议改为配置项或环境变量。",
                    node, filename))
        return out

    @staticmethod
    def _is_private_ip(ip):
        parts = [int(x) for x in ip.split(".")]
        if parts[0] == 10:
            return True
        if parts[0] == 172 and 16 <= parts[1] <= 31:
            return True
        if parts[0] == 192 and parts[1] == 168:
            return True
        if parts[0] == 127:
            return True
        return False

    def _check_tls_weak(self, node, filename):
        """TLS 弱版本 / 关闭证书校验的安全配置风险。"""
        out = []
        imports = getattr(self, "_static_imports", None) or {}
        full = _resolve_name(node.func, imports, self.string_vars) or ""
        low = full.lower()
        # ssl.SSLContext 构造：检查 protocol 与 check_hostname/verify_mode 关键字
        if "sslcontext" in low or full.endswith("ssl.SSLContext"):
            for kw in node.keywords:
                if kw.arg in ("check_hostname",) and isinstance(kw.value, ast.Constant) \
                        and kw.value.value is False:
                    out.append(_static_finding(
                        "tls.no_hostname_check", "安全配置", "TLS 关闭主机名校验（check_hostname=False）",
                        "中", "关闭主机名校验易受中间人攻击，生产环境应保持开启。", node, filename))
                if kw.arg == "verify_mode" and isinstance(kw.value, ast.Attribute):
                    if kw.value.attr == "CERT_NONE":
                        out.append(_static_finding(
                            "tls.no_cert_verify", "安全配置", "TLS 关闭证书校验（CERT_NONE）",
                            "高", "CERT_NONE 不校验服务端证书，存在中间人风险，生产环境禁止使用。",
                            node, filename))
        return out

    def _check_password_compare(self, node, filename):
        """明文/普通 == 比较口令；应使用 bcrypt/argon2 verify 或 hmac.compare_digest。"""
        out = []
        if not any(isinstance(op, (ast.Eq, ast.NotEq)) for op in node.ops):
            return out
        # 安全比较：任一侧是 hmac.compare_digest 调用，跳过
        sides = [node.left, *node.comparators]
        for side in sides:
            if isinstance(side, ast.Call):
                callee = _resolve_name(side.func, self.imports, self.string_vars) or ""
                if callee.endswith("compare_digest"):
                    return out
        # 任一侧变量名命中口令关键字
        def _is_secret_var(x):
            if isinstance(x, ast.Name):
                low = x.id.lower()
                return any(k in low for k in SECRET_NAME_KEYS)
            return False
        if any(_is_secret_var(x) for x in sides):
            out.append(_static_finding(
                "auth.password_eq", "认证会话缺陷", "使用普通 == 直接比较口令",
                "中", "口令校验应使用 bcrypt/argon2/scrypt 的 verify，或 hmac.compare_digest 做恒定时间比较，避免时序侧信道。",
                node, filename))
        return out

    def _check_secret_assign(self, node, filename):
        out = []
        for target in node.targets:
            if not isinstance(target, ast.Name):
                continue
            tname = target.id.lower()
            if isinstance(node.value, ast.Constant) \
                    and isinstance(node.value.value, str) \
                    and node.value.value.strip():
                if any(k in tname for k in SECRET_NAME_KEYS):
                    out.append(_static_finding(
                        "secret.hardcoded", "硬编码凭证", "硬编码密码 / 凭证",
                        "中", "凭证应存入环境变量或受保护的配置文件，不应写死在源码中。",
                        node, filename))
        # 特征正则：与变量名无关，独立匹配字符串字面量
        if isinstance(node.value, ast.Constant) \
                and isinstance(node.value.value, str):
            for pattern, label in SECRET_PATTERNS:
                if pattern.search(node.value.value):
                    out.append(_static_finding(
                        "secret.pattern", "硬编码凭证", f"疑似泄露{label}",
                        "高", "请立即轮换该凭证，并从源码与版本历史中清除。",
                        node, filename))
        return out


def _static_finding(rule_id, vuln, label, level, advice, node, filename):
    return {
        "vuln": vuln,
        "rule_id": rule_id,
        "label": label,
        "level": level,
        "advice": advice,
        "line": node.lineno,
        "code": _source_line(node),
        "provenance": "规则命中",
        "path": [],
        "confidence": "A",
        "file": filename,
    }


def _dedupe(findings):
    dedup = {}
    for f in findings:
        key = (f.get("line"), f.get("rule_id"), f.get("code"))
        if key not in dedup or LEVEL_ORDER.get(f["level"], 0) > LEVEL_ORDER.get(
                dedup[key]["level"], 0):
            dedup[key] = f
    return sorted(dedup.values(), key=lambda x: (x.get("line", 0), x.get("rule_id", "")))


def short_name(full):
    if not full:
        return ""
    return full.split(".")[-1]


def _target_name(node):
    """从赋值目标节点取变量名（Name/Attribute/Subscript），取不到返回 None。"""
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        return attr_path(node)
    if isinstance(node, ast.Subscript):
        return _target_name(node.value)
    return None


def _source_line(node):
    """取节点源码文本；热路径不调 ast.unparse，调用方负责传 code 时 get_source_segment。"""
    seg = getattr(node, "_source_segment", None)
    return seg or ""


def attach_source_segments(tree, code):
    """解析后把每个节点的源码片段挂到 _source_segment，避免热路径反复 unparse。"""
    for node in ast.walk(tree):
        try:
            seg = ast.get_source_segment(code, node)
            node._source_segment = seg.strip() if seg else ""
        except Exception:
            node._source_segment = ""


# =========================================================
#  文件收集（保留原版，去掉 scan_id 状态机）
# =========================================================

def collect_py_files(folder_path):
    py_files = []
    for root, dirs, files in os.walk(folder_path):
        dirs[:] = [d for d in dirs if d not in SKIP_DIRS]
        for filename in files:
            if filename.lower().endswith(".py"):
                py_files.append(os.path.join(root, filename))
    return py_files


def normalize_rel(path, base_dir):
    try:
        return os.path.relpath(path, base_dir).replace("\\", "/")
    except Exception:
        return path.replace("\\", "/")


def calc_max_level(results):
    if not results:
        return "安全"
    return max(results, key=lambda x: LEVEL_ORDER.get(x.get("level", "低"), 0))["level"]
