# -*- coding: utf-8 -*-
"""
码盾 测试样本集（演示用漏洞片段 + 防护对照）。

用途：
  1. GUI「粘贴代码即测」：把对应函数体粘进去即可检测；
  2. 目录扫描：本文件保存到任意目录，用「扫描目录」选中该目录；
  3. CLI：python mashield.py <本文件路径>。

说明：
  - 每个函数上方注释标注「预期」：应被确证的漏洞类型 / 级别；
  - 末尾的 safe_* 为防护写法，码盾只报候选或不报，不应确证；
  - 片段中的 request 为示意入口（等价 Web 框架的请求对象），无需真实运行。
"""

import os
import pickle
import subprocess
import shlex
import sqlite3
import hashlib
import urllib.request
import xml.etree.ElementTree as ET
from flask import Response, render_template_string


# ---------- 命令注入 ----------
# 预期：命令注入 / 高 / 确证
def vuln_os_system():
    cmd = request.args.get("cmd")
    os.system(cmd)


# 预期：命令注入 / 高 / 确证（shell=True + 外部输入）
def vuln_subprocess_shell():
    raw = request.form.get("cmd")
    subprocess.run(raw, shell=True)


# 预期：命令注入 / 高 / 跨函数多层确证（污点跨函数传播）
def _run(cmd):
    subprocess.run(cmd, shell=True)


def vuln_cross_func():
    raw = request.form.get("cmd")
    _run(raw)


# ---------- 反序列化 ----------
# 预期：反序列化 / 严重 / 确证
def vuln_pickle():
    raw = request.data
    pickle.loads(raw)


# ---------- SSRF ----------
# 预期：SSRF / 高 / 确证
def vuln_ssrf():
    url = request.args.get("url")
    urllib.request.urlopen(url)


# ---------- 路径穿越 ----------
# 预期：路径穿越 / 高 / 确证
def vuln_path_traversal():
    name = request.args.get("file")
    f = open("/data/" + name, "rb")


# ---------- XSS ----------
# 预期：XSS / 高 / 确证
def vuln_xss():
    name = request.args.get("name")
    return Response("<div>" + name + "</div>")


# ---------- SQL 注入 ----------
# 预期：SQL注入 / 高 / 确证（字符串拼接进 SQL）
def vuln_sql():
    uid = request.args.get("uid")
    cur = sqlite3.connect("x.db").cursor()
    cur.execute("SELECT * FROM users WHERE id=" + uid)


# ---------- SSTI 模板注入 ----------
# 预期：SSTI / 高 / 确证
def vuln_ssti():
    tpl = request.args.get("tpl")
    return render_template_string(tpl)


# ---------- XXE ----------
# 预期：XXE / 高 / 确证
def vuln_xxe():
    body = request.data
    ET.fromstring(body)


# ---------- 弱密码学 ----------
# 预期：弱哈希 / 中 / 规则命中（MD5 用于口令）
def vuln_md5(pwd):
    return hashlib.md5(pwd).hexdigest()


# ---------- 硬编码凭证 ----------
# 预期：硬编码凭证 / 中 / 规则命中
def vuln_hardcoded_key():
    api_key = "sk-abcdef1234567890secret"
    return api_key


# ---------- 防护对照（不应确证） ----------
# 防护写法：参数数组 + shlex.quote 转义，命令不经过 shell。
# 预期：最多候选 / 不报，不应确证命令注入。
def safe_quoted():
    raw = request.args.get("cmd")
    subprocess.run(["ls", shlex.quote(raw)])
