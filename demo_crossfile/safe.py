# -*- coding: utf-8 -*-
"""安全对照：参数化 / 数值清洗 / 静态串 / 模板文件 / safe_load。

这些写法即使接收外部输入，也不应产生污点型确证告警，用于验证引擎不误报。
"""
import os
import subprocess
import yaml
import markupsafe
import flask


def safe_query_by_param(name, conn):
    # 参数化查询：占位符 + 参数元组，绑定值不拼进 SQL 文本
    conn.execute("SELECT * FROM users WHERE name = ?", (name,))


def safe_shell_with_int(user_input):
    # int() 数值清洗后，再走列表参数、shell=False
    n = int(user_input)
    subprocess.run(["ls", str(n)], shell=False)


def safe_static_command():
    # 静态字符串直落 sink，整条链路上没有外部污点
    os.system("echo hello")


def safe_render_template(value):
    # 模板文件 + HTML 转义，不把用户输入拼进模板字符串
    v = markupsafe.escape(value)
    return flask.render_template("index.html", item=v)


def safe_yaml_load(text):
    # safe_load 不是危险反序列化入口
    return yaml.safe_load(text)
