# -*- coding: utf-8 -*-
"""视图层：从 Web 请求采集污点（source），分发给 handlers.py 中的外部处理函数。

本层是整套演示里唯一接触 request 的文件；危险 API 全部定义在 handlers.py，
用于演示「跨文件」污点追踪：污点从本文件出发，经函数调用跨到另一个文件落地。
"""
from handlers import (
    handle_ping,
    handle_restore,
    handle_query,
    handle_download,
    handle_render,
    handle_deserialize,
)


def view_handle_ping():
    # [链路 1 · 命令注入 · 跨文件]
    # request.args.get("q") -> handlers.handle_ping -> os.system
    q = request.args.get("q")
    handle_ping(q)


def view_upload_session():
    # [链路 2 · 反序列化 · 跨文件]
    # request.data -> handlers.handle_restore -> pickle.loads
    raw = request.data
    handle_restore(raw)


def view_query_user(conn):
    # [链路 3 · SQL 注入 · 跨文件]
    # request.form.get("name") -> handlers.handle_query -> conn.execute(拼接语句)
    name = request.form.get("name")
    handle_query(name, conn)


def view_download_file():
    # [链路 4 · 路径穿越 · 跨文件]
    # request.args.get("f") -> handlers.handle_download -> open
    f = request.args.get("f")
    handle_download(f)


def view_render_page():
    # [链路 5 · SSTI · 跨文件]
    # request.args.get("t") -> handlers.handle_render -> render_template_string
    t = request.args.get("t")
    handle_render(t)


def view_import_object():
    # [链路 6 · 反序列化 · 跨文件]
    # request.json -> handlers.handle_deserialize -> cloudpickle.loads
    data = request.json
    handle_deserialize(data)
