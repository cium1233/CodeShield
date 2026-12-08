# -*- coding: utf-8 -*-
"""外部处理层（与视图层分属不同文件）：接收视图传来的参数，内部直落危险 sink。

跨文件链路形态：
    views.py 采集 request 污点  ->  本文件函数形参  ->  危险 API（sink）

引擎在视图文件里发现调用了本文件定义的函数时，会把调用点实参上的污点
映射到本函数形参，再沿形参在本函数体内追踪到对应 sink 并出确证告警。
"""
import os
import pickle
import cloudpickle
import flask


def handle_ping(arg):
    # [跨文件·命令注入] 外部输入拼进 os.system
    os.system("ping -c 1 " + arg)


def handle_restore(raw):
    # [跨文件·反序列化] 外部字节流进入 pickle.loads
    pickle.loads(raw)


def handle_query(name, conn):
    # [跨文件·SQL 注入] 外部输入拼接进 SQL 语句文本
    conn.execute("SELECT * FROM users WHERE name = '" + name + "'")


def handle_download(path):
    # [跨文件·路径穿越] 外部路径拼接进 open
    open("/var/data/" + path, "rb")


def handle_render(text):
    # [跨文件·SSTI] 外部字符串进入 render_template_string
    flask.render_template_string(text)


def handle_deserialize(raw):
    # [跨文件·反序列化] 外部对象流进入 cloudpickle.loads
    cloudpickle.loads(raw)
