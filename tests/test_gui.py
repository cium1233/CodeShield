# -*- coding: utf-8 -*-
"""gui.py 无头测试：验证窗口构建、文件夹树分组、详情填充、DAG 渲染不报错。"""
import os
import sys
os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from PySide6.QtCore import Qt
from PySide6.QtWidgets import QApplication
from gui import MainWindow, STATUS_PATH

# 本测试用合成路径 demo/... 标记状态；正常/异常退出都清理，避免污染真实状态文件。
import atexit as _atexit
import json as _json


def _cleanup_status():
    if not os.path.exists(STATUS_PATH):
        return
    try:
        with open(STATUS_PATH, "r", encoding="utf-8") as fh:
            smap = _json.load(fh)
        smap = {k: v for k, v in smap.items() if not k.split("|")[1].startswith("demo/")}
        if smap:
            with open(STATUS_PATH, "w", encoding="utf-8") as fh:
                _json.dump(smap, fh, ensure_ascii=False, indent=2)
        else:
            os.remove(STATUS_PATH)
    except Exception:
        pass


_atexit.register(_cleanup_status)

SAMPLE = [
    {
        "vuln": "反序列化", "rule_id": "deser.pickle.loads",
        "label": "pickle.loads 反序列化", "level": "严重",
        "advice": "禁止解析不可信 pickle 流。", "line": 3,
        "code": "pickle.loads(x)", "provenance": "单函数内确证",
        "confidence": "A", "file": "demo/app.py",
        "path": [
            {"line": 2, "code": "x = request.data", "name": "data", "kind": "source"},
            {"line": 2, "code": "x = request.data", "name": "x", "kind": "assign"},
            {"line": 3, "code": "pickle.loads(x)", "name": "loads", "kind": "sink"},
        ],
    },
    {
        "vuln": "命令注入", "rule_id": "cmd.os.system",
        "label": "os.system 命令执行", "level": "高",
        "advice": "改用 subprocess.run。", "line": 7,
        "code": "run(user_cmd)", "provenance": "跨函数近似确证",
        "confidence": "B", "file": "demo/cli.py",
        "path": [
            {"line": 6, "code": 'c = request.args.get("c")', "name": "get", "kind": "source"},
            {"line": 6, "code": 'c = request.args.get("c")', "name": "c", "kind": "assign"},
            {"line": 7, "code": "run(c)", "name": "run(cmd)", "kind": "cross"},
            {"line": 4, "code": "os.system(cmd)", "name": "system", "kind": "sink"},
        ],
    },
]

app = QApplication(sys.argv)
win = MainWindow()
win.on_scan_done(SAMPLE, "")

# 等待分批渲染泵跑完
while win._pending_nodes:
    app.processEvents()

# 平铺文件列表：只列有风险的文件，无目录节点
files = []
for i in range(win.list_widget.count()):
    item = win.list_widget.item(i)
    if item.data(Qt.UserRole) == "file":
        files.append(item)

assert len(files) == 2, f"文件节点数 {len(files)}"

# 点击第一个文件 → 详情 + DAG（严重：app.py，pickle）
win._on_result_item_clicked(files[0])
assert "pickle" in win.detail_text.toPlainText()
assert len(win.dag_scene.items()) > 0, "DAG 场景无节点"

# 点击第二个文件（cli.py，跨函数）
win._on_result_item_clicked(files[1])
assert "跨函数" in win.detail_text.toPlainText()

# 对照区：粘贴模式载入缓存源码，点击路径节点能定位到对应行
win._scan_ctx = {"target": "line one\nline two\nline three\n",
                 "mode": "standard", "source_mode": True}
win._show_compare(win.findings[0])
assert "line one" in win.source_view.toPlainText()
assert len(win._dag_node_items) == 3, "路径节点数不符"
node0 = win._dag_node_items[0]
win._on_dag_node_clicked(node0.node)
assert win.source_view.textCursor().blockNumber() + 1 == node0.node["line"], \
    "点击节点未定位到对应行"

# 导航上下条：左侧列表选中项随详情联动
win._goto_relative(-1)
cur = win.list_widget.currentItem()
assert cur is not None and cur.data(Qt.UserRole + 1) == "demo/app.py", \
    "上一条未联动高亮 app.py"
win._goto_relative(1)
cur = win.list_widget.currentItem()
assert cur is not None and cur.data(Qt.UserRole + 1) == "demo/cli.py", \
    "下一条未联动高亮 cli.py"

# 状态徽章：待处理标题带状态文案；标记已修复后重渲染出现“已修复”
assert "待处理" in win.detail_text.toPlainText()
before_count = win.list_widget.count()
win._mark_status("fixed")
win._show_detail_by_idx(win._current_idx)
assert "已修复" in win.detail_text.toPlainText(), "已修复状态徽章未出现在详情"

# 局部刷新：标记后条目数不变（未整体重建），左侧对应文件出现归档徽章
assert win.list_widget.count() == before_count == 2, "局部刷新不应清空重建列表"
tag, color, archived = win._file_status("demo/cli.py")
assert tag == "已修复" and archived, "cli.py 左侧应显示已修复徽章"
tag2, _, arch2 = win._file_status("demo/app.py")
assert not arch2 and tag2 == "", "app.py 应保持待处理、无归档徽章"

# 改标误报：徽章跟随切换
win._mark_status("false_positive")
tag, _, archived = win._file_status("demo/cli.py")
assert tag == "误报" and archived, "cli.py 左侧应切换为误报徽章"

print("[OK] gui 无头测试通过：平铺列表、详情联动、路径↔源码对照定位正常")
