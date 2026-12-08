# expect: 命令注入 确证
import os

def view():
    raw = request.cookies.get("c")
    os.system(raw)
