# expect: 命令注入 确证
import os

def view():
    raw = request.json
    os.system(raw)
