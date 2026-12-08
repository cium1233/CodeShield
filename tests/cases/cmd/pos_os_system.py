# expect: 命令注入 确证
import os

def view():
    cmd = request.args.get("cmd")
    os.system(cmd)
