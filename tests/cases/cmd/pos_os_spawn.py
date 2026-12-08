# expect: 命令注入 确证
import os

def view():
    f = request.args.get("f")
    os.spawnl(os.P_WAIT, "/bin/cat", "cat", f)
