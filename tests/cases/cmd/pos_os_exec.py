# expect: 命令注入 确证
import os

def view():
    p = request.args.get("p")
    os.execv("/bin/ls", ["ls", p])
