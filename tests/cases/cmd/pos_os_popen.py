# expect: 命令注入 确证
import os

def view():
    target = request.form.get("t")
    os.popen("ls " + target)
