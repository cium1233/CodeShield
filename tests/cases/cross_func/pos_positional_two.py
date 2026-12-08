# expect: 跨函数近似确证（位置实参）
import os

def deploy(host, cmd):
    os.system(cmd)

def view():
    c = request.args.get("c")
    deploy("web", c)
