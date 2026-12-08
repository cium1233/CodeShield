# expect: 跨函数近似确证（关键字实参）
import os

def deploy(name, cmd):
    os.system(cmd)

def view():
    c = request.args.get("c")
    deploy(name="web", cmd=c)
