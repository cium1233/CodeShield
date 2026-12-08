# expect: 跨函数近似确证
import os

def run(cmd):
    os.system(cmd)

def view():
    c = request.args.get("c")
    run(c)
