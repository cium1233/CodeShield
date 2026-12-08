# expect: 跨函数近似确证（关键字实参）
import os

def run(name, cmd):
    os.system(cmd)

def view():
    c = request.form.get("c")
    run(name="x", cmd=c)
