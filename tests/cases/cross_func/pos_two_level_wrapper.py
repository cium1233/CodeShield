# expect: 跨函数多层确证（两层封装链）
import os

def inner(cmd):
    os.system(cmd)

def outer(c):
    inner(c)

def view():
    x = request.args.get("x")
    outer(x)
