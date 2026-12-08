# expect: 跨函数多层确证（三层封装链）
import os

def sink(cmd):
    os.system(cmd)

def level1(c):
    sink(c)

def level2(c):
    level1(c)

def level3(c):
    level2(c)

def view():
    x = request.args.get("x")
    level3(x)
