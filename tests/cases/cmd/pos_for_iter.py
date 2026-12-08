# expect: 单函数内确证——循环迭代对象含 source，迭代变量进 sink
import os

def view():
    c = request.args.get("c")
    for i in [c]:
        os.system(i)
