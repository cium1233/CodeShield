# expect: 单函数内确证（闭包引用模块级污染变量）
import os

q = request.args.get("q")

def f():
    os.system(q)

f()
