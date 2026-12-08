# expect: 跨函数近似确证（调用内嵌套调用）
import os

def inner(x):
    os.system(x)

def outer(y):
    return inner(y)

def view():
    z = request.args.get("z")
    outer(z)
