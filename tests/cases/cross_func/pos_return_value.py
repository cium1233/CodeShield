# expect: 跨函数返回值回传确证（被调函数 return 内部 source，外层变量再进 sink）
import os

def get_cmd():
    return request.args.get("c")

def view():
    c = get_cmd()
    os.system(c)
