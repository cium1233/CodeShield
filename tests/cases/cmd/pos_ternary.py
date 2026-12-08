# expect: 单函数内确证——三元表达式污染分支取值后进 sink
import os

def view():
    c = request.args.get("c") if True else "ls"
    os.system(c)
