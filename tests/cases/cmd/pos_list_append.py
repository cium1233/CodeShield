# expect: 单函数内确证——列表 append 带污点实参后，容器下标取值再进 sink
import os

def view():
    vals = []
    c = request.args.get("c")
    vals.append(c)
    os.system(vals[0])
