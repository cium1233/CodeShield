# expect: 单函数内确证——列表推导内部 source 经下标取值进 sink
import os

def view():
    c = [request.args.get("x") for _ in range(1)]
    os.system(c[0])
