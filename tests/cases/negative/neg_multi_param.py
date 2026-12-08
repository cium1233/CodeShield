# expect: 无确证——第二个形参是字面量/安全值，污点只应随第一形参传递，不波及第二形参
import os

def sink_bad(cmd, safe):
    os.system(safe)

def wrapper(a, b):
    sink_bad(a, b)

def view():
    x = request.args.get("x")
    wrapper(x, "ls")
