# expect: 单函数内确证——污点变量经无实参方法链（strip/upper）后仍带污点进 sink
import os

def view():
    c = request.args.get("c")
    os.system(c.strip())
