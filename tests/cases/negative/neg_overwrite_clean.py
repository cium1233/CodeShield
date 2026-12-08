# expect: 无确证（干净赋值覆盖污点）
import os

def view():
    q = request.args.get("q")
    q = "safe"
    os.system(q)
