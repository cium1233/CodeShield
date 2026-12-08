# expect: 路径穿越 确证
import os

def view():
    f = request.form.get("f")
    os.remove("/data/" + f)
