# expect: 路径穿越 确证
import shutil

def view():
    f = request.args.get("f")
    shutil.copy("/data/" + f, "/tmp/out")
