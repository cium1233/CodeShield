# expect: 不应确证（shlex.quote 转义后赋值，旧污点被清除）
import os
import shlex

def view():
    u = request.args.get("u")
    safe = shlex.quote(u)
    os.system("echo " + safe)
