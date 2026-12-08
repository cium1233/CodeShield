# expect: 无确证（先取 basename 剥离目录分量，再拼到安全目录下）
import os


def view():
    fname = request.args.get("f")
    open(os.path.join("/data/upload", os.path.basename(fname)))
