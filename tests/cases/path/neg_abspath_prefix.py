# expect: 无确证（abspath 规范化后限定在基础目录内，未做越界拼接）
import os


def view():
    fname = request.args.get("f")
    full = os.path.abspath(os.path.join("/var/data", fname))
    open(full)
