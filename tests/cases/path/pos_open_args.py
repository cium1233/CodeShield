# expect: 路径穿越 确证
def view():
    fname = request.args.get("name")
    open("/data/" + fname)
