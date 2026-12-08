# expect: 路径穿越 确证
def view():
    p = request.json
    open(p)
