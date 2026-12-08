# expect: 代码注入 规则命中
def view():
    x = request.args.get("x")
    eval(x)
