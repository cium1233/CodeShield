# expect: 代码注入 规则命中
def view():
    code = request.form.get("code")
    exec(code)
