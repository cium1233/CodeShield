# expect: SQL注入 确证
def view():
    n = request.args.get("n")
    User.objects.raw("SELECT * FROM u WHERE name='" + n + "'")
