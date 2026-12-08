# expect: 无确证（Django ORM 过滤由 ORM 生成参数化 SQL，不拼接语句）
def view():
    name = request.args.get("n")
    users = User.objects.filter(username=name).all()
