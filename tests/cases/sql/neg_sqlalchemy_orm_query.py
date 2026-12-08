# expect: 无确证（SQLAlchemy ORM 查询以对象属性比较，不拼接 SQL 语句）
def view():
    name = request.args.get("n")
    q = session.query(User).filter(User.username == name).first()
