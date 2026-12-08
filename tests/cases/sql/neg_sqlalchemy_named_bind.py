# expect: 无确证（SQLAlchemy 命名参数绑定，语句串为干净常量）
from sqlalchemy import text


def view():
    uid = request.args.get("id")
    conn.execute(text("SELECT * FROM u WHERE id = :id"), {"id": uid})
