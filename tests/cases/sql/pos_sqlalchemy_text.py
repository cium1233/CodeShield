# expect: SQL注入 确证
from sqlalchemy import text

def view():
    q = request.args.get("q")
    db.session.execute(text("SELECT * FROM t WHERE name='" + q + "'"))
