# expect: SQL注入 确证
import sqlite3

def view():
    uid = request.args.get("id")
    cur.execute("SELECT * FROM t WHERE id=" + uid)
