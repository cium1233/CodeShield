# expect: 无确证（参数化绑定值安全，语句串为干净常量）
import sqlite3

def view():
    uid = request.args.get("id")
    cur.execute("SELECT * FROM t WHERE id = ?", (uid,))
