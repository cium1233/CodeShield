# expect: SQL注入 确证
import sqlite3

def view():
    name = request.form.get("name")
    cur.execute("SELECT * FROM t WHERE name='" + name + "'")
