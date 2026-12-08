# expect: 无确证（干净常量进 execute，只出候选不升级）
import sqlite3

def view():
    cur.execute("SELECT * FROM t WHERE id=1")
