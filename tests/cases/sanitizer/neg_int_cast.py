# expect: 不应确证（int 净化杀死污点）
import os

def view():
    n = request.args.get("n")
    i = int(n)
    os.system("echo " + str(i))
