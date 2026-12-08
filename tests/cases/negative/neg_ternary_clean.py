# expect: 不应确证——三元两分支均为干净字面量
import os

def view():
    c = "ls" if True else "pwd"
    os.system(c)
