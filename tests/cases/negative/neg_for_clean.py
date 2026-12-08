# expect: 不应确证——循环只遍历干净字面量列表
import os

def view():
    for i in ["ls", "pwd"]:
        os.system(i)
