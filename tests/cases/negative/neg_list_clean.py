# expect: 不应确证——列表只追加干净字面量，取值再进 sink 不构成污点
import os

def view():
    vals = ["ls", "pwd"]
    os.system(vals[0])
