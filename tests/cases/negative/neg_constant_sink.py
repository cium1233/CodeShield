# expect: 无确证（干净常量进 sink，只出候选不升级）
import pickle

def view():
    pickle.loads(b"\x80\x04safe")
