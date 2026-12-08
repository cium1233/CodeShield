# expect: 反序列化 确证
import pickle

def view():
    raw = request.data
    pickle.loads(raw)
