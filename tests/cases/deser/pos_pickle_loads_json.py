# expect: 反序列化 确证
import pickle

def view():
    payload = request.json
    pickle.loads(str(payload))
