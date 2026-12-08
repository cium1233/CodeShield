# expect: 反序列化 确证
import pickle

def view():
    token = request.cookies.get("t")
    pickle.loads(token)
