# expect: 反序列化 确证
import pickle

def view():
    raw = request.form.get("data")
    pickle.loads(raw)
