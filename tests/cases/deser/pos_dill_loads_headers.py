# expect: 反序列化 确证
import dill

def view():
    raw = request.headers.get("X")
    dill.loads(raw)
