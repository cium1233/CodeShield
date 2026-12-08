# expect: 反序列化 确证
import dill

def view():
    raw = request.json
    dill.loads(raw)
