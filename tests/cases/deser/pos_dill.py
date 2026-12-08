# expect: 反序列化 确证
import dill

def view():
    raw = request.data
    dill.loads(raw)
