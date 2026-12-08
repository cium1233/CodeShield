# expect: 反序列化 确证
import marshal

def view():
    raw = request.data
    marshal.loads(raw)
