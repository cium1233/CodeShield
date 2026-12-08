# expect: 反序列化 确证
import marshal

def view():
    raw = request.form.get("f")
    marshal.loads(raw)
