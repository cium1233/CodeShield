# expect: 反序列化 确证
import dill

def view():
    raw = request.form.get("f")
    dill.loads(raw)
