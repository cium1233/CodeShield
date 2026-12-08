# expect: 反序列化 确证
import cPickle

def view():
    raw = request.form.get("f")
    cPickle.loads(raw)
