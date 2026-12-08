# expect: 反序列化 确证
import cPickle

def view():
    raw = request.args.get("q")
    cPickle.loads(raw)
