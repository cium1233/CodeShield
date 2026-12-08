# expect: 不应确证（safe_load 安全加载）
import yaml
import pickle

def view():
    raw = request.data
    cfg = yaml.safe_load(raw)
    pickle.loads(str(cfg))
