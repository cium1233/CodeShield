# expect: 反序列化 确证
import pandas as pd

def view():
    raw = request.files["f"].read()
    pd.read_pickle(raw)
