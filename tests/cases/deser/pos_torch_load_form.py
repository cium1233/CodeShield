# expect: 反序列化 确证
import torch

def view():
    raw = request.form.get("f")
    torch.load(raw)
