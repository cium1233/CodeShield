# expect: 弱随机数 规则命中
import random

def gen_token():
    return random.choice("abcdef0123456789") * 6
