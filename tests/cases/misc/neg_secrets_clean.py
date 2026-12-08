# expect: 无确证 finding
import secrets
import hashlib
import ast

def make_token():
    return secrets.token_hex(16)

def safe_parse(s):
    return ast.literal_eval(s)

def main():
    h = hashlib.sha256(b"x").hexdigest()
    print(h, make_token(), safe_parse("(1, 2)"))
