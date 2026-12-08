# expect: 无确证 finding
import hashlib
import secrets

def make_token():
    return secrets.token_hex(16)

def add(a, b):
    return a + b

def main():
    h = hashlib.sha256(b"data").hexdigest()
    print(h, make_token(), add(1, 2))
