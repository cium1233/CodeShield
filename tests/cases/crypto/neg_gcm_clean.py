# expect: 无确证（GCM 模式，nonce/密钥来自运行时变量）
from Crypto.Cipher import AES

def encrypt(plain, key, nonce):
    cipher = AES.new(key, mode=AES.MODE_GCM, nonce=nonce)
    return cipher.encrypt(plain)
