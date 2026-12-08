# expect: 无确证 finding
def build_user(name, age):
    return {"name": name, "age": age, "tags": ["a", "b"]}

def main():
    u = build_user("x", 18)
    print(u)
