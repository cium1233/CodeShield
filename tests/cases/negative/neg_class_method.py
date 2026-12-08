# expect: 无确证 finding
class Greeter:
    def __init__(self, prefix):
        self.prefix = prefix

    def say(self, name):
        return self.prefix + name

def main():
    g = Greeter("hi ")
    print(g.say("tom"))
