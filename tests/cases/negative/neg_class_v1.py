# expect: 无确证 finding
class G:
    def say(self, n):
        return '>' + n

def main():
    print(G().say('a'))
