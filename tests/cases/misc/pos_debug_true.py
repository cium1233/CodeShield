# expect: 安全配置 规则命中
from flask import Flask

app = Flask(__name__)

if __name__ == "__main__":
    app.run(debug=True)
