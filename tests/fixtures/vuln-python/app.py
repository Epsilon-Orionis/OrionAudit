import os
import pickle
import subprocess
import yaml
from flask import Flask

app = Flask(__name__)

def unsafe_handlers(cursor, raw_bytes, raw_yaml, user_cmd, user_id):
    obj = pickle.loads(raw_bytes)
    cfg = yaml.load(raw_yaml)
    subprocess.run(f"ls {user_cmd}", shell=True)
    os.system(f"echo {user_cmd}")
    cursor.execute(f"SELECT * FROM users WHERE id = {user_id}")
    return obj, cfg

if __name__ == "__main__":
    app.run(host='0.0.0.0', debug=True)
