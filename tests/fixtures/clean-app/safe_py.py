import json
import subprocess
import yaml

def safe_handlers(cursor, raw_json, raw_yaml, user_id, ids):
    obj = json.loads(raw_json)
    cfg = yaml.safe_load(raw_yaml)
    subprocess.run(["ls", "-la"], shell=False, check=True)
    cursor.execute("SELECT id, name FROM users WHERE id = %s", (user_id,))
    placeholders = ",".join(["?"] * len(ids))
    cursor.execute(f"SELECT id, name FROM items WHERE id IN ({placeholders})", tuple(ids))
    cols = ["id", "name"]
    cursor.execute(f"PRAGMA table_info({cols[0]})")
    return obj, cfg
