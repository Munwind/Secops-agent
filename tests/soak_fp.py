"""US-5.1: đếm cảnh báo sai trên traffic nền (không có tấn công). Chạy khi server local đang chạy với SQLite:

    python tests/soak_fp.py [đường_dẫn_secops.db]

Cảnh báo sai = phát hiện bất thường đang mở mà KHÔNG dòng log bằng chứng nào có nhãn attack_id.
"""
import json
import sqlite3
import sys
from pathlib import Path

db = sys.argv[1] if len(sys.argv) > 1 else str(Path(__file__).resolve().parents[1] / "backend" / "secops.db")
c = sqlite3.connect(db)
total_fp = 0
for (ws,) in c.execute("select id from workspaces").fetchall():
    n, lo, hi = c.execute("select count(*), min(ts), max(ts) from log_events where workspace_id=? and attack_id is null and source='momo-mini'", (ws,)).fetchone()
    fp, dismissed = [], []
    for fid, title, status, ev in c.execute("select id, title, status, evidence_ids from findings where workspace_id=? and kind='anomaly'", (ws,)).fetchall():
        ids = json.loads(ev or "[]")
        if not ids:
            continue
        q = ",".join(map(str, ids))
        atk = c.execute(f"select count(*) from log_events where id in ({q}) and attack_id is not null").fetchone()[0]
        other = c.execute(f"select count(*) from log_events where id in ({q}) and source != 'momo-mini'").fetchone()[0]
        if atk == 0 and other == 0:  # chỉ tính traffic nền của ví mẫu, bỏ log tải lên / gửi qua API
            (fp if status == "open" else dismissed).append(title)
    total_fp += len(fp)
    print(f"{ws[:8]}: {n} dòng log nền ({lo} → {hi}) · báo sai đang mở: {len(fp)} {fp[:3]} · AI đã loại trừ: {len(dismissed)} {dismissed[:3]}")
print(f"Tổng cảnh báo sai: {total_fp}")
