"""Xuất JSON Schema của các kiểu dữ liệu chung ra thư mục schemas/ (US-0.2). Chạy: python -m app.export_schemas"""
import json

from .config import REPO_DIR
from .schemas import ALL_SCHEMAS

if __name__ == "__main__":
    out = REPO_DIR / "schemas"
    out.mkdir(exist_ok=True)
    for name, model in ALL_SCHEMAS.items():
        (out / f"{name}.schema.json").write_text(json.dumps(model.model_json_schema(), ensure_ascii=False, indent=2), encoding="utf-8")
    print(f"Đã xuất {len(ALL_SCHEMAS)} schema vào {out}")
