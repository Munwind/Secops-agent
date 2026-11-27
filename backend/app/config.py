"""Cấu hình đọc từ biến môi trường. Không có secret nào được hard-code."""
from __future__ import annotations

import os
import secrets
from dataclasses import dataclass, field
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent
DATA_DIR = BASE_DIR / "data"
REPO_DIR = BASE_DIR.parent


def _load_dotenv() -> None:
    """Đọc .env ở gốc repo (không ghi đè biến môi trường đã có). File .env không bao giờ commit."""
    for p in (REPO_DIR / ".env", BASE_DIR / ".env"):
        if not p.exists():
            continue
        for line in p.read_text(encoding="utf-8").splitlines():
            line = line.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            k, v = line.split("=", 1)
            v = v.strip().strip('"').strip("'")
            if v:
                os.environ.setdefault(k.strip(), v)


_load_dotenv()


def _bool(name: str, default: bool) -> bool:
    v = os.getenv(name)
    if v is None:
        return default
    return v.strip().lower() in ("1", "true", "yes", "on")


@dataclass
class Settings:
    database_url: str = field(default_factory=lambda: os.getenv("DATABASE_URL", f"sqlite:///{(BASE_DIR / 'secops.db').as_posix()}"))
    secret_key: str = field(default_factory=lambda: os.getenv("SECRET_KEY") or secrets.token_hex(32))
    # LLM
    nvidia_api_key: str = field(default_factory=lambda: os.getenv("NVIDIA_API_KEY", ""))
    llm_base_url: str = field(default_factory=lambda: os.getenv("LLM_BASE_URL", "https://integrate.api.nvidia.com/v1"))
    llm_model: str = field(default_factory=lambda: os.getenv("LLM_MODEL", "nvidia/nemotron-3.5-lightning-30b-a3b"))
    llm_model_large: str = field(default_factory=lambda: os.getenv("LLM_MODEL_LARGE", "") or os.getenv("LLM_MODEL", "nvidia/nemotron-3.5-lightning-30b-a3b"))
    llm_mode: str = field(default_factory=lambda: os.getenv("LLM_MODE", ""))  # fake | nvidia | off
    # Tham số thêm cho body request (JSON). Mặc định tắt chế độ "suy nghĩ" của Nemotron để trả lời nhanh, đủ JSON.
    llm_extra_body: str = field(default_factory=lambda: os.getenv("LLM_EXTRA_BODY", '{"chat_template_kwargs": {"enable_thinking": false}}'))
    llm_rpm: int = field(default_factory=lambda: int(os.getenv("LLM_RPM", "30")))
    # luồng phát hiện chờ mô hình tối đa chừng này giây rồi lưu kết quả playbook/rule (0 = chờ tới khi mô hình trả lời)
    detect_llm_deadline: float = field(default_factory=lambda: float(os.getenv("DETECT_LLM_DEADLINE", "20") or 0))
    # đơn giá tham khảo (USD / 1 triệu token) để ước tính chi phí trên màn Hoạt động tác tử; 0 = chưa cấu hình, không hiện chi phí
    llm_price_in_per_m: float = field(default_factory=lambda: float(os.getenv("LLM_PRICE_IN_PER_M", "0") or 0))
    llm_price_out_per_m: float = field(default_factory=lambda: float(os.getenv("LLM_PRICE_OUT_PER_M", "0") or 0))
    # Hệ thống
    traffic_enabled: bool = field(default_factory=lambda: _bool("TRAFFIC_ENABLED", True))
    scheduler_enabled: bool = field(default_factory=lambda: _bool("SCHEDULER_ENABLED", True))
    sample_incident: bool = field(default_factory=lambda: _bool("SAMPLE_INCIDENT", True))
    intel_sync_enabled: bool = field(default_factory=lambda: _bool("INTEL_SYNC_ENABLED", True))
    trial_enabled: bool = field(default_factory=lambda: _bool("TRIAL_ENABLED", False))
    # API mô phỏng tấn công nội bộ: chỉ bật khi chạy test. Bản nộp tắt; tấn công đi từ bảng điều khiển tấn công bên ngoài.
    simulate_api_enabled: bool = field(default_factory=lambda: _bool("SIMULATE_API_ENABLED", False))  # PO 23/11: bắt buộc đăng nhập
    ops_username: str = field(default_factory=lambda: os.getenv("OPS_USERNAME", "devops"))
    ops_password: str = field(default_factory=lambda: os.getenv("OPS_PASSWORD", ""))
    judge_count: int = field(default_factory=lambda: int(os.getenv("JUDGE_COUNT", "3")))  # số tài khoản giám khảo, mỗi người 1 workspace
    demo_username: str = field(default_factory=lambda: os.getenv("DEMO_USERNAME", "giamkhao"))
    # tài khoản trưởng nhóm ATTT (được duyệt). Để trống LEAD_PASSWORD thì dùng chung OPS_PASSWORD.
    # Tài khoản OPS_USERNAME (devops) mang vai chuyên viên giám sát: xem, truy vết, xuất báo cáo, không được duyệt.
    lead_username: str = field(default_factory=lambda: os.getenv("LEAD_USERNAME", "lead_sec_ops"))
    # Đội điều tra; để trống mật khẩu thì dùng OPS_PASSWORD
    investigator_username: str = field(default_factory=lambda: os.getenv("INVESTIGATOR_USERNAME", "soc_investigator"))
    investigator_password: str = field(default_factory=lambda: os.getenv("INVESTIGATOR_PASSWORD", ""))
    lead_password: str = field(default_factory=lambda: os.getenv("LEAD_PASSWORD", ""))
    demo_password: str = field(default_factory=lambda: os.getenv("DEMO_PASSWORD", "TechDay@2026"))
    cors_origins: str = field(default_factory=lambda: os.getenv("CORS_ORIGINS", "*"))
    trial_per_ip_per_day: int = field(default_factory=lambda: int(os.getenv("TRIAL_PER_IP_PER_DAY", "5")))
    workspace_ttl_days: int = field(default_factory=lambda: int(os.getenv("WORKSPACE_TTL_DAYS", "0")))  # 0 = không hết hạn
    log_retention_days: int = field(default_factory=lambda: int(os.getenv("LOG_RETENTION_DAYS", "3")))
    momo_sandbox_ipn_secret: str = field(default_factory=lambda: os.getenv("MOMO_SANDBOX_SECRET_KEY", ""))
    web_dist: str = field(default_factory=lambda: os.getenv("WEB_DIST", str(REPO_DIR / "web" / "out")))

    @property
    def api_keys(self) -> list[str]:
        """NVIDIA_API_KEYS (nhiều key, cách nhau dấu phẩy) + NVIDIA_API_KEY; bỏ trùng, giữ thứ tự."""
        raw = [k.strip() for k in (os.getenv("NVIDIA_API_KEYS", "") + "," + self.nvidia_api_key).split(",")]
        return list(dict.fromkeys(k for k in raw if k))

    @property
    def effective_llm_mode(self) -> str:
        if self.llm_mode:
            return self.llm_mode
        return "nvidia" if self.api_keys else "fake"


settings = Settings()
