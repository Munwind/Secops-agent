"""Phân việc giữa ba tier SOC: ai được duyệt hành động nào (PO chốt 27/11/2026).

- Đội giám sát: tự duyệt việc nhẹ, hoàn tác được, ở sự cố rủi ro dưới ngưỡng thông báo (mặc định 60):
  gửi cảnh báo khách, báo merchant, chặn IP, vô hiệu phiên. Đóng false positive có lý do.
- Đội điều tra: duyệt việc ảnh hưởng tới khách hàng: khóa tạm tài khoản, tạm chặn nhận tiền, bật vá ảo, siết đăng nhập,
  thời gian chờ với người nhận mới; cùng mọi việc của Đội giám sát khi sự cố từ ngưỡng trở lên.
- Quản lý ATTT: duyệt việc tác động hạ tầng: vô hiệu hoặc đặt lại mật khẩu tài khoản AD, cô lập máy, đổi khóa krbtgt;
  cùng các quyết định quản lý (rule mới, chỉnh ngưỡng, chấp nhận rủi ro lỗ hổng) ở chỗ khác.
Việc vượt thẩm quyền thì đội dưới chuyển lên. Đội trên duyệt được mọi việc của đội dưới. Hành động lạ mặc định cần Quản lý ATTT.
"""
from __future__ import annotations

from sqlalchemy.orm import Session

TIER1_ACTIONS = frozenset({"notify_user", "notify_merchant", "block_ip", "revoke_sessions"})
TIER2_ACTIONS = frozenset({"lock_account", "block_recipient", "enable_virtual_patch", "enable_login_throttle", "enable_beneficiary_cooldown"})
TIER3_ACTIONS = frozenset({"disable_ad_account", "reset_ad_password", "isolate_host", "reset_krbtgt"})
DEFAULT_THRESHOLD = 60
TEAM_VI = {1: "Đội giám sát", 2: "Đội điều tra", 3: "Quản lý ATTT"}


def approver_tier(action: str, risk: int | float | None, threshold: int = DEFAULT_THRESHOLD) -> int:
    """Bậc thấp nhất (1 giám sát, 2 điều tra, 3 quản lý) được duyệt hành động này ở sự cố có điểm rủi ro `risk`."""
    if action in TIER1_ACTIONS:
        return 1 if risk is not None and risk < threshold else 2
    if action in TIER2_ACTIONS:
        return 2
    return 3


def threshold_of(db: Session, ws_id: str) -> int:
    from .models import Workspace

    ws = db.get(Workspace, ws_id)
    try:
        return int(((ws.settings if ws else None) or {}).get("alert_risk_threshold", DEFAULT_THRESHOLD))
    except (TypeError, ValueError):
        return DEFAULT_THRESHOLD


def for_proposal(db: Session, p) -> int:
    from .models import Incident

    inc = db.get(Incident, p.incident_id) if p.incident_id else None
    return approver_tier(p.action, inc.risk if inc else None, threshold_of(db, p.workspace_id))
