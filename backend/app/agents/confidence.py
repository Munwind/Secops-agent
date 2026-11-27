"""Độ tin cậy của kết luận điều tra, do code tính (không do mô hình tự chấm), có bảng phân rã để người trực kiểm lại.

Bốn thành phần, mỗi thành phần trong khoảng 0..1, nhân trọng số rồi cộng:
- Số lượng bằng chứng (25%): số bằng chứng hợp lệ ủng hộ giả thuyết dẫn đầu, đủ 6 thì tối đa.
- Chất lượng bằng chứng (30%): dòng log gốc là bằng chứng trực tiếp (1,0); phát hiện của rule dựng từ log (0,7);
  kết quả tổng hợp của công cụ là suy ra (0,5).
- Nhất quán (25%): tác tử phân tích, tác tử phản biện và Supervisor điều tra có cùng kết luận không (60%),
  và giả thuyết dẫn đầu hơn giả thuyết cạnh tranh bao nhiêu (40%).
- Độ phủ (20%): đã chạy đủ các bước kiểm tra cần có cho loại tấn công này chưa.
"""
from __future__ import annotations

WEIGHTS = {"quantity": 0.25, "quality": 0.30, "consistency": 0.25, "coverage": 0.20}
QUALITY = {"log": 1.0, "finding": 0.7, "tool": 0.5}
ENOUGH_EVIDENCE = 6
LOW = 0.6     # dưới ngưỡng này: điều tra thêm vòng nữa, rồi hỏi mô hình lớn, rồi chuyển chuyên viên xác minh
HIGH = 0.75

# bước kiểm tra cần có theo loại tấn công (tên công cụ chỉ đọc)
EXPECTED_CHECKS = {
    "brute_force": ["query_logs", "entity_history", "prevention_state", "knowledge_search"],
    "account_takeover": ["query_logs", "account_state", "entity_history", "knowledge_search"],
    "ipn_forgery": ["query_logs", "entity_history", "knowledge_search"],
    "idor_enumeration": ["query_logs", "entity_history", "knowledge_search"],
    "exploit_attempt": ["query_logs", "vuln_lookup", "prevention_state", "knowledge_search"],
    "money_mule": ["query_logs", "entity_history", "account_state", "knowledge_search"],
    "session_hijack": ["query_logs", "account_state", "entity_history", "knowledge_search"],
    "otp_abuse": ["query_logs", "account_state", "knowledge_search"],
    "api_abuse": ["query_logs", "entity_history", "knowledge_search"],
    "admin_abuse": ["query_logs", "account_state", "knowledge_search"],
}
DEFAULT_CHECKS = ["query_logs", "entity_history", "knowledge_search"]


def expected_checks(attack_types: list[str] | set[str]) -> list[str]:
    out: list[str] = []
    for t in sorted(attack_types) or ["suspicious"]:
        for c in EXPECTED_CHECKS.get(t, DEFAULT_CHECKS):
            if c not in out:
                out.append(c)
    return out


def agent_votes(verdicts: list[str]) -> list[str]:
    """Phiếu của tác tử phân tích và tác tử phản biện theo kết luận đã lưu ở từng phát hiện.

    confirmed: cả hai nghiêng tấn công; rejected: cả hai nghiêng bình thường; needs_validation: hai bên lệch nhau."""
    votes: list[str] = []
    for v in verdicts:
        votes += {"confirmed": ["attack", "attack"], "rejected": ["benign", "benign"]}.get(v, ["attack", "benign"])
    return votes


def score(*, lead_support: list[str], alt_support: list[str], conclusion: str, verdicts: list[str],
          attack_types: list[str] | set[str], tools_done: list[str]) -> dict:
    """lead_support / alt_support: mã bằng chứng hợp lệ (đã kiểm tồn tại) dạng "log:12", "F3", "R2".

    conclusion: attack | benign | undetermined (kết luận của Supervisor sau khi code kiểm)."""
    def kind(ev: str) -> str:
        return "log" if ev.startswith("log:") else "finding" if ev.startswith("F") else "tool"

    n = len(lead_support)
    quantity = min(1.0, n / ENOUGH_EVIDENCE)
    quality = sum(QUALITY[kind(e)] for e in lead_support) / n if n else 0.0
    n_direct = sum(1 for e in lead_support if kind(e) == "log")

    votes = agent_votes(verdicts)
    if conclusion == "undetermined" or not votes:
        agree = 0.5
    else:
        agree = sum(1 for v in votes if v == conclusion) / len(votes)
    a = len(alt_support)
    margin = max(0.0, (n - a) / (n + a)) if n + a else 0.0
    consistency = 0.6 * agree + 0.4 * margin

    exp = expected_checks(attack_types)
    done = [c for c in exp if c in set(tools_done)]
    coverage = len(done) / len(exp) if exp else 1.0

    parts = {"quantity": quantity, "quality": quality, "consistency": consistency, "coverage": coverage}
    total = round(sum(WEIGHTS[k] * v for k, v in parts.items()), 2)
    if conclusion == "undetermined":
        total = min(total, LOW - 0.01)  # chưa kết luận thì không thể "tin cậy" vào kết luận
    level = "cao" if total >= HIGH else "trung bình" if total >= LOW else "thấp"
    miss = [c for c in exp if c not in done]
    return {
        "score": total, "level": level, "threshold_low": LOW, "threshold_high": HIGH,
        "components": [
            {"key": "quantity", "label_vi": "Số lượng bằng chứng", "weight": WEIGHTS["quantity"], "value": round(quantity, 2),
             "detail_vi": f"{n} bằng chứng hợp lệ ủng hộ giả thuyết dẫn đầu (đủ {ENOUGH_EVIDENCE} thì tối đa)"},
            {"key": "quality", "label_vi": "Chất lượng bằng chứng", "weight": WEIGHTS["quality"], "value": round(quality, 2),
             "detail_vi": f"{n_direct}/{n} là dòng log gốc (trực tiếp); phát hiện của rule tính 0,7, kết quả tổng hợp của công cụ tính 0,5"},
            {"key": "consistency", "label_vi": "Nhất quán giữa các tác tử", "weight": WEIGHTS["consistency"], "value": round(consistency, 2),
             "detail_vi": (f"{sum(1 for v in votes if v == conclusion)}/{len(votes)} phiếu của tác tử phân tích và phản biện trùng kết luận"
                           if votes and conclusion != "undetermined" else "Chưa có kết luận hoặc chưa có phiếu để so")
                          + f"; giả thuyết dẫn đầu có {n} bằng chứng, giả thuyết cạnh tranh có {a}"},
            {"key": "coverage", "label_vi": "Độ phủ các bước kiểm tra", "weight": WEIGHTS["coverage"], "value": round(coverage, 2),
             "detail_vi": f"Đã chạy {len(done)}/{len(exp)} bước cần có" + (f"; còn thiếu: {', '.join(miss)}" if miss else "")},
        ],
        "missing_checks": miss,
    }
