"""Mục 13 (đồng thời): nhiều workspace chạy kịch bản cùng lúc vẫn cô lập; duyệt trùng một đề xuất chỉ thực thi một lần."""
from __future__ import annotations

import asyncio
import threading

import httpx
from sqlalchemy import func, select

from app.db import session_scope
from app.models import ActionProposal, AuditEntry, BlockedIp, Finding, Incident, LogRow, WalletUser
from app.target import simulator
from conftest import trial

SCEN = {"brute_force": "brute_force", "ipn_forgery": "ipn_forgery", "idor": "idor_enumeration", "account_takeover": "account_takeover",
        "exploit_scan": "exploit_attempt"}


def _run_parallel(jobs: list[tuple[str, str]]) -> list[BaseException]:
    errs: list[BaseException] = []
    barrier = threading.Barrier(len(jobs))

    def one(ws: str, scen: str) -> None:
        try:
            barrier.wait(timeout=30)
            simulator.run_scenario(ws, scen)
        except BaseException as e:  # noqa: BLE001 - gom mọi lỗi để báo
            errs.append(e)

    th = [threading.Thread(target=one, args=j) for j in jobs]
    for t in th:
        t.start()
    for t in th:
        t.join(timeout=180)
    assert not any(t.is_alive() for t in th), "có luồng kịch bản bị treo"
    return errs


def test_workspaces_run_scenarios_concurrently_and_stay_isolated(client):
    wss = {}
    for scen in SCEN:
        _, h, ws = trial(client)
        wss[ws] = (scen, h)
    errs = _run_parallel([(ws, scen) for ws, (scen, _) in wss.items()])
    assert not errs, f"lỗi khi chạy song song: {errs!r}"
    with session_scope() as db:
        all_ids = {ws: {i.id for i in db.scalars(select(Incident).where(Incident.workspace_id == ws))} for ws in wss}
        for ws, (scen, _) in wss.items():
            fs = list(db.scalars(select(Finding).where(Finding.workspace_id == ws, Finding.kind == "anomaly", Finding.status == "open")))
            assert any(f.attack_type == SCEN[scen] for f in fs), f"{scen}: không có phát hiện {SCEN[scen]}"
            # mọi phát hiện chỉ trỏ vào sự cố và dòng log của chính workspace đó
            for f in fs:
                assert f.incident_id is None or f.incident_id in all_ids[ws]
                ev = (f.evidence_ids or [])[:300]
                if ev:
                    foreign = db.scalar(select(func.count()).select_from(LogRow).where(LogRow.id.in_(ev), LogRow.workspace_id != ws))
                    assert foreign == 0, f"{scen}: bằng chứng lấy từ workspace khác"
            for p in db.scalars(select(ActionProposal).where(ActionProposal.workspace_id == ws)):
                assert p.incident_id in all_ids[ws]
        # các workspace không dùng chung sự cố nào
        seen: set[int] = set()
        for ids in all_ids.values():
            assert not (ids & seen)
            seen |= ids
    # qua API: mỗi workspace chỉ thấy sự cố của mình
    for ws, (scen, h) in wss.items():
        got = {i["id"] for i in client.get("/api/incidents", headers=h).json()}
        assert got <= all_ids[ws]


def test_same_scenario_twice_concurrently_in_one_workspace(client):
    """Hai lần chạy pipeline cùng lúc trên một workspace (luồng nền + người dùng bấm) không tạo lỗi và không nhân đôi phát hiện."""
    _, h, ws = trial(client)
    errs = _run_parallel([(ws, "ipn_forgery"), (ws, "ipn_forgery")])
    assert not errs, f"lỗi khi chạy song song: {errs!r}"
    with session_scope() as db:
        keys = [f.signal_key for f in db.scalars(select(Finding).where(Finding.workspace_id == ws, Finding.kind == "anomaly",
                                                                        Finding.upload_id.is_(None)))]
    assert keys and len(keys) == len(set(keys)), f"phát hiện bị nhân đôi: {keys}"


async def _approve_many(pid: int, h: dict, n: int) -> list[int]:
    from app.main import app

    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://t") as c:
        rs = await asyncio.gather(*(c.post(f"/api/proposals/{pid}/approve", headers=h) for _ in range(n)))
    return [r.status_code for r in rs]


def _proposal(client, h, attack_type: str, action: str) -> dict:
    for inc in client.get("/api/incidents", headers=h).json():
        d = client.get(f"/api/incidents/{inc['id']}", headers=h).json()
        if any(f["attack_type"] == attack_type for f in d["findings"]):
            ps = [p for p in d["proposals"] if p["action"] == action and p["status"] == "pending"]
            if ps:
                return ps[0]
    raise AssertionError(f"không có đề xuất {action} cho {attack_type}")


def test_concurrent_double_approval_executes_once(client):
    _, h, ws = trial(client)
    simulator.run_scenario(ws, "account_takeover")
    p = _proposal(client, h, "account_takeover", "lock_account")
    with session_scope() as db:
        before = db.scalar(select(WalletUser.token_version).where(WalletUser.workspace_id == ws, WalletUser.username == p["target"]))
    codes = asyncio.run(_approve_many(p["id"], h, 6))
    assert sorted(codes) == [200] + [409] * 5, codes
    with session_scope() as db:
        after = db.scalar(select(WalletUser.token_version).where(WalletUser.workspace_id == ws, WalletUser.username == p["target"]))
        audits = db.scalar(select(func.count()).select_from(AuditEntry).where(AuditEntry.proposal_id == p["id"], AuditEntry.action == "approve"))
        st = db.get(ActionProposal, p["id"]).status
    assert after == before + 1, "khóa tài khoản phải chạy đúng một lần"
    assert audits == 1 and st == "approved"


def test_concurrent_double_approval_block_ip_once(client):
    _, h, ws = trial(client)
    simulator.run_scenario(ws, "brute_force")
    p = _proposal(client, h, "brute_force", "block_ip")
    codes = asyncio.run(_approve_many(p["id"], h, 4))
    assert codes.count(200) == 1 and codes.count(409) == 3, codes
    with session_scope() as db:
        n = db.scalar(select(func.count()).select_from(BlockedIp).where(BlockedIp.workspace_id == ws, BlockedIp.ip == p["target"]))
    assert n == 1
    # duyệt lại sau khi đã xong cũng bị từ chối
    assert client.post(f"/api/proposals/{p['id']}/approve", headers=h).status_code == 409


async def _approve_and_reject(pid: int, h: dict) -> list[int]:
    from app.main import app

    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://t") as c:
        rs = await asyncio.gather(c.post(f"/api/proposals/{pid}/approve", headers=h),
                                  c.post(f"/api/proposals/{pid}/reject", json={"reason": "đồng thời từ chối"}, headers=h))
    return [r.status_code for r in rs]


def test_concurrent_approve_and_reject_single_outcome(client):
    """Duyệt và từ chối cùng lúc một đề xuất: chỉ một quyết định được ghi, trạng thái cuối khớp nhật ký."""
    bad = []
    for scen in ("brute_force", "account_takeover", "ipn_forgery"):
        _, h, ws = trial(client)
        simulator.run_scenario(ws, scen)
        with session_scope() as db:
            pids = [p.id for p in db.scalars(select(ActionProposal).where(ActionProposal.workspace_id == ws, ActionProposal.status == "pending"))]
        for pid in pids:
            codes = asyncio.run(_approve_and_reject(pid, h))
            with session_scope() as db:
                st = db.get(ActionProposal, pid).status
                acts = sorted(a.action for a in db.scalars(select(AuditEntry).where(AuditEntry.proposal_id == pid)))
            ok = len(acts) == 1 and ((acts[0] == "approve" and st in ("approved", "failed")) or (acts[0] == "reject" and st == "rejected"))
            if not ok:
                bad.append((scen, pid, codes, st, acts))
    assert not bad, f"đề xuất có hai quyết định hoặc trạng thái lệch nhật ký: {bad}"
