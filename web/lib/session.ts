// Vai của người đang đăng nhập, trang dashboard gán sau khi gọi /api/auth/me. Máy chủ mới là nơi kiểm tra quyền.
// Phân cấp SOC: analyst = Đội giám sát (giám sát, phân loại), investigator = Đội điều tra, lead = Quản lý ATTT (trưởng nhóm, duyệt)
export type Role = "lead" | "investigator" | "analyst";
export const session: { role: Role } = { role: "lead" };
export const asRole = (r: string): Role => (r === "lead" || r === "investigator" ? r : "analyst");
export const isLead = () => session.role === "lead";
export const TEAM_VI: Record<number, string> = { 1: "Đội giám sát", 2: "Đội điều tra", 3: "Quản lý ATTT" };
export const tier = () => (session.role === "lead" ? 3 : session.role === "investigator" ? 2 : 1);
export const STAGE_VI: Record<string, string> = { new: "Chờ Đội giám sát phân loại", triaged: "Chờ Đội điều tra", escalated: "Chờ Quản lý ATTT duyệt" };
