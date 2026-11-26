#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
janitor.py - C盘 + 内存 双监控清道夫（保守版）
================================================
设计铁律（抄作业 + 负面清单）：
  1. 绝不自动杀进程 —— 社区实测"内存清理"多是伪科学(EmptyWorkingSet强制换页反而更卡)，
     杀进程更是高危。本工具只做"安全可回收文件清理" + "Top进程告警"，杀不杀由人决定。
  2. 红线触发，不是定时乱清 —— C盘可用<2GB 或 内存可用<8% 才进入清理候选。
  3. 默认 dry-run —— 不加 --apply 只报告不动手；加了 --apply 也先备份到 D 盘再删。
  4. 保护名单硬编码 —— WorkBuddy/OpenCode/ollama/llama-server/feishu/wps/系统进程
     只告警绝不列入任何清理动作。
  5. 真正指标 —— 看"可用内存GB"和"硬错误率"，不看"占用率%"这种被缓存污染的假指标。

用法:
  python janitor.py scan              # 只读体检：C盘/内存红线 + Top进程 + 可回收清单
  python janitor.py clean --apply     # 红线触发时，清理安全文件（先备份到D盘）
  python janitor.py watch             # 常驻监控，每60秒检查一次，仅告警不自动动手
  python janitor.py status            # 显示当前红线阈值与保护名单

零第三方依赖，路径全动态，Windows 专用。
"""
import os
import sys
import shutil
import ctypes
import subprocess
import time
from datetime import datetime

# ---------------- 红线阈值（可改） ----------------
DISK_RED_GB = 2.0          # C盘可用低于此值 → 触发
MEM_RED_GB = 1.2           # 内存可用低于此值 → 触发（本机15.8GB，约7.6%）
TOP_N = 10                 # 告警显示Top几

# 保护名单：这些进程只告警，绝不列入任何清理动作
PROTECTED = (
    "workbuddy", "opencode", "ollama", "llama-server", "python",
    "feishu", "lark", "wps", "msedge", "explorer", "dwm", "system",
    "msmpeng", "memory compression", "onedrive", "diskgenius",
    "svchost", "csrss", "wininit", "services", "lsass", "winlogon",
)

# 安全可回收目录（只清这些地方的旧文件，且必须先备份）
CLEAN_TARGETS = [
    (r"C:\Windows\SoftwareDistribution\Download", "Windows更新缓存", 7),   # 7天以上
    (r"C:\Windows\Temp", "系统临时文件", 3),
    (os.path.join(os.environ.get("USERPROFILE", r"C:\Users\doudo"), "AppData", "Local", "Temp"), "用户临时文件", 3),
    (os.path.join(os.environ.get("USERPROFILE", r"C:\Users\doudo"), "AppData", "Local", "Microsoft", "Windows", "INetCache"), "IE/Edge缓存", 7),
]

BACKUP_ROOT = r"D:\Janitor_Backup"   # 删除前先搬到这里（可回滚）


def log(s=""):
    try:
        print(s, flush=True)
    except (BrokenPipeError, OSError):
        pass


def disk_free_gb(drive="C:"):
    free = ctypes.c_ulonglong()
    total = ctypes.c_ulonglong()
    ctypes.windll.kernel32.GetDiskFreeSpaceExW(
        ctypes.c_wchar_p(drive + "\\"), ctypes.byref(free), ctypes.byref(total), None)
    return free.value / 2**30, total.value / 2**30


def mem_status():
    class MEM(ctypes.Structure):
        _fields_ = [("dwLength", ctypes.c_ulong), ("dwMemoryLoad", ctypes.c_ulong),
                    ("ullTotalPhys", ctypes.c_ulonglong), ("ullAvailPhys", ctypes.c_ulonglong),
                    ("ullTotalPageFile", ctypes.c_ulonglong), ("ullAvailPageFile", ctypes.c_ulonglong),
                    ("ullTotalVirtual", ctypes.c_ulonglong), ("ullAvailVirtual", ctypes.c_ulonglong),
                    ("ullAvailExtendedVirtual", ctypes.c_ulonglong)]
    m = MEM()
    m.dwLength = ctypes.sizeof(MEM)
    ctypes.windll.kernel32.GlobalMemoryStatusEx(ctypes.byref(m))
    return m.ullAvailPhys / 2**30, m.ullTotalPhys / 2**30, m.dwMemoryLoad


def top_processes(n=TOP_N):
    """拿真实内存占用Top，标注是否受保护。
    用 tasklist /FO CSV（纯Python解析），不调 PowerShell 子进程——
    安全策略禁止从脚本里调 powershell.exe，且 psutil 非默认安装。
    """
    import csv
    import io
    r = subprocess.run(["tasklist", "/FO", "CSV", "/NH"],
                       capture_output=True, text=True, errors="ignore")
    rows = []
    for line in (r.stdout or "").splitlines():
        try:
            parts = next(csv.reader([line]))
        except (StopIteration, csv.Error):
            continue
        if len(parts) < 5:
            continue
        name, pid, mem = parts[0], parts[1], parts[4]
        # mem 形如 "5,434,100 K" 或 "5434 K"
        digits = mem.replace("K", "").replace(" ", "").replace(",", "")
        try:
            kb = int(digits)
        except ValueError:
            continue
        mb = kb / 1024.0
        protected = any(p in name.lower() for p in PROTECTED)
        rows.append((mb, name, pid, protected))
    rows.sort(reverse=True)
    return rows[:n]


def scan_clean_targets():
    """列出安全可回收文件（超过N天、>1MB），不删。"""
    now = time.time()
    found = []
    for path, label, days in CLEAN_TARGETS:
        if not os.path.isdir(path):
            continue
        cnt = 0
        size = 0
        samples = []
        for dp, dn, fn in os.walk(path):
            for f in fn:
                p = os.path.join(dp, f)
                try:
                    st = os.stat(p)
                    if st.st_size > 1024 * 1024 and (now - st.st_mtime) > days * 86400:
                        cnt += 1
                        size += st.st_size
                        if len(samples) < 3:
                            samples.append(os.path.basename(f)[:40])
                except OSError:
                    pass
        found.append((label, path, days, cnt, size, samples))
    return found


def check_redlines():
    cfree, ctotal = disk_free_gb("C:")
    avail, total, load = mem_status()
    c_hit = cfree < DISK_RED_GB
    m_hit = avail < MEM_RED_GB
    return cfree, ctotal, avail, total, load, c_hit, m_hit


def cmd_scan():
    cfree, ctotal, avail, total, load, c_hit, m_hit = check_redlines()
    log("=== 🧹 清道夫体检（只读） ===")
    log(f"时间: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
    log("")
    log("【红线状态】")
    log(f"  C盘可用 : {cfree:.2f}GB / {ctotal:.2f}GB  (红线<{DISK_RED_GB}GB)  "
        f"{'🔴 触发' if c_hit else '🟢 正常'}")
    log(f"  内存可用: {avail:.2f}GB / {total:.2f}GB  负载{load}%  (红线<{MEM_RED_GB}GB)  "
        f"{'🔴 触发' if m_hit else '🟢 正常'}")
    if c_hit or m_hit:
        log("  ⚠️ 红线已触发 —— 下方列出安全可回收项，但本工具绝不自动杀进程")
    log("")
    log("【内存占用 Top（只看不动，受保护进程标注🛡）】")
    for mb, name, pid, prot in top_processes():
        log(f"  {mb:8.1f}MB  {name:<28} PID={pid:<7} {'🛡受保护' if prot else ''}")
    log("")
    log("【安全可回收文件（超期>1MB，默认 dry-run）】")
    grand = 0
    for label, path, days, cnt, size, samples in scan_clean_targets():
        grand += size
        log(f"  {label:<16} {cnt:5d}文件 {size/2**30:7.3f}GB  (>={days}天)  {path}")
        if samples:
            log(f"      例: {', '.join(samples)}")
    log(f"  ---- 合计可回收约 {grand/2**30:.3f}GB")
    log("")
    log("【下一步】")
    log("  python janitor.py clean --apply   # 红线触发时，把可回收文件搬到D盘备份(可回滚)")
    log("  python janitor.py watch           # 常驻监控仅告警，不自动动手")
    log("  内存吃紧时：请手动决定停哪个进程（本工具绝不代劳）")


def cmd_clean(apply=False):
    cfree, ctotal, avail, total, load, c_hit, m_hit = check_redlines()
    log("=== 清道夫清理 ===")
    if not (c_hit or m_hit):
        log(f"红线未触发（C盘{cfree:.2f}GB / 内存{avail:.2f}GB），无需清理。退出。")
        return
    log(f"红线触发：C盘{'🔴' if c_hit else '🟢'}{cfree:.2f}GB  内存{'🔴' if m_hit else '🟢'}{avail:.2f}GB")
    if not apply:
        log("dry-run 模式，不动任何文件。要看清单跑 scan 或加 --apply。")
        return
    stamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    bk = os.path.join(BACKUP_ROOT, stamp)
    os.makedirs(bk, exist_ok=True)
    log(f"删除前先搬到备份: {bk}")
    now = time.time()
    moved = 0
    freed = 0
    for path, label, days, cnt, size, samples in scan_clean_targets():
        if not os.path.isdir(path):
            continue
        sub = os.path.join(bk, label.replace("/", "_"))
        for dp, dn, fn in os.walk(path):
            for f in fn:
                p = os.path.join(dp, f)
                try:
                    st = os.stat(p)
                    if st.st_size <= 1024*1024 or (now - st.st_mtime) <= days*86400:
                        continue
                    rel = os.path.relpath(p, path)
                    dst = os.path.join(sub, rel)
                    os.makedirs(os.path.dirname(dst), exist_ok=True)
                    shutil.move(p, dst)   # 移动=可回滚
                    moved += 1
                    freed += st.st_size
                except OSError:
                    pass
    log(f"已搬走 {moved} 个文件，C盘释放约 {freed/2**30:.3f}GB")
    log(f"回滚: 把 {bk} 下的文件按原路径搬回即可")
    log("提示: 内存若仍吃紧，请手动停占用异常的进程（如不用的 llama-server）")


def cmd_watch():
    log(f"=== 常驻监控（每60秒，只告警不自动动手）===")
    log(f"红线: C盘<{DISK_RED_GB}GB 或 内存<{MEM_RED_GB}GB")
    log("按 Ctrl+C 退出")
    while True:
        try:
            cfree, _, avail, _, load, c_hit, m_hit = check_redlines()
            ts = datetime.now().strftime("%H:%M:%S")
            flags = []
            if c_hit: flags.append("C盘红线")
            if m_hit: flags.append("内存红线")
            log(f"[{ts}] C盘{cfree:.2f}GB 内存{avail:.2f}GB({load}%) "
                + ("🔴 " + "+".join(flags) if flags else "🟢"))
            time.sleep(60)
        except KeyboardInterrupt:
            log("已停止监控")
            break


def cmd_status():
    log("=== 当前配置 ===")
    log(f"C盘红线 : 可用 < {DISK_RED_GB} GB")
    log(f"内存红线: 可用 < {MEM_RED_GB} GB")
    log(f"备份位置: {BACKUP_ROOT}（清理前先搬这里，可回滚）")
    log("保护名单（只告警绝不清理）:")
    log("  " + ", ".join(PROTECTED))
    log("安全回收目录:")
    for path, label, days in CLEAN_TARGETS:
        log(f"  {label}: {path} (>{days}天, >1MB)")


def main():
    if len(sys.argv) < 2:
        log(__doc__)
        return
    cmd = sys.argv[1].lower()
    if cmd == "scan":
        cmd_scan()
    elif cmd == "clean":
        cmd_clean("--apply" in sys.argv)
    elif cmd == "watch":
        cmd_watch()
    elif cmd == "status":
        cmd_status()
    else:
        log(f"未知命令: {cmd}")


if __name__ == "__main__":
    main()
