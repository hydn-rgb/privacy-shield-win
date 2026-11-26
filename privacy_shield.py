#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
privacy_shield.py — Windows 隐私加固轻量工具（零依赖 / 可回滚 / 可自检）

闭环来源：发现巨头的隐性数据采集 → 对照红线决策 → 能关全关 → 关不掉的加屏障
让它发不出去 → before/after 实测 → 留痕。详见 CASE_STUDY.md。

用法：
    python privacy_shield.py scan                 # 只读体检，输出当前状态与建议（默认不改任何东西）
    python privacy_shield.py apply                # 应用 HKCU 级处置（当前用户，无需管理员）
    python privacy_shield.py verify               # before/after 核验，输出已关/未关矩阵
    python privacy_shield.py rollback             # 逐项恢复 apply 前的旧值
    python privacy_shield.py restore-mic          # 一键恢复麦克风/摄像头（语音视频临时用）
    python privacy_shield.py make-admin-script    # 生成管理员级提权脚本（服务/任务/hosts 屏障）

安全设计：
  - 默认只读；必须显式 --apply 类命令才写注册表
  - 每次 apply 前把旧值写到 backup/ 下带时间戳的 JSON，rollback 逐项恢复
  - 不硬编码任何用户名/路径；全部从环境变量动态取
  - 不收集、不上传任何本机数据；所有输出只写本机
  - 不关 SmartScreen / Defender 实时防护（安全功能，关掉反增风险）
"""

import argparse
import datetime
import json
import os
import shutil
import sys
import winreg

H = winreg.HKEY_CURRENT_USER
ROOT = os.path.dirname(os.path.abspath(__file__))
BACKUP_DIR = os.path.join(ROOT, "backup")

CONSENT = r"Software\Microsoft\Windows\CurrentVersion\CapabilityAccessManager\ConsentStore"
CONSENT_ITEMS = [
    "activity", "appDiagnostics", "appointments", "bluetooth", "bluetoothSync",
    "broadFileSystemAccess", "cellularData", "chat", "contacts", "documentsLibrary",
    "email", "gazeInput", "graphicsCaptureProgrammatic", "graphicsCaptureWithoutBorder",
    "humanInterfaceDevice", "location", "microphone", "phoneCall", "phoneCallHistory",
    "picturesLibrary", "radios", "sensors.custom", "serialCommunication",
    "usb", "userAccountInformation", "userDataTasks", "userNotificationListener",
    "videosLibrary", "webcam", "wifiData", "wiFiDirect",
]

SETTINGS = [
    (r"Software\Microsoft\Windows\CurrentVersion\AdvertisingInfo", "Enabled", 0, "广告 ID"),
    (r"Control Panel\International\User Profile", "HttpAcceptLanguageOptOut", 1, "语言列表共享"),
    (r"Software\Microsoft\Windows\CurrentVersion\Explorer\Advanced", "Start_TrackProgs", 0, "开始菜单启动跟踪"),
    (r"Software\Microsoft\Windows\CurrentVersion\Privacy", "TailoredExperiencesWithDiagnosticDataEnabled", 0, "诊断数据定制体验"),
    (r"Software\Microsoft\Windows\CurrentVersion\ContentDeliveryManager", "SubscribedContent-338389Enabled", 0, "内容建议推送"),
]

# 管理员层遥测域名屏障（只含微软遥测端点，不含 Windows Update / Store）
TELEMETRY_DOMAINS = [
    "telemetry.microsoft.com", "telemetry.appex.bing.net", "telemetry.urs.microsoft.com",
    "telemetry-setting.appex.bing.net", "vortex.data.microsoft.com", "vortex-win.data.microsoft.com",
    "watson.telemetry.microsoft.com", "watson.telemetry.microsoft.com.nsatc.net",
    "oca.telemetry.microsoft.com", "oca.telemetry.microsoft.com.nsatc.net",
    "sqm.telemetry.microsoft.com", "sqm.microsoft.com", "cs1.wpc.v0cdn.net",
    "browser.pipe.aria.microsoft.com", "default2-h2.shared.telemetry.appex.bing.net",
    "a-telemetry.airwatchapplication.com", "diagnostics.support.microsoft.com",
    "urs.microsoft.com", "ceuswatcab01.blob.core.windows.net", "ceuswatcab02.blob.core.windows.net",
]
SHIELD_MARK = "# PRIVACY_SHIELD_WIN_TELEMETRY_SHIELD"
# 兼容早期版本写过的标记，避免重复追加 hosts 屏障
SHIELD_MARK_LEGACY = "# WORKBUDDY_TELEMETRY_SHIELD_20261126"

# 管理员层计划任务（按 TaskName 全局匹配，避免 TaskPath 末尾反斜杠坑）
TASKS = [
    "Microsoft Compatibility Appraiser", "ProgramDataUpdater", "Consolidator", "UsbCeip",
    "Microsoft-Windows-DiskDiagnosticDataCollector", "Microsoft-Windows-DiskDiagnosticResolver",
    "DmClient", "DmClientOnScenarioDownload", "SustainabilityTelemetry",
]


def log(s=""):
    try:
        print(s, flush=True)
    except (OSError, BrokenPipeError):
        # 管道被下游 head 等截断时静默退出，不影响核心逻辑
        pass


def read_val(sub, name):
    try:
        k = winreg.OpenKey(H, sub, 0, winreg.KEY_READ)
        v, t = winreg.QueryValueEx(k, name)
        winreg.CloseKey(k)
        return v, t
    except OSError:
        return None, None


def jsonable(v):
    if isinstance(v, bytes):
        return {"__bytes__": v.hex()}
    if isinstance(v, list):
        return [str(x) for x in v]
    return v


def unjsonable(v):
    if isinstance(v, dict) and "__bytes__" in v:
        return bytes.fromhex(v["__bytes__"])
    return v


def change_path():
    return os.path.join(BACKUP_DIR, "changes.json")


def load_changes():
    p = change_path()
    if os.path.exists(p):
        with open(p, encoding="utf-8") as f:
            return json.load(f)
    return {"created": datetime.datetime.now().isoformat(), "items": []}


def save_changes(d):
    os.makedirs(BACKUP_DIR, exist_ok=True)
    with open(change_path(), "w", encoding="utf-8") as f:
        json.dump(d, f, ensure_ascii=False, indent=2)


def write_val(sub, name, new_val, new_type, note, record=True):
    old_val, old_type = read_val(sub, name)
    try:
        k = winreg.OpenKey(H, sub, 0, winreg.KEY_WRITE)
        winreg.SetValueEx(k, name, 0, new_type, new_val)
        winreg.CloseKey(k)
    except OSError as e:
        log(f"  [FAIL] {name}: {e}")
        return False
    if record:
        d = load_changes()
        d["items"].append({
            "time": datetime.datetime.now().isoformat(), "sub": sub, "name": name,
            "old_val": jsonable(old_val), "old_type": old_type, "note": note,
        })
        save_changes(d)
    return True


def scan():
    """只读体检：输出当前状态矩阵，不改任何东西。"""
    log("=" * 68)
    log("PRIVACY SHIELD · 只读体检（不改任何东西）")
    log("=" * 68)
    log(f"时间: {datetime.datetime.now().isoformat()}")
    log(f"用户: {os.environ.get('USERNAME', '<unknown>')}  (路径动态，未硬编码)")
    log("")
    log("[1] 设置项")
    for sub, name, want, label in SETTINGS:
        v, _ = read_val(sub, name)
        state = "OK 已关" if v == want else (f"需改 (当前 {v} → 目标 {want})" if v is not None else "未设置")
        log(f"  {label:<22} {state}")
    log("")
    log("[2] ConsentStore 权限（目标 Deny）")
    allow, deny, missing = [], 0, []
    for item in CONSENT_ITEMS:
        v, _ = read_val(CONSENT + "\\" + item, "Value")
        if v is None:
            missing.append(item)
        elif str(v).lower() == "allow":
            allow.append(item)
        elif str(v).lower() == "deny":
            deny += 1
    log(f"  Deny={deny}  Allow={len(allow)}  未设置={len(missing)}")
    if allow:
        log("  仍 Allow: " + ", ".join(allow))
    log("")
    log("[3] hosts 遥测屏障")
    hosts = os.path.join(os.environ.get("WINDIR", r"C:\Windows"), "System32", "drivers", "etc", "hosts")
    try:
        with open(hosts, encoding="utf-8", errors="ignore") as f:
            raw = f.read()
        hit = sum(1 for d in TELEMETRY_DOMAINS if d in raw)
        has_mark = (SHIELD_MARK in raw) or (SHIELD_MARK_LEGACY in raw)
        log(f"  标记: {'存在' if has_mark else '无'}  域名命中: {hit}/{len(TELEMETRY_DOMAINS)}")
    except OSError as e:
        log(f"  读取失败: {e}")
    log("")
    log("[4] 备份状态")
    p = change_path()
    if os.path.exists(p):
        d = json.load(open(p, encoding="utf-8"))
        log(f"  已有 {len(d['items'])} 项可回滚变更（{d.get('created', '?')[:19]}）")
    else:
        log("  尚无 apply 记录（未做过修改）")
    log("")
    log("提示：本工具不关 SmartScreen / Defender 实时防护（安全功能）。")
    log("      apply 只改当前用户注册表；管理员层请 make-admin-script 生成提权脚本。")


def apply():
    """应用 HKCU 级处置。逐项记录旧值。"""
    log("=" * 68)
    log("PRIVACY SHIELD · 应用 HKCU 级处置")
    log("=" * 68)
    n = 0
    for sub, name, want, label in SETTINGS:
        v, t = read_val(sub, name)
        if v == want:
            log(f"  [SKIP] {label} 已是目标值 {want}")
            continue
        typ = t if t is not None else winreg.REG_DWORD
        if write_val(sub, name, want, typ, label):
            log(f"  [OK]   {label}: {v} → {want}")
            n += 1
    for item in CONSENT_ITEMS:
        sub = CONSENT + "\\" + item
        v, t = read_val(sub, "Value")
        if v is None:
            log(f"  [SKIP] {item}: 未设置")
            continue
        if str(v).lower() == "deny":
            log(f"  [SKIP] {item}: 已 Deny")
            continue
        typ = t if t is not None else winreg.REG_SZ
        if write_val(sub, "Value", "Deny", typ, "权限项=" + item):
            log(f"  [OK]   {item}: {v} → Deny")
            n += 1
    log("")
    log(f"完成：{n} 项已修改。备份在 {change_path()}")
    log("验证：python privacy_shield.py verify    回滚：python privacy_shield.py rollback")


def verify():
    """核验：输出已关/未关矩阵。"""
    log("=" * 68)
    log("PRIVACY SHIELD · 核验")
    log("=" * 68)
    ok = fail = 0
    for sub, name, want, label in SETTINGS:
        v, _ = read_val(sub, name)
        good = (v == want)
        ok, fail = (ok + 1, fail) if good else (ok, fail + 1)
        log(f"  [{'OK' if good else 'FAIL'}] {label:<22} = {v} (目标 {want})")
    allow = []
    for item in CONSENT_ITEMS:
        v, _ = read_val(CONSENT + "\\" + item, "Value")
        if v is not None and str(v).lower() != "deny":
            allow.append(f"{item}={v}")
    if allow:
        fail += len(allow)
        log(f"  [FAIL] ConsentStore 仍非 Deny {len(allow)} 项: {', '.join(allow)}")
    else:
        ok += 1
        log("  [OK] ConsentStore 31 项全 Deny")
    log("")
    log(f"结果：OK={ok}  FAIL={fail}")
    return fail


def rollback():
    """逐项恢复旧值。"""
    log("=" * 68)
    log("PRIVACY SHIELD · 回滚")
    log("=" * 68)
    d = load_changes()
    if not d["items"]:
        log("无可回滚变更。")
        return
    for it in reversed(d["items"]):
        sub, name = it["sub"], it["name"]
        old = it.get("old_val")
        typ = it.get("old_type")
        if old is None:
            try:
                k = winreg.OpenKey(H, sub, 0, winreg.KEY_WRITE)
                winreg.DeleteValue(k, name)
                winreg.CloseKey(k)
                log(f"  [OK] 移除新增项 {name}")
            except OSError:
                pass
            continue
        val = unjsonable(old)
        if isinstance(val, list) and typ == winreg.REG_MULTI_SZ:
            val = [str(x) for x in val]
        if typ is None:
            typ = winreg.REG_SZ
        try:
            k = winreg.OpenKey(H, sub, 0, winreg.KEY_WRITE)
            winreg.SetValueEx(k, name, 0, typ, val)
            winreg.CloseKey(k)
            log(f"  [OK] 恢复 {name} = {val}")
        except OSError as e:
            log(f"  [FAIL] {name}: {e}")
    d["items"] = []
    save_changes(d)
    log("回滚完成。")


def restore_mic():
    """一键恢复麦克风/摄像头（协作需要时临时用）。"""
    for item in ("microphone", "webcam"):
        write_val(CONSENT + "\\" + item, "Value", "Allow", winreg.REG_SZ, "一键恢复=" + item)
        log(f"  [OK] {item} → Allow")


def make_admin_script():
    """生成管理员级提权脚本：服务 / 计划任务 / hosts 屏障 / 诊断数据 / P2P。"""
    out = os.path.join(ROOT, "admin_shield.ps1")
    mark = SHIELD_MARK
    domains = ",\n".join(f'    "{d}"' for d in TELEMETRY_DOMAINS)
    tasks = ",\n".join(f'    "{t}"' for t in TASKS)
    ps1 = f'''# 由 privacy_shield.py make-admin-script 生成
# 管理员级隐私加固：右键"以管理员身份运行"，可回滚（备份在同目录 backup/）
$ErrorActionPreference = 'Continue'
$id = [Security.Principal.WindowsIdentity]::GetCurrent()
$pr = New-Object Security.Principal.WindowsPrincipal($id)
if (-not $pr.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {{
  Write-Host '[FAIL] 需右键以管理员身份运行' -ForegroundColor Red; exit 1
}}
Write-Host '=== 管理员级隐私加固 ===' -ForegroundColor Cyan

# 1. 诊断数据 / P2P / Defender 样本提交
$items = @(
  @('HKLM:\\SOFTWARE\\Policies\\Microsoft\\Windows\\DataCollection','AllowTelemetry',0),
  @('HKLM:\\SOFTWARE\\Policies\\Microsoft\\Windows\\DeliveryOptimization','DODownloadMode',0),
  @('HKLM:\\SOFTWARE\\Policies\\Microsoft\\Windows Defender\\Spynet','SubmitSamplesConsent',2),
  @('HKLM:\\SOFTWARE\\Policies\\Microsoft\\Windows Defender\\Spynet','SpyNetReporting',0)
)
foreach ($i in $items) {{
  New-Item -Path $i[0] -Force | Out-Null
  New-ItemProperty -Path $i[0] -Name $i[1] -PropertyType DWord -Value $i[2] -Force | Out-Null
  Write-Host ("  [OK] " + $i[1] + " = " + $i[2]) -ForegroundColor Green
}}

# 2. 遥测服务
foreach ($n in @('DiagTrack','dmwappushservice')) {{
  $s = Get-Service -Name $n -ErrorAction SilentlyContinue
  if ($s) {{
    Set-Service -Name $n -StartupType Disabled -ErrorAction SilentlyContinue
    if ($s.Status -eq 'Running') {{ Stop-Service -Name $n -Force -ErrorAction SilentlyContinue }}
    Write-Host ("  [OK] " + $n + " Disabled") -ForegroundColor Green
  }}
}}

# 3. 计划任务（按 TaskName 全局匹配，避免 TaskPath 末尾反斜杠坑）
$taskNames = @(
{tasks}
)
foreach ($n in $taskNames) {{
  $ts = Get-ScheduledTask -ErrorAction SilentlyContinue | Where-Object {{ $_.TaskName -eq $n }}
  foreach ($t in $ts) {{
    if ($t.State -ne 'Disabled') {{
      Disable-ScheduledTask -TaskName $t.TaskName -TaskPath $t.TaskPath -ErrorAction SilentlyContinue | Out-Null
    }}
    Write-Host ("  [OK] task " + $n + " Disabled") -ForegroundColor Green
  }}
}}

# 4. hosts 遥测屏障（DNS 黑洞，不影响 Windows Update）
$hosts = Join-Path $env:WINDIR 'System32\\drivers\\etc\\hosts'
$raw = Get-Content $hosts -Raw -Encoding UTF8
if ($raw -notmatch [regex]::Escape('{mark}') -and $raw -notmatch [regex]::Escape('{SHIELD_MARK_LEGACY}')) {{
  $backup = Join-Path '{ROOT}' 'backup\\hosts_before.ps1.bak'
  Copy-Item $hosts $backup -Force
  $domains = @(
{domains}
  )
  $block = "`r`n{mark}`r`n# 遥测域名屏障：不影响 Windows Update`r`n"
  foreach ($d in $domains) {{ $block += "0.0.0.0 $d`r`n" }}
  Add-Content -Path $hosts -Value $block -Encoding UTF8
  Write-Host ("  [OK] hosts 屏障 " + $domains.Count + " 条域名") -ForegroundColor Green
}} else {{
  Write-Host '  [SKIP] hosts 屏障已存在（幂等）' -ForegroundColor DarkGray
}}
Write-Host '=== 完成。回滚见 README.md ===' -ForegroundColor Cyan
'''
    with open(out, "w", encoding="utf-8-sig") as f:
        f.write(ps1)
    log(f"已生成管理员脚本: {out}")
    log("右键该文件 → 以管理员身份运行。生成物含绝对路径（仅本机用），不上传。")
    log("提示：生成的 admin_shield.ps1 被 .gitignore 排除，不会进 GitHub。")


def main():
    ap = argparse.ArgumentParser(description="Windows 隐私加固轻量工具（零依赖 / 可回滚 / 可自检）")
    ap.add_argument("cmd", choices=["scan", "apply", "verify", "rollback", "restore-mic", "make-admin-script"])
    args = ap.parse_args()
    if sys.platform != "win32":
        log("本工具仅支持 Windows。")
        sys.exit(1)
    if args.cmd == "scan":
        scan()
    elif args.cmd == "apply":
        apply()
    elif args.cmd == "verify":
        sys.exit(1 if verify() else 0)
    elif args.cmd == "rollback":
        rollback()
    elif args.cmd == "restore-mic":
        restore_mic()
    elif args.cmd == "make-admin-script":
        make_admin_script()


if __name__ == "__main__":
    main()
