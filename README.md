# privacy-shield-win

Windows 隐私加固轻量工具 —— 零依赖、可回滚、可自检。

**核心思路**：能关的关掉；关不掉的加屏障让它发不出去。默认只读，显式命令才改。

配套案例：
- [CASE_STUDY.md](CASE_STUDY.md) —— 隐私闭环："发现巨头小动作 → 决策 → 处置 → 实测 → 失误留痕"。
- [CASE_STUDY_OLLAMA.md](CASE_STUDY_OLLAMA.md) —— 性能闭环："Ollama 迁 D 盘卡顿"实为路径冲突+双服务抢内存，含排除误判、算账、脱敏读取、before/after 与安全策略限制留痕。

---

## 快速开始

```powershell
# 1. 只读体检（默认不改任何东西）
python privacy_shield.py scan

# 2. 应用当前用户级加固（无需管理员）
python privacy_shield.py apply

# 3. 核验生效
python privacy_shield.py verify

# 4. 生成管理员级脚本（服务/任务/hosts 屏障）
python privacy_shield.py make-admin-script
# 然后右键生成的 admin_shield.ps1 → 以管理员身份运行

# 5. 需要语音视频时临时恢复麦克风/摄像头
python privacy_shield.py restore-mic

# 6. 回滚全部 HKCU 改动
python privacy_shield.py rollback
```

要求：Windows + Python 3.7+，**无第三方依赖**。

---

## 命令说明

| 命令 | 作用 | 是否修改系统 |
|---|---|---|
| `scan` | 只读输出设置项 / ConsentStore / hosts / 备份状态 | ❌ 否 |
| `apply` | 关闭 HKCU 级遥测与权限（31 项 ConsentStore + 5 项设置） | ✅ 是（记录旧值） |
| `verify` | 输出已关/未关矩阵，有 FAIL 时退出码 1 | ❌ 否 |
| `rollback` | 逐项恢复 apply 前的旧值 | ✅ 是 |
| `restore-mic` | 一键把麦克风/摄像头恢复为 Allow | ✅ 是 |
| `make-admin-script` | 生成 `admin_shield.ps1`（含 UAC 提权检查） | ⚠️ 只生成本地文件 |

---

## 做了什么 / 没做什么

**做的**：
- 关广告 ID、语言列表共享、开始菜单启动跟踪、诊断体验定制、内容建议推送
- ConsentStore 31 项权限 → Deny（位置/麦克风/摄像头/通讯录/账户/WiFi/活动历史等）
- 管理员层：遥测服务禁用、9 个计划任务禁用、诊断数据最低、P2P 更新关闭、Defender 样本不提交
- hosts 屏障：20 条微软遥测域名 → `0.0.0.0`（**不含** Windows Update / Store）

**没做的**（刻意）：
- ❌ 不关 SmartScreen / Defender 实时防护 —— 那是安全功能，关掉反增风险
- ❌ 不删用户的 OneDrive 备份 —— 只留底，原件保留
- ❌ 不提供匿名性 —— 必需遥测无法彻底关闭，只是让它发不出去

---

## 回滚

| 层 | 方式 |
|---|---|
| HKCU 级 | `python privacy_shield.py rollback`（读 `backup/changes.json` 逐项恢复） |
| 麦克风/摄像头 | `python privacy_shield.py restore-mic` |
| 管理员层注册表 | 导入管理员脚本执行前备份的 `.reg`（在 `backup/`） |
| hosts | 用 `backup/hosts_before.ps1.bak` 覆盖 `C:\Windows\System32\drivers\etc\hosts` |
| 服务 | `Set-Service DiagTrack -StartupType Automatic; Start-Service DiagTrack` |
| 计划任务 | `Enable-ScheduledTask -TaskName <名称>` |

---

## 目录结构

```
privacy-shield-win/
├── privacy_shield.py   # 主工具（零依赖，路径全动态）
├── CASE_STUDY.md       # 闭环案例（含失误留痕）
├── README.md
├── LICENSE             # MIT
├── .gitignore          # 排除 backup/、admin_shield.ps1（含本机绝对路径）
└── backup/             # 运行时生成，不上传（旧值快照 + hosts 备份）
```

---

## 隐私承诺

- 工具**不收集、不上传**任何本机数据；所有输出只写本机文件
- 代码里**不硬编码**任何用户名 / 路径 / token
- `backup/` 与生成的 `admin_shield.ps1` 含本机绝对路径，已在 `.gitignore` 排除，**不会进 GitHub**

---

## 风险提示

- 必需遥测不可关，hosts 屏障可能被系统更新重置 → 建议定期 `scan` 复查
- 关闭麦克风/摄像头会影响语音视频 → 用 `restore-mic` 临时恢复
- 这只是**降低暴露面**，不是隐身方案
- 使用者自行承担修改系统的风险，改前请确认可回滚

---

MIT License · 仅供学习与个人使用。
