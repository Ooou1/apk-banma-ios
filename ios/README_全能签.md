# 美团众包 iOS 14.0.6 · 全能签 + 风控绕过

## 一、先解决「全能签安装后能打开、登录网络异常」

### 环境（与安卓相同，必做）

1. **关掉 VPN**（含极速助手）、**HTTP 代理**、**抓包证书**。
2. **设置 → Apple ID → iCloud → 私人接力：关闭**。
3. **设置 → WLAN → 配置 DNS：自动**（勿用自定义 DNS）。
4. **日期与时间：自动**。

### 证书与安装

1. **设置 → 通用 → VPN 与设备管理** → 信任全能签使用的描述文件。
2. 证书快过期时先 **续签 / 重签** 再测（过期也会表现为网络/登录失败）。
3. 用 **数据线图传 IPA**，避免微信/Q 文件损坏。

### 技术原因（为何必须上 Dylib）

当前 `14.0.6.ipa` 带 **SC_Info**（砸壳重签痕迹）。全能签再签一次后，**mtgsig / SAKGuard** 会认为包被篡改，登录链路被掐，界面常见 **「网络异常」**——多数不是运营商问题。

**只换证书、不注入绕过**：可能仍失败。请走下方 **BanmaBypass.dylib 注入包**。

---

## IPA 在哪

| 文件 | 路径 |
|------|------|
| 原版（拷贝） | `F:\AI\apk\tools\build\14.0.6.ipa` |
| 原版（根目录） | `F:\AI\apk\14.0.6.ipa` |
| **注入后（全能签用）** | `F:\AI\apk\tools\build\14.0.6-banma-bypass-unsigned.ipa`（需先有 dylib，见下） |

---

## 用 GitHub Actions 编译 DYLIB（无 Mac 时）

1. 把本仓库推到 **GitHub**（见 `ios/GITHUB_BUILD.md`）。
2. 打开仓库 → **Actions** → **Build BanmaBypass.dylib** → **Run workflow**。
3. 跑完后在 **Artifacts** 下载 `BanmaBypass-dylib.zip`。
4. 本机执行：

```powershell
cd F:\AI\apk
.\tools\fetch_dylib_and_inject.ps1 -DylibZip "C:\Users\你\Downloads\BanmaBypass-dylib.zip"
```

5. 全能签导入：`tools\build\14.0.6-banma-bypass-unsigned.ipa`

若在仓库根目录提交了 `14.0.6.ipa`（约 175MB），同一 workflow 还会上传 `14.0.6-banma-bypass-unsigned-ipa` 产物（可不下发本机注入）。

---

## 二、DYLIB 注入包 + 风控绕过（推荐流程）

### 1. 在 Mac 编译 `BanmaBypass.dylib`（或用上文 GitHub）

需 [Theos](https://theos.dev)：

```bash
cd ios/banma_bypass
export THEOS=~/theos   # 按你本机路径
make clean && make
mkdir -p ../../tools/build/ios
cp .theos/obj/debug/BanmaBypass.dylib ../../tools/build/ios/
```

绕过内容（可后续加 mtgsig 专项 hook）：

- `dyld interpose`：`SecTrustEvaluate` / `SecTrustEvaluateWithError`（证书钉扎）
- `stat` / `access` 隐藏常见越狱路径
- 常见 `isJailbroken` 等 selector 返回 `NO`

### 2. Windows 注入 IPA（本仓库）

```powershell
pip install lief
cd F:\AI\apk
python tools\build_ios_banma_inject.py
```

产物：`tools\build\14.0.6-banma-bypass-unsigned.ipa`（**尚未签名**）

### 3. 全能签

1. 导入 `14.0.6-banma-bypass-unsigned.ipa`（不要再用未注入的原包测登录）。
2. 用你自己的证书签名 → 安装。
3. 信任证书 → 按第一节关 VPN/私人接力 → 登录。

### 4. 验证 Dylib 是否加载

Mac + 已连接 iPhone：打开「控制台」，筛选 `BanmaBypass`，启动 App 应看到：

`loaded — dyld interpose SSL/stat + guard swizzle`

没有这条说明 **注入或全能签抹掉了 LC_LOAD_DYLIB**（换注入路径或换签名工具）。

---

## 三、仍失败时

1. **App Store 原版**能否登录 → 区分账号/网络 vs 重签。
2. 把控制台里 **mtgsig、SAKGuard、NVNetwork、CFNetwork** 错误行发出来，便于加第二类 hook（如 `+checkRisk` 等）。
3. 本包 **未接** 安卓 `47.95.119.39:8899` 卡密；若要 iOS 卡密同路由需另做插件。

---

## 文件

| 路径 | 说明 |
|------|------|
| `ios/banma_bypass/BanmaBypass.m` | 绕过源码 |
| `ios/banma_bypass/Makefile` | Theos 工程 |
| `tools/inject_ipa_dylib.py` | LIEF 注入 |
| `tools/build_ios_banma_inject.py` | 一键出未签名 IPA |