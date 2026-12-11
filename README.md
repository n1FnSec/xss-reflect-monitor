# XSS Reflect Monitor

Burp Suite 插件：被动发现 XSS 反射点，并逐参数验证回显、测试闭合逃逸。

针对授权渗透测试场景设计，用于快速从 Proxy 历史流量里筛出**真正可控**的反射参数，减少手工验证成本。

## 功能

| 功能 | 说明 |
|---|---|
| **被动扫描** | 扫描 Proxy 历史流量，或实时监控新流量；不主动发探测包 |
| **类型判定** | 识别 HTML / SVG / XHTML / 脚本路径（PHP/ASP/JSP/DO）/ 无类型嗅探；自动排除 JS、JSON、XML、CSS、二进制 |
| **一键验证回显** | 对命中参数追加随机后缀重新发包，逐参数确认响应是否真的跟随变化；确认的标黄，未回显的**直接从表格移除** |
| **逃逸测试** | 对已标黄的行识别闭合上下文（双引号/单引号/尖括号/反引号），构造逃逸 payload；闭合被突破的**标红**，被实体编码的保持黄色 |
| **多参数逐项判定** | 一个请求多个参数时，逐个参数独立发包判定，详情只列出成功的参数（如 `a✔ b✔`） |
| **结果导出** | 导出 CSV（含防公式注入处理），可直接贴进报告 |

## 安装

1. 下载 `dist/xss-reflect-monitor.jar`
2. Burp Suite → **Extensions** → **Installed** → **Add**
3. Extension type 选 **Java**，选择 jar
4. 顶部出现 **XSS反射** 标签页

要求：Burp Suite 2023.x 及以上（Montoya API），Java 17+。

## 使用流程

```
扫描历史流量 → 一键验证回显（标黄 / 移除假回显） → 逃逸测试（标红）
```

1. 浏览器走 Burp 代理正常浏览目标
2. 插件点「扫描历史流量」（或勾选「实时监控新流量」）
3. 点「一键验证回显」：确认可控的标黄，未回显的自动移除
4. 点「逃逸测试」：闭合可突破的标红
5. 双击任意行查看原始请求/响应；右键可发送到 Repeater

### 颜色含义

| 颜色 | 含义 |
|---|---|
| 黄色 | 已确认回显可控（参数值跟随变化） |
| 红色 | 逃逸成功（闭合被突破，注入的标签原样出现在响应里） |
| 无底色 | 尚未验证，或验证未通过（会被移除） |

## 判定逻辑

**为什么用随机后缀**：固定后缀可能撞上页面本身的内容或缓存，无法证明"这次参数真的生效"。每次验证生成 8 位随机数，追加到参数值后重新发包，检查完整新值是否出现在响应体，才能证明参数当前可控。

**为什么查 `<marker>` 而不是只查 marker**：如果服务端做了 HTML 实体编码，marker 字母数字部分仍会回显，只查字母会误判逃逸成功。必须检查带尖括号的完整标签 `<marker>` 是否原样出现。

**为什么排除 JS/JSON/XML**：JS 反射需要脚本加载上下文和上下文相关转义才可能执行，误报率高；JSON/XML 在浏览器中不执行脚本；纯 XML 已由 Content-Type 排除。

## 测试靶场

配套公网靶场，覆盖插件全部功能，可直接用于验收或复现：

| 靶场 | 地址 | 用途 |
|---|---|---|
| 全功能回归 | https://xss-verify-range.app.workbuddy.host/?sharecode=573KMJBY7I | 25 条用例，5 组，含状态重置验收 |
| 全类型回显 | https://xss-echo-range.app.workbuddy.host/?sharecode=FMGWGP4GYU | 各响应类型的真/假回显 |
| 逃逸专项 | https://xss-escape-range.app.workbuddy.host/?sharecode=NRMWWT7KIA | 闭合逃逸 + 多参数 |
| JSON 过滤 | https://json-filter-range.app.workbuddy.host/?sharecode=YSKBHAVTYU | JSON 类型过滤验证 |

## 构建

```bash
# 修改 build.sh 里的 BURP_JAR 指向你的 burpsuite.jar
sh build.sh
# 产物：build/xss-reflect-monitor.jar
```

依赖：`burpsuite.jar`（Montoya API），无需第三方库。

## 目录结构

```
src/burp/
├── BurpExtender.java        插件入口
├── XssPanel.java            UI、扫描/验证/逃逸流程编排
├── RequestInspector.java    单次检测编排（门面）
├── ResponseClassifier.java  类型判定：Content-Type、脚本路径、JSON 嗅探
├── ParamCollector.java      参数提取：query / body / cookie / JSON
├── Reflector.java           反射匹配与逐参数判定
├── EscapeKit.java           闭合识别与逃逸 payload
├── RequestMutator.java      请求改造（追加后缀、构造参数）
├── TextCodec.java           URL/HTML 编解码、响应体解码
├── HitRecord.java           命中记录数据模型
└── HitCsvExporter.java      CSV 导出
```

## 免责声明

本工具仅用于**获得授权的**安全测试。使用者需自行确保对目标系统的测试行为合法合规，作者不对任何未授权使用造成的后果负责。

## License

MIT
