# LFBIBI-JD

把多份公开优选源转换成 edgetunnel 节点后台（10000.lfbibibi.cv）
「自定义优选」能直接用的清单。

## 源

- cf-linglu 三份：`qilin_ip.txt` / `linglu-03.txt` 优选 IP、`vps789.txt` 优选域名
- bestcf 聚合多源（域名全量/亚洲/高访问量、天诚、WuYa、UOUIN、LuoLi、IRCF、Mia）
- joname1 / wetest / ymyuuu / LancelotRar / MJZ / SS / LZ 优选 IP

合计 1800 多条、重名重复、死活未验，不能直接塞订阅。
`deny.txt` 是拉黑名单：实测不通的地址写进去，永久剔除、自动补位。

源排查：每轮记录每个源的内容指纹，**48 小时没更新的源自动停用**，
并从 `candidates.txt` 备用源池按顺序激活新源顶上，停用与顶替记录在
`status.json` 的 `stale_sources` / `replaced_sources`。备用池快空时
由维护任务去 GitHub 抓取仍在更新的新源实测后补充。

## 转换与排查（每小时自动跑）

1. 抓各份源，解析地址，按地址去重，拉黑名单直接剔除。
2. 第一层验证：逐个 TCP+TLS 握手，SNI 用订阅域名 `10000.lfbibibi.cv`
   并校验证书——只有真能接这个节点后台的 Cloudflare 边缘才通过，
   死的、非 CF 的刷掉。
3. 第二层测速：TLS 通过者不限数量轮换用 Globalping 探针
   （移动 + 电信）请求 `/cdn-cgi/trace`，按探针 TCP 延迟排序，
   并从返回的 colo 读出实际落到的 Cloudflare 机房国家/城市
   （优选是 anycast，查 IP 归属地全是美国没意义，colo 才是真落地）。
   延迟以探针实测为准，不拿 GitHub 机器（美国）的数字冒充。
   探针免费额度 250 tests/小时，每轮测最久没测的 110 条（220 tests），
   结果存 `status.json` 的 `probe_state` 滚动积累（36 小时有效），
   全部轮一遍约 17 小时，名单随积累越来越准。
   排序看移动、电信两探针里慢的那个，两家都快才靠前。
4. 稳定性评分（历史延迟中位数 + 抖动惩罚，香港落地加权）500 以下入围，
   发布最快 100 条到 `nodes.txt`，节点名 `TG灵风-优选NN·国家`，
   主清单单国最多 60 条防单机房抖动；其后 100 条发布到
   `nodes-backup.txt` 作备用，节点名 `TG灵风-备用NN·国家`。
5. 保鲜与自愈：每轮抽测已发布节点里最久没测的 15 条，掉队立刻换下；
   探针连续 3 轮测不通的地址自动拉黑 30 天。
6. 异常提醒：源停更被换、自动拉黑、兜底发布、条数不足时发 TG 私聊
   （仓库 Secrets 配 `TG_BOT_TOKEN` / `TG_CHAT_ID` 后生效）。

兜底：探针整层失败时按第一层延迟发布并在 `status.json` 标注
`mode: tls-fallback`；通过数太少时保留旧清单不覆盖。

## 使用

把下面两行填进 edgetunnel 后台「优选订阅生成 → 自定义优选」，
保存后刷新订阅即可多出 100 个优选节点 + 100 个备用节点：

```
https://raw.githubusercontent.com/lfbibi/LFBIBI-JD/main/nodes.txt
https://raw.githubusercontent.com/lfbibi/LFBIBI-JD/main/nodes-backup.txt
```

## 产物

- `nodes.txt` — 发布清单（最快 100 条）
- `nodes-backup.txt` — 备用清单（第 101~200 名）
- `deny.txt` — 拉黑名单
- `candidates.txt` — 备用源池（源停更时自动顶上）
- `status.json` — 每轮统计：各源条数、去重数、TLS 通过数、
  探针通过数、发布数、更新时间
