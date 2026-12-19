# LFBIBI-JD

把 cf-linglu 的三份优选源转换成 edgetunnel 节点后台（10000.lfbibibi.cv）
「自定义优选」能直接用的清单。

## 源

- `qilin_ip.txt` — 优选 IP
- `linglu-03.txt` — 优选 IP（带延迟标注）
- `vps789.txt` — 优选域名

三份共 800 多条、重名重复、死活未验，不能直接塞订阅。

## 转换与排查（每 3 小时自动跑）

1. 抓三份源，解析 `地址:443#名字`，按地址去重。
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
   全部轮一遍约一天，名单随积累越来越准。
4. 探针延迟 500ms 以下入围，发布最快 100 条到 `nodes.txt`，节点名 `TG灵风-优选NN·国家`。

兜底：探针整层失败时按第一层延迟发布并在 `status.json` 标注
`mode: tls-fallback`；通过数太少时保留旧清单不覆盖。

## 使用

把下面这行填进 edgetunnel 后台「优选订阅生成 → 自定义优选」，
保存后刷新订阅即可多出 100 个优选节点：

```
https://raw.githubusercontent.com/lfbibi/LFBIBI-JD/main/nodes.txt
```

## 产物

- `nodes.txt` — 发布清单（自定义优选格式）
- `status.json` — 每轮统计：各源条数、去重数、TLS 通过数、
  探针通过数、发布数、更新时间
