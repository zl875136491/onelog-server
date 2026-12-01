# OneLog 日志平台

`server/` 部署中心。`beacon/` 部署一个地区节点。地区明细、中心关键日志、中心审计和指标分别保留 14、90、365 和 180 天。

## 部署

在受控主机上使用 Python 3.9+ 和 OpenSSL 创建私有配置。`--center-host` 和 `--beacon-host` 填实际用于连接的 IP 或 DNS 名，初始化时会写入证书 SAN。跨机器部署时用对应主机的 IP 作为 `--center-bind` 或 `--beacon-bind`。

```sh
python3 ops/init_pilot.py ./pilot-state \
  --center-host "$CENTER_HOST" --center-bind "$CENTER_IP" \
  --beacon-host "$BEACON_HOST" --beacon-bind "$BEACON_IP"
```

将 `pilot-state/center` 和 `pilot-state/beacon` 分发到对应主机。CA 私钥只留在签发主机。目录变化时更新私有 `.env` 中的 TLS 和注册表路径。Beacon 使用单个接收入口和单个 Vector。编译接收程序后按目标架构分发。

```sh
mkdir -p beacon/bin
(cd beacon/ingress && CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -o ../bin/onelog-ingress .)
docker compose --env-file /path/to/center/.env -f server/compose.yaml config --quiet
docker compose --env-file /path/to/center/.env -f server/compose.yaml up -d
docker compose --env-file /path/to/beacon/.env -f beacon/compose.yaml config --quiet
docker compose --env-file /path/to/beacon/.env -f beacon/compose.yaml up -d
```

入口使用 `ONELOG_AGENT_PORT`，新部署默认 `6000`。所有主机均使用机器接入包里的地区入口。Beacon 的 Vector 在 Docker 网络内部监听 `6010`，接收程序凭独立的内部凭证调用。地区 HTTPS 查询默认 `9429`，中心 HTTPS 默认 `8427`。Grafana `3000` 绑定回环地址，初始用户名 `logamdin`，密码取自中心私有 `.env`。离线部署可使用平台核验过的同版本缓存并配置 `ONELOG_*_IMAGE`，启动时加 `--pull never`。

## 开通机器与登记来源

先确认机器所属地区、允许登记的应用和环境，以及该应用允许中心远查与接收关键副本。运维给机器一次性签发身份，示例如下。

```sh
python3 ops/enroll_host.py --agent-id bj-app-01 --allow APP-aaa:test \
  --allow gateway:test --beacon-url https://BEACON_HOST:6000 \
  --ca-dir /protected/onelog-ca --output /protected/bj-app-01-enrollment
```

将生成的 `bj-app-01.json` 原子放入该 Beacon 私有注册表的 `machines/`，仅将 `agent/` 安全交付此机器的部署维护者。注册表需放在持久目录并纳入备份。证书有效期 90 天，同一 `agent_id` 换证时更新指纹和机器接入包。撤销机器时移除它的政策文件。机器管理者负责其已授权 APP 范围内的来源清单。

开发者用 [接入 Skill](https://github.com/zl875136491/onelog-kit/blob/main/skills/onelog-onboard/SKILL.md) 自行添加来源。Skill 通过 `PUT /v1/sources/{source_id}` 登记，通过同一机器证书向 `POST /v1/ingest` 上报。Beacon 核对证书指纹、机器授权与每条事件的 APP、环境和来源。仅符合独立登记规则的执行请求或审计才进入对应分流。在机器政策的对应应用项设置 `request_source`、`audit_source` 和 `http_routes`，选用已核验且不会重复计数的来源。无匹配路由记为 `__other__`。

## 新增地区

用 `ops/init_pilot.py --ca-dir /protected/onelog-ca --region 地区名 --writer-id 地区标识-beacon-1` 签发额外 Beacon，并传入既有中心地址及新 Beacon 的监听参数。每个 Beacon 使用自己的写入和只读查询凭证，中心地址复用。

中心运维准备私有 JSON 清单，每个地区一条，包含小写 `id`（如 `beijing`）、`query_target`（如 `beacon.example.com:9429`）及该地区的私有 `beacon_env` 路径。应用中心覆盖文件时应列出所有已接入地区。

```sh
python3 ops/configure_regions.py /protected/regions.json --output /protected/center-routing
docker compose --env-file /path/to/center/.env -f server/compose.yaml \
  -f /protected/center-routing/compose.json config --quiet
docker compose --env-file /path/to/center/.env -f server/compose.yaml \
  -f /protected/center-routing/compose.json up -d --no-deps --force-recreate federated vmauth
```

凭证留在服务器受限文件内。中心「跨地明细」覆盖清单中的地区，单地故障时通过 `/logs-<id>` 或已配置的地区 Grafana 数据源查可达地区。

## 合成验收

在同机试点中，将两个主机名设为容器可达的宿主机域名，例如 OrbStack 的 `host.docker.internal`。中心和 Beacon 两个绑定地址沿用回环默认值。可以选择独立的 Compose 项目名和高端口。

该脚本针对专用 Docker JSON 样本文件，写入测试记录前确认采集器已用合成身份注册。为 `onelog-smoke` 测试应用的合成来源启用 `request_source`、`audit_source` 和 `/api/check`。在隔离验收环境运行，文件参数只指向专用样本。

```sh
python3 ops/smoke.py --center-url https://host.docker.internal:8427 \
  --dial-host 127.0.0.1 --ca ./pilot-state/center/tls/ca.crt \
  --center-env ./pilot-state/center/.env --docker-log /path/to/synthetic/source-json.log
```

脚本写入一组带唯一标识的合成事件，验证多行、脱敏、关键和审计分流、地区远查、请求计数和鉴权。运维可在 Grafana Explore 选择对应的日志数据源。仪表板提供请求量、5xx 比例和队列占用率。告警比较关键与审计分流总数和实际入队总数，连续出现差额时提示检查缺口。Vector 的满盘丢弃计数在此模式下存在已知遗漏。 [Vector 上游问题](https://github.com/vectordotdev/vector/issues/26325)

## 日志搜索与筛选

从「OneLog 北京试点」看板顶部点「北京日志」「中心关键日志」「管理员审计」或「跨地明细」，进入对应的 Explore 数据源。右上角选时间段。查询编辑器的 **Builder → Filter** 可以按应用 `app_id`、地区 `region`、级别 `level` 和类型 `log_type` 组合筛选。

切到 **Code** 可直接写 LogsQL。比如 `{app_id="APP-aaa"} level:="INFO"` 查应用的 INFO 日志，`{app_id="APP-aaa"} "timeout"` 查正文关键词，`audit_action:=permission_change` 可在审计源查权限变更。地区源的 `retention_class` 可区分 `regional_only`、`critical` 和 `audit`。 [VictoriaLogs 查询编辑器](https://docs.victoriametrics.com/victorialogs/integrations/grafana/#query-builder)

## 日志回补

等待原队列补传后，按地区和有明确起止时间的窗口比较稳定事件 ID。先运行 `ops/replay.py` 预览差异，确认后在同一命令加 `--apply`。同一时间窗串行操作。脚本按审计或普通关键类别写入，逐批限速并检查可查结果。

```sh
python3 ops/replay.py --center-url "https://$CENTER_HOST:8427" \
  --ca ./pilot-state/center/tls/ca.crt --center-env ./pilot-state/center/.env \
  --class audit --start "$START_ISO8601" --end "$END_ISO8601"
```

日志回补依赖地区仍有明细。生产备份位置由运维补充，中心恢复目标在接入目标并做恢复演练后验收。
