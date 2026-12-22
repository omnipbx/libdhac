# dhac-proxy — Go-слушатель пульсов libdhac

Минимальный пример **PROXY/Kamailio-стороны** кластера на Go: программа
слушает `OBSERVER_STATE`-пульсы, которые узлы FreeSWITCH отправляют во втором
профиле отправки (`<proxy>` в `handoff_cluster.conf.xml`), и через движок
libdhac ведёт локальную картину узлов — доступность, роль, флаги DEST
(`DRAIN`/`MAINTENANCE`/`QUARANTINE`/`FAILOVER`), нагрузку и SIP-эндпоинты.

Это Go-аналог C-теста [`tests/test_listener.c`](../../tests/test_listener.c):
тот же режим `DHAC_NODE_OBSERVER` + `observer.listen_only = 1`, без
`send_udp` (чистый приём).

## Состав

| Файл | Назначение |
|---|---|
| [`main.go`](main.go) | cgo-обёртка, конфигурация OBSERVER, UDP-приём, tick-цикл, вывод состояния |
| [`bridge.c`](bridge.c) | C-мост: `on_peer_telemetry`/`log` из libdhac → экспортированные Go-функции |
| [`go.mod`](go.mod) | модуль без внешних зависимостей |

## Как это работает

1. `dhac_config_init_defaults()` → `node_mode = DHAC_NODE_OBSERVER`,
   `observer.listen_only = 1`, `observer.security_key` = ключ из `<proxy key>`,
   `group_name` = имя группы. Ключ observer выводится библиотекой как
   `SHA256(security_key | group_name | "observer")`, поэтому он должен
   совпадать с ключом, которым FreeSWITCH подписывает `OBSERVER_STATE`.
2. `dhac_ctx_create()` создаёт контекст (без `send_udp` — слушателю он не нужен).
3. Каждый принятый UDP-датаграмм отдаётся в
   `dhac_engine_on_packet(ctx, 1, ...)` (канал `1` = observer).
4. Планировщик **tickless**: вместо фиксированного тика каждые 50 мс хост
   спрашивает `dhac_engine_next_deadline(ctx)` и спит до ближайшего дедлайна
   (экспирация доступности ближайшего пира). `UINT64_MAX` = «нечего ждать» —
   планировщик засыпает до следующего пакета. Тик выполняется через
   `dhac_engine_tick_until()`. Для OBSERVER это полный tickless; для MEMBER
   дедлайн ограничен одним `tick_interval`.
5. `on_peer_telemetry` — **edge-triggered**: вызывается сразу после
   `dhac_engine_on_packet()` на свежий пакет и из тика только на переходе
   доступности `1 -> 0`. Ровный тик больше не вызывает callback. Мост
   `bridge.c` переадресует данные в `goTelemetry`, обновляющий карту `gProxy`.

```mermaid
sequenceDiagram
    participant FS as FreeSWITCH
    participant Go as dhac-proxy
    participant Lib as libdhac
    FS->>Go: UDP OBSERVER_STATE
    Go->>Lib: dhac_engine_on_packet chan=1
    Lib->>Go: on_peer_telemetry edge
    Go->>Go: обновление карты узлов
    Go->>Lib: dhac_engine_next_deadline
    Lib->>Go: deadline или UINT64_MAX
    Note over Go,Lib: сон до дедлайна
    Go->>Lib: dhac_engine_tick_until
    Lib->>Go: on_peer_telemetry 1 в 0
```

## Сборка

Сначала соберите общую библиотеку:

```sh
cd tmp/libdhac
make
```

Затем пример (cgo подставит `-I ../../include` и `-L ../.. -ldhac`):

```sh
cd examples/go-proxy
go build -o dhac-proxy .
```

## Запуск

```sh
export HANDOFF_PROXY_KEY="$(cat /etc/omnipbx/proxy.key)"   # тот же ключ, что в <proxy key>
./dhac-proxy -listen 0.0.0.0:4097 -group omnipbx-prod-1 -key "$HANDOFF_PROXY_KEY"
```

Флаги:

| Флаг | По умолчанию | Смысл |
|---|---|---|
| `-listen` | `0.0.0.0:4097` | UDP-адрес приёма `OBSERVER_STATE` |
| `-group` | `omnipbx-prod-1` | имя группы (участвует в derivation ключа) |
| `-key` | пусто | observer HMAC-ключ (обязателен при включённом `<proxy>`) |
| `-self-uuid` | `...ffff` | идентичность слушателя |
| `-interval-ms` | `1000` | ожидаемая каденция пульса |
| `-dead-misses` | `3` | пропущенных интервалов до «down» |
| `-recover-pulses` | `2` | пульсов до «up» |
| `-dump` | `5s` | период сводки в лог (`0` = выключить) |

Раз в `-dump` печатается строка на узел:

```
peer id=a1b2c3d4 uuid=01a06698-...-000101 role=MASTER up flags=- setid=1 load=120/500 cpu_idle=63 eps=[internal=sip:192.168.92.101:5060]
```

## Multicast

По умолчанию `<proxy mode="multicast">` шлёт пульс в группу (например
`224.0.0.52:4097`). Пример слушает unicast-сокет. Чтобы принимать multicast,
подпишитесь на группу через `golang.org/x/net/ipv4` на уже привязанном сокете
(`ipv4.NewPacketConn(conn)` + `JoinGroup`), либо переключите `<proxy>` на
`mode="unicast"` со списком адресов proxy.

## Замечания

- `user_data` в примере — `NULL`, состояние в глобальной `gProxy`. Для
  нескольких контекстов в одном процессе передавайте `cgo.Handle` как
  `user_data` и доставайте его в `goTelemetry`.
- Память под `metrics`/`endpoints` принадлежит libdhac и валидна только во
  время вызова callback — пример копирует строки в Go сразу.
- `dhac_engine_on_packet` не сохраняет `src_ip`, поэтому `C.CString` для него
  освобождается сразу после вызова.
