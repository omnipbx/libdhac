# Руководство разработчика по интеграции `libdhac`

**libdhac** (Deterministic High Availability Cluster) — автономное C99-ядро кластеризации (модель RAID-6) без зависимостей от внешних фреймворков (`OpenSSL`, `APR`, `pthread` и др.).

Библиотека построена по принципу **инверсии управления (Inversion of Control)**: она не создает потоки, не открывает сокеты и не читает файлы конфигурации. Хост-приложение (например, `mod_handoff_cluster` для FreeSWITCH или модуль балансировщика для Kamailio) само управляет сетью, таймерами и потоками, передавая события в конечный автомат `libdhac`.

---

## 1. Архитектурные правила и потокобезопасность

1. **Однопоточный конечный автомат:** `libdhac` **не потокобезопасна**. Все вызовы API для одного экземпляра `dhac_ctx_t` должны быть защищены единым мьютексом хоста (например, `hc_dhac_lock` в `mod_handoff_cluster`).
2. **Контекстность:** В библиотеке нет глобальных переменных — в одном процессе можно создать несколько независимых контекстов `dhac_ctx_t` для разных кластерных групп.
3. **Разделение часов (`mono` vs `wall`):**
   * `now_mono_ms` (`CLOCK_MONOTONIC`) — используется для всех таймаутов живости (`failure_threshold`, `probe_interval`, `rejoin`), чтобы скачки системного времени (NTP) не вызывали ложных отказов.
   * `now_wall_ms` (`CLOCK_REALTIME`) — пишется в заголовок пакета (`ts`) и используется только для проверки рассинхронизации часов (`skew_bound`).
4. **Правило блокировок (Deadlock prevention):** Коллбэки `on_event` и `on_failover_consider` вызываются **синхронно изнутри** `dhac_engine_tick()` / `dhac_engine_on_packet()`, то есть **под захваченным мьютексом движка**. Не выполняйте в них блокирующие операции или вызовы API хоста — складывайте события в локальную очередь и обрабатывайте её после освобождения мьютекса (паттерн `hc_dhac_evq` в `hc_dhac.c`).

---

## 2. Режимы работы (`dhac_node_mode_t`)

Библиотека поддерживает два режима работы узла:

| Режим | Константа | Назначение | Каналы (`channel`) |
|---|---|---|---|
| **Участник кластера** | `DHAC_NODE_MEMBER` | Полноценный воркер (FreeSWITCH). Участвует в кворуме, голосует за карту ролей, шлет пульсы и пробы. | `0` (кластер) + опционально `1` (отправка наблюдателям) |
| **Наблюдатель** | `DHAC_NODE_OBSERVER` | Пассивный приемник телеметрии (Kamailio / балансировщик). Не голосует и не входит в кворум; принимает `OBSERVER_STATE` с гистерезисом. | Только `1` (прием от воркеров) |

---

## 3. Жизненный цикл и точки интеграции

Интеграция состоит из 5 этапов (на примере `hc_dhac.c` и `hc_transport.c`):

### Шаг 1. Инициализация конфигурации (`dhac_config_t`)

Обязательно инициализируйте структуру через `dhac_config_init_defaults(&cfg)` — она проставит дефолтные таймеры, `abi_version = DHAC_ABI_VERSION` и `struct_size = sizeof(dhac_config_t)` (используется для проверки совместимости ABI).

```c
dhac_config_t cfg;
dhac_config_init_defaults(&cfg);

cfg.node_mode = DHAC_NODE_MEMBER;
strncpy(cfg.self_uuid, "01a06698-e948-7cae-a40c-7889ba000101", sizeof(cfg.self_uuid) - 1);
strncpy(cfg.self_ip, "192.168.92.101", sizeof(cfg.self_ip) - 1);
strncpy(cfg.group_name, "omnipbx-prod-1", sizeof(cfg.group_name) - 1);
cfg.port = 4096;
cfg.unicast_only = 0;
strncpy(cfg.multicast_address, "224.0.0.51", sizeof(cfg.multicast_address) - 1);

cfg.desired_masters = 6;
cfg.min_slaves = 2;
cfg.redistribute_threshold = 50;
strncpy(cfg.security_key, "your-32-byte-secret-key", sizeof(cfg.security_key) - 1);

/* Заполнение списка всех участников группы */
cfg.member_count = 2;
strncpy(cfg.members[0].node_uuid, "01a06698-e948-7cae-a40c-7889ba000101", 63);
strncpy(cfg.members[0].node_ip, "192.168.92.101", 63);
strncpy(cfg.members[1].node_uuid, "01a06698-e948-7cae-a40c-7889ba000102", 63);
strncpy(cfg.members[1].node_ip, "192.168.92.102", 63);
```

> **Примечание для `DHAC_NODE_OBSERVER`:** В режиме наблюдателя `members` можно не заполнять (достаточно `self_uuid`, `group_name` и `observer.security_key`), а `observer.listen_only = 1` выставляется автоматически.

### Шаг 2. Настройка коллбэков (`dhac_callbacks_t`) и создание контекста

```c
dhac_callbacks_t cbs = {0};
cbs.send_udp              = host_send_udp_cb;       /* Обязателен для MEMBER */
cbs.log                   = host_log_cb;            /* Логирование ядра */
cbs.on_event              = host_on_event_cb;       /* События смены ролей/состояний */
cbs.on_failover_consider  = host_on_failover_cb;    /* Запуск перехвата сессий (MEMBER) */
cbs.get_local_metrics     = host_get_metrics_cb;    /* Сбор CPU/сессий (MEMBER) */
cbs.get_local_endpoints   = host_get_endpoints_cb;  /* Список SIP-профилей (MEMBER) */
cbs.on_peer_telemetry     = host_on_telemetry_cb;   /* Телеметрия воркеров (OBSERVER) */

char err[256];
dhac_ctx_t *ctx = dhac_ctx_create(&cfg, &cbs, user_data, err, sizeof(err));
if (!ctx) {
    /* Ошибка валидации конфига или нехватки памяти в err */
}
```

### Шаг 3. Сетевой ввод/вывод (Socket I/O)

Хост открывает UDP-сокеты (один для `channel = 0`, второй при необходимости для `channel = 1`):

* **Прием пакетов (Recv thread / `poll` / `epoll`):**
  При получении датаграммы передайте её в библиотеку под мьютексом:
  ```c
  pthread_mutex_lock(&engine_lock);
  dhac_pkt_status_t st = dhac_engine_on_packet(
      ctx,
      channel,        /* 0 = кластерный сокет, 1 = observer-сокет */
      buf, len,
      src_ip, src_port,
      now_mono_ms(),
      now_wall_ms()
  );
  pthread_mutex_unlock(&engine_lock);
  ```
* **Отправка пакетов (`send_udp` callback):**
  Когда библиотеке нужно отправить `PULSE`, `PROBE_REQ`, `PROBE_REP` или `OBSERVER_STATE`, она вызывает `cbs.send_udp(ud, channel, dst_ip, dst_port, buf, len)`. Хост должен отправить буфер через соответствующий сокет (`channel == 0` или `channel == 1`).

### Шаг 4. Периодический тик (Tick thread)

Хост запускает таймер или поток, который каждые **50–100 мс** вызывает `dhac_engine_tick`:

```c
pthread_mutex_lock(&engine_lock);
dhac_engine_tick(ctx, now_mono_ms(), now_wall_ms());
/* Здесь же можно снять слепок состояния для CLI/мониторинга */
pthread_mutex_unlock(&engine_lock);

/* Разбор асинхронной очереди событий, накопленной во время тика */
host_drain_event_queue();
```

### Шаг 5. Hot-reload и завершение работы

* **Перезагрузка конфигурации на лету:**
  ```c
  dhac_err_t rc = dhac_ctx_reload(ctx, &new_cfg, err, sizeof(err));
  if (rc == DHAC_ERR_RELOAD_DEFERRED) {
      /* Изменились поля транспорта (порт, интерфейс, группа, mode) —
       * требуется пересоздание сокетов и контекста. */
  }
  ```
* **Остановка:** Остановите потоки приема и тика, затем вызовите `dhac_ctx_destroy(ctx)`.

---

## 4. Справочник коллбэков и контракты интеграции

### 4.1. Сбор локальной нагрузки (`get_local_metrics`)
Вызывается перед формированием каждого исходящего пульса.
* `out_metrics->cpu_idle_pct`: процент простоя CPU (`0..100`), либо `DHAC_CPU_IDLE_UNKNOWN` (`0xFF`), если замер недоступен.
* `out_metrics->capacity_limit`: максимальная емкость узла в каналах/сессиях (например, `switch_core_session_limit(0)`).
* `out_metrics->load_units`: текущее число активных каналов (`switch_core_session_count()`). Если замер валиден, установите `out_metrics->has_load_units = 1`.

### 4.2. Публикация SIP-адресов (`get_local_endpoints`)
Вызывается при формировании пакета `OBSERVER_STATE` (для Kamailio).
* Заполните до `DHAC_MAX_ENDPOINTS` (`4`) структур `dhac_endpoint_t`: `name` (имя профиля Sofia), `uri` (например, `sip:10.0.0.1:5060`), опционально `bind_uri`, `ws_uri`, `wss_uri`.

### 4.3. События смены состояния (`on_event`)
Ключевые типы `ev->type`:
* `DHAC_EV_STATE_CHANGE`: изменилось состояние узла (`ev->old_state` -> `ev->new_state`).
  * **Реакция хоста (как в `hc_state_action.c`):** При переходе в `DHAC_STATE_MASTER` — открыть прием новых вызовов (`fsctl resume`) после запуска профилей. При переходе в любое другое состояние (`SLAVE`, `MAINTENANCE`, `SAFE_MODE`, `QUARANTINE`) — немедленно остановить прием новых вызовов (`fsctl pause`), оставив активные разговоры жить.
* `DHAC_EV_ROLE_CHANGED`: зафиксирована новая карта ролей большинством голосов (`ev->epoch`, `ev->assignment_hash`).
* `DHAC_EV_NODE_DEAD`: пир `ev->peer_uuid` объявлен мертвым.
* `DHAC_EV_REJOIN`: изменение состояния ворот возврата (`DHAC_RJ_WAIT_SINGLE` -> `DHAC_RJ_WAIT_MULTI` -> `DHAC_RJ_SETTLE` -> `DHAC_RJ_ACTIVE`). Пока узел не достиг `DHAC_RJ_ACTIVE`, ему запрещено инициировать перехват чужих сессий.
* `DHAC_EV_SKEW`: обнаружено расхождение системных часов (`ev->skew_delta_ms`, `ev->skew_pct` = 50% предупреждение / 100% отброс пакета).

### 4.4. Перехват сессий при отказе (`on_failover_consider`)
Вызывается на выживших `MASTER`-узлах, когда другой `MASTER` умирает, уходит в `MAINTENANCE`, `QUARANTINE` или `FLAPPING`.

Алгоритм обработки структуры `const dhac_redist_result_t *redist` (паттерн из `hc_dhac.c`):
1. **Если `redist->single == 1`:**
   * Если `redist->single_uuid` не совпадает с `self_uuid` — **ничего не делать** (нагрузку забирает другой узел).
   * Если совпадает и `redist->quota_self == redist->total` (Case A: слот перекрыт повышенным `SLAVE`) — запустить полный перенос всех сессий упавшего узла (`takeover <dead_uuid>` без квоты).
   * Если совпадает и `redist->quota_self < redist->total` (Case B: остался единственный мастер, сработало ограничение `95%` емкости) — запустить перенос с квотой `redist->quota_self`.
2. **Если `redist->single == 0` (Case B, распределение по `water-filling`):**
   * Если `redist->quota_self > 0` — запустить частичный перенос ровно `redist->quota_self` сессий (`takeover <dead_uuid> <quota_self>`).

### 4.5. Прием телеметрии на балансировщике (`on_peer_telemetry`)
Вызывается в режиме `DHAC_NODE_OBSERVER` для каждого известного воркера на каждом тике с уже примененным гистерезисом (`dead_misses` / `recover_pulses`).

* Узел можно включать в пул маршрутизации (`dispatcher`), **только если**:
  1. `is_available == 1`
  2. `role == DHAC_STATE_MASTER`
  3. Не выставлены флаги вывода из работы: `(flags & (DHAC_DEST_F_DRAIN | DHAC_DEST_F_MAINTENANCE | DHAC_DEST_F_QUARANTINE)) == 0`
* Вес узла для балансировки рассчитывается из `metrics->cpu_idle_pct` и свободной емкости (`metrics->capacity_limit - metrics->load_units`).

---

## 5. Управление состоянием и мониторинг (API)

### Управление оператором
* `dhac_ctx_set_maintenance(ctx, 1|0)` — парковка узла в `MAINTENANCE` (освобождает слот `MASTER`, выжившие мастера забирают его сессии). При снятии (`0`) сбрасывает `tenure` в `0` — узел возвращается в хвост очереди как `SLAVE`, не вытесняя действующих мастеров. При вызове немедленно отправляет пакет наблюдателям (`OBSERVER_STATE`).
* `dhac_ctx_set_quarantine(ctx, 1|0, reason)` — перевод в `QUARANTINE` (узел виден в карте, но не голосует в консенсусе; приоритет выше `MAINTENANCE`).
* `dhac_ctx_set_safe_mode(ctx, reason)` — принудительный перевод в безопасный режим (останавливает тики и пульсы).

### Геттеры для CLI, RPC и Prometheus/JSON-экспортеров
Все геттеры являются read-only и должны вызываться под мьютексом движка:

* `dhac_ctx_get_state(ctx)` — текущее состояние (`dhac_state_t`).
* `dhac_ctx_get_epoch(ctx)` / `dhac_ctx_get_tenure(ctx)` — текущий fencing-токен и позиция в очереди.
* `dhac_ctx_get_alive_count(ctx)` / `dhac_ctx_is_quorum_ok(ctx)` — число живых узлов и наличие кворума (`alive >= members/2 + 1`).
* `dhac_ctx_get_cfg_hash(ctx, out)` / `dhac_ctx_get_assignment_hash(ctx, out)` — 16-символьные hex-хэши конфигурации и текущей карты ролей.
* `dhac_ctx_get_peers(ctx, out_array, max)` — снимок состояния всех пиров (`dhac_peer_view_t`: роль, `alive`, `dead_declared`, `flapping`, `skew_ms`, `cpu_idle_x100`, `sessions`, `session_limit`).
* `dhac_ctx_get_handshake(ctx, &hs_view)` — фаза консенсуса, количество собранных ACK и порог большинства.
* `dhac_ctx_get_rejoin(ctx, &rj_view)` — текущее состояние ворот возврата и время пребывания в нем.
* `dhac_ctx_get_stats(ctx, &stats)` — счетчики принятых и отброшенных пакетов (`hmac_fail`, `stale_ts`, `bad_group`, `packets_dup` и др.).

---

## 6. Проводной протокол (`dhac_wire.h`)

Для внешних утилит (снифферов, CLI-дамперов, как `debug raw` в `hc_dhac.c`) доступен автономный кодек:

* `dhac_pulse_verify(buf, len, key, key_len)` — проверка заголовка `'HC' v3`, длины и truncated HMAC-SHA256 в константном времени **до** разбора полей.
* `dhac_pulse_decode(buf, len, key, key_len, &pulse)` — декодирование заголовка и всех TLV-блоков (`LOAD`, `SESSIONS`, `DEST`, `CFG_HASH`, `RECOVERY_*`). Если передать `key = NULL`, выполняется структурный разбор без проверки подписи.
* `dhac_uuid_normalize()` / `dhac_uuid_node_id()` — нормализация UUID и вычисление 32-битного wire-идентификатора (`SHA-256`).
