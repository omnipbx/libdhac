# libdhac — схема конфигурации

Документ описывает, как конфигурация узла кластера (источник — файл
`conf/handoff_cluster.conf.xml` модуля `mod_handoff_cluster`) отображается на
публичную структуру библиотеки [`dhac_config_t`](https://github.com/omnipbx/libdhac/blob/main/include/dhac.h) и далее на
движок libdhac. Он задуман как «карта соответствия»: XML-элемент/атрибут →
поле C-структуры → смысл и участие в `CFG_HASH`.

> Источник истины по XML — платформа OmniPBX (подстановки `${_switchs_uuid}` /
> `${_handoff_key}` резолвятся до передачи в FreeSWITCH). Полная спецификация
> модуля: `promts/HANDOFF/mod_handoff_cluster_spec.md`. Здесь же фиксируется
> только контракт **конфигурации libdhac**.

## 1. Общая схема потока

```mermaid
flowchart TD
    XML[handoff_cluster.conf.xml] --> PARSE[hc_config.c парсинг XML]
    PARSE --> GLOBALS[hc_globals.config]
    GLOBALS --> BUILD[hc_dhac_config_build]
    HOST[host: wall и mono часы] --> BUILD
    BUILD --> CFG[dhac_config_t]
    CFG --> VALIDATE[dhac_config_validate]
    VALIDATE --> CREATE[dhac_ctx_create]
    CREATE --> ENGINE[движок libdhac]
    ENGINE --> PULSE[PULSE heartbeat]
    ENGINE --> OBS[OBSERVER_STATE DEST v2]
```

Ключевая точка — функция [`hc_dhac_config_build()`](https://github.com/omnipbx/mod_handoff_cluster/blob/main/hc_dhac.c):
она заполняет `dhac_config_t` из уже разобранного `hc_globals.config`. Ниже —
построчное соответствие.

## 2. Каркас структуры `dhac_config_t`

```mermaid
flowchart TD
    CFG[dhac_config_t] --> ABI[abi_version struct_size node_mode]
    CFG --> SELF[self_uuid self_ip self_hostname]
    CFG --> TRANSPORT[group_name port unicast_only multicast_address ttl]
    CFG --> CONSENSUS[desired_masters min_slaves redistribute_threshold]
    CFG --> TIMERS[heartbeat_interval failure_threshold ... takeover_ttl]
    CFG --> SEC[skew_bound skew_safe_mode security_key fd_params_in_key]
    CFG --> OBS[observer enabled port interval_ms setid targets]
    CFG --> MEMBERS[members member_count]
    CFG --> BOOT[boot_nonce]
```

> ABI: базовый размер v1.0 фиксируется константой `DHAC_CONFIG_V1_0_SIZE`
> (до `member_count`). Все поля после `member_count` (`observer_unicast_only`,
> `observer_multicast_address`, `observer_ttl`, `boot_nonce`) — расширения
> v1.1+; приёмник обязан проверять `cfg->struct_size >= ...`.

## 3. Соответствие XML → `dhac_config_t`

### 3.1. Локальная идентичность и каркас ABI

| Поле `dhac_config_t` | Источник | Примечание |
|---|---|---|
| `abi_version` | константа `DHAC_ABI_VERSION` | обязательно |
| `struct_size` | `sizeof(dhac_config_t)` | обязательно |
| `node_mode` | `DHAC_NODE_MEMBER` | узел-член кластера |
| `self_uuid` | `$${switchs_uuid}` | `node_id` выводится из него (v3) |
| `self_ip` | `interface` → `hc_globals.iface_ip` | адрес multicast/unicast |
| `self_hostname` | `hc_globals.hostname` | опционально |
| `boot_nonce` | host: `hc_wall_ms() ^ (hc_mono_ms() << 1) ^ (uintptr_t)out` | **не из XML**; свежий на каждый create/reload |

### 3.2. Транспорт основной группы `<group>`

| Атрибут XML | Поле `dhac_config_t` | Примечание |
|---|---|---|
| `name` | `group_name` | входит в HMAC (key ++ group_name) |
| `interface` | (host) `iface_ip` | не хранится в структуре напрямую |
| `mode` | `unicast_only` | `unicast` → 1, `multicast` → 0 |
| `multicast-address` | `multicast_address` | |
| `port` | `port` | |
| `ttl` | `ttl` | TTL multicast |
| `session-interval` | `session_interval` и `metrics_interval` | каденция SESSIONS, TLV 0x0C; `-1` = не отправлять |

### 3.3. Члены группы `<group><member>`

| Атрибут XML | Поле | Примечание |
|---|---|---|
| `switchs-uuid` | `members[k].node_uuid` | |
| `node-ip` | `members[k].node_ip` | unicast-пробы и fallback |
| `hostname` | `members[k].hostname` | |
| — | `members[k].port = 0` | 0 = использовать порт группы |
| — | `member_count` | счётчик |

### 3.4. RAID-6 консенсус `<cluster>`

| Атрибут XML | Поле | Примечание |
|---|---|---|
| `desired-masters` | `desired_masters` | целевое число Master |
| `min-slaves` | `min_slaves` | тёплый резерв Slave |
| `redistribute-threshold` | `redistribute_threshold` | % свободной ёмкости: single vs multi |

### 3.5. Таймеры `<timers>`

| Атрибут XML | Поле `dhac_config_t` | CFG_HASH |
|---|---|---|
| `heartbeat-interval` | `heartbeat_interval` | да |
| `start-election-timeout` | `start_election_timeout` | да |
| `failure-threshold` | `failure_threshold` | да |
| `t-confirm` | `t_confirm` | да |
| `t-grace` | `t_grace` | да |
| `anti-flapping` | `anti_flapping` | да |
| `anti-flapping-threshold` | `anti_flapping_threshold` | нет, но обязан совпадать |
| `flapping-hold` | `flapping_hold` | нет, но обязан совпадать |
| `tick-interval` | `tick_interval` | локальный, в хэш не входит |
| `rejoin-master-cooldown-wait` | `rejoin_cooldown_wait` | да |
| `rejoin-master-cooldown` | `rejoin_master_cooldown` | да |
| `rejoin-finish-timeout` | `rejoin_finish_timeout` | да |
| `self-drain-timeout` | `self_drain_timeout` | да |
| `takeover-ttl` | `takeover_ttl` | да |

Профили таймеров: `extreme` (LAN, субсекундный failover), `normal` (дефолт),
`medium` (WAN/джиттер). См. комментарии в `handoff_cluster.conf.xml`.

### 3.6. Пробы и время

| Элемент/атрибут XML | Поле | Примечание |
|---|---|---|
| `<probes count>` | `probe_count` | прикладные unicast-пробы |
| `<probes interval>` | `probe_interval` | мс |
| `<time skew-bound>` | `skew_bound` | отбраковка ts |
| `<time skew-safe-mode>` | `skew_safe_mode` | порог SAFE_MODE |
| `<time skew-measures>` | (host) | не хранится в `dhac_config_t` |

### 3.7. Безопасность `<security>`

| Атрибут XML | Поле | Примечание |
|---|---|---|
| `key` | `security_key` | HMAC (key ++ group_name); пусто = off |
| `fd-params-in-key` | `fd_params_in_key` | привязка AFT/FH/TI к derivation ключа |
| `key-gen` | (host) | генерация ключа |
| `claim-lease-timeout` / `claim-batch-size` / `claim-max-retries` | (host) | логика takeover, не в ядре |

### 3.8. Второй профиль отправки `<proxy>` → `observer`

| Атрибут XML | Поле `observer.*` / верхнего уровня | Примечание |
|---|---|---|
| `enabled` | `observer.enabled` | дефолт `false` |
| `interface` | (host) | |
| `mode` | `observer_unicast_only` | |
| `multicast-address` | `observer_multicast_address` | |
| `port` | `observer.port` | |
| `mcast-ttl` | `observer_ttl` | TTL, не таймаут |
| `key` | `observer.security_key` | отдельный ключ, proxy не знает кластерный |
| `interval` | `observer.interval_ms` | период PROXY_STATE |
| `setid` | `observer.setid` | набор dispatcher на proxy |
| `<member node-ip>` | `observer.targets[k].node_ip` | у членов нет switchs-uuid |
| — | `observer.targets[k].port = 0` | 0 = использовать `observer.port` |
| — | `observer.target_count` | счётчик |

Секция `<state-actions>` в `dhac_config_t` **не переносится** — это локальный
ресурс узла (управление профилями mod_sofia), он не входит в `CFG_HASH`.

## 4. Машина состояний узла

```mermaid
stateDiagram-v2
    [*] --> SLAVE
    SLAVE --> MASTER: подтверждённый DEAD + promotion
    MASTER --> SLAVE: потеря слота или реконфигурация
    SLAVE --> MAINTENANCE: maintenance on
    MASTER --> MAINTENANCE: maintenance on
    MAINTENANCE --> SLAVE: maintenance off возврат в хвост tenure
    SLAVE --> QUARANTINE: quarantine on
    MASTER --> QUARANTINE: quarantine on
    QUARANTINE --> SLAVE: quarantine off
    SLAVE --> SAFE_MODE: skew превышен
    MASTER --> SAFE_MODE: skew превышен
    SAFE_MODE --> DRAIN: публикация DEST F_DRAIN
```

В `SAFE_MODE` / `DECLARED_HUNG` узел публикует `OBSERVER_STATE` с флагом
`DHAC_DEST_F_DRAIN` (немедленно при `dhac_ctx_set_safe_mode()` и на каждом
тике), чтобы PROXY исключил его из активного пула.

## 5. Разбор DEST (tag 0x06) в OBSERVER_STATE

```mermaid
flowchart TD
    PKT[OBSERVER_STATE] --> TLV{TLV 0x06}
    TLV -->|ver = 2| PARSE[parse_dest канонический DEST v2]
    TLV -->|ver != 2| RAW[dest_raw сохраняется]
    RAW --> CB{on_dest задан}
    CB -->|да| HOST[host разбирает payload]
    CB -->|нет| DROP[DHAC_PKT_DROP_TLV]
```

- Канонический DEST v2 разбирается ядром в `dhac_pulse_t.dest`.
- Для произвольного формата host задаёт `encode_dest` / `on_dest` в
  `dhac_callbacks_t`; сырой payload доступен как `dest_raw` / `dest_raw_len`.
- DEST с `ver != 2` без `on_dest` считается malformed TLV и отбрасывается.

## 6. Скелет XML с указанием целевых полей

```xml
<configuration name="handoff_cluster.conf">
  <!-- name, mode, multicast-address, port, ttl, session-interval -->
  <group name="omnipbx-prod-1" interface="eth0" mode="multicast"
         multicast-address="224.0.0.51" port="4096" ttl="1"
         session-interval="5">
    <!-- members[] : switchs-uuid, node-ip, hostname -->
    <member switchs-uuid="..." node-ip="192.168.92.101" hostname="node01"/>
  </group>

  <!-- desired_masters, min_slaves, redistribute_threshold -->
  <cluster desired-masters="6" min-slaves="2" redistribute-threshold="50"/>

  <!-- observer.* : enabled, mode, multicast-address, port, mcast-ttl,
       key, interval, setid; targets[] : node-ip -->
  <proxy enabled="false" interface="eth0" mode="multicast"
         multicast-address="224.0.0.52" port="4097" mcast-ttl="1"
         key="${_handoff_proxy_key}" interval="1000" setid="1">
    <member node-ip="192.168.92.201" hostname="kamailio-1"/>
  </proxy>

  <!-- таймеры (см. таблицу 3.5) -->
  <timers heartbeat-interval="1000" start-election-timeout="30"
          failure-threshold="3000" t-confirm="10000" t-grace="60000"
          anti-flapping="60000" anti-flapping-threshold="3"
          flapping-hold="15000" tick-interval="500"
          rejoin-master-cooldown-wait="10000" rejoin-master-cooldown="300000"
          rejoin-finish-timeout="60000" self-drain-timeout="120000"
          takeover-ttl="1000"/>

  <!-- probe_count, probe_interval -->
  <probes count="3" interval="500"/>

  <!-- skew_bound, skew_safe_mode -->
  <time skew-bound="2000" skew-safe-mode="1000" skew-measures="3"/>

  <!-- host-side: управление профилями mod_sofia, в CFG_HASH не входит -->
  <state-actions default-timeout-ms="10000">
    <profile name="internal">
      <role state="MASTER" op="start"/>
      <role state="SLAVE"  op="start"/>
      <role state="MAINTENANCE" op="stop"/>
    </profile>
  </state-actions>

  <!-- security_key, fd_params_in_key (+ host-side claim-*) -->
  <security key="${_handoff_key}" key-gen="1" fd-params-in-key="false"
            claim-lease-timeout="30000" claim-batch-size="10"
            claim-max-retries="3"/>
</configuration>
```

## 7. Поля, отсутствующие в `dhac_config_t`

Эти сущности остаются на стороне host-модуля и намеренно не входят в контракт
ядра:

- `<state-actions>` — управление профилями `mod_sofia` (локальный ресурс).
- `claim-*` из `<security>` — параметры `mod_handoff_takeover`.
- `interface`, `key-gen`, `skew-measures` — host-политика.
- `boot_nonce` — host-поле (не XML), вычисляется при каждом create/reload.
