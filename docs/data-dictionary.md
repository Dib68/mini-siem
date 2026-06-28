# Data Dictionary — Mini-SIEM Field Reference

Campi scritti in Elasticsearch dalla pipeline Logstash.  
Schema: [Elastic Common Schema (ECS) 8.x](https://www.elastic.co/guide/en/ecs/current/index.html)

---

## Indici e Routing

| Indice | Sorgente | Pattern |
|---|---|---|
| `siem-suricata-YYYY.MM.dd` | Suricata EVE-JSON | Alert, flow, DNS, HTTP, TLS |
| `siem-auth-YYYY.MM.dd` | `/var/log/auth.log` | SSH login success/failure |
| `siem-syslog-YYYY.MM.dd` | `/var/log/syslog` | Syslog generico |
| `siem-suricata-flow-YYYY.MM.dd` | Suricata EVE-JSON | Flow records |

---

## `siem-suricata-*` — Suricata Alerts

### Campi ECS (scritti da Logstash)

| Campo ECS | Tipo | Origine | Esempio |
|---|---|---|---|
| `@timestamp` | date | EVE-JSON `timestamp` | `2026-06-25T10:23:14.123Z` |
| `source.ip` | ip | `suricata.src_ip` (ECS copy) | `172.20.0.1` |
| `source.port` | integer | `suricata.src_port` (ECS copy) | `54321` |
| `source.geo.country_name` | keyword | GeoIP enrichment | `Italy` |
| `source.geo.city_name` | keyword | GeoIP enrichment | `Milan` |
| `source.geo.location` | geo_point | GeoIP enrichment | `{lat:45.4, lon:9.19}` |
| `destination.ip` | ip | `suricata.dest_ip` (ECS copy) | `172.20.0.10` |
| `destination.port` | integer | `suricata.dest_port` (ECS copy) | `22` |
| `network.transport` | keyword | `suricata.proto` (ECS copy) | `tcp` |
| `event.module` | keyword | Logstash | `suricata` |
| `event.category` | keyword | Logstash (alert only) | `intrusion_detection` |
| `event.kind` | keyword | Logstash (alert only) | `alert` |
| `event.severity` | integer | `suricata.alert.severity` | `1` (critical) — `4` (low) |
| `rule.name` | keyword | `suricata.alert.signature` | `[MITRE T1110] SSH Brute Force` |
| `rule.id` | keyword | `suricata.alert.signature_id` | `9000001` |
| `rule.category` | keyword | `suricata.alert.category` | `Attempted Administrator Privilege Gain` |

### Campi MITRE ATT&CK (Logstash enrichment)

| Campo | Tipo | Origine | Esempio |
|---|---|---|---|
| `mitre.technique` | keyword | `alert.metadata.mitre_technique[0]` | `T1110.001` |
| `mitre.tactic` | keyword | `alert.metadata.mitre_tactic[0]` | `Credential Access` |
| `alert.severity_label` | keyword | Logstash (mapping da severity int) | `CRITICAL` / `HIGH` / `MEDIUM` / `LOW` |

### Campi Suricata raw (namespace `suricata.*`)

| Campo | Tipo | Esempio |
|---|---|---|
| `suricata.event_type` | keyword | `alert`, `flow`, `dns`, `http`, `tls` |
| `suricata.alert.signature` | text | `[MITRE T1110] SSH Brute Force Attempt` |
| `suricata.alert.signature_id` | integer | `9000001` |
| `suricata.alert.severity` | integer | `1` (highest) → `4` (lowest) |
| `suricata.alert.category` | keyword | `Attempted Administrator Privilege Gain` |
| `suricata.alert.gid` | integer | `1` |
| `suricata.alert.rev` | integer | `1` |
| `suricata.alert.metadata.mitre_tactic` | array | `["Credential Access"]` |
| `suricata.alert.metadata.mitre_technique` | array | `["T1110.001"]` |
| `suricata.src_ip` | ip | `172.20.0.1` |
| `suricata.dest_ip` | ip | `172.20.0.10` |
| `suricata.src_port` | integer | `54321` |
| `suricata.dest_port` | integer | `22` |
| `suricata.proto` | keyword | `TCP` |
| `suricata.community_id` | keyword | `1:xxxxx` (flow fingerprint) |
| `suricata.flow_id` | long | `1234567890` |
| `suricata.in_iface` | keyword | `any` |

---

## `siem-auth-*` — SSH Auth Events

Parseati da `/var/log/auth.log` via Grok.

| Campo | Tipo | Esempio | Note |
|---|---|---|---|
| `@timestamp` | date | `2026-06-25T10:23:14Z` | Da syslog timestamp |
| `source.ip` | ip | `172.20.0.1` | IP sorgente del tentativo SSH |
| `source.port` | keyword | `54321` | Porta sorgente SSH |
| `event.outcome` | keyword | `failure` / `success` | Parsing da "Failed" / "Accepted" |
| `event.category` | keyword | `authentication` | — |
| `event.kind` | keyword | `event` | — |
| `auth.user` | keyword | `root` | Utente target del tentativo |
| `auth.action` | keyword | `Failed password` / `Accepted` | Stringa raw da auth.log |
| `auth.host` | keyword | `lab-target` | Hostname del target |
| `auth.method` | keyword | `password` / `publickey` | Metodo autenticazione |
| `auth.pid` | integer | `12345` | PID sshd |
| `rule.name` | keyword | `SSH Login Failure` | Aggiunto da Logstash |
| `mitre.tactic` | keyword | `Credential Access` | Aggiunto da Logstash (failure only) |
| `mitre.technique` | keyword | `T1110 - Brute Force` | Aggiunto da Logstash (failure only) |

---

## `siem-syslog-*` — Syslog Generico

| Campo | Tipo | Esempio |
|---|---|---|
| `@timestamp` | date | `2026-06-25T10:23:14Z` |
| `syslog.timestamp` | keyword | `Jun 25 10:23:14` |
| `syslog.host` | keyword | `lab-target` |
| `syslog.program` | keyword | `sudo`, `cron`, `kernel` |
| `syslog.pid` | integer | `1234` |
| `syslog.message` | text | `Session opened for user root` |

---

## Kibana Query Cheatsheet

```kql
# Alert critici ultime 24h
suricata.event_type: "alert" AND suricata.alert.severity: 1 AND @timestamp >= now-24h

# SSH brute force: più di 5 tentativi dallo stesso IP
event.outcome: "failure" AND source.ip: *

# Alert con MITRE technique
mitre.technique: * AND event.kind: "alert"

# GeoIP: alert da IP non italiani
source.geo.country_name: * AND NOT source.geo.country_name: "Italy"

# Multi-tecnica: stesso IP, più tecniche
source.ip: "1.2.3.4" AND mitre.technique: *

# EQL — brute force seguito da login riuscito
sequence by source.ip
  [auth where event.outcome == "failure"] with maxspan=10m
  [auth where event.outcome == "success"]
```

---

## Severity Mapping (Suricata → SIEM)

| Suricata `severity` | `alert.severity_label` | ECS `event.severity` | Significato |
|---|---|---|---|
| `1` | `CRITICAL` | `1` | Admin compromise, backdoor, C2 |
| `2` | `HIGH` | `2` | Exploitation attempts, brute force |
| `3` | `MEDIUM` | `3` | Scanning, reconnaissance |
| `4` | `LOW` | `4` | Informational, policy violations |

---

## GeoIP Enrichment

GeoIP viene applicato **solo a IP pubblici** (RFC1918 e loopback sono esclusi):
- `10.x.x.x`, `172.16-31.x.x`, `192.168.x.x` → skip (private)
- `127.x.x.x`, `::1` → skip (loopback)

In caso di fallimento lookup: field `tags` contiene `_geoip_lookup_failure`.

Database: MaxMind GeoLite2-City (bundled con Logstash).  
Campi prodotti: `source.geo.country_name`, `source.geo.city_name`, `source.geo.location`, `source.geo.country_iso_code`, `source.geo.continent_name`.

---

## Note di Design

**Perché doppio namespace (`suricata.*` E ECS)?**  
I campi raw `suricata.*` vengono mantenuti per debugging e accesso a metadati specifici di Suricata (community_id, flow_id, payload). I campi ECS (`source.ip`, `rule.name`, ecc.) sono normati per compatibilità con Kibana Security, le Sigma rules, e le detection rules TOML.

**Perché `fields_under_root: false` in Filebeat per Suricata?**  
Il JSON EVE di Suricata viene lasciato come `message` string in Filebeat. Logstash lo parsa con `json { source => "message" target => "suricata" }`. Questo evita conflitti di campo tra EVE e i metadati Beats (es. `timestamp`).
