# Changelog — Mini-SIEM Lab

All notable changes to this project are documented here.  
Format: [Keep a Changelog](https://keepachangelog.com/en/1.0.0/)

---

## [v13] — 2026-06-28

### Fixed (standalone repo migration)
- **CI workflow**: removed `paths: mini-siem/**` filter and `defaults: working-directory: mini-siem` — these were written for the parent monorepo; in the standalone repo, files are at root level so the workflow would never trigger. CI now fires on every push to `main`/`develop` and every pull request.
- **CI workflow**: Suricata Docker mount path `$GITHUB_WORKSPACE/mini-siem/config/suricata` → `$GITHUB_WORKSPACE/config/suricata` (same root-level fix)
- **README CI badge**: URL pointed to `Dib68/virtual-machine-Soc` → `Dib68/mini-siem`
- **README clone URL**: `git clone .../virtual-machine-Soc.git && cd virtual-machine-Soc/mini-siem` → `git clone .../mini-siem.git && cd mini-siem` (both occurrences)
- **README GitHub link**: `github.com/damiano-dibiase` → `github.com/Dib68`
- **setup.sh banner URL**: `Dib68/virtual-machine-Soc` → `Dib68/mini-siem`
- **setup.sh container count**: `7 containers` → `8 containers` (metricbeat is the 8th service)
- **`.gitattributes`**: added to enforce LF line endings on all text files — prevents CRLF corruption when scripts are executed on Linux/Docker after being checked out on Windows

---

## [v12] — 2026-06-25

### Added
- `scripts/hunt.sh` — 4 hypothesis-driven threat hunts via ES API (no Kibana required):
  - Hunt 1: Brute Force → Login Success (T1110 → T1078): IPs with auth failures AND successes
  - Hunt 2: Multi-Technique Kill Chain: IPs triggering ≥2 distinct MITRE techniques
  - Hunt 3: Rare Destination Ports: non-standard port activity suggesting C2/tunneling
  - Hunt 4: Slow Scan Evasion: high port diversity with low volume (below Suricata threshold)
  - `--ip <IP>` flag: 360° attacker profile (alerts, auth events, techniques, destination ports)
  - `--48h` / `--7d` flags for extended windows
- Makefile: `hunt`, `hunt-48h`, `hunt-ip` targets
- README: Threat Hunting section updated — CLI hunting script now primary, EQL queries secondary

---

## [v11] — 2026-06-25

### Added
- `docs/data-dictionary.md` — complete ECS field reference: all three index types (`siem-suricata-*`, `siem-auth-*`, `siem-syslog-*`), ECS vs raw Suricata namespace, MITRE fields, GeoIP enrichment logic, severity mapping table, Kibana KQL cheatsheet, design notes
- README: Field Reference section pointing to data-dictionary.md

### Verification
- `bash -n` syntax check: all 9 shell scripts pass (01-04 simulations, check-alerts, enrich-iocs, integration-test, daily-digest, setup.sh)
- `py_compile` syntax check: all 4 Python scripts pass (alert-triage, generate-report, ioc-lookup, thehive-bot)
- CI workflow: 6 jobs verified as correct (validate-yaml, validate-detection-rules, validate-suricata-rules, validate-scripts, validate-python, smoke-test-elk)

---

## [v10] — 2026-06-25

### Fixed
- **`integration-test.sh`**: `TARGET_SSH_PORT=2222` → `22` (same port fix as v9 simulations)
- **`suricata.yaml` `af-packet` section**: `interface: eth0` → `interface: any`, removed `cluster-type: cluster_flow`, `use-mmap`, `tpacket-v3` (incompatible with `any` pseudo-interface); same for `pcap` section
- **`local.rules` SSH rules**: hardcoded port `22` → `$SSH_PORTS` variable; now tracks `[22, 2222]` so detection works whether attacker connects via internal Docker port or host port mapping

### Improved
- **`suricata.yaml`**: `SSH_PORTS` changed from `22` to `[22, 2222]` — single config change propagates to all SSH rules
- **`SECURITY.md`**: responsible disclosure policy, safe-use guidelines, upstream dependency attribution

---

## [v9] — 2026-06-25

### Fixed
- **Critical: Suricata missed all Docker container traffic** — `command: -i eth0` only captures the host's external interface; Docker `siem-net` bridge traffic (container-to-container) is invisible on `eth0`. Changed to `-i any` so Suricata monitors all interfaces including the Docker bridge. Without this fix, ALL attack simulations ran silently with zero Suricata alerts.
- **Critical: SSH brute force used wrong port in Docker attacker** — `PORT=2222` (v6 change) is the HOST port mapping; the target container's internal port is 22. When `_docker_fallback` runs inside `siem-net`, `hydra -s 2222 ssh://172.20.0.10` gets connection refused. Reverted to `PORT=22` default in `01-brute-force-ssh.sh` and `04-lateral-movement.sh`. Users on Mac/Windows who access via host port mapping should use `PORT=2222 make attack-bruteforce`.
- **Makefile help text**: `(default: 192.168.56.10)` → `(default: 172.20.0.10)`
- **README clone URL**: `damiano-dibiase/mini-siem` → `Dib68/virtual-machine-Soc` (actual repo)

### Improved
- **README**: added missing sections for v6-v8 features: Alert Triage, Daily SOC Digest, Detection Gap Analysis, Integration Test, Index Lifecycle Management
- **README**: added new files to Project Structure (`simulations/Dockerfile`, `scripts/integration-test.sh`, `scripts/daily-digest.sh`, `scripts/alert-triage.py`, `config/elasticsearch/ilm-policy.json`, `docs/detection-gaps.md`)
- **README**: updated Skills table — added Alert Triage, SOC Operations, Detection Gap Analysis; updated CI/CD row to mention 6 jobs; updated Docker row (8 containers)
- **README**: updated All Make Commands — added all new targets (digest, triage-*, integration-test*, build-attacker, ilm-setup)
- **CI**: `validate-python` job now listed in README CI table

---

## [v8] — 2026-06-25

### Fixed
- **CI-breaking:** ruff found 30 errors across 4 Python scripts; all fixed:
  - `alert-triage.py`: removed unused `Console/Table/box` rich imports (F401); fixed f-strings without placeholders (F541)
  - `generate-report.py`: removed unused `json`, `timedelta` imports (F401); fixed f-string (F541)
  - `ioc-lookup.py`: expanded 11 single-line `if: return` statements to multi-line (E701)
  - `thehive-bot.py`: removed unused `json`, `Timeout` imports (F401); fixed 9 f-strings (F541)
- **Logstash MITRE field names wrong:** pipeline extracted `mitre_tactic_id`/`mitre_technique_id` but `local.rules` uses `mitre_tactic`/`mitre_technique` — MITRE fields were never populated in ES; fixed field name references
- Verified: `ruff check` passes with 0 errors; `bash -n` passes on `daily-digest.sh`; all 4 Python scripts pass `py_compile`

### Added
- `scripts/daily-digest.sh` — shift-start briefing: cluster health, KPI table (total/critical/high alerts, SSH failures/successes), top 5 source IPs, top 5 rules, MITRE technique breakdown, ES index sizes, recommended actions with color-coded urgency
- Makefile: `digest` target

---

## [v7] — 2026-06-25

### Fixed
- **Critical:** `config/logstash/pipeline/soc.conf` — Suricata EVE-JSON stores IPs as `src_ip`/`dest_ip` but the pipeline never copied them to ECS `source.ip`/`destination.ip`; this meant GeoIP enrichment was silently skipped for ALL Suricata alerts, and every ES query on `source.ip` in `siem-suricata-*` returned zero results
- GeoIP filter: added private IP guard (RFC1918 + loopback regex) so the filter doesn't run on internal IPs and never writes a literal `%{...}` on lookup failure; added `tag_on_failure: ["_geoip_lookup_failure"]` for debuggability
- GeoIP now also enriches `destination.ip` (not just source)
- Added ECS copies from Suricata alert metadata: `rule.name`, `rule.id`, `rule.category`, `event.severity`, `mitre.tactic_id`, `mitre.technique_id`

### Added
- `docs/detection-gaps.md` — gap analysis: MITRE coverage matrix (43% of tactics), blind spots by domain (endpoint 0%, encrypted traffic, AD identity), risk prioritization matrix, 3-phase roadmap to close gaps; includes interview talking points
- `scripts/alert-triage.py` — alert prioritization: queries ES, groups by source IP, scores by severity + volume + multi-technique correlation + AbuseIPDB confidence; outputs color-coded triage table with recommended actions (BLOCK+ESCALATE / INVESTIGATE / MONITOR / REVIEW); `--json` and `--save` for TheHive integration
- `config/elasticsearch/ilm-policy.json` — ILM lifecycle: hot 7d (rollover 10GB/10M docs) → warm 7d (readonly + shrink 1 shard) → cold 30d → delete 90d
- Makefile: `triage`, `triage-48h`, `triage-high`, `triage-report`, `ilm-setup` targets

---

## [v6] — 2026-06-25

### Added
- `simulations/Dockerfile` — Kali Linux attacker container with nmap, hydra, nikto, curl, sshpass; simulation scripts auto-build and exec into it when tools are missing locally
- `scripts/integration-test.sh` — End-to-end detection pipeline test: sends T1190 web payloads + T1110 SSH attempts → waits 45s → queries ES for alerts, MITRE enrichment, GeoIP fields; exits 0 only if all checks pass; `--quick` mode skips SSH
- `LICENSE` — MIT license

### Fixed
- **Critical:** all 4 simulation scripts defaulted to `192.168.56.10` (Vagrant IP) — target container is at `172.20.0.10` in the Docker lab; `make attack-all` was attacking a non-existent host
- **Critical:** `02-port-scan.sh` had no tool check — called nmap directly, crashing with pipefail if not installed
- **Critical:** `03-web-attack.sh` called nikto as mandatory — with `set -euo pipefail` a missing nikto aborted the entire script; now nikto is optional with curl fallback
- **Critical:** `04-lateral-movement.sh` hardcoded `192.168.56.0/24` subnet for nmap discovery — wrong network for Docker lab; now uses `SUBNET` env var (default `172.20.0.0/24`)
- `enrich-iocs.sh` — `LIMIT="${2:-10}"` bug: should be `$1`; also respects `ES_URL` env var
- SSH port in simulations updated from `22` to `2222` (actual Docker target port)

### Improved
- All simulation scripts now auto-detect missing tools (nmap/hydra/nikto) and fall back to Docker attacker container (`siem-attacker`) transparently; first run builds the image automatically
- `make attack-all` now works on any machine with Docker, even without attack tools installed
- Makefile: new targets `build-attacker`, `integration-test`, `integration-test-quick`, `demo`; `TARGET` default fixed from `192.168.56.10` → `172.20.0.10`
- All 11 shell scripts verified with `bash -n` syntax check (0 errors)

---

## [v5] — 2026-06-25

### Added
- `setup.sh` — one-command lab setup: prerequisite checks (Docker, RAM ≥ 4GB, disk ≥ 10GB, vm.max_map_count), auto `.env` creation, Python deps, stack health polling, colored summary
- `scripts/ioc-lookup.py` — multi-source IOC enrichment: AbuseIPDB (confidence score, Tor detection), ip-api.com (GeoIP/ASN, no key), VirusTotal (engine detections), Shodan (ports, CVEs); risk score 0–100; rich terminal output; bulk stdin mode
- `docs/interview-prep.md` — 20 SOC analyst interview Q&A with answers referencing specific code in this lab
- `docs/hardening/post-incident-hardening.md` — Phase 4 NIST IR: SSH hardening, fail2ban, iptables, credential rotation, persistence checks, auditd
- `screenshots/07-architecture-diagram.svg` — full network topology: attack paths, detection layers, data pipeline, response components, CI/CD

### Fixed
- `.gitignore` created — `.env` and generated files now excluded from git
- `config/suricata/rules/threat-intel.rules` placeholder created — Suricata no longer starts with a missing rule file
- `config/suricata/suricata.yaml` — added `threat-intel.rules` to `rule-files` so live feed rules load on startup
- `config/target/setup.sh` created — resolves docker-compose volume mount error
- `config/kibana/dashboards/` directory created with real NDJSON — `load-dashboards.sh` now imports index patterns (siem-*, siem-suricata-*, siem-auth-*) and saved searches
- `reports/.gitkeep` — directory now tracked in git so `generate-report.py` can write to it

### Improved
- GitHub Actions CI: added `validate-python` job (py_compile syntax check + ruff lint + Sigma YAML validation); ShellCheck now mandatory (removed `|| true`)
- Makefile: +4 targets (`setup`, `setup-fast`, `ioc-lookup`, `ioc-bulk`)

---

## [v4] — 2026-06-25

### Added
- `scripts/threat-intel-sync.sh` — downloads IOC feeds from AbuseCH Feodo Tracker, SSL Blacklist, Emerging Threats, CINS Army; generates Suricata rules SIDs 8000001+; reloads Suricata via `suricatasc`; supports `--dry-run`
- `scripts/generate-report.py` — queries Elasticsearch, produces HTML + Markdown weekly threat report with KPIs, 7-day trend, top threats, MITRE techniques, risk level, auto action items
- `screenshots/06-weekly-report.svg` — executive report mockup: KPI cards, trend chart, top threats table, MITRE activity, risk badge, IR actions, infrastructure status
- `docs/tuning/false-positives.md` — FP reduction guide: per-SID analysis, suppress directives, threshold calibration, Sigma filter patterns, weekly tuning workflow
- `.env.example` — all configurable variables with defaults
- `requirements.txt` — Python dependencies (requests, python-dateutil, PyYAML, rich)

### Improved
- Makefile: +8 targets (`threat-intel`, `threat-intel-dry`, `report`, `report-30d`, `soar-bot`, `soar-bot-dry`, `tuning-check`, `sigma-convert`)
- README: new sections (TI feeds, report generator, rule tuning, 6th screenshot, updated skills table)

---

## [v3] — 2026-06-24

### Added
- `rules/sigma/*.yml` — 4 Sigma rules in universal format (T1110, T1046, T1190, T1021); pySigma conversion guide for Splunk SPL, Sentinel KQL, QRadar AQL
- `docs/hunting/eql-queries.md` — 7 EQL threat hunting queries with hypothesis-driven methodology
- `screenshots/05-threat-hunting.svg` — EQL hunting dashboard showing 2 successful logins missed by alert-only detection
- `scripts/thehive-bot.py` — Python SOAR bot: polls ES → groups by source.ip → deduplicates → creates TheHive v5 cases with IP observables; supports `--dry-run`, `--loop`
- `docs/WALKTHROUGH.md` — 23-minute complete attack scenario (5 phases): attacker perspective → detection → containment → eradication → post-incident (MTTD: 9:10, MTTR: 1:38)
- `config/metricbeat/metricbeat.yml` — system (CPU/RAM/disk/process) + Docker + Elasticsearch cluster metrics

---

## [v2] — 2026-06-23

### Added
- `rules/detection/*.toml` — 4 Elastic Security detection rules in elastic/detection-rules TOML format (T1110, T1046, T1190, T1021)
- `docs/playbooks/` — 3 IR playbooks (T1110 SSH BruteForce, T1046 Network Scan, T1190 Web Exploit) following NIST IR framework
- `screenshots/04-timeline-investigation.svg` — 3-lane event timeline with MTTD/MTTR measurement
- `.github/workflows/validate-siem.yml` — CI with 5 jobs: validate-yaml, validate-detection-rules, validate-suricata-rules, validate-scripts, smoke-test-elk
- `scripts/enrich-iocs.sh` — AbuseIPDB + ip-api.com IOC enrichment for alert source IPs
- `scripts/reset-lab.sh` — full lab reset (delete all ES data, restart containers)

---

## [v1] — 2026-06-22

### Added
- `docker-compose.yml` — 7-container stack: Elasticsearch 8.14.3, Logstash, Kibana, Filebeat, Suricata, Target (Ubuntu 22.04 with SSH+nginx), dashboard-loader
- `config/logstash/pipeline/soc.conf` — parsing pipeline: Suricata EVE-JSON, auth.log Grok, GeoIP enrichment, MITRE field tagging
- `config/suricata/rules/local.rules` — 13 custom Suricata rules (SIDs 9000001–9000070) covering 8 MITRE ATT&CK techniques
- `simulations/` — 4 attack scripts: brute force SSH, Nmap port scan, web attacks (SQLi/XSS/traversal), lateral movement
- `Makefile` — 15+ targets for stack lifecycle, attack simulations, monitoring, maintenance
- `screenshots/` — 3 Kibana mockups: SOC dashboard, brute force alert detail, MITRE ATT&CK coverage matrix
- `scripts/check-alerts.sh` — ES query to show alert summary

---

*See [docs/WALKTHROUGH.md](docs/WALKTHROUGH.md) for a detailed attack scenario walk-through.*  
*See [docs/interview-prep.md](docs/interview-prep.md) for SOC analyst interview preparation.*
