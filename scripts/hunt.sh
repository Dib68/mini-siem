#!/usr/bin/env bash
# ============================================================
#  Threat Hunting — Mini-SIEM Lab
#  Hypothesis-driven hunts via Elasticsearch API.
#  Non richiede Kibana — output diretto su terminale.
#
#  Uso:
#    bash scripts/hunt.sh              # tutti i hunt (ultime 24h)
#    bash scripts/hunt.sh --48h        # ultimi 2 giorni
#    bash scripts/hunt.sh --7d         # ultima settimana
#    bash scripts/hunt.sh --ip 1.2.3.4 # profila un IP specifico
#
#  Prerequisiti: stack in esecuzione (make up)
#  Ritorna: 0 = OK, 1 = ES non raggiungibile
# ============================================================
set -euo pipefail

ES="${ES_URL:-http://localhost:9200}"
WINDOW="now-24h"
TARGET_IP=""

# Parse args con while+shift (for loop non funziona con shift)
while [ $# -gt 0 ]; do
  case "$1" in
    --48h)   WINDOW="now-48h" ;;
    --7d)    WINDOW="now-7d" ;;
    --ip)    shift; TARGET_IP="${1:-}" ;;
    --ip=*)  TARGET_IP="${1#--ip=}" ;;
  esac
  shift
done

RED='\033[0;31m'; GRN='\033[0;32m'; YLW='\033[1;33m'
BLU='\033[0;34m'; CYN='\033[0;36m'; BOLD='\033[1m'; NC='\033[0m'

FINDINGS=0

_es_post() {
  local idx="$1" body="$2"
  curl -sf -X POST "${ES}/${idx}/_search" \
    -H 'Content-Type: application/json' \
    -d "${body}" 2>/dev/null
}

_es_count() {
  local idx="$1" body="$2"
  curl -sf -X POST "${ES}/${idx}/_count" \
    -H 'Content-Type: application/json' \
    -d "${body}" 2>/dev/null \
    | python3 -c "import json,sys; print(json.load(sys.stdin).get('count',0))" 2>/dev/null \
    || echo 0
}

_buckets() {
  local result="$1" path="$2"
  printf '%s' "${result}" | python3 -c "
import json,sys
d=json.load(sys.stdin)
node=d
for k in '${path}'.split('.'):
    node=node.get(k,{})
for b in (node if isinstance(node,list) else []):
    print(b.get('key','?'), b.get('doc_count',0))
" 2>/dev/null || true
}

hunt_header() {
  echo ""
  echo -e "${BOLD}${BLU}┌─ HUNT $1: $2${NC}"
  echo -e "${BLU}│  Hypothesis: $3${NC}"
  echo -e "${BLU}│  MITRE:      $4${NC}"
  echo -e "${BLU}└────────────────────────────────────────────────────${NC}"
}

finding() { echo -e "  ${RED}[FINDING]${NC} $*"; FINDINGS=$((FINDINGS+1)); }
info()    { echo -e "  ${GRN}[  OK   ]${NC} $*"; }
warn()    { echo -e "  ${YLW}[ WARN  ]${NC} $*"; }

# ── Preflight ───────────────────────────────────────────────
echo ""
echo -e "${BOLD}${YLW}╔══════════════════════════════════════════════════════╗${NC}"
echo -e "${BOLD}${YLW}║  Mini-SIEM Threat Hunt — ${WINDOW} → now${NC}${BOLD}${YLW}  ║${NC}"
echo -e "${BOLD}${YLW}╚══════════════════════════════════════════════════════╝${NC}"

if ! curl -sf "${ES}/_cluster/health" >/dev/null 2>&1; then
  echo -e "${RED}FATAL: Elasticsearch non raggiungibile su ${ES}${NC}"
  echo -e "  Avvia lo stack: ${YLW}make up${NC}"
  exit 1
fi

# ── IP Profile Mode ─────────────────────────────────────────
if [ -n "${TARGET_IP}" ]; then
  echo -e "\n${BOLD}IP Profile: ${YLW}${TARGET_IP}${NC}"
  echo -e "${BLU}════════════════════════════════════════════════════${NC}"

  SUR=$(_es_count "siem-suricata-*" \
    "{\"query\":{\"bool\":{\"must\":[{\"term\":{\"source.ip\":\"${TARGET_IP}\"}},{\"range\":{\"@timestamp\":{\"gte\":\"${WINDOW}\"}}}]}}}")
  AFAIL=$(_es_count "siem-auth-*" \
    "{\"query\":{\"bool\":{\"must\":[{\"term\":{\"source.ip\":\"${TARGET_IP}\"}},{\"term\":{\"event.outcome\":\"failure\"}},{\"range\":{\"@timestamp\":{\"gte\":\"${WINDOW}\"}}}]}}}")
  AOK=$(_es_count "siem-auth-*" \
    "{\"query\":{\"bool\":{\"must\":[{\"term\":{\"source.ip\":\"${TARGET_IP}\"}},{\"term\":{\"event.outcome\":\"success\"}},{\"range\":{\"@timestamp\":{\"gte\":\"${WINDOW}\"}}}]}}}")

  echo -e "  Suricata alerts  : ${BOLD}${SUR}${NC}"
  if [ "${AFAIL}" -gt 0 ]; then
    echo -e "  SSH auth failures: ${RED}${BOLD}${AFAIL}${NC}"
  else
    echo -e "  SSH auth failures: ${GRN}0${NC}"
  fi
  if [ "${AOK}" -gt 0 ]; then
    echo -e "  SSH auth success : ${RED}${BOLD}${AOK}${NC} ← POSSIBLE COMPROMISE"
  else
    echo -e "  SSH auth success : ${GRN}0${NC}"
  fi

  echo ""
  echo -e "  ${BOLD}MITRE Techniques:${NC}"
  TECH_RES=$(_es_post "siem-suricata-*" \
    "{\"size\":0,\"query\":{\"bool\":{\"must\":[{\"term\":{\"source.ip\":\"${TARGET_IP}\"}},{\"exists\":{\"field\":\"mitre.technique\"}},{\"range\":{\"@timestamp\":{\"gte\":\"${WINDOW}\"}}}]}},\"aggs\":{\"t\":{\"terms\":{\"field\":\"mitre.technique.keyword\",\"size\":10}}}}")
  while read -r tech cnt; do
    echo -e "    ${YLW}${tech}${NC}  (${cnt} events)"
  done < <(_buckets "${TECH_RES}" "aggregations.t.buckets")

  echo ""
  echo -e "  ${BOLD}Top Destination Ports:${NC}"
  PORT_RES=$(_es_post "siem-suricata-*" \
    "{\"size\":0,\"query\":{\"bool\":{\"must\":[{\"term\":{\"source.ip\":\"${TARGET_IP}\"}},{\"range\":{\"@timestamp\":{\"gte\":\"${WINDOW}\"}}}]}},\"aggs\":{\"p\":{\"terms\":{\"field\":\"destination.port\",\"size\":10}}}}")
  while read -r port cnt; do
    echo -e "    port ${YLW}${port}${NC}  (${cnt} packets)"
  done < <(_buckets "${PORT_RES}" "aggregations.p.buckets")

  echo ""
  echo -e "  ${BLU}Kibana: http://localhost:5601/app/discover?q=source.ip:${TARGET_IP}${NC}"
  echo ""
  exit 0
fi

# ══════════════════════════════════════════════════════════════
# HUNT 1 — Brute Force → Login Success (T1110 → T1078)
# Hypothesis: IPs con failures E almeno 1 success =
# credenziali compromesse. Il rischio reale non è il brute force
# — è il login che segue.
# ══════════════════════════════════════════════════════════════
hunt_header "1/4" "Brute Force → Login Success" \
  "IP con auth failures E successes = credenziali compromesse" \
  "T1110 (Brute Force) → T1078 (Valid Accounts)"

FAIL_RES=$(_es_post "siem-auth-*" \
  "{\"size\":0,\"query\":{\"bool\":{\"must\":[{\"term\":{\"event.outcome\":\"failure\"}},{\"range\":{\"@timestamp\":{\"gte\":\"${WINDOW}\"}}}]}},\"aggs\":{\"by_ip\":{\"terms\":{\"field\":\"source.ip\",\"size\":50}}}}")

H1_FOUND=0
while read -r ip cnt; do
  SUCCESS=$(_es_count "siem-auth-*" \
    "{\"query\":{\"bool\":{\"must\":[{\"term\":{\"source.ip\":\"${ip}\"}},{\"term\":{\"event.outcome\":\"success\"}},{\"range\":{\"@timestamp\":{\"gte\":\"${WINDOW}\"}}}]}}}")
  if [ "${SUCCESS}" -gt 0 ]; then
    finding "${ip} — ${cnt} failures + ${SUCCESS} SUCCESS → investigate immediately"
    H1_FOUND=1
  else
    info "${ip} — ${cnt} failures, 0 successes (brute force, no compromise)"
  fi
done < <(_buckets "${FAIL_RES}" "aggregations.by_ip.buckets")

[ "${H1_FOUND}" -eq 0 ] && info "Nessun IP con brute force riuscito nel periodo"

# ══════════════════════════════════════════════════════════════
# HUNT 2 — Multi-Technique Kill Chain
# Hypothesis: IP che triggera ≥2 tecniche MITRE diverse
# sta eseguendo una kill chain (recon → exploit → pivot).
# ══════════════════════════════════════════════════════════════
hunt_header "2/4" "Multi-Technique Kill Chain" \
  "IP con ≥2 tecniche MITRE distinte = kill chain attiva" \
  "T1046 → T1190 → T1110 (kill chain)"

MULTI_RES=$(_es_post "siem-suricata-*" \
  "{\"size\":0,\"query\":{\"bool\":{\"must\":[{\"exists\":{\"field\":\"mitre.technique\"}},{\"range\":{\"@timestamp\":{\"gte\":\"${WINDOW}\"}}}]}},\"aggs\":{\"by_ip\":{\"terms\":{\"field\":\"source.ip\",\"size\":30},\"aggs\":{\"n_tech\":{\"cardinality\":{\"field\":\"mitre.technique.keyword\"}}}}}}")

H2_FOUND=0
while read -r ip n_tech total; do
  if [ "${n_tech}" -ge 2 ] 2>/dev/null; then
    finding "${ip} — ${n_tech} tecniche MITRE distinte, ${total} alert"
    H2_FOUND=1
  fi
done < <(printf '%s' "${MULTI_RES}" | python3 -c "
import json,sys
d=json.load(sys.stdin)
for b in d.get('aggregations',{}).get('by_ip',{}).get('buckets',[]):
    n=b.get('n_tech',{}).get('value',0)
    print(b['key'], n, b['doc_count'])
" 2>/dev/null)

[ "${H2_FOUND}" -eq 0 ] && info "Nessun IP con kill chain multi-tecnica nel periodo"

# ══════════════════════════════════════════════════════════════
# HUNT 3 — Rare / Non-Standard Destination Ports
# Hypothesis: traffico verso porte non-standard può indicare
# C2 covert channel, tunneling, o lateral movement anomalo.
# ══════════════════════════════════════════════════════════════
hunt_header "3/4" "Rare Destination Ports (Covert Channels)" \
  "Porte non-standard = possibile C2 tunnel o lateral movement" \
  "T1048 (Exfiltration Alt Protocol) / T1071 (Application Layer C2)"

PORTS_RES=$(_es_post "siem-suricata-*" \
  "{\"size\":0,\"query\":{\"bool\":{\"must\":[{\"range\":{\"@timestamp\":{\"gte\":\"${WINDOW}\"}}}],\"must_not\":[{\"terms\":{\"destination.port\":[22,80,443,8080,2222,3389,53,8443,8888,5601,9200,5044,5000,5140]}}]}},\"aggs\":{\"by_port\":{\"terms\":{\"field\":\"destination.port\",\"size\":15}}}}")

H3_FOUND=0
while read -r port cnt; do
  H3_FOUND=1
  if [ "${cnt}" -lt 5 ]; then
    finding "port ${port} — ${cnt} eventi (RARE — possibile covert channel)"
  else
    warn "port ${port} — ${cnt} eventi (non-standard, volume alto)"
  fi
done < <(_buckets "${PORTS_RES}" "aggregations.by_port.buckets")

[ "${H3_FOUND}" -eq 0 ] && info "Nessuna porta rara rilevata nel periodo"

# ══════════════════════════════════════════════════════════════
# HUNT 4 — Slow Scan / Sub-Threshold Evasion
# Hypothesis: un IP che tocca molte porte diverse ma con
# volume totale basso evade i threshold Suricata (SID 9000010
# richiede 50 SYN in 10s). Questo hunt li trova comunque.
# ══════════════════════════════════════════════════════════════
hunt_header "4/4" "Slow Scan / Sub-Threshold Evasion" \
  "Molte porte distinte + basso volume = scan lento che evade la soglia" \
  "T1046 (Network Service Discovery) — threshold evasion"

SLOW_RES=$(_es_post "siem-suricata-*" \
  "{\"size\":0,\"query\":{\"bool\":{\"must\":[{\"range\":{\"@timestamp\":{\"gte\":\"${WINDOW}\"}}}]}},\"aggs\":{\"by_ip\":{\"terms\":{\"field\":\"source.ip\",\"size\":30},\"aggs\":{\"uniq_ports\":{\"cardinality\":{\"field\":\"destination.port\"}}}}}}")

H4_FOUND=0
while read -r ip ports total; do
  if [ "${ports}" -ge 10 ] && [ "${total}" -lt 100 ] 2>/dev/null; then
    finding "${ip} — ${ports} porte distinte, solo ${total} pacchetti (slow scan evasion)"
    H4_FOUND=1
  fi
done < <(printf '%s' "${SLOW_RES}" | python3 -c "
import json,sys
d=json.load(sys.stdin)
for b in d.get('aggregations',{}).get('by_ip',{}).get('buckets',[]):
    p=b.get('uniq_ports',{}).get('value',0)
    print(b['key'], p, b['doc_count'])
" 2>/dev/null)

[ "${H4_FOUND}" -eq 0 ] && info "Nessun slow scan rilevato nel periodo"

# ── Summary ─────────────────────────────────────────────────
echo ""
echo -e "${BOLD}${YLW}══════════════════════════════════════════════════════${NC}"
if [ "${FINDINGS}" -gt 0 ]; then
  echo -e "${RED}${BOLD}  HUNT SUMMARY: ${FINDINGS} finding(s) da investigare${NC}"
  echo -e "${YLW}  Prossimi passi:${NC}"
  echo -e "  1. ${YLW}make triage-high${NC}                  # priorità alert"
  echo -e "  2. ${YLW}bash scripts/hunt.sh --ip <IP>${NC}    # profila IP sospetti"
  echo -e "  3. ${YLW}make ioc-lookup IOC=<IP>${NC}          # threat intel check"
  echo -e "  4. Kibana: ${BLU}http://localhost:5601/app/security/alerts${NC}"
else
  echo -e "${GRN}${BOLD}  HUNT SUMMARY: 0 findings — attività normale nel periodo${NC}"
  echo -e "  ${GRN}Genera traffico: make attack-all  poi riesegui: make hunt${NC}"
fi
echo -e "${YLW}══════════════════════════════════════════════════════${NC}"
echo ""
