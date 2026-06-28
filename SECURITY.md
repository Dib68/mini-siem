# Security Policy

## Scope

This repository is an **educational cybersecurity lab** designed to run in an isolated local environment. The stack intentionally includes:

- A **vulnerable target container** (`siem-target`) with weak SSH credentials and no web-app hardening
- **Attack simulation scripts** that generate real network traffic against that container
- **Intentionally permissive** Elasticsearch and Kibana configuration (no auth, single-node)

These are features, not bugs. They exist to generate realistic alert data for SOC training.

## Safe Use

This lab is designed **exclusively** for:
- Local Docker environments (laptop/VM)
- Isolated lab networks
- Educational and portfolio demonstration purposes

**Never** run the attack simulation scripts against systems you do not own or have explicit written permission to test.

## No Sensitive Data

This repository does not contain:
- Real attack tools or malware payloads
- Exploit code for unpatched vulnerabilities
- Credentials for production systems
- Network captures from real environments

## Reporting a Vulnerability in the Lab Stack

If you discover a **misconfiguration that could cause harm even in a lab context** (e.g., a default credential that could be remotely exploited if the lab is accidentally exposed to the internet, or a Docker escape), please report it responsibly:

1. **Do not open a public GitHub issue** for the initial report
2. Email: **ddibiase16@gmail.com** with subject `[SECURITY] mini-siem`
3. Include: description of the issue, steps to reproduce, potential impact
4. Allow up to 72 hours for a response

Fixes will be credited in the CHANGELOG unless you prefer to remain anonymous.

## Dependencies

This lab uses:
- [Elasticsearch 8.14.3](https://github.com/elastic/elasticsearch) — Apache 2.0
- [Suricata](https://github.com/OISF/suricata) — GPL 2.0
- [Filebeat / Metricbeat / Logstash](https://github.com/elastic/beats) — Apache 2.0
- [jasonish/suricata Docker image](https://hub.docker.com/r/jasonish/suricata)

For vulnerabilities in these upstream components, report directly to their maintainers.
