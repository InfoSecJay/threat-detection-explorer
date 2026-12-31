"""Canonical vocabulary for the telemetry-source taxonomy.

This is the SINGLE SOURCE OF TRUTH for which platform/data-source/event-type
identifiers are valid in the normalized fields. Every value written to a
Detection's `taxonomy_platforms`, `taxonomy_data_sources`, or
`taxonomy_event_types` column must come from one of these sets (or be
`UNKNOWN` when the vendor data is missing).

Naming conventions:

- All identifiers are `lowercase_snake_case`. The canonical form is what
  goes into the database and the API JSON response. Display names live
  in the frontend as a separate lookup table (`frontend/src/constants/`).
- Platforms describe WHERE the telemetry comes from (an OS, a cloud, a
  SaaS product, a network appliance class, the email channel).
- Data sources describe WHAT product/integration/feed produces the
  telemetry (Sysmon, AWS CloudTrail, Elastic Defend, etc.).
- Event types describe WHICH activity the rule looks for (process
  creation, network connection, authentication, etc.).

Onboarding a new value:

1. Add it to the appropriate set below with a short comment explaining
   what it covers.
2. Add a mapping entry in the relevant `mappings/<vendor>.yaml` so
   parsed rules can resolve to the new value.
3. Add a display name + color in
   `frontend/src/constants/taxonomy.ts`.
4. Re-run a sync to backfill the column for affected rules.

See docs/taxonomy.md for full guidance.
"""

# Sentinel value used when the vendor data doesn't supply enough info to
# resolve a real canonical value. Lets the frontend filter for "rules with
# unknown <X>" rather than the field being silently empty.
UNKNOWN = "unknown"


# ---------------------------------------------------------------------------
# PLATFORMS — where the telemetry runs / lives
# ---------------------------------------------------------------------------

PLATFORMS: frozenset[str] = frozenset(
    {
        # ── Endpoint operating systems ──────────────────────────────────────
        "windows",
        "linux",
        "macos",
        # ── Public cloud platforms ──────────────────────────────────────────
        # Note: `azure` covers ALL Azure services including Entra ID (formerly
        # Azure AD). We used to split them but the distinction is noise — the
        # specific data_source (`entra_id_signin` vs `azure_activity` etc.)
        # gives the precision without needing two platform values.
        "aws",
        "azure",
        "gcp",
        # ── Identity / SaaS productivity platforms ──────────────────────────
        "okta",
        "onelogin",
        "google_workspace",
        "microsoft_365",
        "duo",
        "auth0",
        # ── DevOps / source control ─────────────────────────────────────────
        "github",
        "gitlab",
        "bitbucket",
        "atlassian",         # Jira / Confluence audit (Atlassian Access)
        "snyk",              # Snyk security audit
        # ── SaaS productivity + collaboration (Panther onboarding) ──────────
        "slack",
        "notion",
        "asana",
        "zoom",
        "box",
        "dropbox",
        "docusign",
        "zendesk",
        "tines",             # SOAR / workflow audit
        # ── Identity + password managers (Panther onboarding) ───────────────
        "onepassword",
        # ── Data platforms + cloud security posture (Panther onboarding) ────
        "databricks",
        "snowflake",
        "mongodb",
        "wiz",               # CNAPP / cloud security posture
        "orca",              # Orca Security CNAPP
        # ── EDR / security tools (Panther onboarding) ───────────────────────
        "crowdstrike",
        "carbon_black",
        "sentinelone",
        # ── Network security SaaS (Panther onboarding) ──────────────────────
        "cloudflare",
        "zscaler",
        "oci",  # Oracle Cloud Infrastructure
        "netskope",
        "cisco_umbrella",
        "tailscale",
        # ── Access + zero-trust (Panther onboarding) ────────────────────────
        "teleport",          # Gravitational Teleport audit
        "push_security",
        # ── Deception + alerting SaaS (Panther onboarding) ──────────────────
        "thinkst_canary",
        "tracebit",
        "socradar",
        "upwind",
        "axonius",
        "appomni",
        "salesforce",
        # -- Vendor feeds seen in Sentinel solutions (#138 list B). Each is a
        # product; its domain is what the vendor watches (LEGACY_PLATFORM_SPLIT
        # in domains.py). Add one only for a vendor with 5+ rules.
        "pathlock",          # SAP threat detection (Pathlock TDnR)
        "sap",               # SAP BTP audit, SAP ETD alerts
        "contrast_security", # application runtime security (ADR)
        "authomize",         # identity security posture
        "uniqkey",           # password manager audit
        "bloodhound",        # BloodHound Enterprise attack paths
        "theom",             # data security posture
        "cognni",            # information classification incidents
        "veeam",             # backup platform security events
        "senserva",          # Azure / M365 posture
        "sonrai",            # cloud identity and data security (CIEM)
        "42crunch",          # API security
        "cynerio",           # healthcare IoT device security
        "cyfirma",           # external threat landscape (no telemetry domain)
        # -- CEF / syslog / alert vendors named by a query discriminator or
        # a Sentinel solution folder (#141).
        "acronis",           # Acronis Cyber Protect (backup + antivirus)
        "trend_micro",       # Trend Micro Apex One (endpoint)
        "vectra",            # Vectra AI NDR
        "arista",            # Arista Awake NDR
        "claroty",           # Claroty OT / IoT security
        "infoblox",          # Infoblox DNS security
        "corelight",         # Corelight (Zeek) sensors
        "microsoft_defender_iot",  # Defender for IoT alerts
        "pingfederate",      # PingFederate SSO audit
        "silverfort",        # Silverfort identity protection
        "cisco_seg",         # Cisco Secure Email Gateway
        # ── Network appliance class (broad — covers firewalls, proxies, IDS)
        "network_appliance",
        # ── Email — Sublime and other email-security tooling lives here ─────
        "email",
        # ── Container platforms ─────────────────────────────────────────────
        "kubernetes",
        "docker",
        # ── LLM (Elastic Hunting has rules targeting LLM service logs) ──────
        "llm",
        # ── Cross-platform marker — rule targets multiple OSes generically ──
        # Also used for application-framework rules (Django, Spring, JVM, etc.)
        # and product-agnostic categories (webserver, antivirus, database).
        # Never for alert streams, threat-intel feeds or SaaS audit: those
        # have no OS at all and take a product value or nothing, which the
        # platform split turns into not_applicable / unknown
        # (tests/test_services/test_taxonomy_cross_platform_gate.py).
        "cross_platform",
        UNKNOWN,
    }
)


# ---------------------------------------------------------------------------
# DATA_SOURCES — what product / integration / feed produces the telemetry
# ---------------------------------------------------------------------------

DATA_SOURCES: frozenset[str] = frozenset(
    {
        # ── Endpoint telemetry ──────────────────────────────────────────────
        "sysmon",
        "windows_security_event_log",
        "windows_powershell",
        "windows_defender_event_log",
        "auditd",
        "osquery",
        "elastic_defend",  # Elastic Endpoint Security agent
        "elastic_endgame",  # Legacy endpoint product
        "cloud_defend",      # Elastic Cloud Defend (container/K8s security agent)
        "crowdstrike_fdr",  # Falcon Data Replicator
        "defender_endpoint",  # Microsoft Defender for Endpoint (MDATP/MDE)
        "sentinelone",
        "carbon_black",
        "jamf_protect",          # macOS enterprise security via Jamf
        "cyberark_audit",        # CyberArk PAM audit logs
        "network_traffic_logs",  # Elastic Network Traffic integration (Zeek/Suricata backend)
        # ── Cloud telemetry ─────────────────────────────────────────────────
        "aws_cloudtrail",
        "aws_security_hub",
        "aws_guardduty",
        "aws_vpc_flow",
        "aws_security_lake",  # ASL (OCSF schema)
        "azure_activity",
        "azure_audit",
        "defender_cloud",  # Microsoft Defender for Cloud
        "gcp_audit",
        "gcp_vpc_flow",
        # ── Azure extras (beyond the general azure_activity) ────────────────
        "azure_risk_detection",  # Azure Risk Detection feed
        "azure_pim",             # Privileged Identity Management audit
        # ── Identity / authentication ───────────────────────────────────────
        "entra_id_signin",  # Azure AD / Entra ID sign-in logs
        "entra_id_audit",
        "m365_audit",                # M365 Unified Audit Log
        "m365_exchange_audit",       # Exchange Online mail flow / admin
        "m365_sharepoint_audit",     # SharePoint Online audit
        "m365_defender",             # Microsoft Defender for O365 / M365 Defender threat feeds
        "okta_system_log",
        "pingfederate_audit",
        "onelogin_events",           # OneLogin event feed
        "duo_activity",
        "google_workspace_audit",
        "auth0_logs",                # Auth0 tenant logs (authentication + management API)
        # ── Network telemetry ───────────────────────────────────────────────
        "zeek",
        "suricata",
        "snort",
        "palo_alto_firewall",
        "fortinet_firewall",
        "cisco_firewall",
        "cisco_aaa",
        "huawei_network",        # Huawei network devices (routers, switches)
        "juniper_network",       # Juniper network devices
        "citrix_adc",            # Citrix ADC / NetScaler syslog
        "dns_query_logs",
        "proxy_logs",
        # ── Email telemetry ─────────────────────────────────────────────────
        "email_message_metadata",  # Sublime, generic email security tools
        # ── Application / DevOps audit logs ─────────────────────────────────
        "github_audit",
        "gitlab_audit",
        "bitbucket_audit",
        "kubernetes_audit",
        # ── Generic application / infrastructure logs (product-agnostic
        # Sigma categories like `webserver`, `antivirus`, `database`) ──────
        "application_logs",   # Django / JVM / Spring / Node.js / etc.
        "webserver_logs",     # Apache / Nginx / IIS access & error logs
        "antivirus_logs",     # generic AV event feed (ClamAV, Defender, 3rd-party)
        "database_logs",      # RDBMS audit / slow query / error logs
        # ── Sigma cross-reference: generic Linux logs (when not auditd) ─────
        "linux_syslog",
        # ── LLM service logs (e.g. Bedrock, OpenAI audit) ───────────────────
        "llm_service_logs",
        # ── Generic catch-all for behavioral EDR rules with no specific feed
        "endpoint_behavior",
        # ── Sentinel-specific: SIEM-derived alerts (when source is "another
        #    SIEM's alert") ─────────────────────────────────────────────────
        "siem_alert",
        # ── Elastic Security's own alert stream (`.alerts-security-*`) —
        # used by higher-order / alert-on-alert correlation rules.
        "elastic_siem_alerts",
        # ── Elastic ML anomaly detection jobs (type="machine_learning"
        # rules that don't have an index; driven by a job config).
        "elastic_ml",
        # ── AWS additions (Panther onboarding) ──────────────────────────────
        "aws_alb_access",              # Application Load Balancer access logs
        "aws_s3_server_access",        # S3 bucket access logs
        "aws_waf_web_acl",             # AWS WAF web ACL logs
        "aws_vpc_dns",                 # AWS VPC Route53 resolver query logs
        "aws_bedrock_invocation",      # AWS Bedrock model invocation
        "aws_eks_audit",               # EKS control-plane audit (K8s audit on AWS)
        # ── Azure / M365 additions (Panther onboarding) ─────────────────────
        "microsoft_intune_audit",
        "microsoft_intune_operational",
        "microsoft_graph_security_alerts",
        # ── GCP additions (Panther onboarding) ──────────────────────────────
        "gcp_http_load_balancer",
        # ── DevOps additions (Panther onboarding) ───────────────────────────
        "github_webhook",
        "gitlab_production",           # GitLab production_json.log (Rails controller requests)
        "gitlab_api",                  # GitLab api_json.log / graphql_json.log (REST + GraphQL requests)
        "gitlab_application",          # GitLab application_json.log / exceptions_json.log
        "gitlab_service_logs",         # GitLab component logs: Workhorse, Gitaly, Sidekiq, Puma
        "atlassian_audit",
        "snyk_org_audit",
        "snyk_group_audit",
        # ── SaaS audit feeds (Panther onboarding) ───────────────────────────
        "slack_audit",
        "notion_audit",
        "asana_audit",
        "zoom_operation",
        "zoom_activity",
        "box_event",
        "dropbox_team_event",
        "docusign_connect",
        "zendesk_audit",
        "tines_audit",
        "salesforce_realtime",
        "salesforce_login_as",
        # ── Identity / password (Panther onboarding) ────────────────────────
        "onepassword_signin",
        "onepassword_item_usage",
        "duo_administrator",           # Panther distinguishes administrator vs authentication
        "duo_authentication",
        # ── Data platforms (Panther onboarding) ─────────────────────────────
        "databricks_audit",
        "snowflake_query_history",
        "snowflake_login_history",
        "snowflake_grants",
        "snowflake_data_transfer",
        "mongodb_org_audit",
        "mongodb_project_audit",
        # ── Cloud security posture (Panther onboarding) ─────────────────────
        "wiz_audit",
        "wiz_detection",
        "wiz_issue",
        "orca_alert",
        "upwind_detection",
        "appomni_alerts",
        "axonius_activity",
        # ── EDR extras (Panther onboarding) ─────────────────────────────────
        "crowdstrike_event_streams",
        "crowdstrike_dns_request",
        "crowdstrike_detection_summary",
        # ── Network SaaS (Panther onboarding) ───────────────────────────────
        "cloudflare_firewall",
        "cloudflare_http",
        "zscaler_zia_admin_audit",
        "netskope_audit",
        "cisco_umbrella_dns",
        "tailscale_audit",
        # ── Access / zero-trust (Panther onboarding) ────────────────────────
        "teleport_audit",
        "push_security_audit",
        # ── Deception + threat intel (Panther onboarding) ───────────────────
        "thinkst_canary_alert",
        "tracebit_alert",
        "socradar_incidents",
        # ── LLM extras (Panther onboarding) ─────────────────────────────────
        "openai_audit",
        "anthropic_activity",
        "openshell_audit",              # OpenShell AI-agent sandbox events (Elastic)
        "chatgpt_enterprise_activity",  # ChatGPT Enterprise compliance logs (Elastic, #173)
        # ── Panther meta ────────────────────────────────────────────────────
        "panther_audit",               # Panther's own audit log (self-hosted platform)
        "okta_scheduled_query",        # Panther runs scheduled Okta queries and emits results
        # ── Sublime extras — Panther has Sublime.Audit + MessageEvent ───────
        "sublime_audit",
        "sublime_message_event",
        # ── Proofpoint (Panther has Proofpoint.Event) ───────────────────────
        "proofpoint_event",
        # ── OCSF (Open Cybersecurity Schema Framework) ──────────────────────
        "ocsf_network_activity",
        "ocsf_dns_activity",
        # ── Windows event logs (Panther explicit LogType) ───────────────────
        "windows_event_logs",
        # ── Drift 2026-08-30 (#62 #63 #64): unknown-data-source cleanup ─────
        "gcp_dns",                     # GCP Cloud DNS query logs
        "oci_audit",                   # Oracle Cloud Infrastructure audit
        "prisma_cloud_audit",          # Palo Alto Prisma Cloud (CSPM) alerts/audit
        "cyberark_epm",                # CyberArk Endpoint Privilege Manager
        "trend_micro_cas",             # Trend Micro Cloud App Security
        "imperva_waf",                 # Imperva Cloud WAF
        "azure_firewall",              # Azure Firewall logs (incl. IDPS)
        "azure_app_service",           # Azure App Service logs (HTTP, AV scan)
        "sailpoint_idn_audit",         # SailPoint IdentityNow events
        "m365_purview_audit",          # Microsoft Purview (DLP / sensitivity)
        "vpn_logs",                    # VPN appliance logs (Pulse, GlobalProtect...)
        "splunk_internal_logs",        # Splunk platform internal logs (_internal, splunkd)
        "crowdstrike_identity_protection",  # Falcon Identity Protection
        # Generic bucket for third-party security products whose feed is
        # their own alert stream (ExtraHop, Dataminr, Radiflow, KnowBe4,
        # GravityZone, ...). Prefer a specific data source when the
        # product exposes real telemetry rather than verdicts.
        "third_party_security_alerts",
        UNKNOWN,
    }
)


# ---------------------------------------------------------------------------
# DATA_SOURCE_ALIASES — accepted spellings that are NOT canonical
# (teardown R04 / #102). Vendor mapping files and resolvers may emit any
# key here; the resolver rewrites it to the canonical id before storage,
# so a user filtering one spelling can never silently miss rules filed
# under another. Rules:
#   - Collapse true synonyms only. Distinct products stay distinct:
#     defender_endpoint (MDE), defender_cloud (Defender for Cloud) and
#     windows_defender_event_log (Defender AV channel) are three feeds,
#     not three spellings.
#   - The canonical pick is the established convention (m365_*) or the
#     spelling the corpus already uses most.
# Adding an alias: the key must NOT be in DATA_SOURCES, the value MUST.
# test_taxonomy_aliases.py enforces both plus a near-duplicate sweep.
# ---------------------------------------------------------------------------

DATA_SOURCE_ALIASES: dict[str, str] = {
    # microsoft365_* vs m365_*: one naming convention.
    "microsoft365_exchange_audit": "m365_exchange_audit",
    "microsoft365_sharepoint_audit": "m365_sharepoint_audit",
    # Microsoft 365 Defender was renamed Microsoft Defender XDR: one
    # product, one id (corpus majority spelling wins).
    "microsoft_defender_xdr": "m365_defender",
    # The Azure Activity log delivered via Azure Monitor is the same feed.
    "azure_monitor_activity": "azure_activity",
    # Per-stream variants of one product feed collapse into the product.
    "carbon_black_audit": "carbon_black",
    "carbon_black_alert": "carbon_black",
    "sentinelone_activity": "sentinelone",
}


def canonical_data_source(value: str) -> str:
    """Resolve an accepted data-source spelling to its canonical id."""
    return DATA_SOURCE_ALIASES.get(value, value)


# Tokens that spell the same thing; applied before comparing values in
# the near-duplicate sweep so a future "microsoft365_teams_audit" trips
# over "m365_teams_audit" at build time instead of shipping as a twin.
_DS_TOKEN_SYNONYMS = {"microsoft365": "m365", "microsoft": "ms"}


def _ds_normalized_form(value: str) -> str:
    tokens = [_DS_TOKEN_SYNONYMS.get(t, t) for t in value.split("_")]
    # Depluralize (logs/log, alerts/alert); short tokens like dns/aws stay.
    tokens = [t[:-1] if t.endswith("s") and len(t) > 3 else t for t in tokens]
    return "_".join(tokens)


def find_near_duplicate_data_sources(
    values: frozenset[str] | set[str] | None = None,
    allow: frozenset[str] = frozenset(),
) -> list[tuple[str, str]]:
    """Pairs of values that look like alternate spellings of one id.

    Two triggers (teardown R04 / B2):
      - same normalized form (token synonyms + depluralization)
      - prefix extension: one value is another plus one trailing token
        (the carbon_black / carbon_black_audit shape)
    `allow` suppresses documented exceptions pair-by-pair ("a|b").
    """
    vals = sorted((values if values is not None else DATA_SOURCES) - {UNKNOWN})
    valset = set(vals)
    pairs: list[tuple[str, str]] = []
    seen: dict[str, str] = {}
    for v in vals:
        n = _ds_normalized_form(v)
        if n in seen:
            pairs.append((seen[n], v))
        else:
            seen[n] = v
    for v in vals:
        parts = v.split("_")
        parent = "_".join(parts[:-1])
        if len(parts) > 1 and parent in valset:
            pairs.append((parent, v))
    return [p for p in pairs if f"{p[0]}|{p[1]}" not in allow]


# ---------------------------------------------------------------------------
# EVENT_TYPES — what kind of activity the rule looks for
# ---------------------------------------------------------------------------

EVENT_TYPES: frozenset[str] = frozenset(
    {
        # Design principle: these values mirror Sigma's `category` vocabulary
        # 1:1 wherever Sigma provides a specific category. We intentionally
        # do NOT collapse related categories (file_delete, file_block_executable,
        # file_change) into a single `file_event` bucket — detection
        # engineers filter by these specific activities and the distinctions
        # are meaningful. When a rule's logsource is a coarse channel
        # (windows/security, okta) rather than a specific category, it gets
        # the coarser `audit_event` / `api_call` classification instead of
        # being silently split into plausible sub-categories.
        #
        # Values are grouped by theme below. Count as of Issue 2 Phase 1b: 35;
        # issue #16 added the 10 Windows audit categories (45).

        # ── Process activity (Sysmon 1, 5, 7, 8, 9, 10, 25) ────────────────
        "process_creation",          # Sysmon 1, Windows 4688
        "process_termination",       # Sysmon 5
        "image_load",                # Sysmon 7 — DLL / library load
        "driver_load",               # Sysmon 6 — kernel driver load
        "create_remote_thread",      # Sysmon 8 — thread injection
        "raw_access_thread",         # Sysmon 9 — direct disk thread manip
        "process_access",            # Sysmon 10 — LSASS read / cred dumping
        "process_tampering",         # Sysmon 25 — PPID spoofing / image swap
        # ── PowerShell logging (#47) ────────────────────────────────────────
        # Mirrors Sigma's ps_* categories 1:1 (principle 2: full
        # granularity when the vendor is explicit). Previously folded
        # into process_creation, which put every Sigma ps_script rule and
        # ~130 Splunk 4104 rules in the same bucket as Sysmon 1 / 4688.
        "ps_script",                 # 4104 script block logging
        "ps_module",                 # 4103 module logging
        "ps_classic",                # 400 / 600 / 800 classic engine events
        # ── File activity (Sysmon 2, 11, 15, 23, 26-29) ────────────────────
        "file_event",                # Sigma generic category
        "file_change",               # Sysmon 2 — file creation time changed
        "create_stream_hash",        # Sysmon 15 — ADS creation
        "file_delete",               # Sysmon 23
        "file_delete_detected",      # Sysmon 26
        "file_block_executable",     # Sysmon 27
        "file_block_shredding",      # Sysmon 28
        "file_executable_detected",  # Sysmon 29
        "pipe_created",              # Sysmon 17, 18 — named pipe
        # ── Registry activity (Sysmon 12, 13, 14) ──────────────────────────
        "registry_event",            # Sigma generic category
        "registry_add",
        "registry_delete",
        "registry_set",              # Value modification
        "registry_rename",           # Sysmon 14
        # ── Network activity ────────────────────────────────────────────────
        "network_connection",        # Sysmon 3
        "dns_query",                 # Sysmon 22
        "http_request",
        # ── Identity / auth ─────────────────────────────────────────────────
        "authentication",
        # ── Cloud / SaaS API call (also used for Okta/M365/GitHub audit) ───
        "api_call",
        # ── Generic audit log (Windows Security/System/Application, etc.) ─
        # Coarse fallback when the logsource is a channel that contains
        # many different event types. Refined per rule by the event-ID
        # dictionary (`taxonomy/event_ids.py`, issue #16) when the rule
        # pins specific event IDs -- see the Windows audit categories
        # below.
        "audit_event",
        # ── Windows audit categories (event-ID refinement, issue #16) ───
        # Named after the Windows Security auditing categories so an
        # analyst can map them back to `auditpol` subcategories. Only
        # produced by `mappings/event_ids.yaml`, never by a channel
        # mapping (that would be the inference section 1 of
        # docs/taxonomy.md forbids).
        "account_management",        # 4720-4767, 4780-4799 user/group/computer
        "privilege_use",             # 4672-4674, 4703, 4964
        "policy_change",             # 4704-4719, 4739, 4817-4912, firewall rules
        "log_clear",                 # 1100, 1102, System 104, Defender 1013
        "service_install",           # 4697, System 7045
        "service_event",             # System 70xx state/crash/start-type changes
        "scheduled_task",            # 4698-4702, TaskScheduler 106/140/141/200/201
        "object_access",             # 4656-4663, 4690 (files, SAM, handles)
        "share_access",              # 5140-5145
        "directory_service_event",   # 4662, 5136-5141
        # ── Sysmon / system-specific misc ──────────────────────────────────
        "wmi_event",                 # Sysmon 19, 20, 21
        "clipboard_capture",         # Sysmon 24
        "sysmon_status",             # Sysmon 4, 16 — service state changes
        "sysmon_error",              # Sysmon 255
        # ── Email message inspection (Sublime) ─────────────────────────────
        "email_message",
        # ── Hunting query — broad exploration, not a single event type ─────
        "hunting_query",
        # ── Alert correlation — rule consumes the SIEM's OWN alert stream.
        # Elastic rules querying `.alerts-security-*` are the canonical
        # case; Sentinel `SecurityAlert`-consuming rules are similar.
        # This is distinct from `platform_alert` (below) which is the
        # source alert from a security product BEFORE the SIEM correlates it.
        "alert_correlation",
        # ── Platform alert — a detection alert emitted by a security
        # product (EDR, AV, external SIEM) that is being INGESTED as a
        # rule's input. Elastic "promotion" rules are the canonical case:
        # Endgame / CrowdStrike / QRadar fire their own alerts and the
        # promotion rule wraps them into Elastic alerts. Distinct from
        # raw telemetry (process_creation etc.) because the input is
        # already an alert, and distinct from alert_correlation because
        # the alert originates OUTSIDE the SIEM.
        "platform_alert",
        # ── ML-based anomaly detection — no specific event pivot, the
        # rule fires when an ML job scores the anomaly above threshold.
        "ml_detection",
        # ── EDR raw telemetry stream (CrowdStrike FDR / Event Streams,
        # SentinelOne Activity, ...): process, network, file and registry
        # events multiplexed in one feed. The endpoint analogue of
        # `audit_event` -- coarse because the feed is, not because we
        # declined to look. Panther mappings used this value before it
        # was canonical (issue #42); it is also a DATA_SOURCE above.
        "endpoint_behavior",
        UNKNOWN,
    }
)


# ---------------------------------------------------------------------------
# DATA_SOURCE_PLATFORMS — which platforms each data_source can produce
# telemetry for. Used to intersect-narrow data_sources against a rule's
# final platform set. Example: a rule tagged `OS: Windows` that inherits
# a `linux_syslog` data_source from its integration (because the Elastic
# `system` integration supports both Windows Event Log AND Linux syslog)
# correctly drops `linux_syslog` — a Windows rule can't consume Linux
# syslog.
#
# An EMPTY set (`frozenset()`) means the data_source is universal: it
# can apply to any platform. Used for generic categories like
# `application_logs`, `webserver_logs`, `siem_alert` that aren't bound
# to a specific OS/cloud.
#
# Data sources not in this map default to empty (universal) — safer to
# be permissive than over-prune. Filter logic in resolver.py treats
# `cross_platform` and `unknown` in the platform set as "don't narrow".
# ---------------------------------------------------------------------------

DATA_SOURCE_PLATFORMS: dict[str, frozenset[str]] = {
    # ── Windows-specific endpoint ───────────────────────────────────────
    "sysmon": frozenset({"windows"}),
    "windows_security_event_log": frozenset({"windows"}),
    "windows_powershell": frozenset({"windows"}),
    "windows_defender_event_log": frozenset({"windows"}),
    "defender_endpoint": frozenset({"windows"}),
    # ── Linux-specific endpoint ─────────────────────────────────────────
    "auditd": frozenset({"linux"}),
    "linux_syslog": frozenset({"linux"}),
    # ── macOS-specific endpoint ─────────────────────────────────────────
    "jamf_protect": frozenset({"macos"}),
    # ── Cross-OS endpoint agents (Windows + Linux + macOS) ──────────────
    "osquery": frozenset({"windows", "linux", "macos"}),
    "elastic_defend": frozenset({"windows", "linux", "macos"}),
    "elastic_endgame": frozenset({"windows", "linux", "macos"}),
    "crowdstrike_fdr": frozenset({"windows", "linux", "macos"}),
    "sentinelone": frozenset({"windows", "linux", "macos"}),
    "carbon_black": frozenset({"windows", "linux", "macos"}),
    "endpoint_behavior": frozenset({"windows", "linux", "macos"}),
    # Microsoft Defender spans both Windows endpoints and M365 services.
    "m365_defender": frozenset({"microsoft_365", "windows"}),
    # ── Container / K8s ─────────────────────────────────────────────────
    "cloud_defend": frozenset({"kubernetes"}),
    "kubernetes_audit": frozenset({"kubernetes"}),
    # ── AWS ─────────────────────────────────────────────────────────────
    "aws_cloudtrail": frozenset({"aws"}),
    "aws_security_hub": frozenset({"aws"}),
    "aws_guardduty": frozenset({"aws"}),
    "aws_vpc_flow": frozenset({"aws"}),
    "aws_security_lake": frozenset({"aws"}),
    "aws_alb_access": frozenset({"aws"}),
    "aws_s3_server_access": frozenset({"aws"}),
    "aws_waf_web_acl": frozenset({"aws"}),
    "aws_vpc_dns": frozenset({"aws"}),
    "aws_bedrock_invocation": frozenset({"aws", "llm"}),
    "aws_eks_audit": frozenset({"aws", "kubernetes"}),
    # ── Azure ───────────────────────────────────────────────────────────
    "azure_activity": frozenset({"azure"}),
    "azure_audit": frozenset({"azure"}),
    "azure_risk_detection": frozenset({"azure"}),
    "azure_pim": frozenset({"azure"}),
    "defender_cloud": frozenset({"azure"}),
    "entra_id_signin": frozenset({"azure"}),
    "entra_id_audit": frozenset({"azure"}),
    "microsoft_intune_audit": frozenset({"microsoft_365"}),
    "microsoft_intune_operational": frozenset({"microsoft_365"}),
    "microsoft_graph_security_alerts": frozenset({"microsoft_365"}),
    # ── GCP ─────────────────────────────────────────────────────────────
    "gcp_audit": frozenset({"gcp"}),
    "gcp_vpc_flow": frozenset({"gcp"}),
    "gcp_http_load_balancer": frozenset({"gcp"}),
    # ── M365 / SaaS identity ────────────────────────────────────────────
    "m365_audit": frozenset({"microsoft_365"}),
    "m365_exchange_audit": frozenset({"microsoft_365"}),
    "m365_sharepoint_audit": frozenset({"microsoft_365"}),
    "okta_system_log": frozenset({"okta"}),
    "onelogin_events": frozenset({"onelogin"}),
    "duo_activity": frozenset({"duo"}),
    "auth0_logs": frozenset({"auth0"}),
    "google_workspace_audit": frozenset({"google_workspace"}),
    # ── Network appliances ──────────────────────────────────────────────
    "zeek": frozenset({"network_appliance"}),
    "suricata": frozenset({"network_appliance"}),
    "snort": frozenset({"network_appliance"}),
    "palo_alto_firewall": frozenset({"network_appliance"}),
    "fortinet_firewall": frozenset({"network_appliance"}),
    "cisco_firewall": frozenset({"network_appliance"}),
    "cisco_aaa": frozenset({"network_appliance"}),
    "huawei_network": frozenset({"network_appliance"}),
    "juniper_network": frozenset({"network_appliance"}),
    "dns_query_logs": frozenset({"network_appliance"}),
    "proxy_logs": frozenset({"network_appliance"}),
    "network_traffic_logs": frozenset({"network_appliance"}),
    # ── Email ───────────────────────────────────────────────────────────
    "email_message_metadata": frozenset({"email"}),
    # ── DevOps / source control ─────────────────────────────────────────
    "github_audit": frozenset({"github"}),
    "github_webhook": frozenset({"github"}),
    "gitlab_audit": frozenset({"gitlab"}),
    "gitlab_production": frozenset({"gitlab"}),
    "gitlab_api": frozenset({"gitlab"}),
    "gitlab_application": frozenset({"gitlab"}),
    "gitlab_service_logs": frozenset({"gitlab"}),
    "bitbucket_audit": frozenset({"bitbucket"}),
    "atlassian_audit": frozenset({"atlassian"}),
    "snyk_org_audit": frozenset({"snyk"}),
    "snyk_group_audit": frozenset({"snyk"}),
    # ── LLM ─────────────────────────────────────────────────────────────
    "llm_service_logs": frozenset({"llm"}),
    "openai_audit": frozenset({"llm"}),
    "anthropic_activity": frozenset({"llm"}),
    "chatgpt_enterprise_activity": frozenset({"llm"}),
    "openshell_audit": frozenset({"kubernetes"}),
    "citrix_adc": frozenset({"network_appliance"}),
    # ── SaaS audit feeds (each vendor is its own platform) ──────────────
    "slack_audit": frozenset({"slack"}),
    "notion_audit": frozenset({"notion"}),
    "asana_audit": frozenset({"asana"}),
    "zoom_operation": frozenset({"zoom"}),
    "zoom_activity": frozenset({"zoom"}),
    "box_event": frozenset({"box"}),
    "dropbox_team_event": frozenset({"dropbox"}),
    "docusign_connect": frozenset({"docusign"}),
    "zendesk_audit": frozenset({"zendesk"}),
    "tines_audit": frozenset({"tines"}),
    "salesforce_realtime": frozenset({"salesforce"}),
    "salesforce_login_as": frozenset({"salesforce"}),
    "onepassword_signin": frozenset({"onepassword"}),
    "onepassword_item_usage": frozenset({"onepassword"}),
    "duo_administrator": frozenset({"duo"}),
    "duo_authentication": frozenset({"duo"}),
    # ── Data platforms ──────────────────────────────────────────────────
    "databricks_audit": frozenset({"databricks"}),
    "snowflake_query_history": frozenset({"snowflake"}),
    "snowflake_login_history": frozenset({"snowflake"}),
    "snowflake_grants": frozenset({"snowflake"}),
    "snowflake_data_transfer": frozenset({"snowflake"}),
    "mongodb_org_audit": frozenset({"mongodb"}),
    "mongodb_project_audit": frozenset({"mongodb"}),
    # ── Cloud security posture (CNAPP) ──────────────────────────────────
    "wiz_audit": frozenset({"wiz"}),
    "wiz_detection": frozenset({"wiz"}),
    "wiz_issue": frozenset({"wiz"}),
    "orca_alert": frozenset({"orca"}),
    "upwind_detection": frozenset({"upwind"}),
    "appomni_alerts": frozenset({"appomni"}),
    "axonius_activity": frozenset({"axonius"}),
    # ── EDR extras ──────────────────────────────────────────────────────
    "crowdstrike_event_streams": frozenset({"crowdstrike"}),
    "crowdstrike_dns_request": frozenset({"crowdstrike"}),
    "crowdstrike_detection_summary": frozenset({"crowdstrike"}),
    # ── Network SaaS ────────────────────────────────────────────────────
    "cloudflare_firewall": frozenset({"cloudflare"}),
    "cloudflare_http": frozenset({"cloudflare"}),
    "zscaler_zia_admin_audit": frozenset({"zscaler"}),
    "netskope_audit": frozenset({"netskope"}),
    "cisco_umbrella_dns": frozenset({"cisco_umbrella"}),
    "tailscale_audit": frozenset({"tailscale"}),
    # ── Access / zero-trust ─────────────────────────────────────────────
    "teleport_audit": frozenset({"teleport"}),
    "push_security_audit": frozenset({"push_security"}),
    # ── Deception + threat intel SaaS ───────────────────────────────────
    "thinkst_canary_alert": frozenset({"thinkst_canary"}),
    "tracebit_alert": frozenset({"tracebit"}),
    "socradar_incidents": frozenset({"socradar"}),
    # ── Sublime extras (Panther) ────────────────────────────────────────
    "sublime_audit": frozenset({"email"}),
    "sublime_message_event": frozenset({"email"}),
    "proofpoint_event": frozenset({"email"}),
    # ── OCSF (schema-neutral; used with AWS Security Lake, others) ──────
    "ocsf_network_activity": frozenset(),
    "ocsf_dns_activity": frozenset(),
    # ── Panther meta ────────────────────────────────────────────────────
    "panther_audit": frozenset(),
    "okta_scheduled_query": frozenset({"okta"}),
    # ── Windows event logs (Panther has this explicit type) ─────────────
    "windows_event_logs": frozenset({"windows"}),
    # ── Universal (applies to any platform) ─────────────────────────────
    # Generic categories that can be produced on any OS/cloud:
    "application_logs": frozenset(),
    "webserver_logs": frozenset(),
    "antivirus_logs": frozenset(),
    "database_logs": frozenset(),
    # Alert streams don't belong to a single platform:
    "siem_alert": frozenset(),
    "elastic_siem_alerts": frozenset(),
    "elastic_ml": frozenset(),
    # CyberArk PAM — privileged access sits across infrastructure:
    "cyberark_audit": frozenset(),
    UNKNOWN: frozenset(),
}


def data_source_applies(data_source: str, platforms: set[str]) -> bool:
    """True if `data_source` can produce telemetry on any of `platforms`.

    Used by the resolver to prune data_sources that can't logically be
    producing events for a rule's final platform set. Conservative: if
    we have no mapping for the data_source (or platforms is empty /
    unresolved / contains `cross_platform`), return True — don't narrow.
    """
    if not platforms:
        return True
    if UNKNOWN in platforms or "cross_platform" in platforms:
        return True
    allowed = DATA_SOURCE_PLATFORMS.get(data_source)
    # Not in the map → treat as universal (safe default).
    if allowed is None or not allowed:
        return True
    return bool(allowed & platforms)


# ---------------------------------------------------------------------------
# Validation helpers
# ---------------------------------------------------------------------------


def is_canonical_platform(value: str) -> bool:
    """True if `value` is a recognized platform identifier."""
    return value in PLATFORMS


# ---------------------------------------------------------------------------
# OBSERVABLE SCHEMA — extracted_observables `type` / `subtype` vocabulary
# ---------------------------------------------------------------------------
# Single source of truth for the `type` and `subtype` values an
# ExtractedObservable may carry (issue #6, phase 1). The extractor's
# FIELD_TYPE_MAP and its heuristic fallback must only emit pairs listed
# here — a test pins that, so adding a new pair means adding it HERE
# first, deliberately.
#
# Two tiers of subtype:
#
# - Precise subtypes ("process_name", "api_action", "sender_domain")
#   come from FIELD_TYPE_MAP entries — a known field name mapped by
#   hand.
# - `*_field` subtypes ("process_field", "network_field", ...) are the
#   heuristic fallback's admission that it only recognized the DOMAIN
#   of an unmapped field, not its meaning. They are transitional: the
#   per-source extractor rebuilds (issue #6) should shrink their share
#   in favor of precise subtypes, and the extraction audit
#   (scripts/audit_extraction.py) reports that share per source.
#
# ("other", "unknown") is the fallback of last resort — the field name
# matched no domain heuristic at all.

OBSERVABLE_TYPES: frozenset[str] = frozenset(
    {
        "process",         # process execution: names, paths, command lines, hashes
        "file",            # filesystem artifacts: names, paths, extensions, hashes
        "registry",        # Windows registry keys and values
        "network",         # connections: IPs, ports, domains, URLs, protocols
        "dns",             # DNS-specific: query names/types, answers, rcodes
        "email",           # email channel: senders, recipients, subjects, attachments
        "cloud",           # cloud control plane: API actions, principals, resources
        "identity",        # identity providers: actors, targets, auth factors
        "authentication",  # OS/host logon telemetry: users, logon types/ids
        "endpoint",        # host identity: hostnames, device ids
        "event",           # bare event identifiers (Windows Event ID etc.)
        "other",           # unclassifiable field — extraction gap signal
    }
)

OBSERVABLE_SUBTYPES: dict[str, frozenset[str]] = {
    "process": frozenset(
        {
            "process_name",
            "process_path",
            "process_hash",
            "command_line_pattern",
            "parent_process_name",
            "parent_process_path",
            "parent_command_line",
            "code_signature",   # signer name/status/trust
            "call_stack",       # EDR call-stack summaries and modules
            "api_call",         # endpoint API telemetry (VirtualProtect...)
            "service_name",     # Windows service name
            "integrity_level",  # token integrity level
            "process_field",  # heuristic fallback
        }
    ),
    "file": frozenset(
        {
            "file_name",
            "file_path",
            "file_extension",
            "file_hash",
            "file_content",
            "code_signature",
            "file_field",  # heuristic fallback
        }
    ),
    "registry": frozenset(
        {
            "registry_key",
            "registry_value",
            "registry_field",  # heuristic fallback
        }
    ),
    "network": frozenset(
        {
            "ip_address",
            "port",
            "domain",
            "url",
            "protocol",
            "direction",
            "action",
            "http_method",
            "http_status",
            # Legacy pin: FIELD_TYPE_MAP maps `network.type`-style
            # fields to the literal subtype "type". Rename to
            # `network_type` during the network extractor rebuild.
            "type",
            "user_agent",
            "http_body",      # request/response bodies, redis/http payload text
            "network_field",  # heuristic fallback
        }
    ),
    "dns": frozenset(
        {
            "query_name",
            "query_type",
            "answer",
            "answer_type",
            "response_code",
            "dns_field",  # heuristic fallback
        }
    ),
    "email": frozenset(
        {
            "sender",
            "sender_name",
            "sender_domain",
            "recipient",
            "reply_to",
            "return_path",
            "subject",
            "body_content",
            "attachment",
            "attachment_type",
            "url",
            "auth_result",
            "ml_classifier",
            "attachment_content",  # OCR/strings/exif scans of attachments
            "header",              # raw header fields (hops, message-id)
            "email_field",  # heuristic fallback
        }
    ),
    "cloud": frozenset(
        {
            "api_action",
            "event_source",
            "principal",
            "principal_type",
            "account_id",
            "resource",
            "resource_type",
            "resource_group",
            "region",
            "cloud_provider",
            "source_ip",
            "user_agent",
            "request_params",
            "response_elements",
            "error_code",
            "error_message",
            "result",
            "context",
        }
    ),
    "identity": frozenset(
        {
            "action",
            "actor",
            "target",
            "target_type",
            "auth_factor",
            "outcome",
            "outcome_reason",
            "risk",
            "device",
            "geo",
            "source_ip",
            "user_agent",
            "context",
            "identity_field",  # heuristic fallback
        }
    ),
    "authentication": frozenset(
        {
            "user",
            "user_id",
            "user_email",
            "domain",
            "logon_id",
            "logon_type",
            "auth_field",  # heuristic fallback
        }
    ),
    "endpoint": frozenset(
        {
            "hostname",
            "remote_hostname",
            "device_id",
            "os",  # host.os.type/family — OS routing metadata
        }
    ),
    "event": frozenset(
        {
            "event_id",
            # Telemetry-stream metadata (issue #6 vocabulary pass):
            # not domain observables, but knowing WHAT the rule keys on
            # beats other/unknown.
            "event_category",  # event.type/category/kind
            "event_source",    # event.dataset/module, CEF vendor/product
            "event_outcome",   # event.outcome, status fields
            "severity",        # severity/priority columns
            # ECS event.action on endpoint / generic streams: the
            # telemetry verb ("start", "exec", "creation"). The Elastic
            # extractor promotes it to cloud/api_action or
            # identity/action only when the rule's context (index
            # pattern, dataset, EQL category...) says the stream is a
            # cloud or identity audit log -- see
            # field_extractor.resolve_event_action_domain.
            "event_action",
            "message",  # free-text message / description columns
        }
    ),
    "other": frozenset({UNKNOWN}),
}


def is_valid_observable_type(obs_type: str) -> bool:
    """True if `obs_type` is a recognized observable type."""
    return obs_type in OBSERVABLE_TYPES


def is_valid_observable(obs_type: str, obs_subtype: str) -> bool:
    """True if the (type, subtype) pair is in the pinned vocabulary."""
    return obs_subtype in OBSERVABLE_SUBTYPES.get(obs_type, frozenset())


def is_canonical_data_source(value: str) -> bool:
    """True if `value` is a recognized data source identifier."""
    return value in DATA_SOURCES


def is_canonical_event_type(value: str) -> bool:
    """True if `value` is a recognized event type identifier."""
    return value in EVENT_TYPES


# ---------------------------------------------------------------------------
# EVENT_TYPE hierarchy (#104 / teardown R06, B5)
# ---------------------------------------------------------------------------
#
# Stored values stay the specific leaves above (principle 2 of
# docs/taxonomy.md). On top of them a two-level grouping makes the facet
# and the filter behave like a hierarchy: filtering a parent matches the
# parent and every child, and the facet response nests children under
# their parent so `registry_event` never sits beside `registry_set` as a
# sibling. Sigma generic categories (`file_event`, `registry_event`,
# `audit_event`) are both a storable leaf (the rule only says that much)
# and the parent of their specific kinds; the other parents exist only
# as groupings and are never stored on a rule. Leaves not listed here
# (`authentication`, `api_call`, `email_message`, `endpoint_behavior`,
# `platform_alert`, `unknown`) are top-level on their own.

EVENT_TYPE_GROUPS: dict[str, tuple[str, ...]] = {
    "process_event": (
        "process_creation", "process_termination", "process_access", "process_tampering",
        "create_remote_thread", "raw_access_thread", "image_load", "driver_load",
    ),
    "powershell_event": ("ps_script", "ps_module", "ps_classic"),
    "file_event": (
        "file_change", "file_delete", "file_delete_detected", "file_executable_detected",
        "file_block_executable", "file_block_shredding", "create_stream_hash",
    ),
    "registry_event": ("registry_set", "registry_add", "registry_delete", "registry_rename"),
    "network_event": ("network_connection", "dns_query", "http_request"),
    "audit_event": (
        "account_management", "privilege_use", "policy_change", "log_clear", "service_install",
        "service_event", "scheduled_task", "object_access", "share_access", "directory_service_event",
    ),
    "sensor_event": ("sysmon_status", "sysmon_error", "wmi_event", "clipboard_capture", "pipe_created"),
}

# leaf -> parent
EVENT_TYPE_PARENTS: dict[str, str] = {
    child: parent for parent, children in EVENT_TYPE_GROUPS.items() for child in children
}


def is_event_type_parent(value: str) -> bool:
    return value in EVENT_TYPE_GROUPS


def event_type_parent(value: str) -> str | None:
    """The parent of a leaf, or None for top-level values (parents included)."""
    return EVENT_TYPE_PARENTS.get(value)


def event_type_children(parent: str) -> tuple[str, ...]:
    return EVENT_TYPE_GROUPS.get(parent, ())


def expand_event_types(values) -> list[str]:
    """Filter expansion: a parent stands for itself plus all its children.

    Order is preserved and duplicates dropped, so the expansion is stable
    for cache keys built from the filter set.
    """
    out: list[str] = []
    for v in values or []:
        if not isinstance(v, str):
            continue
        for x in (v, *EVENT_TYPE_GROUPS.get(v, ())):
            if x not in out:
                out.append(x)
    return out


# ---------------------------------------------------------------------------
# RULE_MODALITIES -- HOW the rule works, not what it observes (#105 / R06)
# ---------------------------------------------------------------------------
#
# Modality used to leak into two unrelated facets: `event_type` carried
# `hunting_query` / `ml_detection` / `alert_correlation`, and `language`
# carried `ml` / `threat_match` / `panther_correlation`. Those describe
# the rule's mechanism. They now live on `rule_modality`; `event_type`
# holds only observed-event categories and `language` only query
# languages (`none` when the rule has no query at all).

RULE_MODALITIES: frozenset[str] = frozenset({
    "rule",             # a query that fires on matching events (the default)
    "hunting",          # exploratory query meant for an analyst, not an alert
    "ml_job",           # anomaly scored by a machine-learning job; no query
    "correlation",      # consumes other rules' alerts / signals
    "indicator_match",  # joins events against a threat-intel indicator set
    "building_block",   # emits signal for other rules instead of alerting
    "passthrough",      # forwards another product's alert (DX-05): the
                        # detection happened upstream, this rule re-raises it
})

# Modalities that do not count as technique COVERAGE (DX-05 / #147):
# a hunting query nobody alerts on, a building block that never fires
# alone, an alert forwarded from another product, and a hash/IOC list
# all carry technique tags, but none of them is a detection of that
# technique the way a query on the behaviour is. Actor coverage, the
# ATT&CK matrix, the heatmap and the Navigator export skip them; the
# catalog, facets and search do not.
COVERAGE_EXCLUDED_MODALITIES: frozenset[str] = frozenset({
    "hunting", "building_block", "passthrough", "indicator_match",
})

# ATT&CK `x_mitre_platforms` -> the corpus OS / domain values a rule
# observing that platform would carry (DX-05 lint). A technique whose
# platforms share nothing with the rule's platforms+domains is a
# "suspect mapping" (T1055 Process Injection on an AWS Bedrock rule).
# PRE is pre-compromise reconnaissance/resource development: any surface.
ATTACK_PLATFORM_SCOPE: dict[str, frozenset[str]] = {
    "Windows": frozenset({"windows", "endpoint"}),
    "Linux": frozenset({"linux", "endpoint"}),
    "macOS": frozenset({"macos", "endpoint"}),
    "ESXi": frozenset({"endpoint"}),
    "Containers": frozenset({"container", "devops", "endpoint"}),
    # Measured on the clones before widening: Panther's GitHub / Okta /
    # Zoom rules (domains devops, identity) tagged SaaS-platform
    # techniques were 109 false flags. SaaS in ATT&CK spans CI/CD and
    # identity SaaS; IaaS spans the container and devops planes.
    "IaaS": frozenset({"cloud", "devops", "container"}),
    "SaaS": frozenset({"saas", "email", "application", "data", "devops", "identity"}),
    "Office Suite": frozenset({"saas", "email"}),
    "Identity Provider": frozenset({"identity", "saas", "cloud"}),
    "Network Devices": frozenset({"network"}),
    "PRE": frozenset(),  # never suspect
}

# Mapping-file event types that are really modality markers. They stay
# accepted in the mapping YAML (vendor logsources still say "this is
# the ML stream" / "this reads .alerts-*"), but NormalizedDetection
# lifts them onto rule_modality and drops them from event_types, so
# they never reach the facet.
EVENT_TYPE_MODALITY_LIFT: dict[str, str] = {
    "hunting_query": "hunting",
    "ml_detection": "ml_job",
    "alert_correlation": "correlation",
}

# Vendor rule-type vocabularies -> modality. Lower-cased keys.
VENDOR_RULE_TYPE_MODALITY: dict[str, str] = {
    # Elastic `type`
    "machine_learning": "ml_job",
    "threat_match": "indicator_match",
    # Splunk ESCU `type`
    "hunting": "hunting",
    "correlation": "correlation",
    # Google SecOps meta `type`
    "hunt": "hunting",
    # Panther `AnalysisType`
    "correlation_rule": "correlation",
}


def is_rule_modality(value: str) -> bool:
    return value in RULE_MODALITIES
