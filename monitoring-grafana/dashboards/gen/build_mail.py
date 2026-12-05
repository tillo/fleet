"""Mail — is mail getting in and out?  uid mail-flow, folder Home.

Mail is priority 1 on this estate, and the Postfix exporter (job docker-mailserver-internal) was
scraped but on no dashboard. Measured 2026-12-03:
  endpoint probes (imaps, smtp 25 + STARTTLS, submission 587/465, webmail): all up
  deferred queue: max 1 message over 7 d                    -> amber 5, red 20
  inbound: ~150 accepted / 24 h, ~90 rejected (450 greylist/policy, 550, 554)
  SASL auth failures: 0 / 24 h                              -> amber 10, red 100 (brute force)
  TLS leaf on mail.mdapi.ch: 60 days                        -> amber 21 d, red 7 d
The outbound delay quantile is NOT shown: one long-deferred message pins p95 at the top bucket (48 h).
"""
import json
import sys

from gb import (hourly, AMBER, BLUE, GREEN, RED, Layout, dashboard, rmap, stat, state_timeline, steps, target,
                timeseries, vmap)

PF = 'job="docker-mailserver-internal"'
PROBES = 'job=~"mail-.*"'

L = Layout()
L.row("Status — colour is the verdict")
L.add(stat("Mail endpoints up", [target(f"count(probe_success{{{PROBES}}} == 1) / count(probe_success{{{PROBES}}})",
                                        instant=True)],
           desc="Share of the external mail probes answering: IMAPS 993, SMTP 25 (+STARTTLS), submission 587 and "
                "465, webmail.", unit="percentunit", decimals=0, th=steps((None, RED), (0.999, GREEN))), 4, 4)
L.add(stat("Waiting to go out", [target(f'sum(postfix_showq_message_size_bytes_count{{{PF}, queue="deferred"}})',
                                        instant=True)],
           desc="Messages in Postfix's deferred queue: tried, refused or unreachable, to be retried. 0-1 is normal.",
           decimals=0, th=steps((None, GREEN), (5, AMBER), (20, RED))), 4, 4)
L.add(stat("Login failures, 24 h", [target(f"sum(increase(postfix_smtpd_sasl_authentication_failures_total{{{PF}}}[24h]))",
                                           instant=True)],
           desc="Failed SMTP AUTH attempts. 0 normally; a burst is password guessing.",
           decimals=0, th=steps((None, GREEN), (10, AMBER), (100, RED))), 4, 4)
L.add(stat("Expired undelivered, 7 d", [target(f"sum(increase(postfix_qmgr_messages_expired_total{{{PF}}}[7d]))",
                                               instant=True)],
           desc="Messages Postfix gave up on after the maximum queue lifetime and bounced to the sender.",
           decimals=0, th=steps((None, GREEN), (1, AMBER), (5, RED))), 4, 4)
L.add(stat("TLS certificate", [target(f"min(probe_ssl_earliest_cert_expiry{{{PROBES}}} - time()) / 86400", instant=True)],
           desc="Days until the first mail endpoint's TLS certificate expires. Renewal is automatic at 30 days left.",
           unit="suffix: d", decimals=0, th=steps((None, RED), (7, AMBER), (21, GREEN))), 4, 4)
L.add(stat("Accepted inbound, 24 h", [target(f"sum(increase(postfix_smtpd_messages_processed_total{{{PF}}}[24h]))",
                                             instant=True)],
           desc="Messages accepted by Postfix's SMTP server in 24 h (inbound mail and authenticated submissions).",
           decimals=0, th=steps((None, BLUE))), 4, 4)

L.row("Endpoints")
L.add(state_timeline("Can the world reach each mail service?", [target(f"max by (job) (probe_success{{{PROBES}}})", "{{job}}")],
                     desc="One row per external probe. Red = the probe could not complete the protocol handshake.",
                     mappings=vmap({0: ("DOWN", RED), 1: ("UP", GREEN)})), 24, 6)

L.row("Flow")
L.add(timeseries("Inbound per hour — accepted vs rejected", [
    target(f"sum(increase(postfix_smtpd_messages_processed_total{{{PF}}}[1h]))", "accepted"),
    target(f"sum by (code) (increase(postfix_smtpd_messages_rejected_total{{{PF}}}[1h]))", "rejected {{code}}", "B")],
    desc="Accepted messages, and rejections by SMTP code: 450 = temporary (greylisting, policy), 550/554 = "
         "permanent (unknown recipient, spam, blocklist). Rejections are the filters working.",
    stack=True, draw="bars", decimals=0, calcs=("sum",),
    overrides=[{"matcher": {"id": "byName", "options": "accepted"},
                "properties": [{"id": "color", "value": {"mode": "fixed", "fixedColor": "green"}}]}]), 12, 8)
L.add(timeseries("Delivered per hour — to mailboxes and out", [
    target(f"sum(increase(postfix_lmtp_delivery_delay_seconds_count{{{PF}}}[1h]))", "to local mailboxes"),
    target(f"sum(increase(postfix_smtp_delivery_delay_seconds_count{{{PF}}}[1h]))", "out to other servers", "B"),
    target(f"sum(increase(postfix_smtp_deferred_messages_total{{{PF}}}[1h]))", "deferred (will retry)", "C")],
    desc="Deliveries per hour: into local mailboxes (Dovecot, LMTP) and to remote servers (SMTP). Deferred = a "
         "remote server refused or was unreachable; Postfix retries.",
    draw="bars", decimals=0, calcs=("sum",),
    overrides=[{"matcher": {"id": "byName", "options": "deferred (will retry)"},
                "properties": [{"id": "color", "value": {"mode": "fixed", "fixedColor": "orange"}}]}]), 12, 8)
L.add(timeseries("Queues", [target(f"sum by (queue) (postfix_showq_message_size_bytes_count{{{PF}}})", "{{queue}}")],
                 desc="Messages in each Postfix queue. Everything but 'deferred' should drain to 0 within seconds.",
                 decimals=0, calcs=("lastNotNull", "max"), fill=0,
                 th=steps((None, GREEN), (5, AMBER), (20, RED)), th_style="dashed"), 12, 7)
L.add(timeseries("Connections and TLS", [
    target(f"sum(increase(postfix_smtpd_connects_total{{{PF}}}[1h]))", "inbound connections"),
    target(f"sum(increase(postfix_smtpd_tls_connections_total{{{PF}}}[1h]))", "inbound with TLS", "B"),
    target(f"sum(increase(postfix_smtp_tls_connections_total{{{PF}}}[1h]))", "outbound with TLS", "C")],
    desc="Inbound SMTP connections per hour (most are scanners and spam bots that never send) and how many "
         "used TLS, both directions.", decimals=0, calcs=("sum",), fill=0), 12, 7)

for p in L.panels:
    hourly(p)

d = dashboard("mail-flow", "Mail — is mail getting in and out?", L.panels,
              "Postfix on docker-mailserver plus the external mail probes: endpoints, queue, inbound filtering and "
              "deliveries. Deliverability (SPF/DKIM/DMARC) is checked by the mail-auth audit, not here.",
              ["mdapi", "mail"], time="now-7d", refresh="5m")
json.dump(d, open(sys.argv[1], "w"), indent=2)
print("panels", len([p for p in L.panels if p["type"] != "row"]))
