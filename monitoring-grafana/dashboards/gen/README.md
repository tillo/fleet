# Dashboard generators

Some dashboards are **generated**. Edit the builder, never the JSON it writes:

| Builder | Writes |
|---|---|
| `build_frigate.py` | `../Home/frigate.json` |
| `build_backups.py` | `../Storage/backups.json` |
| `build_cnpg.py` | `../Platform/cnpg.json` |
| `build_alerting.py` | `../Platform/alerting.json` |
| `build_mail.py` | `../Platform/mail.json` |
| `build_etcd.py` | `../Kubernetes/etcd.json` |
| `build_priorities.py` | `../Kubernetes/priorities.json` |
| `build_dns_queries.py` | `../Network/dns-queries.json` |
| `build_netflow.py` | `../Network/netflow.json` |
| `build_sites.py` | `../Platform/sites.json` |
| `build_media.py` | `../Home/media.json` |
| `build_platform_services.py` | `../Platform/platform-services.json` |

```
cd monitoring-grafana/dashboards/gen
python3 build_cnpg.py ../Platform/cnpg.json
../regen-cm.sh                  # embed into grafana-dashboards-cm.yml
```

`gb.py` holds the shared visual language. A board opens with a status strip whose colour
is the verdict. Thresholds are set per field from measured ranges, and the comment at the
top of each builder records the numbers they came from. Status numbers use pinned units
(`suffix: ms`, never SI auto-scaling). Explanations go in panel descriptions (the ⓘ),
never in text panels.

Two Grafana 13.3 traps are encoded there:
- A `state-timeline` with `color.mode: thresholds` ignores value mappings, so mapped
  timelines use `color.mode: fixed`.
- A dashboard below `schemaVersion` 24 has every `table` rebuilt as the Angular table on
  load, which discards its transformations.

`dj.py` loads and saves hand-written dashboards without reformatting them. `angular.py`
converts AngularJS `singlestat` panels to `stat`.

Health of every dashboard is measured every 6 h by Windmill
`f/probe/grafana_dashboard_health` and alerted by
`monitoring-rules/batch-jobs/94-grafana-dashboard-health.yml`. A panel that is empty
when healthy must declare `fieldConfig.defaults.noValue`; otherwise it counts as broken.
