"""Kubernetes / Priorities & evictions — what does a node window leave Pending?  uid k8s-priorities, folder Kubernetes.

The tiers are fleet priority-classes/priority-classes.yml: mdapi-critical 100000, mdapi-default 1000
(globalDefault), mdapi-low 100 with preemptionPolicy Never. A mdapi-low pod is evicted first and can
never preempt its way back, so after a node window it waits until room appears. Plex did that for up
to 55 min per window (infra-r9mzd.169).

Measured 2026-12-09 (4 nodes: qua/qui/quo 89.3 GiB allocatable, quarto 41.7 GiB, 309.7 GiB in all):
  memory requested (Running|Pending)   90 % of allocatable; 7-d 86-113 %.
                                       The one-node-down line is 71 % (1 - 89.3/309.7) -> amber 70 %, red 100 %.
  short if the biggest node goes       53.7 GiB now, 7-d 41.5-126.8 GiB   -> anything above 0 is amber
  mdapi-low requests (non-DaemonSet)   30.2 GiB: all that eviction of the low tier can free
  left Pending beyond mdapi-low        23.5 GiB now, 7-d median 18.9 GiB  -> anything above 0 is red:
                                       mdapi-default pods then wait in every node window too
  CPU short if the biggest node goes   -4.9 cores (fits), so CPU is shown per tier, not as a verdict
  stuck Pending > 10 min, 7-d p95/max  critical 2/2, default 8.3/13, low 16.3/21
                                       -> critical red at 1; default amber 1, red 10; low amber 1, red 20
  Evicted pods present, 7-d max        0: node windows here delete pods (preemption, taint eviction),
                                       they rarely leave kubelet "Evicted" corpses, so the stat is a floor.

Not on this board, because VictoriaMetrics does not hold it: WHICH pod preempted which. Those are
Kubernetes events (Preempted, FailedScheduling "preemptionPolicy=Never") in OpenObserve k8s_events,
and kube-scheduler's preemption counters are not scraped.
"""
import json
import sys

from gb import (AMBER, GREEN, RED, Layout, bargauge, dashboard, rmap, stat, steps, table, target, timeseries)

PI = 'max by (namespace, pod, priority_class) (kube_pod_info)'
NODE = 'max by (namespace, pod, node) (kube_pod_info{node!=""})'
LIVE = 'max by (namespace, pod) (kube_pod_status_phase{phase=~"Running|Pending"} == 1)'
DS = 'max by (namespace, pod) (kube_pod_owner{owner_kind="DaemonSet"})'
GIB = ' / 1073741824'


def req(res):
    """Requests of pods that hold or want a slot; Succeeded CI pods keep theirs in kube-state-metrics."""
    return (f'(sum by (namespace, pod) (kube_pod_container_resource_requests{{resource="{res}"}})'
            f' * on (namespace, pod) group_left () {LIVE})')


def free(res):
    """Per node: allocatable minus what its own DaemonSet pods take (they die with the node)."""
    return (f'(sum by (node) (kube_node_status_allocatable{{resource="{res}"}}) - sum by (node) ({req(res)}'
            f' * on (namespace, pod) group_left (node) ({NODE} and on (namespace, pod) {DS})))')


def shortfall(res):
    need = f'sum({req(res)} unless on (namespace, pod) {DS})'
    return f'({need} - (sum({free(res)}) - max({free(res)})))'


def tier(expr):
    return f'{expr} * on (namespace, pod) group_left (priority_class) {PI}'


LOW_CUSHION = (f'sum(({req("memory")} unless on (namespace, pod) {DS}) * on (namespace, pod) group_left ()'
               ' max by (namespace, pod) (kube_pod_info{priority_class="mdapi-low"}))')
STUCK = ('(max by (namespace, pod) (kube_pod_status_phase{phase="Pending"} == 1)'
         ' * on (namespace, pod) group_left () ((time() - max by (namespace, pod) (kube_pod_created)) > 600))')
MEM_SHARE = (f'sum({req("memory")}) / sum(kube_node_status_allocatable{{resource="memory"}})')


def stuck(tier_name):
    return (f'count({STUCK} and on (namespace, pod) max by (namespace, pod) '
            f'(kube_pod_info{{priority_class="{tier_name}"}})) or vector(0)')


L = Layout()
L.row("Status — colour is the verdict")
L.add(stat("Memory requested", [target(MEM_SHARE, instant=True)],
           desc="Memory requests of Running and Pending pods as a share of all nodes' allocatable memory. "
                "Below ~71 % the cluster still holds everything with its biggest node gone; at 100 % pods "
                "wait even with every node up. Measured 90 % on 2026-12-09.",
           unit="percentunit", decimals=0, th=steps((None, GREEN), (0.7, AMBER), (1, RED))), 4, 4)
L.add(stat("Short if the biggest node goes", [target(shortfall("memory") + GIB, instant=True)],
           desc="Memory the remaining nodes cannot place when the largest node is drained or lost: requests "
                "of every non-DaemonSet pod minus what the other nodes can hold. Above 0 the scheduler must "
                "preempt or leave pods Pending until the node is back.",
           unit="suffix: GiB", decimals=1, mappings=rmap([(-1e12, 0, "fits", GREEN)]),
           th=steps((None, GREEN), (0.001, AMBER))), 4, 4)
L.add(stat("Left Pending beyond mdapi-low", [target(f'({shortfall("memory")} - {LOW_CUSHION}){GIB}', instant=True)],
           desc="The shortfall that evicting every mdapi-low pod still cannot cover. Above 0, mdapi-default "
                "pods also wait for the node to come back; mdapi-low pods never preempt, so they wait in "
                "any case.",
           unit="suffix: GiB", decimals=1, mappings=rmap([(-1e12, 0, "none", GREEN)]),
           th=steps((None, GREEN), (0.001, RED))), 4, 4)
for name, th in (("critical", steps((None, GREEN), (1, RED))),
                 ("default", steps((None, GREEN), (1, AMBER), (10, RED))),
                 ("low", steps((None, GREEN), (1, AMBER), (20, RED)))):
    L.add(stat(f"Stuck Pending > 10 min: {name}", [target(stuck(f"mdapi-{name}"), instant=True)],
               desc=f"mdapi-{name} pods Pending for more than 10 minutes (CI job and rollout starts finish "
                    "sooner). The table below names them.", decimals=0, th=th), 3, 4)
L.add(stat("Evicted pods present", [target('sum(kube_pod_status_reason{reason="Evicted"}) or vector(0)', instant=True)],
           desc="Pods the kubelet evicted under node pressure that still exist. A floor, not a history: "
                "preemption and taint-based eviction delete pods outright.",
           decimals=0, th=steps((None, GREEN), (1, AMBER))), 3, 4)

L.row("Tiers")
L.add(bargauge("Memory requested per tier", [target(f'sum by (priority_class) ({tier(req("memory"))}){GIB}',
                                                    "{{priority_class}}", instant=True)],
               desc="Running and Pending pods only, DaemonSets included.", unit="suffix: GiB", decimals=1,
               color="continuous-BlPu"), 8, 8)
L.add(bargauge("CPU requested per tier", [target(f'sum by (priority_class) ({tier(req("cpu"))})',
                                                 "{{priority_class}}", instant=True)],
               desc="Running and Pending pods only, in cores.", unit="suffix: cores", decimals=1,
               color="continuous-BlPu"), 8, 8)
L.add(bargauge("Pods per tier", [target(f'count by (priority_class) ({PI} and on (namespace, pod) {LIVE})',
                                        "{{priority_class}}", instant=True)],
               desc="Running and Pending pods per PriorityClass.", decimals=0, color="continuous-BlPu"), 8, 8)

L.row("Over time")
L.add(timeseries("Stuck Pending > 10 min per tier",
                 [target(f'count by (priority_class) ({STUCK} * on (namespace, pod) group_left (priority_class) {PI})',
                         "{{priority_class}}")],
                 desc="Each node window shows up as a step here; mdapi-low clears last because it cannot preempt.",
                 decimals=0, calcs=("max", "mean"), fill=0), 12, 8)
L.add(timeseries("Node-window shortfall and the mdapi-low cushion", [
    target(shortfall("memory") + GIB, "short if the biggest node goes"),
    target(LOW_CUSHION + GIB, "freed by evicting all of mdapi-low", "B")],
    desc="While the first line is above the second, a node window leaves mdapi-default pods Pending as well.",
    unit="suffix: GiB", decimals=1, calcs=("lastNotNull", "min", "max"), fill=0), 12, 8)

L.row("Lists")
waiting = table("Waiting now (Pending > 10 min)",
                [target(f'max by (namespace, pod, priority_class) ({STUCK} * on (namespace, pod) group_left '
                        f'(priority_class) {PI})', instant=True, fmt="table")],
                desc="Every pod Pending for more than 10 minutes, with its tier and how long it has waited.",
                organize={"excludeByName": {"Time": True}, "renameByName": {"Value": "waiting"},
                          "indexByName": {"priority_class": 0, "namespace": 1, "pod": 2, "Value": 3}},
                sort=[{"displayName": "waiting", "desc": True}], unit="s")
waiting["fieldConfig"]["defaults"]["noValue"] = "nothing waiting"
L.add(waiting, 12, 9)
lists = table("Non-default tiers by namespace",
              [target('count by (priority_class, namespace) (max by (namespace, pod, priority_class) '
                      f'(kube_pod_info{{priority_class=~"mdapi-(critical|low)"}}) and on (namespace, pod) {LIVE})',
                      instant=True, fmt="table")],
              desc="Running and Pending pods that set mdapi-critical or mdapi-low; everything else takes the "
                   "mdapi-default globalDefault. A namespace can appear in both tiers.",
              organize={"excludeByName": {"Time": True}, "renameByName": {"Value": "pods"},
                        "indexByName": {"priority_class": 0, "namespace": 1, "Value": 2}},
              sort=[{"displayName": "priority_class", "desc": False}])
lists["fieldConfig"]["defaults"]["noValue"] = "no pod sets a non-default tier"
L.add(lists, 12, 9)

d = dashboard("k8s-priorities", "Kubernetes / Priorities & evictions", L.panels,
              "PriorityClass tiers (mdapi-critical, mdapi-default, mdapi-low): what each tier requests, what a "
              "node window leaves Pending, and which pods are waiting now. Which pod preempted which is in "
              "OpenObserve k8s_events, not here.",
              ["mdapi", "kubernetes", "priority"], time="now-7d", refresh="1m")

json.dump(d, open(sys.argv[1], "w"), indent=2)
print("panels", len([p for p in L.panels if p["type"] != "row"]))
