# Apiary

Honeypots that scale with the attack. A kernel hook spots scanners, a control loop grows and shrinks a fleet of SSH honeypots to match, and every honeypot is boxed in so a compromise goes nowhere.

```mermaid
flowchart LR
    A[attacker] --> N[defender NIC<br>eBPF flags scanners<br>and counts unserved syns]
    N --> B[bridge<br>eBPF redirect per source]
    B --> D[decoy cowrie]
    B --> F[honeypot fleet<br>hardened cowrie containers]
    O[orchestrator<br>promote, refill, reap] -. reads unserved .-> N
    O -. creates and destroys .-> F
    D --> L[fluent-bit, loki, prometheus, grafana]
    F --> L
```

## what problem this solves

A honeypot is a fake server that records what attackers do. Run a fixed number and you either pay for idle machines or run out when a wave arrives. Apiary adds honeypots as unserved attack traffic rises and removes them as it falls, and locks each one in a container so whatever an attacker runs cant reach anything real.

## demo

The recorded run, graphed. Bars are unserved attack syns per tick, the line is live honeypots following them up and back down. Tick and cooldown shortened so it fits in two minutes.

```mermaid
xychart-beta
    title "recorded run, 5 s ticks"
    x-axis "seconds" 0 --> 115
    y-axis 0 --> 6
    bar [0, 0, 1, 0, 1, 2, 0, 2, 3, 4, 5, 4, 3, 2, 2, 0, 1, 0, 0, 0, 0, 0, 0, 0]
    line [1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 2, 3, 4, 4, 4, 4, 3, 3, 2, 2, 1, 1, 1, 1]
```

Replay the terminal with `asciinema play docs/evidence/demo.cast`.

## the technology decision

- **eBPF on tc, not OVS.** Steering an attacker is a map write the kernel reads on the next packet, with no rule reload and no second daemon. Cost: the verifier. [0001](docs/decisions/0001-dataplane.md)
- **Flag at the SYN, never move a live connection.** A rewrite mid connection draws a RST from the honeypot, so a source is steered from its next connection. Cost: the first connection lands on the decoy. [0003](docs/decisions/0003-tcp-handoff.md)
- **Containers, not VMs.** About 4 s to start and 46 MiB each, against a shared kernel as the boundary. Seccomp, AppArmor, no capabilities, a read only root and cgroup limits narrow it. [containment](docs/containment.md)
- **A warm pool, not create on demand.** Promotion takes microseconds, a create takes seconds. Cost: two idle containers at all times.

## write-ups

1. [fighting the eBPF verifier](docs/writeups/ebpf-verifier.md)
2. [why an established TCP connection cant be redirected](docs/writeups/tcp-handoff.md)
3. [cold start, the warm pool and Potemkin](docs/writeups/cold-start.md)
4. [scale flapping as an attack surface](docs/writeups/flapping.md)

## numbers

```mermaid
xychart-beta
    title "seconds from deciding to scale to a honeypot that answers"
    x-axis ["promote from pool", "create", "create, monitoring up"]
    y-axis "seconds" 0 --> 20
    bar [0.000002, 4.02, 17.14]
```

| measure | result |
|---|---|
| added connect latency through the redirect | none resolvable |
| honeypots before the 4 vCPU VM stops coping | 80 |
| escape and exhaustion attempts | all contained |
| egress from a honeypot | dropped, except to other honeypots |
| fingerprint vectors that give it away | 4 of 9 |

Method and caveats for every number in [evaluation](docs/evaluation.md).

## what it does not do yet

- Nothing binds an attacker to the honeypot the orchestrator promotes. In every measured run the decoy served all traffic and the fleet took none, so against the decoy alone it costs more and serves the same
- Each honeypot has its own SSH host key, so an attacker moved off the decoy sees the key change
- Creating containers beside about 80 running stalls the VM
- Grafana burns three cores loading plugins after it starts
- What comes next is in the [retrospective](docs/retrospective.md)

## layout

- `dataplane/` eBPF programs and the loader
- `orchestrator/` control loop, provisioner, reaper, registrar
- `honeypots/` cowrie and dionaea with their hardening profiles
- `deploy/monitoring/` fluent-bit, loki, prometheus, grafana
- `scripts/` lab rules, load generator, test batteries
- `docs/` decisions, evaluation, containment, write-ups

## running it

Built for an isolated lab, never the internet. Two VirtualBox VMs on a host-only network, see [lab setup](docs/lab-setup.md). On the defender, from the repo root:

```bash
scripts/setup.sh
sudo scripts/lab-rules.sh
docker compose -f honeypots/cowrie/docker-compose.yml up -d
docker compose -f honeypots/dionaea/docker-compose.yml up -d
docker compose -f deploy/monitoring/docker-compose.yml up -d
(cd dataplane && go build -o /tmp/apiary-loader .)
(cd orchestrator && go build -o /tmp/apiary-orchestrate ./cmd/orchestrate)
sudo APIARY_IFACE="$(make iface)" /tmp/apiary-loader
```

Then in a second terminal:

```bash
sudo /tmp/apiary-orchestrate -seccomp honeypots/cowrie/seccomp.json -apparmor apiary-cowrie
```
