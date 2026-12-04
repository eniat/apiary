# retrospective

## what I would do differently

- Bind attackers to promoted honeypots in the loop first. Scaling was built and measured before anything sent an attacker to what it scaled, so in every run the fleet served no one
- Measure as each layer lands. Hardening, then the monitoring stack, each moved cold start, and the stack's 17 s only showed up in the final measurements
- Pin every image. Everything runs on `latest`, and grafana now spends three cores loading plugins after start
- Size the lab for the evaluation. A 4 vCPU VM stalls creating containers beside 80 running and needed a hard reset
- One SSH host key for the whole fleet from the start, otherwise the handoff gives the redirect away

## what surprised me

- The verifier proves termination rather than banning loops. The unbounded loop I wrote to be rejected loaded
- Rewriting a live TCP connection does worse than fail. The RST carries the honeypot's address and hangs the client, a stronger tell than no redirect at all
- Flapping is an attack surface. The cooldown that fixed noisy load turns a deliberate square wave into a ratchet, 12 promotes in under two minutes
- Hardening made a cold start faster, 3.97 s mean against 6.27 s
- The redirect costs microseconds in the kernel and nothing measurable on the wire
- Memory was never the limit. 80 idle honeypots cost almost nothing, creating and removing containers beside them hung the VM
- The load generator needed as much debugging as the system. A clock that drops leading zeros and a resent SYN both showed up as results

## what I would build next

- Registration in the control loop, with traffic from many sources to prove each gets its own honeypot
- A shared host key across the fleet
- An asynchronous loop so a slow teardown stops costing ticks
- Grafana pinned and its startup cost fixed
- The Kubernetes comparison that was deferred for the log pipeline
