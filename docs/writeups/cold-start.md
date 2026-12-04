# cold start and the warm pool

## the problem

A honeypot created when the attack arrives is not ready for that attack.

| create | median | range |
|---|---|---|
| before hardening | 6.35 s | 2.73 to 11.56 s |
| hardened | 4.02 s | 3.13 to 5.31 s |
| hardened, monitoring stack up | 17.14 s | 12.18 to 21.00 s, one past 60 s |

No client waits that long. The spread matters as much as the median, and anything else on the host stretches it.

## the fix

Create ahead, promote on demand. A warm honeypot is already listening, so promoting it is a state change and a map write. 5 to 32 µs measured alone, 1 to 2 µs on the control tick. Refills run off the loop.

## what is left

- The control tick. Worst case one 5 s tick from the first unserved syn to the promote
- Two idle containers held at all times, about 93 MiB
- The connection loss a cold start was expected to cause was never reproduced here. The decoy absorbs it

## lineage

Potemkin (Vrable et al., SOSP 2005) hit the same wall with virtual machines. Booting one for every newly contacted address was too slow, so it kept a pre-booted reference image and flash cloned it copy on write when the first packet arrived. The warm pool is the container version, paying the start cost before the attacker shows up.

Numbers and method in `../evaluation.md`.
