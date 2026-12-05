# T8027 research status — 2026-12-01

This document is the T8027/A12X/A12Z coordination snapshot for this branch. It is not exploit instructions, payload documentation, hardware authorization, or a support claim.

## Bottom line

T8027 remains plausible usbliter8-class research territory, but there is still no validated A12X/A12Z implementation and no hardware result. This branch remains guarded/fail-closed while runtime target data, heap/cursor behavior, timing, and fixture safety are unresolved.

Important 2026-12-02 evidence correction: A12/T8020 usbliter8 is now publicly validated in Orchard on iPhone XR/N841 through an RP2350 board and patched-iBSS route. That is strong evidence for the exploit technology on its supported target, but not evidence that T8027 is affected in the same way or that this port is ready.

No active exploit traffic, canary measurement, flashing, restore, custom boot, storage write, or device modification has occurred. Passive DFU observation only.

## Cross-project references

- Public coordination issue: https://github.com/OrchardLinux/orchard/issues/328
- Latest consolidated public update: https://github.com/OrchardLinux/orchard/issues/328#issuecomment-7318023693
- Tested-support cleanup/tracking issue: https://github.com/OrchardLinux/orchard/issues/343
- Draft T8027 port PR: https://github.com/ahmadkamal09999-tech/usbliter8/pull/1
- Owner research branch: https://github.com/star-boy-95/prdgmshift-usbliter8/tree/t8027-port

Downstream preparation exists in OrchardLinux/tools, OrchardLinux/orchard, OrchardLinux/m1n1, and OrchardLinux/linux, but it is compile-only/unvalidated until first boot access exists.

## Newest host-only evidence relevant to this port

These findings come from the private T8027 emulator research workspace and should update older assumptions:

1. T8027 SecureROM programs the USB DART, but the observed configuration is consistent with bypass/non-translating behavior rather than protective translation.
2. A dynamic heap-resident `"usb"` task exists. Older analysis claiming exactly one task/no separate USB task is superseded.
3. The USB task stack is not heap-adjacent in the emulator model; task stacks appear to use separately managed, guard-spaced slots.
4. The USB task object and EP0 buffer are in the same heap but not simple neighbors; live allocations and allocator metadata lie between them, so collateral-overwrite survivability remains unresolved.
5. Emulator evidence supports the software-side conditional EP0 DMA re-arm prerequisite relevant to usbliter8.
6. PAC-aware/A13-like handling remains mandatory; T8027 must not be treated as trivial T8020 reuse.
7. DFU/EP0 state-machine flaws exist, but no ordinary-host/software-only memory-corruption primitive is established.
8. Corrected Img4/private-tag mutations reach certificate-chain validation but fail cryptographic validation before object-property variations become useful.
9. The manifest-digest shortcut is closed as a software-only first primitive: it is a same-manifest validation handoff, not an attacker-primeable bypass; payload/policy checks still run.
10. Orchard's tested iPhone XR/N841 result validates usbliter8 on A12/T8020 and strengthens the neighboring-chip reference, but it does not relax any T8027 gate.

These are emulator/static findings, not hardware proof.

## Hardware state

The owner is in the process of obtaining RP2350-class programmable USB hardware and USB-C fixture components. Procurement does not authorize target contact.

Before any active measurement:

1. record exact board, revision, cable, adapter, orientation, power path, and instrumentation;
2. complete USB-C electrical/fixture review;
3. establish the required stock baseline through the exact fixture;
4. define one bounded measurement and stop conditions;
5. obtain fresh exact-scope authorization for that measurement.

Historical canary-scope discussion is context only, not current hardware authorization.

## Current critical path

```text
procure/review hardware
→ bounded first DWC2 cursor/ring measurement
→ resolve heap-collateral survivability/runtime target data
→ controlled pwned-DFU validation, if supported by measurement
→ patched iBSS / m1n1 / RAM-only Linux validation
```

Do not skip to payload completion, flashing, restore, installation, repartitioning, or storage writes.
