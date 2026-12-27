# Aurora documentation index

The v0.7.0 release candidate is unpublished. [v0.5.0](https://github.com/pavanchow/aurora/releases/tag/v0.5.0)
is the published release. The [v0.6.0 validation study](V0.6.0-VALIDATION.md)
rechecked its artifacts, board logs and 56 comparison outcomes.

| Document | Read it for |
| --- | --- |
| [Research thesis](THESIS.md) | Privacy modes, evidence boundaries and the research roadmap |
| [Concurrent rooms](ROOM-CONCURRENCY.md) | Overlapping VMs, withholding and one-use continuity across sessions |
| [Disposable inference VM](../examples/room/recall/README.md) | Phase 2 paired rooms, exact recall and post-exit RAM measurements |
| [Matched inference](../examples/room/paired_inference/README.md) | Phase 4 with two SmolLM2 sizes, Aurora and Linux brokers, interrupted evidence and replay |
| [Contained inference](../examples/room/contained/README.md) | Phase 3 proposal and final release checks across completion, cancellation, crash and restart |
| [Three-host checks](../examples/room/platform_checks/README.md) | 100 portable scenarios, Windows fixture correction and replay limits |
| [Local model trials](ROOM-MODEL.md) | Two pinned model sizes, both scoring 1/4, and ten denied proposals |
| [Task services](SMP-SERVICES.md) | Bounded clock and sum calls across CPU migration |
| [TLS groups](TLS-GROUPS.md) | Three offers, OpenSSL interoperability and classical signatures |
| [P-384 exchange](P384-ECDHE.md) | New ECDHE path, checks and limits |
| [ML-KEM-768](MLKEM.md) | Hybrid key establishment and test vectors |
| [Terminal wipe](WIPE-BOUNDARY.md) | QMP register and stack observations at ten CPU/path combinations |
| [Supervised launch](SUPERVISED-LAUNCH.md) | Host verification of a paused guest and optional host TPM evidence |
| [Native x86-64 lab](X86-LAB.md) | [OVMF and swtpm controls](x86-lab.log), with six verified quotes, one synthetic proof and two firmware refusals |
| [x64 firmware application](EFI-SESSION.md) | [Seven emulated Secure Boot trials](efi-session.log) with console, read-only TPM and workspace checks |
| [Windows and Mac](WINDOWS-ATTESTATION.md) | Enrolled host TPM, supervised launch and synthetic guest token [trials](windows-attestation.log) |
| [Nitro launch experiments](NITRO-LAUNCH.md) | [Live Sandbox trials](nitro-sandbox.log), [EC2 signed boot and EFI diagnostic](nitro-boot.log) and [local controls](nitro-local.log) |
| [SMMUv3](SMMU.md) | Standalone QEMU DMA fixture and revocation |
| [Published Pi selftest](PI-RELEASE.md) | Image digest and guest-reported session restart |
| [Pre-reset bench](PI-PRE-RESET.md) | Missing physical observer, required controls and scope |
| [v0.5.0 candidate follow-up](V0.5.0-CLOSURE.md) | Three-phase evidence, work split, review corrections and open limits |
| [Pi clock](PI-RTC.md) | Optional external clock and host controls |
| [Pi Ethernet](PI-GENET.md) | Optional PHY probe and unplugged MAC loopback diagnostic |
| [Pi recovery evidence](PI-TELEMETRY.md) | Independent reset and serial observation requirements |
| [Session restart review](SESSION-RESTART-REVIEW.md) | Earlier session evidence, review findings and remaining scope |
| [Pi restart attempt](PI-RESTART.md) | Rejected physical observation and restored setup |
| [Session jobs](SMP-WORK.md) | Independent EL0 execution, migration, grants and restart tests |
| [EL0 relay](SMP-RELAY.md) | Cooperative checkpoints between private roots |
| [Two TCP streams](TCP-STREAMS.md) | Congestion control and packet tests |
| [CCM8 interoperation](CCM8-INTEROP.md) | Mbed TLS fixture and wrong-name control |
| [Physical capture campaign](CAPTURE-CAMPAIGN.md) | Retention and interruption evidence rules |
| [Room study](ROOM-RESEARCH.md) | Results and limits of the Linux comparison |
| [Experimental checks](EXPERIMENTS.md) | Sandbox, fixtures and paired reproduction |
| [Platform evidence](PLATFORM-EVIDENCE.md) | Physical observations and synthetic contracts |
| [Round record](ROUND-v0.5.0-REVIEW.md) | Candidate scope, review findings and resolutions |
| [Architecture](ARCHITECTURE.md) | module owners, connector rules, diagram and migration plan |
| [Design](../DESIGN.md) | boot flow, vault, wipe, isolation and network internals |
| [Hardening plan](HARDENING-PLAN.md) | 191 boot checks and the open security work |
| [Follow-up queue 29.1-29.19](ROADMAP-29.md) | the last 19 checklist items and their status |
| [Hardware security](HARDWARE-SECURITY.md) | secure boot, DMA, cold RAM, SMP and post-quantum design |
| [Board bring-up notes](BOARD-PORT.md) | experimental QEMU raspi4b target, first physical Pi 4B boot and limits |
| [Test results](../TEST-RESULTS.md) | v0.7.0 checks and historical records |
| [Boot transcript](boot-test.log) | Recorded QEMU output, with scope in the test results |
| [Physical Pi 4B boot log](raspi4-real-boot.log) | headless real-hardware selftest transcript |
| [Contributing](../CONTRIBUTING.md) | setup, tests, review and where code belongs |
| [Security policy](../SECURITY.md) | private reporting and scope |
| [v0.4.0 security review](SECURITY-REVIEW-v0.4.md) | independent PhD-level review and resolution |
| [v0.4.1 follow-up audit](SECURITY-REVIEW-v0.4.1.md) | source-level review of the nine requested areas, fixed findings and residual risk |
| [v0.4.4 cryptographic review](CRYPTO-REVIEW-v0.4.4.md) | three independent read-only crypto implementation reviews, fixes and residual risk |
| [Crypto follow-up review](CRYPTO-REVIEW-FOLLOWUP-v0.4.4.md) | second pass over OCSP/nameConstraints and the crypto guards |
| [Secret-lifecycle follow-up](SECRET-LIFECYCLE-REVIEW-v0.4.4.md) | temporary-buffer zeroization fixes and remaining stack/state limits |
| [Code scanning triage](CODE-SCANNING.md) | 23 CodeQL findings reviewed and dismissed |
| [Physical memory](PHYSICAL-MEMORY.md) | QEMU full-RAM canary test and its limits |
| [Releasing](RELEASING.md) | draft-first release checklist and artifact upload |
| [AI guide](../AGENTS.md) | commands and module rules for coding agents |
| [llms.txt](llms.txt) | compact machine-readable project summary |
| [AI agent integration](AI-AGENT.md) | host agent contract and the working example |
| [Benchmarks](BENCHMARKS.md) | timing method, raw results and limits |
| [Container image](CONTAINER.md) | Docker image, GHCR workflow and namespace note |
| [Fuzzing](FUZZING.md) | six continuous host fuzz targets and triage |
| [Fuzz/coverage evidence](COVERAGE.md) | 300 s per-target fuzz matrix and measured host coverage |
| [Optional stapled OCSP](OCSP.md) | explicit opt-in policy, checked fields and its limits |
| [nameConstraints enforcement](NAME-CONSTRAINTS.md) | DNS/IP constraints, tests and limits |
| [Release reproducibility](REPRODUCIBILITY.md) | deterministic packaging, two-worktree check and cross-host limits |
| [Supply chain](SUPPLY-CHAIN.md) | SBOM, GitHub attestations and verification |
| [OpenSSF Scorecard](SCORECARD.md) | Scorecard workflow, results and limits |
| [Changelog](../CHANGELOG.md) | version history |

The [public playground](https://pavanchow.github.io/aurora/#sim) models the
[scripted room](../examples/room/README.md) and a separate vault wipe. Its
[static page](index.html) uses local assets and synthetic data. The recorded
[comparison](ROOM-RESEARCH.md) and [model trials](ROOM-MODEL.md) ran separately.


- [v0.7.0 implementation and remaining dependencies](V0.7.0-IMPLEMENTATION.md)
- [v0.7.0 work split, findings and review](ROUND-v0.7.0-REVIEW.md)
- [v0.7.0 selected raw verification output](v0.7.0-evidence.log)
- [Mac experimental report](v0.7.0-experiments-macos.json) and [Linux experimental report](v0.7.0-experiments-linux.json)
