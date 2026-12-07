<!-- SPDX-License-Identifier: CC-BY-4.0 -->
# AIAP for OpenClaw — La Vida memory integration

**Author / Project Maintainer: Wang Lu**

AIAP is a runtime-neutral protocol for user-controlled AI state. This repository contains two separate OpenClaw integrations.

| Integration | Version | Purpose |
|---|---|---|
| La Vida native memory plugin | 0.3.7 source candidate (previous tag: 0.3.5) | Scoped recall, pending proposals, independent owner approval |
| AIAP Core Service | 1.0.0 | Local identity and persistent memory state used by La Vida |
| AIAP Memory MCP | 0.3.8 | Local Core and optional authenticated DSH automatic proposals |
| Legacy Agent Plugins bundle | 0.3.0 | AIAP object inspection and MCP validation tools |

Current prerelease: [Core 1.1.0rc5, Memory MCP 0.4.0rc3 and DSH capture 0.3.7](https://github.com/4b4sbms4mc-hub/aiap-openclaw/releases/tag/aiap-core-v1.1.0-rc.5).

**Organization edition · Weave 0.1** — A local, single-host extension for multi-group membership, shared memory and governance auditing. [Usage and license](extensions/multiuser/README.md).

## Edition licensing · 版本许可

| Edition | Software license |
|---|---|
| Single-user edition and shared Core · 单人版及共享 Core | Open source under [Apache-2.0](LICENSE-CODE), including commercial use. 开源，允许商用。 |
| Official multi-user extensions for families or organizations · 官方家庭或组织多人扩展 | Source available under [PolyForm Noncommercial 1.0.0](LICENSE-MULTIUSER) for permitted uses. Commercial use requires a separate written license from the author. 源码公开，非商业免费，商业使用需与作者另行签订书面许可。 |

The multi-user policy applies to extensions explicitly marked in their source and release packages. See the [license map and commercial licensing contact](LICENSE).

## Single-owner local Core 1.0

[Installation](aiap-core/README.md#fresh-dsh-installation-with-a-local-core) · [Compatibility, offline use and upgrade](lavida/core/LOCAL-1.0.md)

## First usable memory release

The experimental La Vida release is in [lavida/](lavida/README.md).
[中文说明](lavida/README_CN.md) · [Fresh installation](lavida/docs/INSTALL_CN.md) · [Validation evidence](lavida/docs/VALIDATION.md) · [Releases](https://github.com/4b4sbms4mc-hub/aiap-openclaw/releases)

The initial loop is: an authenticated owner session proposes a memory; the owner reviews and approves or rejects it outside the plugin; approved memories become searchable and survive restart. Pending/rejected candidates are not active memories.

Default entry: one owner, one fixed space per adapter binding, offline BM25 search with exact matches first, manual requests, automatic proposals off and background archival off. Existing optional semantic/automatic functionality is retained.

The three native tools are `aiap_memory_status`, `aiap_memory_search`, and `aiap_memory_propose`.
Tested target: OpenClaw 2026.9.4, Node 24.22.1, Core Service 0.2.0. The plugin itself needs Node 22+ with node:sqlite; the pinned host requires >=24.16.0 <25 or >=26.1.0.
The release ZIP is standalone; installing the repository root installs the legacy bundle, not the new memory plugin. Follow the La Vida guide and install its `.tgz`.

Validation: 66 Core tests + 15 plugin integration checks + 15 automatic-candidate regression checks. On 2026-11-09, real OpenClaw Gateway HTTP tests passed release-ZIP fresh installation and isolated stopped-snapshot restoration, including restored tool calls and a new approval/recall loop. A separate local [real conversation probe](lavida/docs/CONVERSATION_ACCEPTANCE_CN.md) passed with LM Studio `qwen/qwen3.5-9b`, including independent approval, cross-session recall, restore and revoked access. Prior NAS results and Core Docker CI remain separate evidence. Full Docker/NAS OpenClaw new installation remains pending; the model result is limited to the tested configuration and is not run in default CI. See [Gateway procedure and exact limits](lavida/docs/GATEWAY_ACCEPTANCE_CN.md).

The [latest protocol design drafts](https://github.com/4b4sbms4mc-hub/ai-avatar-protocol/tree/main/drafts) are versioned separately. Validation runs on relevant PR/main changes. Publishing a new tag is an explicit workflow-dispatch operation; existing 0.3.4 release assets are not overwritten by documentation or test updates.

Multi-member Bundle/Shared Space, organization management, secure cross-runtime transfer and full workflow execution are future work. This release does not claim full AIAP compliance.

The reference CLI now has an optional `aiap mcp serve` entry point for a single-space connection to an existing Core over its HTTP API. It exposes authorization status, scoped search, and pending memory proposals through stdio. See the [MCP setup and DeepSeek Harness example](aiap-core/README.md#memory-mcp-stdio).

An experimental repository-only [old-snapshot recovery governance tool](lavida/docs/RECOVERY_GOVERNANCE_CN.md) applies an independently pinned current local checkpoint, excludes deleted/stale records, and revokes all old credentials. Its 22 isolated tests do not establish checkpoint freshness by themselves, production/NAS recovery or secure transfer. Core Service and plugin behavior versions are unchanged by this development helper.

A repository-only [synthetic witness experiment](lavida/docs/RECOVERY_WITNESS_CN.md) adds 16 tests for signed nonce-bound heads, pending-update blocking and in-process rollback checks. It also reproduces source-update bypass and loss of rollback memory after restart; it does not supply an independent production witness.

The [persistent reader experiment](lavida/docs/RECOVERY_HIGHWATER_CN.md) adds 16 tests for trusted local high-water storage, restart, process termination around commit and concurrent stale readers. It does not protect against rollback of the entire trusted store or enforce source-update coupling.

A local-only [source transaction gate experiment](lavida/docs/RECOVERY_SOURCE_GATE_CN.md) adds 20 tests for persisting pending before source commit, publishing checkpoints afterward, restart recovery and concurrent gated writers. Existing production Service/HTTP entry points do not use this gate; whole-store rollback and cross-device trust remain outside its guarantee.

The [renewal and control-loss review experiment](lavida/docs/RECOVERY_RENEWAL_LOSS_CN.md) adds 22 tests (96 recovery-governance total): explicit source-checked checkpoint renewal and read-only owner-review evidence after control loss. It never automatically re-enrolls a lost witness or grants activation; independent deployment inputs remain unconfirmed.

A [read-only NAS/Mac readiness collector](lavida/docs/NAS_MAC_READINESS_CN.md) fingerprints only known public code/Schema and SQLite schema metadata, with 4 privacy/read-only tests. The [availability-first recovery experiment](lavida/docs/RECOVERY_AVAILABILITY_CN.md) adds 18 tests: ordinary Core writes continue without the witness, while recovery selection requires a nonce-bound live-source observation. The 119 scripts/tests include explicit negative cases for unseen offline source rollback and changes after observation. No cross-device service is deployed.

The [independent durable witness experiment](lavida/docs/RECOVERY_DURABLE_LIVE_WITNESS_CN.md) adds 16 persistence/signing/transaction tests and 4 read-only public enrollment tests (139 scripts/tests total). Signer custody is external, keys are not stored in the witness database, and a new response requires live source evidence. No production Keychain signer, network service or activation gate is claimed.

A [create-only Mac Keychain signer](lavida/docs/MAC_KEYCHAIN_SIGNER_CN.md) adds 10 tests. Its default CLI prints a public plan; actual credential creation requires an explicit action, refuses duplicates and returns only public metadata. An operator-approved real Mac credential creation, signing self-test and fresh-process public read-back have passed. No network service or activation is enabled.

[Separate SSH identity preparation](lavida/docs/SSH_IDENTITY_PREPARATION_CN.md) adds 10 tests (159 scripts/tests total): independent Keychain namespace, private short-lived real ssh-agent tests and no-connection SSH configuration checks. The approved Mac SSH credential has now passed native creation and fresh-process agent self-tests; NAS authorization and remote authentication are not yet performed.

[Read-only NAS access inventory](lavida/docs/NAS_ACCESS_PREFLIGHT_CN.md) adds four tests (163 scripts/tests total), collecting filtered account/path/configuration metadata before a concrete restricted-access installer can be reviewed.

## Legacy v0.3.0 bundle

The existing root `plugin.json`, `mcp.json`, `bin/`, `skills/` and embedded `aiap-core/` remain the legacy protocol-validation bundle. Its MCP tools are `aiap_validate_identity`, `aiap_validate_transfer` and `aiap_inspect_avatar`; these do not provide the La Vida persistent-memory interface.
[Original installation and description](docs/legacy-v0.3.0.md).

## Protocol and licenses

The authoritative protocol repository is [ai-avatar-protocol](https://github.com/4b4sbms4mc-hub/ai-avatar-protocol).
AIAP protocol, whitepaper, Core Service, plugin and legacy-bundle versions are independent. OpenClaw is a reference integration target.

The edition licensing table above identifies the terms for software. Schemas, examples and tests default to Apache-2.0.
Whitepapers, specifications and prose documentation: CC BY 4.0.
Existing [license map](LICENSE), [open-standard policy](OPEN-STANDARD-POLICY.md), [IP policy](IP-POLICY.md) and [trademark policy](TRADEMARK.md) remain in force.

When `sshd -G` is unavailable, a [static configuration inventory](lavida/docs/NAS_ACCESS_PREFLIGHT_CN.md#静态文本补查) filters configuration text without starting sshd or testing host keys. Four new tests bring scripts/tests to 167; this inventory does not establish effective settings.

[Restricted SSH probe preparation](lavida/docs/SSH_TRANSPORT_PROBE_CN.md) adds a create-only installer, bounded unprivileged probe and client, thirteen tests (180 total), and a separate synthetic Linux SSH installation/restriction/rollback lab. The operator-approved NAS installation and native Mac public-key authentication, nonce/UID probe and exact command-refusal acceptance have now passed. It still supplies no source observation.

[Lab source-observation messages](lavida/docs/SOURCE_OBSERVATION_RPC_CN.md) add bounded requests for trusted pre-registered checkpoints and client signature verification, with twelve tests (192 total) and a bounded stdio client. This is an in-process synthetic adapter, not an installed NAS endpoint or production authorization.

[Avatar-key source observation v2 lab](lavida/docs/AVATAR_SOURCE_OBSERVATION_V2_LAB_CN.md) adds 21 synthetic tests (213 total) and a restricted Linux container runner. The new signature profile/domain is explicitly selected and does not alter v1 RPC or install a production endpoint.

The explicit v2 lab RPC/stdio chain adds 14 tests (227 total), rejects cross-version requests/replies, and retains v1 unchanged. It is not a production NAS endpoint.
