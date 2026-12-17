# SENTINEL AI proprietary model and data foundation

**Status:** Phase 3.2, Batch 1 foundation. This document specifies an intended
architecture; it does not claim a model has been implemented, trained, or
served. No real datasets or model weights are included in this batch.

## 1. Boundaries and existing integration

The application lives in `backend/` and uses FastAPI, Pydantic, SQLite, and an
authenticated AI gateway. The gateway has explicit operator model routes and
tenant allowlists, `security_analysis` capability checks, bounded requests,
tenant authorization, JSON output validation, non-content audit records, and
provider adapters. The current adapter is an external NVIDIA service. That
integration remains separate from the proprietary model program and must not be
represented as a SENTINEL-owned model. This batch does not change gateway code,
application dependencies, database schema, or runtime behavior.

Proprietary development is isolated under `proprietary_ai/`. Training and
evaluation jobs must use their own environment, storage, credentials, and
network policy. Production application dependencies must not acquire ML
frameworks transitively. Future integration should add a provider-neutral
adapter implementing the existing asynchronous `complete(route, messages,
request_id)` contract, behind an explicit operator route and tenant approval.
The adapter must use only SENTINEL-controlled checkpoints and tokenizer assets,
must not download weights at startup, and must preserve tenant checks, input and
output limits, audit redaction, and safe failure categories.

## 2. Model family and responsibilities

Use a family of independently versioned, randomly initialized models with
bounded tasks rather than one unrestricted assistant:

1. **Event and alert classifier:** labels normalized events and alerts with
   calibrated classes and evidence references.
2. **Entity and indicator extractor:** emits typed entities and indicators
   against supplied text, with spans and provenance.
3. **Triage ranker:** ranks candidate findings from explicit features and
   evidence, with a separately calibrated score.
4. **Analyst language model (later research gate):** summarizes supplied,
   authorized evidence into a constrained structured response. It receives no
   tools, credentials, autonomous actions, or ambient tenant context.

The first three tasks can produce measurable outcomes with smaller models and
structured outputs. The language model is not required for the initial
proprietary capability and is a later gated investment. All outputs are
untrusted suggestions; deterministic backend policy remains authoritative.

## 3. Interfaces and ownership

Define a framework-neutral inference interface: request envelope (task,
tenant-scoped evidence references, bounded inputs, model version, request ID),
response envelope (typed result, evidence references, uncertainty, model and
tokenizer versions, optional usage), and a safe error taxonomy. Keep tensor,
tokenizer, and device types behind the model package. Do not put provider SDK,
framework, or tokenizer types in backend API contracts.

At integration, the backend resolves authorized records into bounded evidence;
the model service receives only that explicit payload. Tenant identity and
authorization are passed as signed workload context, not inferred from prompt
text. Cross-tenant batch collation is prohibited unless strong per-example
isolation and independent authorization have been designed and reviewed.
Audit records contain actor, tenant, request/model versions, timing, outcome,
and safe resource references, never raw prompts, source records, tokens, or
model outputs unless a separately approved retention policy allows them.

## 4. Tokenizer and vocabulary lifecycle

Own tokenizer source, normalization rules, training corpus manifest, vocabulary
artifact, and version. Begin with a deterministic Unicode normalization policy
and byte-fallback subword tokenizer (for example, a BPE implementation written
or controlled by SENTINEL); avoid opaque hosted tokenization. Preserve security
syntax such as hashes, domains, paths, command fragments, and protocol fields
with task-specific tests. Never normalize away case or punctuation without
measuring impact for the task.

Every tokenizer build records source revision, training-data manifest IDs and
checksums, normalization configuration, reserved-token table, vocabulary size,
seed, and output checksum. Special tokens are explicit, escaped in user data,
and cannot create control messages. Vocabulary changes create a new immutable
version and require retraining or a documented compatibility evaluation.

## 5. Random-initialization training strategy

Initialize every trainable model from a recorded deterministic random seed and
architecture configuration. Training entry points must reject external
checkpoint initialization and only accept a checkpoint produced by a
SENTINEL-controlled run with a valid provenance record. Base training, task
fine-tuning, and calibration are separate jobs and artifact stages. Record
optimizer, schedule, precision, batch construction, gradient clipping, data
order seed, tokenizer ID, code revision, and hardware/runtime metadata. Make
data ordering and deterministic operations reproducible where supported; list
known nondeterministic kernels. Resume only from verified checkpoints created
by the same approved run lineage.

Begin with small synthetic and approved public/internal corpora for pipeline
validation. Do not promise competitive language-model behavior before corpus,
compute, and evaluation feasibility are demonstrated. No external pretrained
weights, embeddings, distilled outputs, or teacher-generated labels may be used
as a foundation without explicit policy change and approval; the current
objective excludes pretrained weights entirely.

## 6. Dataset ingestion and provenance

Ingestion is a staged process: source proposal, legal/license review, data
owner approval, classification and privacy review, acquisition into quarantine,
checksum, format inspection, cleaning/filtering, deduplication, immutable
manifest creation, and promotion to an approved versioned dataset store.
Public accessibility is not evidence of training permission. Record source
identifier and owner, acquisition method/date, license and explicit permitted
uses, attribution obligations, classification, approval state and authority,
version, SHA-256 checksum, and retention policy. The concrete contract is
`dataset-manifest.schema.json`; its standard-library validator is
`dataset_manifest.py`. The checked-in example is synthetic metadata only, not a
dataset or evidence of a real legal approval.

The validator enforces required provenance, explicit `model_training` use,
approval evidence before ingestion, checksum syntax, retention declaration,
attribution when required, and tenant-data authorization constraints. It
validates metadata and does not fetch or hash source bytes. The ingestion system
must compute SHA-256 over a canonical packaged dataset, compare it with the
manifest, store both immutably, and reject a mismatch. A manifest checksum is
not a substitute for trusted acquisition or legal review.

Tenant data is excluded from shared training by default. It may be used only
after explicit documented authorization and governance review. This manifest
format records that authorization and forbids marking tenant data as
`shared_training`; it does not implement tenant-specific training, retention,
deletion propagation, or authorization collection. Those require separate
controls and review before any ingestion.

## 7. Licensing, cleaning, and sensitive-data handling

For every source, retain the actual license/terms snapshot, acquisition record,
attribution text, permitted-use decision, and review reference. Review source
terms, jurisdiction, privacy, copyright, export restrictions, and downstream
redistribution separately. License identifiers alone do not prove permission.
Quarantine ambiguous or conflicting terms; legal/data governance approval is
required before training. Track derived datasets back to all source manifests.

Cleaning is deterministic and versioned: decode safely, reject malformed or
unexpected formats, normalize under a declared policy, remove exact and near
duplicates, identify poisoned or instruction-like records, and record counts
and transformations without retaining unnecessary raw text in logs. Sensitive
data filters should detect credentials, private keys, personal data, customer
identifiers, and regulated data using layered detectors plus controlled review.
Quarantine rather than silently rewrite uncertain records. Maintain a removal
and deletion lineage so a source withdrawal can identify affected dataset and
checkpoint versions. Filtering is not a guarantee that sensitive data is
absent; run privacy and memorization evaluations before release.

## 8. Versioning and reproducibility

Use immutable dataset IDs plus semantic or date-based source versions. Store
manifests in version control or an access-controlled immutable registry, while
large data objects live in encrypted, access-logged object storage with
retention locks where appropriate. Hash a canonical archive or ordered shard
index; separately checksum every shard. Never mutate a published version.
Corrections create a new version and record supersession.

Training configuration is checked in, schema-validated, content-addressed, and
bound to code revision, dataset and tokenizer manifest checksums, random seeds,
environment lockfile, and run ID. Capture data split membership by stable IDs
and prevent leakage between train, validation, and test. Store metrics and logs
with privacy-aware retention and access controls.

## 9. Checkpoint integrity and registry

Only training jobs with an attested run identity may publish checkpoints.
Record architecture/configuration hash, weight checksum, tokenizer checksum,
training run and dataset manifest IDs, code revision, evaluation report, and
approval state. Sign registry records with a deployment-managed signing key;
verify signatures and hashes at promotion and load. Keep checkpoints immutable,
encrypted at rest, access logged, and separated by development, evaluation, and
production trust zones. Loading arbitrary serialized objects is prohibited;
prefer safe tensor formats and strict architecture/config validation. Revoke a
model version through registry policy without altering historical artifacts.

## 10. Evaluation and acceptance gates

Maintain separately governed synthetic, public-permitted, and internal
evaluation sets, with immutable manifests and no training overlap. Include
representative benign/malicious cases, class imbalance, temporal drift,
adversarial and prompt-injection cases, malformed inputs, multilingual and
encoding edge cases where relevant, and sensitive-data canaries. Report per
class precision/recall, false-positive rates, calibration, coverage, robustness,
latency, memory, and subgroup performance appropriate to the task.

Before promotion require: source and license approval; leakage and contamination
checks; reproducible run metadata; minimum task-specific metrics agreed before
training; security/privacy review; checkpoint signature verification; and
human approval. Deployment remains shadow-only first, then constrained canary
with rollback criteria. No numeric thresholds are set in this foundation
because baselines and representative approved evaluation data do not exist.

## 11. Inference security and tenant isolation

Keep model execution in a restricted service identity with no general network
egress, no shell/tools, read-only model artifacts, resource quotas, bounded
payload/output/token lengths, request deadlines, concurrency caps, and
per-tenant quotas. Do not share mutable request state or caches across tenants.
Key caches by tenant plus model and authorization scope; preferably avoid
content-bearing caches. Apply authorization before retrieval and again before
response. Use request-scoped scratch memory and clear it after completion.

Treat input as untrusted, validate output against task schemas, and ensure
evidence IDs refer only to supplied authorized evidence. Keep audit logs
content-free by default, restrict log access, and monitor aggregate abuse and
model drift. Encrypt transport and artifacts. Test tenant crossover, injection,
resource exhaustion, malicious archives, serialization attacks, and side
channels before production. The current foundation does not implement inference
or these controls in a runtime.

## 12. Hardware-independent scaling and dependency review

Separate model definitions, data pipeline, training loop, checkpoint IO, and
device allocation behind narrow interfaces. Configure accelerator selection
through a device adapter (`cpu`, GPU, or future accelerator) and avoid hardware
assumptions in dataset formats and run schemas. Begin CPU-compatible unit and
small integration jobs; scale by adding worker backends and sharded data
readers, not changing governance formats. Distributed training must define
seed handling, deterministic shard assignment, failure recovery, and checkpoint
consistency before use.

The observed backend is Python 3.14.4, FastAPI 0.162.0, Pydantic 2.14.2. The
existing virtual environment is left unchanged. This batch adds no runtime
dependencies; validation uses the Python standard library, while pytest is
already in `backend/requirements-dev.txt`. As checked against official PyTorch
sources on 2026-11-14, PyTorch 2.15 supports Python 3.11 through 3.15, which
includes the observed interpreter. Its main project license is BSD-3-Clause,
but the distribution includes separately licensed third-party components;
therefore a future lockfile and deployed wheel SBOM still require review. See
[PyTorch 2.15 release notes](https://pytorch.org/blog/pytorch-2-15-release-blog/),
[PyTorch project metadata](https://github.com/pytorch/pytorch/blob/main/pyproject.toml),
and [license file](https://github.com/pytorch/pytorch/blob/main/LICENSE).
Framework compatibility alone does not establish CUDA/ROCm, OS, driver,
hardware, wheel, or transitive dependency compatibility. Do not install PyTorch
or another large ML dependency into the backend environment. Reassess the exact
framework release, platform matrix, license set, security advisories, and
isolated-environment strategy at training implementation time.

## 13. Security and privacy review

This batch adds no data loading, network access, model execution, weights,
database access, or backend integration. The validator accepts metadata only,
rejects extra fields, and has focused tests for incomplete approval, prohibited
training uses, malformed checksums/dates, retention gaps, and tenant-data
authorization. Manifests may themselves contain sensitive owner or approval
references; store real manifests under governance access controls and avoid
including personal data in identifiers. SHA-256 provides integrity checking,
not authenticity; use signed registry records at implementation time.

## 14. Remaining risks and limitations

- No real source has been legally reviewed or approved in this batch.
- No dataset bytes were acquired, cleaned, filtered, or checksummed here.
- The example checksum is illustrative and is not bound to packaged data.
- The schema and Python validator enforce policy checks but do not constitute a
  complete JSON Schema engine; CI tests the implemented contract directly.
- Python/framework version compatibility does not assess deployment hardware,
  drivers, acceleration libraries, or transitive SBOMs.
- No model architecture code, tokenizer, training pipeline, checkpoint
  registry, evaluation corpus, inference adapter, or production controls have
  been implemented or verified.
- Numeric quality gates, threat model acceptance, data retention periods, and
  lawful basis remain organization decisions before data acquisition.
