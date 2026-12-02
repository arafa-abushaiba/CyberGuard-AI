"""Static content of Tab 4 (System Architecture & Academic Defense Guide) in English and Arabic."""

ARCH_DOT = r'''
digraph G {
  rankdir=LR; bgcolor="transparent"; nodesep=0.35; ranksep=0.55;
  node [shape=box, style="rounded,filled", fontname="Helvetica", fontsize=11, color="#2b3a67", fillcolor="#121a30", fontcolor="#e6edf7"];
  edge [color="#00d4aa", fontcolor="#9fb0d0", fontname="Helvetica", fontsize=9];
  UI [label="L1  Streamlit SOC Dashboard\n(Plotly, 4 tabs)", fillcolor="#16315a"];
  API [label="L2  FastAPI Gateway :8000\n/api/*  +  /api/mcp/manifest", fillcolor="#16315a"];
  MCP [label="L9  MCP Server (stdio)\n9 tools for AI agents", fillcolor="#3a2a5a"];
  subgraph cluster_scan { label="Detection"; fontcolor="#9fb0d0"; color="#2b3a67";
    OSV [label="L3  OSV.dev Scanner\nCVE / CVSS / fixes\n+ offline cache"];
    SAST [label="L4  AST SAST Engine\ntaint + SARIF 2.1.0"];
    OA [label="L5  OpenAPI Auditor\nOWASP API Top 10"]; }
  subgraph cluster_fix { label="Remediation & Proof"; fontcolor="#9fb0d0"; color="#2b3a67";
    HEAL [label="L6  Self-Healing Engine\nGemini -> Groq -> Offline rules"];
    VER [label="L7  Formal Verifier\nZ3 proofs + exploit sandbox\n+ SHA-256 certificate", fillcolor="#1d4d3f"]; }
  RAG [label="L8  Threat-Intel RAG\nChromaDB + CISA KEV\nlive -> cache -> bundled", fillcolor="#4d3a1d"];
  UI -> API; MCP -> API [style=dashed, label="same tool registry"];
  API -> OSV; API -> SAST; API -> OA; API -> HEAL; API -> RAG;
  SAST -> HEAL [label="findings"]; HEAL -> VER [label="patch"]; VER -> HEAL [label="counter-examples\n(max 3 rounds)", style=dashed];
  OSV -> RAG [label="CVE ids"];
}
'''

EN = {
"summary": """
### 1. Executive summary
**CyberGuard AI** is an autonomous DevSecOps system that **finds** vulnerabilities (dependencies, source code, API contracts),
**repairs** them automatically with a multi-LLM engine, and then **proves** the repair is safe using mathematical
(Z3 SMT solver) and empirical (isolated exploit sandbox) evidence sealed in a tamper-evident **SHA-256 certificate**.
It works *without any LLM key and without internet* (deterministic rule engine, bundled CISA KEV snapshot, cached OSV data),
which makes it presentation-proof and also demonstrates graceful degradation as a design principle.

| Capability | Technique | Evidence produced |
|---|---|---|
| Dependency risk | Live OSV.dev batch API, CVSS v3 base-score computation | CVE, score, severity, fixed version |
| Code risk | Python `ast`, import-alias resolution, taint analysis | SARIF 2.1.0 with exact line/column |
| API-contract risk | OWASP API Top 10 (2023) rules + auto-hardening | Score 0-100, hardened spec |
| Repair | Gemini 2.5 Flash -> Groq Llama 3.3 70B -> offline AST rewrite | Patched code, analysis, explanation, diff |
| Proof | Z3 invariants + sandboxed exploits (<= 3 self-correction rounds) | Verification certificate (SHA-256) |
| Threat context | ChromaDB over CISA KEV (hybrid BM25 + vectors) | "Actively exploited in the wild" flag |
| Interoperability | Model Context Protocol server | 9 tools callable by any MCP client |
""",
"problem": """
### 2. Problem statement and motivation
* Vulnerability **scanners flood teams with findings**, but fixing is manual, slow and error-prone.
* **LLM-generated patches are not trustworthy by themselves**: they can hallucinate, break functionality, or leave the flaw in place.
* Security tooling is often **unusable offline or without paid API keys**, which hurts reproducibility in academic settings.

**Research question:** *Can an automated pipeline generate security patches and provide machine-checkable evidence that the patch removes the vulnerability without breaking behaviour?*

**Approach:** treat the LLM as an *untrusted proposer* and the verifier as the *trusted checker* (propose-and-verify, a CEGIS-style loop):
failures from the checker (Z3 witnesses, successful exploits, regressions) are fed back to the proposer for up to three rounds.
""",
"layers": """
### 3. Layer-by-layer explanation

**L1 - Presentation (Streamlit + Plotly).** Four task-oriented tabs. The UI talks to the API over HTTP and transparently falls back to an in-process call if the API is down.

**L2 - API gateway (FastAPI).** Typed (Pydantic) endpoints: `/api/scan/osv`, `/api/scan/sast`, `/api/scan/openapi`, `/api/heal`, `/api/heal-verify`, `/api/verify`, `/api/threat-intel/*`, `/api/mcp/manifest`.
File-path inputs are confined to a *scan root* (path-traversal protection for the tool itself); CORS is limited to the dashboard origin.

**L3 - Dependency intelligence.** `requirements.txt` and `package.json` are parsed (pins, lower bounds, extras, markers). One request to `https://api.osv.dev/v1/querybatch` returns vulnerability IDs per package; each ID is hydrated via `/v1/vulns/{id}`.
The CVSS v3.x **base score is recomputed from the vector** (Exploitability = 8.22·AV·AC·PR·UI; Impact from the ISS formula; scope-changed variant; official round-up function), so severity is auditable, not just copied.
GHSA/PYSEC/CVE duplicates are merged through shared aliases. The recommended fix is the *smallest fixed version greater than the installed one*. Successful answers are stored locally; if OSV.dev is unreachable the last real answers are served and labelled "offline cache".

**L4 - SAST engine (pure `ast`).** No external tool is needed. Steps: parse -> resolve import aliases (`import subprocess as sp`) -> intra-function **taint analysis** (sources: `request.*`, `input()`, `sys.argv`, route parameters; sanitizers: `secure_filename`, `basename`, `int()`, `shlex.quote`; sinks: SQL `execute`, `os.system`, `subprocess(shell=True)`, `eval`, `pickle/yaml.load`, `open/send_file`).
Rules: SQL injection (CWE-89), command injection (CWE-78) and code injection (CWE-95), hardcoded secrets (CWE-798, redacted in output), unsafe deserialization (CWE-502), path traversal (CWE-22), broken access control (CWE-306/639/347), misconfiguration (CWE-489/295/942).
Output is **SARIF 2.1.0** (rules with CWE/OWASP tags, `security-severity`, exact `startLine/startColumn`, fingerprints) so it plugs into GitHub code scanning and IDEs.

**L5 - OpenAPI auditor.** Parses OpenAPI 3.x / Swagger 2.0 (JSON or YAML), resolves `$ref`, and checks API1 BOLA/IDOR, API2 broken authentication (no auth, Basic, key in URL, cleartext HTTP), API3 excessive data exposure and mass assignment, API4 missing rate limiting / unbounded inputs, API5 unauthenticated admin functions, API7 SSRF surface, API8 misconfiguration, API9 deprecated endpoints.
Score = 100 * exp(-penalty / 90) with severity weights (critical 18, high 10, medium 4, low 1.5; at most three hits per rule count, to avoid one noisy rule zeroing the score). The **hardener** rewrites the spec (bearer JWT scheme, global security, https, 401/403/404/429 + `Retry-After`, bounded pagination, removed sensitive fields, `additionalProperties: false`, ...) and **re-audits** it, so improvement is measured, not claimed.

**L6 - Self-healing engine.** Provider chain **Gemini 2.5 Flash (primary) -> Groq `llama-3.3-70b-versatile` (fallback) -> deterministic offline rule engine**. A provider is skipped when its key is missing/invalid, it is rate-limited (HTTP 429, cool-down honouring `Retry-After`), its model is retired (retired models such as `qwen-2.5-coder-32b` are filtered out), it times out, or it returns malformed JSON. The reply must satisfy a strict Pydantic contract: `vulnerability_analysis`, `patched_code`, `security_explanation`, `diff_summary`.
The offline engine is AST-guided: it turns f-string SQL into parameterized queries, `os.system("ping "+host)` into `subprocess.run(["ping", host])`, `eval` into `ast.literal_eval`, `pickle`/`yaml.load` into `json`/`yaml.safe_load`, secrets into environment lookups, tainted paths into confined file names, and adds authentication/authorization guards to Flask routes.

**L7 - Formal verification.** See section 5.

**L8 - Threat-intelligence RAG.** The CISA KEV catalog is stored in a persistent ChromaDB collection (`./data/chroma_threat_intel`). Acquisition order: **live CISA feed -> last cached download -> bundled real snapshot**, so the store is never empty and a query never waits for the network. Retrieval is **hybrid**: BM25 lexical score (exact product/CVE names) fused with cosine similarity of locally computed feature-hashing embeddings (no model download, no key). OSV results are cross-referenced by CVE id: a hit means *known exploitation in the wild*, which should outrank raw CVSS when prioritising.

**L9 - MCP server.** The same tool registry is published through the Model Context Protocol (stdio) and `/api/mcp/manifest`, so AI agents/IDEs can call scanners, healer, verifier and threat intel as tools.
""",
"formal": """
### 5. Formal verification in detail (the core contribution)

**Why Z3?** A test can only show the presence of a bug. An SMT solver can show that a *violating state is impossible* in a model: the property holds iff the violation formula is **UNSAT**.

**Encoding.** For every function the verifier builds Boolean variables `T(x)` ("x may carry attacker data") with one equation per assignment: `T(x) = OR(T(rhs)...)`. Route parameters and `request.*` are `True`; constants, sanitized values and unknown globals are `False`. A second family `NC(x)` means "non-constant". Each sink yields a **proof obligation**:

```
SQL:      NC(query text)                    must be UNSAT   (text is built only from constants)
Shell:    shell=True AND NC(command)        must be UNSAT
Path:     T(path) AND NOT guard             must be UNSAT
Access:   sensitive(route) AND NOT authed   must be UNSAT
Arity:    placeholders != bound_params      must be UNSAT   (integer arithmetic)
```
`UNSAT` -> **PROVED**. `SAT` -> **REFUTED** and Z3 returns a *witness* (the tainted variables), which is what the healer receives as feedback.

**Sandbox.** The patched file is imported in a separate Python process (scrubbed environment, temp directory, network disabled, CPU/memory limits on POSIX, timeout). SQL, subprocess, `eval`, pickle/yaml, `open` and `send_file` are *instrumented but never executed*. Real exploit payloads are sent to every Flask route and exported function; an exploit "succeeds" only if the payload reaches a sink unsafely (e.g. canary inside SQL text, shell metacharacters in a shell command, `..` in a path). Unauthenticated and forged-token requests are sent to protected routes. Benign requests are compared with the original to detect **functional regressions**.

**Self-correction.** If any evidence fails, the concrete counter-examples are appended to the next prompt/patch request (maximum 3 iterations). The best candidate is kept.

**Certificate.** `VerificationCertificate` stores SHA-256 of original and patched code, every obligation with its Z3 result and SMT-LIB hash, sandbox results before/after, SAST before/after, the iteration history and limitations. The certificate hash is `SHA-256(canonical JSON)`; changing any byte breaks it (the dashboard's *Verify seal* button recomputes it).
Verdicts: **VERIFIED** (all proofs + sandbox + SAST clean), **PARTIALLY_VERIFIED** (proofs ok but sandbox could not run, e.g. missing third-party import), **FAILED**.
""",
"example": """
### 6. Worked example (SQL injection)
```python
# before                                                  # after
row = conn.execute(                                       row = conn.execute(
    f"SELECT * FROM users WHERE name = '{name}'")             'SELECT * FROM users WHERE name = ?', (name,))
```
* SAST: `CG-SQLI-001`, tainted (route parameter -> f-string -> `execute`).
* Z3 before: `NC(query)=True` is satisfiable -> **REFUTED**, witness `nc:lookup:name`.
* Sandbox before: payload `CGPWN' OR '1'='1` appears inside the SQL text -> exploit succeeded.
* Patch: constant template + bound parameter. Z3 after: `NC(query)` is UNSAT -> **PROVED**; arity invariant `1 == 1` **PROVED**; payload now only appears in the *parameter list* -> exploit fails; benign request still returns HTTP < 500.
""",
"eval": """
### 7. Evaluation on the bundled demo (reproducible: `demo_samples/`, `tests/test_full_system.py`)
| Artifact | Before | After auto-fix |
|---|---|---|
| `vulnerable_app.py` SAST findings | 15 across 7 vulnerability classes | 0 |
| Exploits that reached a sink (sandbox) | 14 | 0 |
| Z3 obligations refuted | 13 | 0 (all proved) |
| `vulnerable_openapi.yaml` score | 9 / 100 (F), 34 findings | 91 / 100 (A) |
| Dependencies (`vulnerable_requirements.txt`) | Hundreds of real CVEs from OSV.dev | Fix versions reported per package |

All numbers are asserted by the automated test-suite, so they cannot silently drift.
""",
"design": """
### 8. Security and engineering decisions about the tool itself
* **Secrets:** keys come from `.env` only, are never logged or returned (`/health` reports *configured: true/false* only); detected secrets are redacted in findings.
* **Least privilege:** scan paths are confined to a root; CORS limited to the dashboard; request sizes capped.
* **Graceful degradation:** every network dependency has a fallback (LLM chain, OSV cache, KEV live->cache->bundled).
* **No unverified code in the trust path:** LLM output is validated (schema, syntax, re-scan, Z3, sandbox) before being presented as verified.
* **Single tool registry** feeds MCP, HTTP bridge and manifest to avoid drift.
""",
"limits": """
### 9. Limitations and threats to validity
* The Z3 model is intra-procedural and flow-insensitive: sound for the encoded properties but conservative (possible false alarms) and not a proof about libraries or the whole program.
* The sandbox is process isolation, not a hardened jail; payloads are a fixed, small set (a complement to, not a replacement for, fuzzing).
* The offline rule engine fixes known patterns only; unknown patterns are reported as *unresolved* rather than guessed. Authorization fixes are deny-by-default scaffolding and need ownership logic from the developer.
* SAST is Python-only; precision is heuristic (taint through helper functions across modules is not tracked).
* CVSS recomputation covers v3.x vectors; other vector types fall back to the database severity label.
* Retrieval embeddings are lexical hashing (offline by design), weaker semantically than neural embeddings - mitigated by BM25 fusion.
""",
"future": """
### 10. Future work
Inter-procedural / multi-file taint, JavaScript & Java front-ends, CVSS v4 scoring, neural embeddings when online, Lean/Coq-checkable proof objects, CI integration (GitHub Action producing SARIF + certificate), and reachability analysis to rank dependency CVEs by actual use.
""",
"qa": """
### 11. Likely examiner questions (with answers)
1. **Why not trust the LLM output directly?** LLMs are probabilistic; the verifier turns "looks right" into checkable evidence and feeds counter-examples back.
2. **What exactly does Z3 prove?** That, in the extracted data-flow model, no tainted/non-constant value reaches the listed sinks and sensitive routes are guarded - i.e. violation formulas are UNSAT. It does not prove absence of all bugs.
3. **Is that "formal verification"?** It is *formal verification of security properties over an abstract model* (SMT-based). We state the scope explicitly in every certificate (`limitations`).
4. **How do you avoid false positives?** Sanitizer recognition, path-guard detection, constant folding of safe forms, a hardened fixture that must produce zero findings, and `# nosec` suppressions.
5. **What if the API key is wrong or rate-limited?** Classification of the error, cool-down, next provider, finally the offline engine; the app never crashes.
6. **Why SARIF?** It is the OASIS standard for static-analysis results, consumed by GitHub, VS Code and CI systems.
7. **How is CVSS computed?** From the vector with the official v3.1 formulas; shown in the code (`cvss3_base_score`) and unit-tested against FIRST calculator values.
8. **Why combine BM25 and vectors?** Exact identifiers (CVE, product names) need lexical match; vectors add fuzzy similarity; offline hashing vectors keep the system self-contained.
9. **How is tampering detected?** The certificate hash covers code hashes, proofs and results; recomputation fails if anything changes. (For authenticity, a digital signature could be added.)
10. **What is MCP and why include it?** A standard protocol that lets AI assistants call tools; it makes the system composable with agent ecosystems.
11. **How would this scale?** Stateless API workers, per-file jobs, shared vector store service, and CI-side execution.
""",
"glossary": """
### 12. Glossary
**CVE** public vulnerability id - **CVSS** severity score 0-10 - **KEV** CISA catalog of vulnerabilities exploited in the wild - **SARIF** static-analysis interchange format - **SAST** static application security testing - **Taint analysis** tracking untrusted data from sources to sinks - **SMT/Z3** satisfiability-modulo-theories solver - **UNSAT** no counter-example exists - **BOLA/IDOR** access to other users' objects by changing an id - **MCP** Model Context Protocol - **RAG** retrieval-augmented generation - **CEGIS** counter-example-guided inductive synthesis.
""",
}

AR = {
"summary": """
### ١. الملخص التنفيذي
**CyberGuard AI** منظومة ذاتية لأمن التطبيقات (DevSecOps) تقوم بثلاث مهام متكاملة: **اكتشاف** الثغرات (في المكتبات والشيفرة وعقود واجهات API)،
و**إصلاحها تلقائياً** عبر محرك ذكاء اصطناعي متعدد النماذج، ثم **إثبات** أن الإصلاح آمن بأدلة رياضية (محلّل Z3) وتجريبية (بيئة معزولة لتنفيذ الهجمات)
تُختم بشهادة موثّقة بتجزئة **SHA-256** يكتشف أي عبث بها.
وتعمل المنظومة **دون مفتاح ذكاء اصطناعي ودون إنترنت** (محرك قواعد حتمي، ولقطة حقيقية من كتالوج CISA KEV، وذاكرة مخبأة لبيانات OSV)، مما يجعل العرض موثوقاً ويُجسّد مبدأ «التدهور الرشيق» في التصميم.
""",
"problem": """
### ٢. المشكلة والدافع
* أدوات الفحص **تُغرق الفرق بالنتائج** بينما الإصلاح يدوي وبطيء وعرضة للخطأ.
* **الإصلاحات التي تولّدها النماذج اللغوية غير موثوقة بذاتها**: قد تتوهّم، أو تكسر الوظائف، أو تُبقي الثغرة كما هي.
* كثير من أدوات الأمن **لا تعمل دون إنترنت أو مفاتيح مدفوعة**، وهذا يضرّ بقابلية إعادة التجربة في البيئة الأكاديمية.

**سؤال البحث:** هل يمكن لمسار آلي أن يولّد إصلاحات أمنية ويقدّم **دليلاً قابلاً للتحقق الآلي** بأن الإصلاح يزيل الثغرة دون كسر السلوك؟

**المنهج:** نعامل النموذج اللغوي بوصفه «مقترِحاً غير موثوق» والمُحقِّق بوصفه «الحَكَم الموثوق» (حلقة اقتراح ثم تحقق على نمط CEGIS)؛
وتُعاد أمثلة الفشل (شواهد Z3، الهجمات الناجحة، التراجعات الوظيفية) إلى المقترِح حتى ثلاث جولات.
""",
"layers": """
### ٣. شرح الطبقات

**الطبقة 1 – واجهة العرض (Streamlit + Plotly):** أربع تبويبات موجّهة للمهام. تتصل الواجهة بالخادم عبر HTTP، وتنتقل تلقائياً إلى الاستدعاء المباشر داخل العملية إذا تعذّر الخادم.

**الطبقة 2 – بوابة الواجهات (FastAPI):** نقاط نهاية مُنمَّطة بـ Pydantic. تُحصَر مسارات الملفات داخل «جذر فحص» لحماية الأداة نفسها من اجتياز المسارات، ويُقيَّد CORS بأصل لوحة التحكم.

**الطبقة 3 – استخبارات المكتبات:** يُحلَّل `requirements.txt` و`package.json`، ثم يُرسل طلب واحد إلى `https://api.osv.dev/v1/querybatch` لجلب معرّفات الثغرات، ويُجلب تفصيل كل معرّف من `/v1/vulns/{id}`.
تُعاد **حسابة درجة CVSS v3 من المتجه نفسه** وفق الصيغ الرسمية (قابلية الاستغلال = 8.22·AV·AC·PR·UI، والأثر من معادلة ISS، وحالة تغيّر النطاق، ودالة التقريب الرسمية) فتكون الشدّة قابلة للتدقيق لا منقولة فقط.
تُدمج السجلات المكرّرة (GHSA/PYSEC/CVE) عبر المعرّفات البديلة، ويُقترح **أصغر إصدار مُصحَّح أعلى من الإصدار المثبّت**. تُحفظ الإجابات الناجحة محلياً، وعند تعذّر OSV.dev تُقدَّم آخر إجابات حقيقية مع وسم «ذاكرة غير متصلة».

**الطبقة 4 – محرّك الفحص الساكن (ast خالص):** لا يحتاج أي أداة خارجية. الخطوات: التحليل النحوي ← حلّ أسماء الاستيراد المستعارة ← **تحليل التلوّث (Taint)** داخل الدالة (المصادر: `request.*` و`input()` ومعاملات المسارات؛ المعقِّمات: `secure_filename` و`basename` و`int()`؛ المصبّات: `execute` و`os.system` و`subprocess(shell=True)` و`eval` و`pickle/yaml.load` و`open/send_file`).
القواعد: حقن SQL (CWE-89)، حقن الأوامر (CWE-78) والشيفرة (CWE-95)، الأسرار المضمّنة (CWE-798 مع إخفائها في المخرجات)، فك التسلسل غير الآمن (CWE-502)، اجتياز المسارات (CWE-22)، كسر التحكم بالوصول (CWE-306/639/347)، وسوء الضبط.
المخرج بصيغة **SARIF 2.1.0** مع أرقام الأسطر والأعمدة الدقيقة، فيتكامل مع GitHub وبيئات التطوير.

**الطبقة 5 – مدقّق OpenAPI:** يحلّل OpenAPI 3.x وSwagger 2.0 (JSON/YAML) ويحلّ `$ref`، ويفحص: BOLA/IDOR، وضعف المصادقة (انعدامها، Basic، مفتاح في الرابط، HTTP بلا تشفير)، والكشف المفرط للبيانات والإسناد الجماعي، وغياب تحديد المعدّل، وكشف وظائف الإدارة دون مصادقة، وسطح SSRF، وسوء الضبط، والواجهات المهجورة.
الدرجة = 100 × exp(−العقوبة/90) بأوزان (حرج 18، عالٍ 10، متوسط 4، منخفض 1.5) مع احتساب ثلاث إصابات كحدّ أقصى لكل قاعدة. يقوم **المُحصِّن** بإعادة كتابة المواصفة (مخطط JWT، أمان شامل، https، ردود 401/403/404/429 مع `Retry-After`، ترقيم صفحات محدود، حذف الحقول الحساسة...) ثم **يعيد التدقيق** لقياس التحسّن فعلاً.

**الطبقة 6 – محرّك الإصلاح الذاتي:** سلسلة المزوّدين **Gemini 2.5 Flash (أساسي) ← Groq `llama-3.3-70b-versatile` (احتياطي) ← محرّك القواعد دون اتصال**. يُتجاوز المزوّد عند غياب المفتاح أو بطلانه، أو تجاوز الحصة (429 مع فترة تبريد تحترم `Retry-After`)، أو إيقاف النموذج (تُستبعد النماذج المتقاعدة مثل `qwen-2.5-coder-32b`)، أو انتهاء المهلة، أو رد JSON تالف. ويجب أن يطابق الرد عقداً صارماً: `vulnerability_analysis` و`patched_code` و`security_explanation` و`diff_summary`.
أما محرّك القواعد فيعمل على شجرة AST: يحوّل SQL المبني بالنصوص إلى استعلام ببارامترات، و`os.system` إلى `subprocess.run` بقائمة وسائط دون صدفة، و`eval` إلى `ast.literal_eval`، و`pickle/yaml.load` إلى `json/yaml.safe_load`، والأسرار إلى متغيرات بيئة، والمسارات الملوّثة إلى أسماء ملفات محصورة، ويضيف حواجز مصادقة وتفويض لمسارات Flask.

**الطبقة 7 – التحقق الصوري:** انظر القسم ٥.

**الطبقة 8 – RAG للاستخبارات التهديدية:** يُخزَّن كتالوج CISA KEV في ChromaDB دائم (`./data/chroma_threat_intel`). ترتيب الحصول على البيانات: **المصدر الحي ← آخر نسخة مخبأة ← لقطة حقيقية مضمّنة**، فلا يكون المخزن فارغاً ولا ينتظر الاستعلام الشبكة. الاسترجاع **هجين**: درجة BM25 للتطابق الحرفي (أسماء المنتجات والمعرّفات) مدموجة مع تشابه جيب التمام لتضمينات تجزئة محلية (دون تنزيل نموذج أو مفتاح). تُقاطَع نتائج OSV بمعرّف CVE: الإصابة تعني **استغلالاً فعلياً في الواقع** وهذا يجب أن يتقدّم على درجة CVSS في تحديد الأولويات.

**الطبقة 9 – خادم MCP:** يُنشر سجلّ الأدوات نفسه عبر بروتوكول سياق النموذج (stdio) وعبر `/api/mcp/manifest` ليتمكّن وكلاء الذكاء الاصطناعي من استدعاء الفاحصات والمُصلِح والمُحقِّق والاستخبارات كأدوات.
""",
"formal": """
### ٥. التحقق الصوري بالتفصيل (المساهمة الجوهرية)

**لماذا Z3؟** الاختبار لا يُثبت إلا وجود خلل. أما محلّل SMT فيُثبت أن **حالة المخالفة مستحيلة** في النموذج: تتحقق الخاصية إذا كانت صيغة المخالفة **غير قابلة للإشباع (UNSAT)**.

**الترميز:** لكل دالة تُبنى متغيرات منطقية `T(x)` («قد يحمل x بيانات المهاجم») بمعادلة لكل إسناد: `T(x) = OR(T(rhs)...)`. معاملات المسارات و`request.*` قيمتها `True`، والثوابت والقيم المعقَّمة والمتغيرات العامة المجهولة `False`. وتُعرَّف عائلة ثانية `NC(x)` بمعنى «غير ثابت». ينتج عن كل مصبّ **التزام إثبات**:

```
SQL:     NC(نص الاستعلام)                 يجب أن تكون UNSAT
الصدفة:  shell=True AND NC(الأمر)          يجب أن تكون UNSAT
المسار:  T(المسار) AND NOT حارس            يجب أن تكون UNSAT
الوصول:  حساس(المسار) AND NOT مصادَق       يجب أن تكون UNSAT
العدد:   عدد_العلامات != عدد_البارامترات   يجب أن تكون UNSAT (حساب صحيح)
```
`UNSAT` ← **مُثبَت**. `SAT` ← **مدحوض** ويعيد Z3 **شاهداً** (المتغيرات الملوّثة) يُرسل إلى المُصلِح كتغذية راجعة.

**البيئة المعزولة:** يُستورد الملف المُصلَح في عملية Python منفصلة (بيئة منظّفة، مجلد مؤقت، شبكة معطّلة، حدود معالج وذاكرة على POSIX، ومهلة). تُراقَب مصبّات SQL وsubprocess وeval وpickle/yaml وopen وsend_file **دون تنفيذها فعلياً**. تُرسَل حمولات هجوم حقيقية إلى كل مسار Flask وكل دالة مُصدَّرة، ويُعدّ الهجوم ناجحاً فقط إذا وصلت الحمولة إلى مصبّ بطريقة غير آمنة (علامة داخل نص SQL، أو رموز صدفة في أمر، أو `..` في مسار). وتُرسَل طلبات بلا مصادقة وبرمز مزوّر إلى المسارات المحمية، وتُقارَن الطلبات السليمة مع الأصل لكشف **التراجع الوظيفي**.

**التصحيح الذاتي:** عند فشل أي دليل تُضاف أمثلة الفشل الملموسة إلى الطلب التالي (حتى ٣ جولات) وتُحفظ أفضل نسخة.

**الشهادة:** تحوي `VerificationCertificate` تجزئة SHA-256 للشيفرة الأصلية والمُصلَحة، وكل التزام مع نتيجة Z3 وتجزئة SMT-LIB، ونتائج البيئة المعزولة قبل/بعد، ونتائج الفحص الساكن قبل/بعد، وسجل الجولات، والقيود. تجزئة الشهادة = `SHA-256(JSON قانوني)`؛ وأي تغيير في بايت واحد يكسرها (زر *Verify seal* يعيد حسابها).
الأحكام: **VERIFIED** (إثباتات + بيئة معزولة + فحص ساكن نظيفة)، **PARTIALLY_VERIFIED** (الإثباتات سليمة لكن تعذّر تشغيل البيئة المعزولة)، **FAILED**.
""",
"example": """
### ٦. مثال تطبيقي (حقن SQL)
```python
# قبل                                                     # بعد
row = conn.execute(                                       row = conn.execute(
    f"SELECT * FROM users WHERE name = '{name}'")             'SELECT * FROM users WHERE name = ?', (name,))
```
* الفحص الساكن: `CG-SQLI-001` مع تلوّث (معامل المسار ← f-string ← `execute`).
* Z3 قبل الإصلاح: الصيغة `NC(query)=True` قابلة للإشباع ← **مدحوض**، والشاهد `nc:lookup:name`.
* البيئة المعزولة قبل: ظهرت الحمولة `CGPWN' OR '1'='1` داخل نص SQL ← هجوم ناجح.
* الإصلاح: قالب ثابت + بارامتر مربوط. Z3 بعد الإصلاح: `NC(query)` غير قابلة للإشباع ← **مُثبَت**، وثابت العدد `1 == 1` مُثبَت، والحمولة تظهر الآن في **قائمة البارامترات فقط** ← يفشل الهجوم، ويبقى الطلب السليم بحالة HTTP أقل من 500.
""",
"eval": """
### ٧. التقييم على العيّنة المضمّنة (قابل للتكرار: `demo_samples/` و`tests/test_full_system.py`)
| العنصر | قبل | بعد الإصلاح الآلي |
|---|---|---|
| نتائج الفحص الساكن لـ `vulnerable_app.py` | 15 نتيجة في 7 فئات ثغرات | 0 |
| هجمات وصلت إلى مصبّ (البيئة المعزولة) | 14 | 0 |
| التزامات Z3 المدحوضة | 13 | 0 (كلها مُثبَتة) |
| درجة `vulnerable_openapi.yaml` | 9 / 100 (F) و34 نتيجة | 91 / 100 (A) |
| المكتبات (`vulnerable_requirements.txt`) | مئات الثغرات الحقيقية من OSV.dev | إصدارات الإصلاح لكل مكتبة |

كل هذه الأرقام تتحقق منها مجموعة الاختبارات الآلية فلا يمكن أن تتغير بصمت.
""",
"design": """
### ٨. قرارات الأمان والهندسة في الأداة نفسها
* **الأسرار:** تُقرأ المفاتيح من `.env` فقط ولا تُسجَّل ولا تُعاد (يُظهر `/health` حالة «مُعدّ/غير مُعدّ» فقط)، وتُخفى الأسرار المكتشفة في النتائج.
* **أقل صلاحية:** حصر مسارات الفحص في جذر محدد، وتقييد CORS، وتحديد حجم الطلبات.
* **التدهور الرشيق:** لكل اعتماد شبكي بديل (سلسلة النماذج، ذاكرة OSV، KEV حي ← مخبأ ← مضمّن).
* **لا شيفرة غير متحقَّق منها في مسار الثقة:** يُتحقق من مخرجات النموذج (المخطط، النحو، إعادة الفحص، Z3، البيئة المعزولة) قبل وصفها بأنها موثَّقة.
* **سجلّ أدوات واحد** يغذّي MCP وجسر HTTP والبيان منعاً للتباين.
""",
"limits": """
### ٩. القيود وتهديدات الصلاحية
* نموذج Z3 داخل الدالة وغير حسّاس لترتيب التنفيذ: سليم للخصائص المُرمَّزة لكنه متحفّظ (قد يعطي إنذارات كاذبة) ولا يثبت شيئاً عن المكتبات أو البرنامج كاملاً.
* البيئة المعزولة عزل على مستوى العملية وليست سجناً مُحصَّناً؛ والحمولات مجموعة صغيرة ثابتة (مكمّلة للـ fuzzing لا بديلة عنه).
* محرّك القواعد يعالج أنماطاً معروفة فقط؛ وغير المعروف يُسجَّل «غير محلول» ولا يُخمَّن. وإصلاحات التفويض هيكل «رفض افتراضي» يحتاج إلى منطق الملكية من المطوّر.
* الفحص الساكن لـ Python فقط وبدقة استدلالية (لا يتتبع التلوّث عبر الوحدات).
* إعادة حساب CVSS تشمل متجهات v3.x؛ وغيرها يرجع إلى وسم الشدّة في قاعدة البيانات.
* التضمينات المحلية معجمية (للعمل دون اتصال) فهي أضعف دلالياً من التضمينات العصبية، ويعوّض ذلك دمج BM25.
""",
"future": """
### ١٠. أعمال مستقبلية
تتبّع تلوّث بين الدوال والملفات، دعم JavaScript وJava، درجات CVSS v4، تضمينات عصبية عند توفّر الإنترنت، كائنات إثبات قابلة للتحقق في Lean/Coq، تكامل مع CI (إجراء GitHub ينتج SARIF وشهادة)، وتحليل الوصولية لترتيب ثغرات المكتبات حسب الاستخدام الفعلي.
""",
"qa": """
### ١١. أسئلة متوقعة من لجنة المناقشة (مع الإجابات)
1. **لماذا لا نثق بمخرجات النموذج اللغوي مباشرة؟** لأنها احتمالية؛ والمُحقِّق يحوّل «يبدو صحيحاً» إلى دليل قابل للفحص ويُعيد أمثلة الفشل للمقترِح.
2. **ماذا يُثبت Z3 تحديداً؟** أنه في نموذج تدفق البيانات المستخرج لا تصل قيمة ملوّثة/غير ثابتة إلى المصبّات المحددة، وأن المسارات الحسّاسة محروسة؛ أي أن صيغ المخالفة UNSAT. لا يثبت غياب كل الأخطاء.
3. **هل هذا «تحقق صوري» حقاً؟** هو تحقق صوري لخصائص أمنية على نموذج مجرّد (قائم على SMT)، ونصرّح بنطاقه في كل شهادة (حقل `limitations`).
4. **كيف تتجنبون الإنذارات الكاذبة؟** بالتعرّف على المعقِّمات وحراس المسارات، ومجموعة اختبار «آمنة» يجب أن تعطي صفر نتائج، وتعليقات `# nosec`.
5. **ماذا لو كان المفتاح خاطئاً أو تجاوز الحصة؟** يُصنَّف الخطأ ثم فترة تبريد ثم المزوّد التالي ثم محرّك القواعد؛ ولا ينهار التطبيق.
6. **لماذا SARIF؟** لأنه المعيار القياسي (OASIS) لنتائج التحليل الساكن وتستهلكه GitHub وVS Code وأنظمة CI.
7. **كيف تُحسب CVSS؟** من المتجه بالصيغ الرسمية v3.1 (الدالة `cvss3_base_score`) ومختبَرة بقيم حاسبة FIRST.
8. **لماذا الجمع بين BM25 والمتجهات؟** المعرّفات وأسماء المنتجات تحتاج تطابقاً حرفياً، والمتجهات تضيف تشابهاً تقريبياً، والتضمين المحلي يُبقي النظام مكتفياً ذاتياً.
9. **كيف يُكتشف العبث؟** تجزئة الشهادة تغطي تجزئات الشيفرة والإثباتات والنتائج؛ وتفشل إعادة الحساب عند أي تغيير. (ولإثبات الأصالة يمكن إضافة توقيع رقمي.)
10. **ما MCP ولماذا أُدرج؟** بروتوكول معياري يتيح لمساعدي الذكاء الاصطناعي استدعاء الأدوات؛ يجعل النظام قابلاً للتركيب مع منظومات الوكلاء.
11. **كيف يتوسّع النظام؟** خوادم API عديمة الحالة، مهام لكل ملف، خدمة مخزن متجهات مشتركة، وتشغيل ضمن CI.
""",
"glossary": """
### ١٢. مسرد المصطلحات
**CVE** معرّف ثغرة عام – **CVSS** درجة شدّة من 0 إلى 10 – **KEV** كتالوج CISA للثغرات المستغلّة فعلياً – **SARIF** صيغة تبادل نتائج التحليل الساكن – **SAST** اختبار أمان التطبيقات الساكن – **تحليل التلوّث** تتبّع البيانات غير الموثوقة من المصادر إلى المصبّات – **SMT/Z3** محلّل قابلية الإشباع – **UNSAT** لا يوجد مثال مضاد – **BOLA/IDOR** الوصول إلى كائنات الآخرين بتغيير المعرّف – **MCP** بروتوكول سياق النموذج – **RAG** التوليد المعزّز بالاسترجاع – **CEGIS** التركيب الاستقرائي الموجَّه بالأمثلة المضادة.
""",
}

EN["flow"] = """
### 4. End-to-end data flow
1. The user loads code / a dependency manifest / an API spec (or one-click demo samples).
2. **Detect:** SAST (AST + taint) -> findings; OSV.dev -> CVEs (+ KEV cross-check); OpenAPI auditor -> OWASP API findings.
3. **Repair:** findings + source go to the healer: Gemini -> Groq -> offline rules, producing the 4-field JSON contract and a unified diff.
4. **Prove:** Z3 checks every sink/route invariant; the sandbox fires exploits and benign requests at original and patched code.
5. **Correct:** any refutation or successful exploit becomes feedback for the next iteration (max 3).
6. **Certify:** the best candidate is sealed with SHA-256 and shown with a side-by-side diff, proofs and before/after metrics.
"""
AR["flow"] = """
### ٤. مسار البيانات من البداية إلى النهاية
1. يحمّل المستخدم شيفرة أو ملف مكتبات أو مواصفة API (أو عيّنات العرض بنقرة واحدة).
2. **الاكتشاف:** الفحص الساكن (AST + تلوّث) ← النتائج؛ OSV.dev ← الثغرات (مع مقاطعة KEV)؛ مدقّق OpenAPI ← نتائج OWASP API.
3. **الإصلاح:** تُرسل النتائج والشيفرة إلى المُصلِح: Gemini ← Groq ← القواعد دون اتصال، فيُنتج عقد JSON بأربعة حقول وفرقاً موحّداً.
4. **الإثبات:** يفحص Z3 كل التزام لكل مصبّ/مسار، وتُطلق البيئة المعزولة هجمات وطلبات سليمة على الأصل وعلى النسخة المُصلَحة.
5. **التصحيح:** أي دحض أو هجوم ناجح يصير تغذية راجعة للجولة التالية (حتى 3).
6. **التوثيق:** تُختم أفضل نسخة بـ SHA-256 وتُعرض مع الفرق جنباً إلى جنب والإثباتات ومقاييس قبل/بعد.
"""
