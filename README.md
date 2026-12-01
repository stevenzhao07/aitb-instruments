# AITB instruments (public mirror)

Read-only mirror of the instrument side of AITB (Assurance Instrument Test Bench), so that an outside
party can fetch the bytes and run the checks without any credential.

Languages: **English (this page)** | [Chinese (Simplified)](README.zh-CN.md) - machine-translated, may lag behind this page. No browser translation needed, but if you prefer, any translator will work: this page loads no scripts and no external resources, so translating it cannot be broken by anything.

Here: the second implementation (`tools/node_verifier/verify.mjs`), coverage/metachecks, completeness
requirements N1-N8 (`presets/completeness-requirements.json`), the promotion receipt (`tools/vpb_receipt.py`),
and the presets that drive them.

Not here: any conformance corpus, any credential, any machine inventory, any local path.
The private working repository stays private; these files mirror `stevenzhao07/aitb-bench@cc87dc3`.

Status: the corpus candidate (67 cases) is not published. A pass in this format means only
"within the observed evidence boundary no violation was detected"; it says nothing about whether
the recorded inputs were true, or that any real-world outcome followed.

License: no licence grant yet. Reading and verification are permitted; reuse is not granted
until the owner states otherwise.
