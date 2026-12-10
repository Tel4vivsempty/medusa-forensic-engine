# TEL4VIV v0.4 — consolidation candidate

No registered project is automatically enabled. No private evidence is included.
This is a development candidate, not a production release.

| Workstream | Acceptance |
| --- | --- |
| Jessa | Existing explain preserved; ground validates structured local observations, not an LLM session. |
| Offline | Smoke tests pass; full module inventory and physical airplane-mode tests remain required. |
| Crypto | Local case digest matches independently retained expected hash; alerts never prove fraud. |
| Privacy | Index gate and secret scan pass before any push; inspect historical commits separately. |
| Distribution | Clean Termux and Linux installation smoke passes; signed source release and documentation reviewed. |
| Monetization | Keep Apache-2.0 core available; validate demand for paid setup, training, support and authorized audits. |

## Local usage

From the repository root with Python 3 and Git already installed:

    export PATH="$PWD/bin:$PATH"
    tel4viv status
    tel4viv offline smoke
    tel4viv privacy check
    tel4viv jessa ground --input /path/to/local-observations.json
    tel4viv crypto verify --case /path/to/case.json --sha256 EXPECTED_SHA256

Jessa input schema: observations (document ID to criterion to boolean) and claims
(list of objects with documento and afirmacion). Missing observations remain
insufficient evidence. Keep input outside the repository.

Crypto case schema: tel4viv.crypto.case.v1. Expected digest must come from a
trusted, independently retained manifest. A matching digest is not proof of origin.

Before staging or pushing, review git status and the staged diff locally.
Run the privacy check and a local secret scanner such as gitleaks.
Never stage private evidence, captures or archives. The gate cannot prove
absence of encoded media, sensitive text or past leaks. No automatic publication.

## Distribution and commercial pilot

Use the launcher directly from a reviewed source checkout. Existing installer is
unchanged and may require network access. No Play Store package yet.
First pilot: three consenting users, local-only demo, synthetic examples.
Illustrative starting prices (MXN, not market-validated): 500 setup/training,
1500 basic authorized audit with scope agreed in writing, 300 monthly support.
Do not promise forensic conclusions, fraud proof, or certification.
Measure successful installs, time to first verified result, and paid conversions.
No telemetry without explicit consent.
