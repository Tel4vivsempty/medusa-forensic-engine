# MEDUSA Meta Audit

Offline, read-only classification of manually transcribed screenshot observations. No Meta API, credentials, scraping, network requests or account modifications. Internal error labels are not vendor codes.

```sh
python medusa_meta.py case_redacted.json
python -m unittest -v
```

The example is entirely synthetic and contains no real account data. The module validates selected fields and applies deterministic rules; it does not extract data from screenshots, independently authenticate their contents, establish compromise or resolve the provider's restriction. A visible disabled notice supports only the reported state. An unspecified IP cannot establish an actor. The most recent dated login visible in the supplied screenshots is not necessarily the actual last login. Human review remains required.

Review public changes and run the repository's secret/privacy gate before publication. Never commit source screenshots, email addresses, profile identifiers, tokens, recovery codes, raw IP logs or private manifests.
