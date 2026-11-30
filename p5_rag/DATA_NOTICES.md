# Knowledge-data attribution and source terms

The knowledge text is a short P5 adaptation/paraphrase of authoritative guidance. It is not an official OWASP/MITRE publication, endorsement, comprehensive taxonomy or scan diagnosis. Source titles, stable source IDs, official page URLs, relevant sections and retrieval metadata are preserved in `data/sources.json` and in retrieval citations. No complete source page or verbatim explanatory body excerpt is stored.

The original P5 curated knowledge text in `data/entries.json` is provided under [Creative Commons Attribution-ShareAlike 4.0 International](https://creativecommons.org/licenses/by-sa/4.0/), retaining the upstream notices below. This statement concerns the knowledge text; it does not relicense teammates' code or the rest of the repository. P5 changes include summarization, topic selection, synthetic examples/aliases, verification adaptations and explicit uncertainty limits. Publication/update dates are not invented; the recorded review date is 22 November 2026.

## OWASP

- OWASP Cheat Sheet Series contributors: source guidance under **CC BY-SA 4.0**, confirmed in the [project license](https://github.com/OWASP/CheatSheetSeries/blob/master/LICENSE.md). Cite the individual official cheat-sheet page from the registry, credit the contributors, indicate adaptations and retain the share-alike terms when redistributing adapted guidance.
- OWASP Top 10 Team: category references under **CC BY 3.0 Unported**, as shown in the footer of the [2025 category pages](https://top10.owasp.org/2025/A01_2025-Broken_Access_Control/). The registry preserves individual category URLs and edition-specific identifiers. No category statistics or complete mappings table is copied.

## MITRE CWE

Copyright © The MITRE Corporation. CWE is a trademark of The MITRE Corporation. Definition titles/identifiers and short paraphrases are attributed to the corresponding official definition pages in the source registry. The governing [CWE Terms of Use](https://cwe.mitre.org/about/termsofuse.html) were reviewed on 22 November 2026.

The permission notice below is reproduced as required by those terms:

> CWE™ is free to use by any organization or individual for any research, development, and/or commercial purposes, per these CWE Terms of Use. Accordingly, The MITRE Corporation hereby grants you a non-exclusive, royalty-free license to use CWE for research, development, and commercial purposes. Any copy you make for such purposes is authorized on the condition that you reproduce MITRE’s copyright designation and this license in any such copy. CWE is a trademark of The MITRE Corporation.

The information is supplied on an “as is” basis under the linked source disclaimers. Review the current upstream terms before broader redistribution. Related CWE references describe curated knowledge topics and do not assert a CWE classification for any imported finding.

## Response-depth review — 22 November 2026

The SQL injection, IDOR, SSRF and XSS entries were re-reviewed and expanded in
place. Stable topic and existing claim indices retain their subject; additional
claims are appended. CWE/OWASP mappings are unchanged, and no mapping is assigned
to a finding. Short original paraphrases now cover reasoning, implementation
boundaries and derived authorized-lab verification steps. Source review sections
and notes in `data/sources.json` record this pass; publication/update dates remain
unknown, not inferred from the retrieval date.

Two short code excerpts are now retained under the existing CC BY-SA 4.0 notice:
- `kb.injection.sql:remediation:3`: three lines from OWASP's JDBC prepared-statement
  example in [Basic SQL injection](https://cheatsheetseries.owasp.org/cheatsheets/SQL_Injection_Prevention_Cheat_Sheet.html#basic-sql-injection).
  The surrounding SELECT and application setup are omitted; the text explicitly
  states that the query, connection and value already exist. This avoids treating
  a credential-like field name in the longer example as acceptable prompt data.
- `kb.injection.xss:remediation:2`: one `textContent` assignment from OWASP's
  [Safe Sinks](https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html#safe-sinks).
  Ordinary-element, original-text and script/style limitations are retained.

These are credited source illustrations, not executable tools, scan payloads or
complete drop-in application implementations. No model-generated examples were
added. The existing redaction and suspicious-instruction checks run unchanged on
all curated claims before they can enter model context.
