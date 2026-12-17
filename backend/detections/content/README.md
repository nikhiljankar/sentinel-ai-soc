# Imported detection content

`sigma_rules.json` holds rules converted from the **SigmaHQ** community repository
(https://github.com/SigmaHQ/sigma, commit `f4a212d`) by `tools/detections/sigma_import.py`
(converter: `backend/detections/sigma.py`).

- Selection: Windows and Linux `process_creation` rules, status `stable` or `test`, level `high` or `critical`;
  559 of 1,316 converted. Every refused rule has a reason in the import report (mostly lower levels or
  experimental status; also fields SENTINEL does not collect such as `Hashes`/IMPHASH, and the `base64offset` modifier).
- Licence: the Sigma rules are distributed under the **Detection Rule License (DRL) 1.1**
  (https://github.com/SigmaHQ/Detection-Rule-License). Attribution is kept per rule in `origin`
  (Sigma rule id, author(s), licence and the source file link) and shown on the Rules page.
- Re-import (e.g. to update): clone SigmaHQ, then
  `backend/.venv/bin/python tools/detections/sigma_import.py --root <sigma> --input <sigma>/rules/windows/process_creation --input <sigma>/rules/linux/process_creation`
  and run the test suite.
