# Risk scoring

Formula version **1.0**, implemented in [`backend/app/risk.py`](../backend/app/risk.py).

The risk score ranks CVEs from 0 to 100 by how soon they deserve attention. It combines how severe a CVE is (CVSS), how likely it is to be exploited (EPSS) and whether it already has been (CISA KEV).

**It is a heuristic, not a probability.** A score of 80 doesn't mean an 80% chance of being exploited; the weights are a judgement and haven't been calibrated against real incidents. For an actual probability estimate, use the EPSS value. The score also knows nothing about your own systems, such as whether you use the affected product or expose it to the internet.

## Formula

```text
base  = 50 × (CVSS ÷ 10) + 50 × √EPSS
score = base                 if not in KEV
score = 80 + 0.2 × base      if in KEV
```

The score is rounded to one decimal place, with halves rounded up.

- **Equal weights:** a severe flaw nobody exploits and a mild one that everybody does are both middling priorities. Only a CVE that is high on both scores near 100.
- **Square root of EPSS:** most EPSS values are tiny. Of the CVEs stored on 2026-12-29, 95% were below 0.013. Without the square root, a 10% chance of exploitation, which is unusually high, would add 5 points instead of 16.
- **KEV escalation:** exploitation is confirmed, so these CVEs always score at least 80. The rest of the range keeps them in order. As a result, a moderate CVE in KEV can outrank a critical one that isn't.

## Inputs

| Input | Range | Source column |
|---|---|---|
| `cvss_score` | 0 to 10 | `cves.cvss_score` |
| `epss_probability` | 0 to 1 | `cves.epss_probability` |
| `known_exploited` | true or false | `cves.known_exploited` |

Any of them can be `None`, meaning unknown. A value outside its range is an error rather than being adjusted to fit, so a score can't fall outside 0 to 100.

CVSS versions are treated alike, although their scores aren't strictly comparable. The formula doesn't look at a CVE's status, so leave out CVEs that NVD has rejected.

## Result

| Field | Meaning |
|---|---|
| `score` | 0.0 to 100.0, or `None` if too little is known |
| `missing` | The unknown inputs: any of `cvss`, `epss` and `kev`. If it isn't empty, show the score as incomplete |
| `version` | The formula version that produced the score |

## Missing inputs

Unknown is not zero: treating it as zero would hide new CVEs that haven't been assessed yet.

| Missing | What happens |
|---|---|
| CVSS | 5.0 is assumed, the middle of the scale |
| EPSS | 0.005 is assumed, close to the median of the stored CVEs (0.0045) |
| CVSS and EPSS, in KEV | Both are assumed |
| CVSS and EPSS, not in KEV or not checked | No score, as it would be based only on assumptions |
| KEV not checked yet | Scored as not in KEV |

Every missing input is listed in `missing`.

## Examples

| CVSS | EPSS | KEV | Score | Missing |
|---|---|---|---|---|
| 0.0 | 0 | no | 0.0 | |
| 5.3 | 0.001 | no | 28.1 | |
| 9.8 | 0.003 | no | 51.7 | |
| 9.8 | 0.1 | no | 64.8 | |
| 5.3 | 0.9 | no | 73.9 | |
| 9.8 | 0.95 | no | 97.7 | |
| 10.0 | 1 | no | 100.0 | |
| 0.0 | 0 | yes | 80.0 | |
| 5.3 | 0.001 | yes | 85.6 | |
| 10.0 | 1 | yes | 100.0 | |
| unknown | 0.01 | no | 30.0 | cvss |
| 7.5 | unknown | no | 41.0 | epss |
| 7.5 | 0.01 | unknown | 42.5 | kev |
| unknown | unknown | yes | 85.7 | cvss, epss |
| unknown | unknown | no | none | cvss, epss |
| unknown | unknown | unknown | none | cvss, epss, kev |

The tests read this table, so it can't drift from the code.

## Changing the formula

Update `FORMULA_VERSION`, this page and its examples together.
