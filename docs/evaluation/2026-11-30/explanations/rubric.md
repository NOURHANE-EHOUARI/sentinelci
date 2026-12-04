# Explanation rubric (B8)

**25 explanations rated** on 4 yes/no criteria, by two people and an LLM judge (gemma4:12b-it-qat).

| Criterion | Question |
|---|---|
| correct | The summary and the impact describe the weakness this finding is about (the right flaw in the right component), not another one. |
| grounded | Every file, package, version, CWE, CVE and URL the explanation names is in what it was given (the finding, the code or the references shown): nothing is invented. |
| fix | Doing what fix_guidance says would remove this finding without breaking what the code is for. |
| clear | A developer who has not seen the scanner's output understands what to change and why. |

Pass rate (share of explanations rated yes):

| Rater | correct | grounded | fix | clear |
|---|---|---|---|---|
| hiba | 100% | 88% | 96% | 100% |
| nourhane | 100% | 84% | 100% | 100% |
| judge | 100% | 100% | 100% | 100% |

Cohen's kappa (Landis and Koch's names; undefined when both raters give one answer to every item):

| Pair | correct | grounded | fix | clear | pooled |
|---|---|---|---|---|---|
| hiba vs nourhane | undefined | 0.17 (slight) | 0.00 (slight) | undefined | 0.22 (fair) |
| hiba vs judge | undefined | 0.00 (slight) | 0.00 (slight) | undefined | 0.00 (slight) |
| nourhane vs judge | undefined | 0.00 (slight) | undefined | undefined | 0.00 (slight) |

pooled: the four criteria's answers as one sequence of 4 x 25 items. It is not the mean of the per-criterion kappas, and a criterion with an extreme pass rate weighs on it.

The judge is gemma4:12b-it-qat, a local model: if it also wrote the explanations, it may favour them.
