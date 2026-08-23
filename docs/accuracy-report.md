# Controlled Accuracy Evaluation

## Scope

This evaluation measures only the deterministic version/product matcher against the synthetic controlled dataset in `src/test/resources/accuracy-dataset.csv`. It is **not** a claim about universal or real-world scanner accuracy.

The dataset intentionally contains:

- known affected versions;
- known patched versions;
- an unrelated product;
- an unknown version caused by an incomplete banner;
- a vendor-backport scenario;
- versions inside and outside affected ranges.

## Results

| Metric | Value |
|---|---:|
| Cases | 8 |
| True positives | 3 |
| True negatives | 3 |
| False positives | 1 |
| False negatives | 1 |
| Precision | 75% |
| Recall | 75% |
| F1 score | 75% |
| False-positive rate | 25% |
| False-negative rate | 25% |

The test is executable as `AccuracyEvaluationTest` and fails if these measured values change unexpectedly.

## Why the intentional errors matter

The false positive represents a vendor that backported a fix without changing the upstream-looking version. The scanner cannot prove the package is vulnerable from that version alone, so reports contain this warning:

> The detected version may appear affected according to upstream version information. Vendors may backport security fixes without changing the displayed version. Manual verification against the vendor advisory is recommended.

The false negative represents vulnerable software with an incomplete banner and no detectable version. The scanner returns insufficient evidence rather than inventing a version.

Even if this small dataset ever produces 100%, that would apply only to this dataset. Real networks, modified packages, changing CVE data, CPE ambiguity, hidden banners, filtering, and vendor patch practices prevent a defensible 100% real-world accuracy claim.
