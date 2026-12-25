# How the test was done

The rules were built on five practice cases and two recordings of normal traffic.
Then they were frozen and run once on seven newer cases.

1. **Practice.** For each practice case, the tool wrote its conclusion and it was committed before the answer page was opened (`first-conclusion.json`). Then the rules were improved.
2. **Freeze.** This commit. `nettrace/detect.py`, `hosts.py`, `known.txt` and `conclude.py` do not change between here and the marking.
3. **Held-back test.** The seven cases marked `"role": "held back"` are the newest exercises on the site. At the time of the freeze, nobody had downloaded their recordings or opened their answers for this project. Each conclusion is committed before its answer page is opened.
4. **Marking.** Answers are copied by hand from the published answer sheets into `answers.json`. `python3 -m nettrace score` compares the two. The result is published, good or bad.

If a held-back case crashes the tool, the crash is the result for that case.

## Proof of the order

Each step is its own commit, so the order can be checked on GitHub.

| Commit | What it holds |
|---|---|
| [`1be9bf6`](https://github.com/vicuvi1/nettrace-pcap/commit/1be9bf6), [`f0b1288`](https://github.com/vicuvi1/nettrace-pcap/commit/f0b1288) | First conclusions for the practice cases |
| [`fedf522`](https://github.com/vicuvi1/nettrace-pcap/commit/fedf522) | The frozen rules and the list of held-back cases |
| [`c0e4b47`](https://github.com/vicuvi1/nettrace-pcap/commit/c0e4b47) | Conclusions for the held-back cases |
| [`fe5a770`](https://github.com/vicuvi1/nettrace-pcap/commit/fe5a770) | The published answers, and the marks |
| [`3f154f6`](https://github.com/vicuvi1/nettrace-pcap/commit/3f154f6) | Two fixes made after seeing the answers |

A commit shows the order, not what someone looked at. You have to trust that no answer was opened early.

## Results

| | Cases marked | Infected computer named | Answers found |
|---|---|---|---|
| **Held back, frozen rules** | 6 | 6 | **37 of 45** |
| Held back, frozen rules, without Suricata | 6 | 4 | 21 of 45 |
| Held back, after the fixes (not a fair test) | 6 | 6 | 38 of 45 |
| Practice, first try | 5 | 5 | 28 of 44 |
| Practice, after improving the rules (not a fair test) | 5 | 5 | 37 of 44 |

The seventh held-back case, "It's a Trap!", has no published answers, so it could not be marked.

**The eight answers the frozen rules did not find**

| Case | Missed | Why |
|---|---|---|
| 2026-01-31 | Two later control servers | Encrypted, normal names, short visits, no alert |
| 2026-10-01 | Control server `195.63.128[.]106` | Unknown traffic on port 443 was skipped. Fixed later |
| 2026-11-10 | Script site `vericheckusgo[.]com` | Only listed as a lead, because it sent just 16 KB |
| Four cases | The user's full name | The tool does not look for it |

## Normal traffic

`python3 tools/control.py` downloads two public recordings and runs the tool on them.

| Recording | Computers | Called infected | Warnings |
|---|---|---|---|
| bigFlows, 2013, a real private network | 118 | 0 | 3 |
| smallFlows, 2011, a mix made for testing | 4 | 0 | 2 |

An early version of the rules called two of the 118 computers infected and gave 99 warnings, mostly because of Flash video. The rules were changed because of this recording, so the zero is not a fair test either.
