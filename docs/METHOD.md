# How the test was done

The rules were built on five practice cases and two recordings of normal office traffic.
Then they were frozen and run once on seven newer cases.

1. **Practice.** For each practice case, the tool wrote its conclusion and it was committed before the answer page was opened (`first-conclusion.json`). Then the rules were improved.
2. **Freeze.** This commit. `nettrace/detect.py`, `hosts.py`, `known.txt` and `conclude.py` do not change between here and the marking.
3. **Held-back test.** The seven cases marked `"role": "held back"` are the newest exercises on the site. At the time of the freeze, nobody had downloaded their recordings or opened their answers for this project. Each conclusion is committed before its answer page is opened.
4. **Marking.** Answers are copied by hand from the published answer sheets into `answers.json`. `python3 -m nettrace score` compares the two. The result is published, good or bad.

If a held-back case crashes the tool, the crash is the result for that case.
