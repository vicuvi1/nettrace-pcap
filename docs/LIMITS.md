# What it cannot do

**In the traffic**

- It cannot read encrypted traffic. It uses names, times, sizes and certificates. With TLS 1.3, certificates are hidden as well.
- Encrypted Client Hello hides the name of a site. The tool then uses the name from the DNS lookup. If DNS is encrypted too, only the address is left.
- It ignores UDP and QUIC, except for DNS and for counting. A control channel over QUIC would be missed.
- It only treats private IPv4 and IPv6 addresses as "inside". Networks that use public addresses for their computers are not supported.
- Slow malware is easy to miss. Eight or more regular gaps are needed before calls count as "on a timer".

**In the rules**

- `nettrace/known.txt` lists common services such as Microsoft and Google. They get almost no points, so an attacker who uses them is hard to see.
- A large download just before the first strong sign is reported as a possible source. Sometimes it is a normal site, such as a government page in the case 2026-02-28.
- It does not look for the full name of a user. Four of the six held-back answer sheets give one, and each counts as a miss.
- "Was data taken?" only looks at the amount. A few stolen passwords fit in a few kilobytes.

**In the test**

- Six marked cases are few. One case more or less changes the result a lot.
- All cases come from one author and mostly show one infected Windows computer. Spreading between computers has only been tested with made-up logs.
- The normal traffic is from 2011 and 2013, lasts 5 minutes each time, and was used while tuning the rules. A modern, busy network would give more false alarms.
- The Suricata rules are from December 2026, newer than every recording.
- The answers were copied by hand from the answer sheets. Five sheets have a mistyped address. Each correction is written down in `answers.json` and can be checked against the logs.
- Older cases have been discussed online for years. The AI that helped build this may have seen them. That is why the conclusions come from fixed rules that anyone can rerun, and why the marked test uses the newest cases.
