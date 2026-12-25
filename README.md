# nettrace

**nettrace reads a recording of network traffic and shows which computer is infected, who it talked to and why that looks wrong, so an analyst can check the evidence instead of searching thousands of connections by hand.**

[Project page](https://vicuvi1.github.io/nettrace-pcap/) | [Five examples](docs/EXAMPLES.md) | [How it was tested](docs/METHOD.md) | [Limits](docs/LIMITS.md)

<picture>
  <source media="(max-width: 600px) and (prefers-color-scheme: dark)" srcset="docs/img/calls-mobile-dark.png">
  <source media="(max-width: 600px)" srcset="docs/img/calls-mobile-light.png">
  <source media="(prefers-color-scheme: dark)" srcset="docs/img/calls-dark.png">
  <img src="docs/img/calls-light.png" width="900" alt="Report page. Headline: DESKTOP-5OMVI3L is infected. Below it, a chart of who the computer called over two hours. The top row, 93.152.209.36, is marked pink and has evenly spaced lines from start to end. Four other servers are marked yellow and were called only at the beginning. The last row shows 50 other servers.">
</picture>

<sub>**The computer's phone bill.** Look at the pink row: one call every minute for two hours. Nobody browses like that. The yellow rows are where the infection may have started.</sub>

> **The malware traffic is real, but nobody was harmed.** The recordings come from the test networks of [malware-traffic-analysis.net](https://www.malware-traffic-analysis.net), not from victims. This project was built with AI assistance.

## What it proves in 30 seconds

The rules were frozen. Then the tool ran once on the newest recordings, and each conclusion was saved before the published answers were opened.

- **It named the infected computer in 6 of 6 new cases,** with the right user account and hardware address each time.
- **It found 37 of 45 published answers,** such as control servers and file hashes.
- **It called 0 of 118 computers infected** in a recording of normal traffic, and gave 3 warnings. That recording was also used to tune the rules.
- **Its weak spot: it leans on Suricata,** a free tool that knows many attacks. Without it, nettrace found only 4 of the 6 computers and 21 of the 45 answers.

<details>
<summary>Check these numbers yourself</summary>

With Suricata, then without:

```console
$ python3 -m nettrace score --first --brief cases/2026-*
2026-01-31: 5 of 8 found, 0 only as a lead, 3 missed
2026-02-28: 5 of 6 found, 0 only as a lead, 1 missed
2026-08-09: 10 of 11 found, 0 only as a lead, 1 missed
2026-09-11: 5 of 6 found, 0 only as a lead, 1 missed
2026-10-01: 6 of 7 found, 0 only as a lead, 1 missed
2026-11-10: 6 of 7 found, 1 only as a lead, 0 missed
infected computer named in 6 of 6 cases, 0 wrongly called infected
total: 37 of 45 found, 1 only as a lead, 7 missed
```

```console
$ python3 -m nettrace score --first-no-alerts --brief cases/2026-*
2026-01-31: 0 of 8 found, 0 only as a lead, 8 missed
2026-02-28: 5 of 6 found, 0 only as a lead, 1 missed
2026-08-09: 4 of 11 found, 5 only as a lead, 2 missed
2026-09-11: 0 of 6 found, 0 only as a lead, 6 missed
2026-10-01: 6 of 7 found, 0 only as a lead, 1 missed
2026-11-10: 6 of 7 found, 1 only as a lead, 0 missed
infected computer named in 4 of 6 cases, 0 wrongly called infected
total: 21 of 45 found, 6 only as a lead, 18 missed
```
</details>

## One case, start to finish

**The input.** A recording of two hours of traffic from November 2026. nettrace has already turned it into text logs.

```console
$ python3 -m nettrace analyse --brief cases/2026-11-10
INFECTED  DESKTOP-5OMVI3L  (10.11.10.147)
  user        edward.winslow
  hardware    00:12:f0:e5:17:43
  first sign  2026-11-10 18:22:07 UTC
  data taken  No large upload seen. 61 KB went to the suspicious servers. That is enough
              for stolen passwords or small files, so theft is not ruled out.

MEDIUM (3 points)  10.11.10.147 -> crownherliving[.]com  port 443
MEDIUM (3 points)  10.11.10.147 -> manageradsforsites[.]com  port 443
MEDIUM (3 points)  10.11.10.147 -> www[.]python[.]org  port 443
MEDIUM (4 points)  10.11.10.147 -> 96[.]62[.]224[.]200  port 80
HIGH (11 points)  10.11.10.147 -> 93[.]152[.]209[.]36  port 443

50 other outside servers were checked and stayed under 3 points.
```

**What it found.** The computer `DESKTOP-5OMVI3L`, used by `edward.winslow`, is under someone's remote control.

**The evidence.** Every reason adds points. This server got 11, and 5 is enough to call the computer infected:

<picture>
  <source media="(max-width: 600px) and (prefers-color-scheme: dark)" srcset="docs/img/bill-mobile-dark.png">
  <source media="(max-width: 600px)" srcset="docs/img/bill-mobile-light.png">
  <source media="(prefers-color-scheme: dark)" srcset="docs/img/bill-dark.png">
  <img src="docs/img/bill-light.png" width="900" alt="The itemised bill for 93.152.209.36, 11 points. Reasons: the program calls itself NetSupport Manager, a remote-control tool, 3 points. It called every 60 seconds, 125 times, 3 points. Plain web traffic on port 443, 2 points. Suricata alerts, 2 points. A bare address instead of a name, 1 point. Each reason has an innocent explanation and a next check.">
</picture>

<sub>**One finding, itemised.** Notice "Could be innocent" under every reason. NetSupport is a legal tool, so the report says to ask IT first.</sub>

**What to do next.** Take the computer off the network but leave it on. Block the pink server. Check the yellow ones first: `python.org` is on the list because the computer downloaded Python from it 15 seconds before the first call.

**Was it right?** Yes. The published answers name the same computer, user and server, and the same first second: 18:22:07 UTC. The frozen rules gave the same verdict. One yellow name was unreadable then, and was fixed later.

## Two-minute walkthrough

For a demo or an interview. Run `python3 -m nettrace report cases/2026-11-10`, open the page and follow along.

1. **The question (15 seconds).** "We have two hours of network traffic. Is a computer infected, and which one?"
2. **The picture (25 seconds).** Point at the pink row. "This computer called the same address every 60 seconds, 125 times. That is a program, not a person."
3. **The bill (30 seconds).** Scroll to the points. "No single reason proves it. Together they do. Next to each one is an innocent explanation and what I would check."
4. **The start (15 seconds).** Point at the yellow rows. "Just before, it downloaded large files from sites that are not on my list of well-known ones. That is where I would look next."
5. **The marks (15 seconds).** Scroll to the table. "The tool's conclusion was saved before the published answers were opened. Then it was marked."
6. **The honest part (20 seconds).** "In another case it missed a control server, because the rules ignored unknown traffic on web ports. The miss was published first, then fixed. I built this with an AI assistant, and I can explain how each part works."

<picture>
  <source media="(max-width: 600px) and (prefers-color-scheme: dark)" srcset="docs/img/demo-mobile-dark.gif">
  <source media="(max-width: 600px)" srcset="docs/img/demo-mobile-light.gif">
  <source media="(prefers-color-scheme: dark)" srcset="docs/img/demo-dark.gif">
  <img src="docs/img/demo-light.gif" width="900" alt="Recording: the analyse command runs in a terminal and names the infected computer, then the report opens in a browser and scrolls from the calls to the itemised bill and the marks.">
</picture>

<sub>**From command to answer.** A recording of the real tool, with pauses for reading.</sub>

## Run it

You need Python 3.10 or newer. There is nothing to install, and no dangerous file to download.

```bash
git clone https://github.com/vicuvi1/nettrace-pcap.git && cd nettrace-pcap
```

```bash
python3 -m nettrace report cases/2026-11-10
```

Then open `out/2026-11-10.html` in a browser.

<details>
<summary>Use your own recording</summary>

This needs Docker. Zeek and Suricata run in containers without network access.

```bash
python3 -m nettrace extract my-recording.pcap out/mine
```

```bash
python3 -m nettrace report out/mine
```

Add `--rules emerging-all.rules` to the first command to use the free [Emerging Threats rules](https://rules.emergingthreats.net/open/). Only examine traffic you are allowed to see: recordings can hold passwords and private data.
</details>

<details>
<summary>Repeat everything from the original recordings</summary>

The recordings can contain live malware, so they are not in this repository. Do this only in a virtual machine you can throw away:

```bash
python3 -m nettrace fetch cases/2026-11-10
```

```bash
python3 -m nettrace extract .work/pcaps/2026-11-10.pcap out/again
```

The download is checked against a stored SHA-256 hash. The alerts will differ, because the Suricata rules change every day.

[GitHub Actions](https://github.com/vicuvi1/nettrace-pcap/actions) reruns every stored case and every example on this page on each push. It also downloads the normal traffic and fails if any computer in it is called infected.
</details>

## How it works

<picture>
  <source media="(max-width: 600px) and (prefers-color-scheme: dark)" srcset="docs/img/how-it-works-mobile-dark.png">
  <source media="(max-width: 600px)" srcset="docs/img/how-it-works-mobile-light.png">
  <source media="(prefers-color-scheme: dark)" srcset="docs/img/how-it-works-dark.png">
  <img src="docs/img/how-it-works-light.png" width="900" alt="Diagram with three boxes. 1, Record to text: Zeek and Suricata read the recording in containers without network access. 2, Add up the reasons: each outside server gets points for odd behaviour. 3, Conclude and mark: write the report, then compare it with answers published by someone else.">
</picture>

<sub>**The dangerous part stays in a box.** Only text logs leave it, and those are what this repository stores.</sub>

- **Points, not single alarms.** Odd things happen all day on a normal network. A server is reported at 3 points, and the computer is called infected at 5.
- **It looks back.** Once a strong sign is found, large downloads from unknown sites in the 5 minutes before it are reported too.
- **Safe to read.** Dangerous addresses are written like `evil[.]example`, so nobody opens one by accident.

| Folder | What is in it |
|---|---|
| `nettrace/` | The tool: extraction, rules, conclusions, report pages |
| `cases/` | 12 cases: logs, first and current conclusions, published answers |
| `controls/` | Two recordings of normal traffic: where to get them and what is expected |
| `docs/`, `tools/` | Documentation, the check on normal traffic, and the script that takes the pictures |
| `tests/` | Tests for the rules, the cases and this page |

## More to look at

<picture>
  <source media="(max-width: 600px) and (prefers-color-scheme: dark)" srcset="docs/img/marks-mobile-dark.png">
  <source media="(max-width: 600px)" srcset="docs/img/marks-mobile-light.png">
  <source media="(prefers-color-scheme: dark)" srcset="docs/img/marks-dark.png">
  <img src="docs/img/marks-light.png" width="900" alt="Table from the report of the case Natureforce. Infected computer, hardware address, computer name, user account, download server and program file hash were found. The control server 195.63.128.106 was missed, with the note: found since, after a fix.">
</picture>

<sub>**Marked like an exam.** This is the case with the missed control server. The first result stays on the page, even though the rule was fixed later.</sub>

## Limitations

- **It cannot read encrypted traffic.** It sees who was called, when and how much, but not what was said.
- **It trusts big names.** Malware that hides behind Microsoft, Google or GitHub is hard for it to notice.
- **It was tested on small test networks,** mostly with one infected computer each. A company network is far busier.
- **The Suricata rules are newer than the recordings.** An analyst on the day of the attack would have had fewer alerts.
- **The practice cases are from 2024 and January 2025,** and the AI that helped build this may have read about them. The marked test uses newer cases, the last from November 2026.

[All known limits](docs/LIMITS.md)

## Credits and licences

- **Recordings and answers:** Brad Duncan, [malware-traffic-analysis.net](https://www.malware-traffic-analysis.net). The recordings are not copied here.
- **Normal traffic:** sample captures of the [tcpreplay](https://github.com/appneta/tcpreplay) project.
- **Tools:** [Zeek](https://zeek.org) and [Suricata](https://suricata.io), run from their Docker images. Two small Suricata settings files are included under its GPLv2 licence.
- **Rules:** [Emerging Threats Open](https://rules.emergingthreats.net). Only the names of rules that matched are stored.
- **Font:** Archivo, under the [SIL Open Font License](nettrace/page/ARCHIVO-LICENSE.txt).
- **This project's own code:** [MIT licence](LICENSE). The font, the two Suricata files and the published answers keep their own terms.
