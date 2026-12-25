# Five examples

Each one starts from logs in this repository, so you can run it without downloading anything dangerous.
A test reruns every command on this page and fails if the output changes.

1. [A fake Google Authenticator](#1-a-fake-google-authenticator)
2. [A computer that calls home every minute](#2-a-computer-that-calls-home-every-minute)
3. [Wrong: it missed a control server](#3-wrong-it-missed-a-control-server)
4. [Wrong: it called Windows Update malware](#4-wrong-it-called-windows-update-malware)
5. [It finds nothing on an infected computer](#5-it-finds-nothing-on-an-infected-computer)

## 1. A fake Google Authenticator

**The situation.** A coworker searched for Google Authenticator, clicked an advert and installed something else. This was a practice case.

```console
$ python3 -m nettrace analyse --brief cases/2025-01-22
INFECTED  DESKTOP-L8C5GSJ  (10.1.17.215)
  user        shutchenson
  hardware    00:d0:b7:26:4a:74
  first sign  2025-01-22 19:45:56 UTC
  data taken  No large upload seen. 417 KB went to the suspicious servers. That is
              enough for stolen passwords or small files, so theft is not ruled out.

MEDIUM (3 points)  10.1.17.215 -> authenticatoor[.]org  port 443
HIGH (20 points)  10.1.17.215 -> 5[.]252[.]153[.]241  port 80
MEDIUM (3 points)  10.1.17.215 -> master16[.]teamviewer[.]com  port 80
HIGH (7 points)  10.1.17.215 -> 45[.]125[.]66[.]32  port 2917
HIGH (5 points)  10.1.17.215 -> 45[.]125[.]66[.]252  port 443

99 other outside servers were checked and stayed under 3 points.
```

**How to read it.** Start with the first line: which computer, whose account. Then read the servers from top to bottom, because they are in order of time.

- `authenticatoor[.]org` came first and sent 2.2 MB. Note the double "o": this is the fake site.
- `5[.]252[.]153[.]241` then sent Windows programs and scripts. Normal websites rarely do that.
- The two `45[.]125` servers came last, with certificates they had signed themselves. Those are the control servers.

**What to do next.** Block the three HIGH servers, search other logs for `authenticatoor[.]org`, and reset the password of `shutchenson`.

**Was it right?** Yes, 8 of 8 answers now. On the first try it was 7 of 8: the fake site was only listed as a lead.

## 2. A computer that calls home every minute

**The situation.** Alerts say a remote-control tool is running somewhere. Which computer is it? This case was held back until the rules were frozen.

```console
$ python3 -m nettrace analyse cases/2026-02-28 | grep -A 5 "^HIGH"
HIGH (11 points)  10.2.28.88 -> 45[.]131[.]214[.]85  port 443
  +3  the program calls itself 'NetSupport Manager/1.3' (NetSupport Manager, a remote-control tool)  [http, 264x, T1219]
  +3  called every 60 seconds or so (100% of the gaps), 264 times  [http, 1x, T1071.001]
  +2  plain web traffic on port 443  [conn, 1x, T1571]
  +2  Suricata: ET REMOTE_ACCESS NetSupport Remote Admin Checkin (264x); ET REMOTE_ACCESS NetSupport Remote Admin Response (2x)  [alerts, 266x, T1219]
  +1  web requests to a bare address instead of a name  [http, 264x, T1071.001]
```

**How to read it.** `264 times` and `every 60 seconds` is the strongest clue. A person does not click once a minute for more than four hours. The program even gives its own name, NetSupport.

**What to do next.** NetSupport is a legal product. Ask IT if they use it. If they do not, the computer is under someone else's control.

**Was it right?** Yes: computer, user, hardware address and server. It missed the user's full name, which it never looks for.

## 3. Wrong: it missed a control server

**The situation.** The published answers list two bad servers. With the frozen rules, the tool reported only one:

```console
$ python3 -m nettrace score --first cases/2026-10-01
2026-10-01: 6 of 7 found, 0 only as a lead, 1 missed
  found      infected computer    10.10.1.128
  found      hardware address     00:22:fb:ec:7e:e7
  found      computer name        DESKTOP-4VGYQX7
  found      user account         bdiaz
  found      download server      107.175.82.242
  found      program file hash    b789adce70c028a6d17be45ec34667aa95586350ee0c4057e75b138b1ad35061
  missed     control server       195.63.128.106
  reported, but not in the answers: www.ars-soar.com, sorrelapse.best, holtandberyl.com
```

**Why.** The missed server used port 443, the port for secure websites, but it did not speak web encryption. The rule for unknown traffic skipped web ports, to avoid noise. So the tool said nothing about a connection that stayed open for 37 minutes.

**What changed.** After the marks were published, a new rule was added for this. It now reports the server, but only as a weaker finding:

```console
$ python3 -m nettrace analyse cases/2026-10-01 | grep -A 2 195
MEDIUM (3 points)  10.10.1.128 -> 195[.]63[.]128[.]106  port 443
  +2  something that is not web traffic on port 443, open for 2234 seconds, to an address no name was looked up for  [conn, 1x, T1571]
  +1  Suricata: ET HUNTING Single NULL Byte Port 443 (36x)  [alerts, 36x, T1071]
```

**Why not stronger?** With 3 points for the new rule instead of 2, the tool wrongly called two healthy computers infected in a recording of normal traffic. Finding more attacks nearly always costs more false alarms.

## 4. Wrong: it called Windows Update malware

**The situation.** A computer really is infected with FormBook. But at least one of the 16 servers on the list is innocent:

```console
$ python3 -m nettrace analyse cases/2026-08-09 | grep -A 4 173
HIGH (7 points)  172.16.8.49 -> 173[.]46[.]81[.]201  port 80
  +5  downloaded a Windows program (383 KB): /c/msdownload/update/software/defu/2026/08/am_delta_patch_1.457.70.0_4083ee5b720  [files, 1x, T1105]
  +1  web requests to a bare address instead of a name  [http, 1x, T1071.001]
  +1  Suricata: ET HUNTING SUSPICIOUS Dotted Quad Host MZ Response  [alerts, 1x, T1071]
  file  34abe16dfbf44cc28d35daf825d465f24c15e6e1483f3880e67c8a8458342da3
```

**Why.** Look at the file name: `am_delta_patch` is an update for Microsoft Defender. Windows sometimes fetches updates from a nearby cache by bare address, and a program from a bare address gets 5 points.

**Why it is not fixed.** The only difference is the path and the name the program gives itself, and malware can copy both. Ignoring them would give attackers a way to hide. The report tells you to look the file hash up, which usually settles it.

## 5. It finds nothing on an infected computer

**The situation.** This computer is infected. Here the tool runs without the Suricata alerts:

```console
$ python3 -m nettrace analyse cases/2026-09-11 --no-alerts
VERDICT  No computer reached the level for 'infected'.

36 other outside servers were checked and stayed under 3 points.
```

**Why.** The bad site used encryption and has a name that breaks no rule. Nothing adds up to 5 points, and without a list of known bad names the tool has no reason to complain. With Suricata, one name on that list is enough:

```console
$ python3 -m nettrace analyse --brief cases/2026-09-11
INFECTED  DESKTOP-6T17ZFM  (10.9.11.135)
  user        gmcdowell
  hardware    08:d4:0c:7a:29:1e
  first sign  2026-09-11 20:05:56 UTC
  data taken  No large upload seen. 27 KB went to the suspicious servers. That is enough
              for stolen passwords or small files, so theft is not ruled out.

MEDIUM (3 points)  10.9.11.135 -> quadcinema[.]com  port 443
HIGH (5 points)  10.9.11.135 -> aatthews[.]cfd  port 443

34 other outside servers were checked and stayed under 3 points.
```

**What to learn from it.** "No computer reached the level" does not mean "clean". It means this recording alone does not show it.
