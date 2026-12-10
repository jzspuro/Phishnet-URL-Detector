# PhishNet – Intelligent Phishing URL Detection & Risk Analysis System

Semester project for **Computer Programming (1st Semester UG)**.

PhishNet is an offline C++ console program that checks a URL **without opening it**, gives it a
risk score from 0 to 100, and lists every warning sign it found, so the user learns *why* a link
looks suspicious.

## Team Members

| Name | Registration No. | GitHub Username | Responsibilities |
|------|------------------|-----------------|------------------|
| Muhammad Jahanzaib (Group Leader) | 09-131262-063 | [jzspuro](https://github.com/jzspuro) | Commits 1, 4, 9: repository setup and README, headers/constants/data arrays/structures, Levenshtein edit-distance algorithm, main menu loop, pull-request reviews and final build verification |
| Muhammad Faizan Maqbool | 09-131262-055 | [faizanmaqbool471gb-hash](https://github.com/faizanmaqbool471gb-hash) | Commits 2, 5, 7: string utilities and URL parser, risk scoring engine and brand-impersonation checks, file handling (history and report export) |
| Muhammad Rayyan Ejaz | 09-131262-067 | [rayyanejaz35-png](https://github.com/rayyanejaz35-png) | Commits 3, 6, 8: domain helpers (main domain, IPv4, look-alike reversal), console output and warning printer, menu handlers and end-to-end URL testing |

**Repository:** https://github.com/jzspuro/Phishnet-URL-Detector

## Features

- Splits a URL into scheme, host and path and rejects malformed input
- Checks 13 phishing indicators, each adding points to a risk score:
  `@` trick, IP address instead of a domain, no HTTPS, very long URL, too many dots, scam words
  (`login`, `verify`, ...), punycode (`xn--`), hyphens, and risky endings (`.xyz`, `.tk`, ...)
- Detects look-alike sites: character swaps (`paypa1.com`, `rnicrosoft.com`), typos (`goggle.com`)
  and brand names hidden in another domain (`paypal.com.evil-site.top`)
- Risk category: **LOW / MEDIUM / HIGH / CRITICAL**
- Saves every scan to a history file, shows statistics, and exports a text report

## C++ Concepts Used

| Concept | Where it is used |
|---------|------------------|
| Structures | `UrlInfo`, `WarningItem`, `AnalysisResult`, `HistoryEntry` |
| Arrays | trusted domains, scam words, risky endings, warnings list, history list, Levenshtein table |
| Pointers | `countChar` (walks a string), trusted-domain loop, `addWarning(AnalysisResult*)`, `printWarnings`, `parseHistoryLine` |
| Loops | `for`, `while`, and a `do-while` main menu |
| Conditionals | `if / else if`, `switch`, ternary operator |
| Functions | one function per task (parse, analyze, display, save, load, export) |
| File handling (bonus) | history file, statistics read from the file, report export |

## How to Run

**Get the code:**
```
git clone https://github.com/jzspuro/Phishnet-URL-Detector.git
cd Phishnet-URL-Detector
```

**Visual Studio:** create an empty C++ Console project, add `phishnet.cpp`, set the language
standard to C++17, then press Ctrl+F5.

Menu: `1` analyze a URL, `2` view history, `3` view statistics, `4` export the latest report, `5` exit.
The program creates `phishnet_history.txt` and `phishnet_latest_report.txt` in the folder it runs from.

## Sample Output

```
Submitted URL : http://paypa1-secure-login.xyz/verify/account
Extracted host: paypa1-secure-login.xyz
Main domain   : paypa1-secure-login.xyz
URL parsed    : Yes
Trusted domain: No
Imitates      : paypal.com
Risk score    : 70 / 100
Risk category : HIGH

Detected indicators:
- The URL does not use HTTPS. (+10 points)
- The URL contains a word often used in account scams. (+10 points)
- The hostname contains several hyphens. (+10 points)
- The domain ends with .xyz, often used for throw-away sites. (+10 points)
- The brand name 'paypal' appears in a domain that does not belong to it. (+30 points)
```

## Repository Contents

- `phishnet.cpp` – complete source code
- `README.md` – this file
- `PhishNet___Project_Report.docx` – project report

## Disclaimer

PhishNet is an educational, rule-based screening tool. It never visits a URL and does not use
live threat-intelligence data, so a low score does **not** guarantee that a website is safe.
