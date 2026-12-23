# <img src="about/mark.svg" width="36" height="36" alt="" align="center"> SecAudit

<!-- film -->
![Ten seconds of SecAudit: one command assesses an invented shop, then the manager’s page and the engineer’s page stand side by side and open with the same flaw](about/flow.gif)

A report on your site in two pages, one for the manager who decides and one for the engineer who fixes.

**[How it works](https://github.3li.info/secaudit/)** | [بالعربية](#بالعربية)
<!-- /film -->

It reads the security headers, runs a set of small tests, asks two public services what they know about the site, and adds the results up to a score. To see both pages first, `python demo.py` writes them about a site that is made up and contacts nothing.

## Before you run it

**Use it only on systems you own or have written permission to test.**

- It asks the server with `OPTIONS` which methods it accepts, and that changes nothing. With `--try-methods` it sends a real `PUT`, `DELETE`, `PATCH`, `TRACE` and `CONNECT` instead, and a site that accepts them can lose data, so keep the option for a test copy.
- It gives the address to ThreatMiner and URLhaus. Leave `threat` out of `--scans` when the site is not public yet.

## Run it

It needs Python 3.10 or later.

```bash
git clone https://github.com/SiteQ8/SecAudit.git
cd SecAudit
./install.sh
.venv/bin/python secaudit.py https://staging.bank.example
```

Put the address of your own site in place of `staging.bank.example`. The reports are saved in `reports/`: the two pages, a JSON file with everything, and a CSV file with the findings.

```bash
# the headers and the score only
.venv/bin/python secaudit.py https://staging.bank.example --scans web risk

# another folder for the reports
.venv/bin/python secaudit.py https://staging.bank.example --output /srv/audits
```

To have it as a command as well, run `.venv/bin/pip install .` and then `.venv/bin/secaudit`.

## What each scan does

| Scan | What it does |
|---|---|
| `web` | Reads seven security headers and their values, checks for HTTPS, looks for file listings in four usual folders, and gives a web score |
| `vuln` | Asks for 19 usual paths such as `/.env` and `/backup`, tries the first three fields of each form on the home page with a tag that does nothing and with a single quote, asks which of the five methods above the server accepts, and checks three headers |
| `threat` | Asks ThreatMiner about the domain and URLhaus about the address. A domain registered within the last year counts as a recent one |
| `risk` | Adds the results up to a score out of 100 |

The risk score is made of 25 points for each critical finding, 15 for each high one, 0.3 for each point the web score lacks when it is below 70, and ten times the threat score when that is above 5. It is medium from 30, high from 50 and critical from 70.

## Read the results with care

- The web score stops at 84, even for a site with every header, because of how its parts are weighed.
- A path that answers 403 is reported as exposed, although the server refused it.
- A server that does not answer `OPTIONS` with a list leaves the question of the methods open, and the report says nothing about them.
- `NOTHING_FOUND` means that the two services gave nothing back, also when they refused the question. The technical report shows such a service with the words "no answer".
- URLhaus has [asked for a key](https://abuse.ch/blog/community-first/) since 30 June 2025 and SecAudit has no place for one yet, so expect nothing from it.
- There is no wait between requests. `--config` reads a file, but none of the scans uses its settings yet.

## CVSS

`modules/cvss_calculator.py` works out the base score of CVSS v3.1 from its eight metrics. The scans do not use it, and the score in the report is SecAudit's own.

```python
from modules.cvss_calculator import CVSSCalculator

score = CVSSCalculator().calculate_base_score('N', 'L', 'N', 'N', 'U', 'H', 'H', 'H')
score['base_score']     # 9.8
```

## Work on it

```bash
.venv/bin/pip install pytest
.venv/bin/python -m pytest tests
```

The tests contact nothing. Questions and faults go to the [issues](https://github.com/SiteQ8/SecAudit/issues), and a security flaw in the tool itself to site@hotmail.com.

<!-- about -->
## In my textbook

<a href="https://cyberingulf.3li.info/"><img src="about/books-en.webp" width="280" align="right" alt="The two books standing side by side, the English textbook in front and the Arabic reference behind it"></a>

Chapter 20 of my textbook, [Cybersecurity in the Gulf](https://cyberingulf.3li.info/), writes one result twice, for the board and for the engineer, and works out a CVSS score from its eight metrics with this calculator. Chapter 9 takes the seven headers from it.

SecAudit is the work of [Ali AlEnezi](https://3li.info), a senior security architect in Kuwait. [My other tools](https://github.3li.info/)

<br clear="both">

<div dir="rtl">

## بالعربية

<!-- film-ar -->
تقرير عن موقعك في صفحتين، واحدة للمدير الذي يقرر وأخرى للمهندس الذي يصلح.

**[شرحها](https://github.3li.info/secaudit/ar/)**
<!-- /film-ar -->

<a href="https://gulfcyber.3li.info/"><img src="about/books-ar.webp" width="280" align="left" alt="الكتابان واقفان جنبا إلى جنب، المرجع العربي في الأمام والكتاب الإنجليزي خلفه"></a>

في الفصل الثامن من كتابي [«المرجع الخليجي الشامل في الأمن السيبراني»](https://gulfcyber.3li.info/) نتيجة واحدة كتبت مرتين للإدارة ثم للمهندس، ودرجة CVSS محسوبة من مقاييسها الثمانية بهذه الحاسبة، وفي الفصل التاسع الترويسات السبع وما يكتب في كل منها.

&rlm;SecAudit من عمل [علي العنزي](https://3li.info)، وهو مهندس وقيادي في أمن المعلومات في الكويت، و[هذه بقية أدواتي](https://github.3li.info/ar/).

<br clear="both">

</div>
<!-- /about -->

## License

MIT, see [LICENSE](LICENSE).
