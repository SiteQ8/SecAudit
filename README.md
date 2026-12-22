<!-- logo -->
<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="about/logo-dark.svg">
    <img src="about/logo.svg" height="84" alt="SecAudit">
  </picture>
</p>
<!-- /logo -->

# SecAudit

SecAudit assesses one web site and writes two reports about it: a page for the manager who decides, and a page for the engineer who fixes. It reads the security headers, runs a set of small tests, asks two public services what they know about the site, and adds the results up to a score.

| For the manager | For the engineer |
|---|---|
| ![A summary with the score, where it comes from and what to do first](media/summary.png) | ![A technical report with each finding, its evidence and its fix](media/technical.png) |

The site in these pictures is made up. `python demo.py` writes the same reports on your machine and contacts nothing.

## Before you run it

**Use it only on systems you own or have written permission to test.**

- It sends a real `PUT`, `DELETE`, `PATCH`, `TRACE` and `CONNECT` request to the address you give, to see which of them the server refuses. An interface that accepts them can change or delete something, so begin with a test copy.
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
.venv/bin/python secaudit.py https://staging.bank.example --scans web risk     # the headers and the score only
.venv/bin/python secaudit.py https://staging.bank.example --output /srv/audits # another folder
```

## What each scan does

| Scan | What it does |
|---|---|
| `web` | Reads seven security headers and their values, checks for HTTPS, looks for file listings in four usual folders, and gives a web score |
| `vuln` | Asks for 19 usual paths such as `/.env` and `/backup`, tries the first three fields of each form on the home page with a plain word and with a single quote, tries the five methods above, and checks three headers |
| `threat` | Asks ThreatMiner about the domain and URLhaus about the address |
| `risk` | Adds the results up to a score out of 100 |

The risk score is made of 25 points for each critical finding, 15 for each high one, 0.3 for each point the web score lacks when it is below 70, and ten times the threat score when that is above 5. It is medium from 30, high from 50 and critical from 70.

## Read the results with care

- The web score stops at 84, even for a site with every header, because of how its parts are weighed.
- A page that repeats the plain word is reported as reflected XSS even when it encodes everything properly. Look at the source of the page first.
- A path that answers 403 is reported as exposed, although the server refused it.
- `NOTHING_FOUND` means that the two services gave nothing back. A service that refuses the request or does not answer counts the same.
- A domain registered in 2020 or later counts as a recent one.
- The version in the `Server` and `X-Powered-By` headers is missed when their names come with capital letters, and most servers send them so.
- There is no wait between requests. `--config` reads a file, but none of the scans uses its settings yet.

## CVSS

`modules/cvss_calculator.py` works out the base score of CVSS v3.1 from its eight metrics. The scans do not use it, and the score in the report is SecAudit's own.

```python
from modules.cvss_calculator import CVSSCalculator

CVSSCalculator().calculate_base_score('N', 'L', 'N', 'N', 'U', 'H', 'H', 'H')['base_score']  # 9.8
```

## Work on it

```bash
.venv/bin/pip install pytest
.venv/bin/python -m pytest tests
```

The tests contact nothing. Questions and faults go to the [issues](https://github.com/SiteQ8/SecAudit/issues), and a security flaw in the tool itself to site@hotmail.com.

<!-- about -->
## The author and the book

<a href="https://cyberingulf.3li.info/"><img src="about/books-en.webp" width="360" align="right" alt="The two books standing side by side, the English textbook in front and the Arabic reference behind it"></a>

SecAudit is by [Ali AlEnezi](https://3li.info), a senior security architect in Kuwait who leads security architecture at one of the largest financial institutions in the country and chairs cybersecurity risk committees in the financial sector in Kuwait and the Arabian Gulf.

Its information is used to update his textbook, [Cybersecurity in the Gulf](https://cyberingulf.3li.info/). The calculator follows version 3.1 of CVSS. When it moves to version 4.0, the worked example in the chapter is done again with it. It adds:

- The security headers a site should send, and what to write in each (chapter 9, Application Security and Open Banking)
- One result written twice, for the board and for the engineer, to show what each of them needs (chapter 20, Offensive Security and Assurance)
- The CVSS base score worked out from its eight metrics, step by step (chapter 20, Offensive Security and Assurance)

<br clear="both">

<div dir="rtl">

## عن الأداة والكتاب

<a href="https://gulfcyber.3li.info/"><img src="about/books-ar.webp" width="360" align="left" alt="الكتابان واقفان جنبا إلى جنب، المرجع العربي في الأمام والكتاب الإنجليزي خلفه"></a>

أداة بلغة بايثون تفحص موقعا واحدا وتكتب عنه تقريرين، صفحة للمدير الذي يقرر وصفحة للمهندس الذي يصلح.

أعدها [علي العنزي](https://3li.info)، وهو مهندس وقيادي في أمن المعلومات يقود هندسة الأمن في إحدى كبرى المؤسسات المالية في الكويت، ويرأس لجانا لمخاطر الأمن السيبراني في القطاع المالي في الكويت والخليج العربي.

تستخدم معلومات الأداة في تحديث كتابه [«المرجع الخليجي الشامل في الأمن السيبراني»](https://gulfcyber.3li.info/).

تحسب الأداة الدرجات على الإصدار 3.1 من CVSS، وحين تنتقل إلى الإصدار 4.0 يعاد بها المثال المحلول في فصل الأنظمة.

- نتيجة واحدة كتبت مرتين، للإدارة ثم للمهندس، ليعرف القارئ ما يحتاج إليه كل منهما (الفصل 8، أمن الأنظمة ونقاط النهاية)
- حساب درجة CVSS من مقاييسها الثمانية خطوة خطوة (الفصل 8، أمن الأنظمة ونقاط النهاية)
- ترويسات الأمان التي يرسلها الموقع، وما يكتب في كل منها (الفصل 9، أمن التطبيقات والتطوير الآمن)

<br clear="both">

</div>
<!-- /about -->

## License

MIT, see [LICENSE](LICENSE).
