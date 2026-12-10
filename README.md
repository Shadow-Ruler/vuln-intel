# vuln-intel

Collects public vulnerability intelligence on a schedule and commits clean, validated records to this repository's `data` branch. It runs entirely on GitHub Actions; the code uses only the Python standard library.

A separate private repository reads the `data` branch and scores it against an inventory. This repository holds nothing private.

## What keeps it running: the relay

GitHub's `schedule` trigger did not fire at all in this repository after it was created, a problem other new repositories have reported too. So the pipeline keeps its own clock in `relay.yml`:

1. A relay run waits 14 minutes. The wait is a timer on the `timer` environment, and waiting costs no runner time.
2. It then starts a `collect` run and the next relay run, and finishes.
3. The next relay run waits 14 minutes, and so on. Exactly one is ever waiting.

Three things keep the chain alive:

- The hand-over to the next relay run comes first and is retried five times; starting the collection comes second and cannot stop the hand-over. On 24 November 2026 a single HTTP 502 from GitHub's API on the collection dispatch stopped the chain for almost ten hours, which is why the order matters.
- `watchdog.yml` is a second, slower chain (30-minute timer). It restarts the relay if no relay tick is queued, and the relay restarts the watchdog. The pipeline stops only if both break within the same half hour.
- Every `collect` run restarts either chain if no tick of it is queued. The cron line in `collect.yml` is an hourly safety net; GitHub fires it irregularly, a few times a day.

To restart everything by hand, run the `relay` workflow once from the Actions tab. Starting it twice is harmless; extra chains merge back into one.

After every second collection, the `notify-scorer` job pushes an empty commit to the `trigger` branch of the separate scoring repository, which starts a scoring run there about every 30 minutes. Its SSH key and the repository's name are secrets of the `scorer` environment, which only the `main` branch may use.

## How a run works

About every 15 minutes the `collect` workflow runs three jobs. Each job gets a fresh virtual machine that GitHub destroys afterwards, and each has only the access it needs.

| Job | Network | Token | What it does |
|---|---|---|---|
| `collect` | Yes | Read-only | Downloads sources that are due. Stores the bytes by SHA-256 and never opens them. |
| `parse` | No | None | Reads the untrusted documents inside a systemd sandbox: no network, unprivileged user, read-only filesystem, syscall filter, resource limits. The parser refuses to start if it can reach the network. |
| `commit` | Yes | Write to `data` | Re-validates every field the parser produced, ties each record to a document the collector really fetched, and commits. |

The parser's output is treated as untrusted. A parser that was taken over by a malicious document can at worst emit records that still have to pass validation; it has no network, no credentials, and cannot name its own evidence.

## Sources

Listed in `config/sources.json`, each with its own interval. A source is fetched when its interval has passed since its last success, so a delayed or skipped run catches up by itself.

- **Backbone:** CVE.org cvelistV5 (changed records only).
- **Exploitation:** CISA KEV, FIRST EPSS, CISA's SSVC decisions inside CVE records.
- **Ecosystem:** GitHub Advisory Database.
- **News and early signal:** Hacker News search, BleepingComputer, The Hacker News, Unit 42, Talos, watchTowr, Wiz, Rapid7, the oss-security list, CERT/CC, Zero Day Initiative, CERT-FR.
- **Linux distributions:** Red Hat, Ubuntu, Debian and Debian LTS, AlmaLinux, Amazon Linux, Arch Linux.
- **Network and infrastructure vendors:** Cisco, Fortinet, Palo Alto Networks, Kubernetes, Microsoft, PHP, NGINX, CISA advisories and CISA industrial-control advisories.

- **Public rules and exploit code:** the nuclei-templates CVE index, Exploit-DB, Metasploit module metadata, Emerging Threats Open and the SigmaHQ rule repository. Each is fetched whole once or twice a day and reduced to an identifier and a title per CVE; rule and exploit content is not kept.

- **Fixed versions:** for each CVE named in news or newly added to KEV, Red Hat's security data API and the per-CVE OSV records that Debian and Ubuntu publish. Known-exploited CVEs are asked about first, 120 per vendor per hour.

- **Second opinions:** how bad a bug is, according to someone other than the CVE record. Red Hat's rating comes with its fix data. `gh-advisory` reads the advisory a project published in its own GitHub repository when the CVE record links to one (these often never reach the shared GitHub Advisory Database: Ruby's are not there, because Ruby itself is not a package). `gh-poc` searches GitHub hourly for new repositories whose name contains a CVE ID, the usual place people publish proof-of-concept code; a new source first goes back 30 days. Only the repository's name, description, stars and creation date are kept; nothing is cloned or opened, and many such repositories are fake or carry malware. Both are stored in `signals/`.

  Why: Ruby2Shell (CVE-2026-132825) was rated 7.4 "local, hard to exploit" in its CVE record, while Ruby's own advisory and Red Hat rated it critical (Red Hat: 9.8, network), and four proof-of-concept repositories appeared within five days. The pipeline saw none of that.

Linux kernel CVEs arrive through the CVE list itself, where the kernel project publishes them. Juniper, F5, VMware and SonicWall publish no machine-readable feed; their bugs still arrive through the CVE list and the news sources.

To add a feed, add an entry with `"kind": "http"` and `"parser": "feed"` (RSS 2.0, Atom and RDF all work). The collector only contacts hosts that appear in this file, and refuses redirects to any other host. The one exception is a source marked `"redirects": "any-https"` (EPSS, which is served through a redirect to a CDN).

### Attack tools

`gh-tools` runs a fixed list of GitHub repository searches every six hours: repositories created in the last 45 days under red-team and pentest topics, AI-driven pentest tools from the last six months, and long-standing popular ones (whose star counts are tracked so that a sudden rise shows). The searches live in `config/sources.json`; `{days:N}` in a search becomes the date N days ago.

Only what a repository shows on its front page is kept: name, description, topics, language, stars, forks, dates and licence. Nothing is cloned, downloaded or run. A repository name must be a plain `owner/name` to be stored, and its description is treated as untrusted text like everything else. Listing a repository here says nothing about whether it is safe: fake "security tools" are a common way to deliver malware.

The Sigma archive that is already fetched for CVE rules is also indexed for rules written for a named tool (`hktl`, hack tools, and `pua`, legitimate tools that are often abused).

## The `data` branch

```
cves/<year>/<n>xxx/<CVE>.json   one record per CVE
ghsa/<xx>/<GHSA>.json           one record per GitHub advisory
kev.json                        CISA KEV entries keyed by CVE
epss/current.json               CVEs at or above the 80th and 95th EPSS percentile
news/<day>.jsonl                news items, by the day they were first seen
state/heartbeat.json            last success and status of every source
state/cursors.json              where each source left off
state/wanted.json               CVE records to backfill, and CVEs confirmed unpublished
coverage/<kind>.json            public rules and exploits per CVE: [identifier, title, note]
coverage/recent.json            CVEs that recently gained their first rule or exploit
fixes/<year>/<n>xxx/<CVE>.json  fixed package versions per vendor
signals/<year>/<n>xxx/<CVE>.json  ratings by Red Hat and the maker's GitHub advisory; repositories named after the CVE
state/enrich.json               CVEs worth asking vendors about, and when each was last named
tools/repos.json                public repositories that describe themselves as attack tools
tools/sigma-rules.json          public Sigma rules written for a named tool: path -> [kind, title]
```

**Backfill.** The CVE source only reports records that changed since the last run, so a CVE published before the pipeline started has no record. When news or a recent KEV entry names such a CVE, the commit job marks it `pending` in `state/wanted.json` and the next CVE run fetches it once. If cvelistV5 has no such record it becomes `missing`, which downstream means the CVE is not published yet.

Every record carries `src`: the source, the URL, the fetch time and the SHA-256 of the raw document it came from. Raw documents are kept for 90 days as the `raw` artifact of each workflow run.

## Tests

```bash
python3 -m unittest discover -s tests -v
```

The tests use hand-written fixtures and never touch the network.

## Operations

- To fetch one source immediately, run the `collect` workflow by hand with `only` set to its id (for example `cvelist`).
- `keepalive.yml` re-enables the schedules weekly, because GitHub disables scheduled workflows in public repositories after 60 days without activity.
- Actions are pinned to commit hashes. Update the hash and the version comment together.
- A source that keeps failing shows in `state/heartbeat.json`; the private scorer turns that into an alert.
