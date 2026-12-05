# `applications-manager-scanner`

Detection-only triage for `ManageEngine Applications Manager` `CVE-2026-121827` — unauthenticated remote code execution through the management socket, `CVSS 9.8`, `NVD`-published `4 Dec 2026` — and its sibling `CVE-2026-125736`, an unauthenticated shutdown through the same socket family, `CVSS 7.5`. `Applications Manager` opened a management socket on all network interfaces that processed requests without authentication, and some operations on that socket ran a string from the request as an operating system command; other operations returned the internal authorization database or wrote files to arbitrary paths. Anyone who could reach the socket could run commands as the `Applications Manager` service account, read stored credentials and product configuration, and write server files. Grades your build against the fix tables for both `CVE`s, reads the build out of a local install, fingerprints a live web console with plain `GET`s, does a bare `TCP` connect (no bytes sent) to the documented shutdown port to tell whether that socket is reachable from the network, and hunts the install's logs for shutdown and `WebNMS` socket lines worth a human look. Nothing here sends a payload, submits a form, completes a login, or sends a crafted request of any kind.

## `What it checks`

Two `CVE`s, both `NVD`-published `4 Dec 2026 12:18 UTC`, both in `Zoho`'s `December 2026` batch of `11` fixes. No exploitation had been confirmed and neither `CVE` was in `CISA KEV` when this tool was written; no public proof of concept and no `Nuclei` template was found for either one.

| `Field` | `Value` |
| --- | --- |
| `Flaw` | `CVE-2026-121827` — unauthenticated `RCE` through the management socket (`CWE-306`), reported by `Joe Pravder` |
| `CVSS` | `9.8` (`CVSS 3.1`, `AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H`) — the vendor's advisory labels the same issue `High`; the scores disagree, the affected range does not, and this scanner follows the vendor's ranges and `NVD`'s score |
| `Affected` | Build `182800` and below |
| `Fixed` | Build `182900` and above, plus the `182006` to `182009` service-pack line (fixed `3 Nov 2026`); current build `183001` (`21 Nov 2026`) |
| `Sibling` | `CVE-2026-125736` — unauthenticated shutdown through the management shutdown socket (`CWE-521`, `CVSS 3.1 7.5`), a default account password in the challenge-response mechanism, reported by `dalt4sec`. Affected build `182000` and below; fixed in `182100` and above, `182001` to `182009`, `181104` to `181109` (fixed `26 Aug 2026`) |
| `Ports` | Web console `9090` (`HTTP`) / `8443` (`HTTPS`) by default; shutdown socket `am.shutdown.port`, `12000` by default, configurable in `conf/AMServer.properties` |

## `Usage`

```bash
# grade a build number
python3 applications_manager_scanner.py --build "182800"
python3 applications_manager_scanner.py --build "Build 182900"

# a local install: build from logs/StartUpLogs_out, logs/stderr or
# conf/install.txt, shutdown port from conf/AMServer.properties
python3 applications_manager_scanner.py --local-dir /opt/ManageEngine/AppManager

# the install on this host (usual /opt locations), plus a localhost
# shutdown-socket check
python3 applications_manager_scanner.py --local --check-socket-local

# a live console: plain GETs of the login page, plus a bare TCP
# connect to the shutdown port (sends no bytes)
python3 applications_manager_scanner.py --url http://apm.example.com:9090

# hunt a logs directory for shutdown / WebNMS / management-socket
# lines worth a human look (plain and gzipped logs)
python3 applications_manager_scanner.py --build "182800" --log-dir /opt/ManageEngine/AppManager/logs

# a whole fleet at once
python3 applications_manager_scanner.py --inventory-json fleet.json

# machine output / the advisory summary
python3 applications_manager_scanner.py --build "182800" --json
python3 applications_manager_scanner.py --list
```

`--url` does two things. First it `GET`s `/` and looks for `Applications Manager` markers (page title, the login form, the `Forgot Password` link) and a build number when the page states one — most consoles do not disclose it, and that is fine: the probe grades `UNKNOWN` and says to grade locally. Then it does a bare `TCP` connect to the shutdown port (`12000` by default, `--socket-port` to override). The connect sends no bytes; a success means the socket accepts connections from your network position, a refusal means nothing is listening there. `--local-dir` reads the build from the startup logs or `install.txt` and the shutdown port from `conf/AMServer.properties`, because the vendor's own instruction for finding a build number is to check `logs/stderr` or `logs/StartUpLogs_out`. `--log-dir` greps the install's logs for `shutdown`, `WebNMS`, `management socket` and `challenge-response` lines and prints them verbatim with file and line number — review items, not a verdict; the build grade is what decides.

Exit codes: `0` patched / no hits, `1` vulnerable, `2` unknown, `3` usage error.

## `Traps`

* The one-sibling-patched trap. A build fixed for the shutdown flaw alone is still open to the `RCE`: `182500` is patched for `CVE-2026-125736` (`>= 182100`) and vulnerable to `CVE-2026-121827` (`<= 182800`), and `182800` is patched for the shutdown flaw and vulnerable to the `RCE`. Do not stop at one green check.
* The service-pack-line trap, both ways. The `182006` to `182009` line is fixed for `BOTH` flaws, so `182006` grades `PATCHED` across the board even though it is numerically far below `182900`. The same shape holds for the shutdown flaw's `181104` to `181109` line. A plain `build >= fixed` comparison without the fixed lines grades patched builds vulnerable.
* The gap trap. No public build is known between `182801` and `182899` for the `RCE`, or between `182010` and `182099` for the shutdown flaw. A build in either gap grades `UNKNOWN`, not vulnerable and not patched — confirm it against the vendor advisory instead of guessing.
* The socket-probe trap. A bare `TCP` connect to the shutdown port proves reachability, not the `RCE` socket: the vendor never published the port number of the `CVE-2026-121827` management socket itself. The probe covers the documented shutdown port only, and the `RCE` verdict rests on the build grade, never on the probe.
* The hidden-build trap. The console login page does not reliably disclose the build, and the `About` dialog that shows it needs a login. A remote probe that finds the console but no build grades `UNKNOWN` — that is the probe saying it cannot see enough, not a clean bill of health.
* The vendor-label trap. The vendor's advisory calls `CVE-2026-121827` `High` while `NVD` scores it `9.8 Critical`. Same flaw, same range, different label. Triage on the score and the range, not the word.

## `Thanks to`

* `Joe Pravder` — reported `CVE-2026-121827`
* `dalt4sec` — reported `CVE-2026-125736`
* `ManageEngine` / `Zoho` — the advisory and the fix
* `NVD` / `CISA` — the records this scanner grades against

> Educational and defensive use only. This tool grades versions, reads local install files, and probes with plain `GET`s and a bare `TCP` connect. It never sends a payload or exploits anything. Run it only against systems you own or are authorised to test.

> Research by `Vineeth Kumar` (`foxcornlab`). Found a bug or want a feature, open an `issue`.
