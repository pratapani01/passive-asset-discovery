# Windows live capture: tested configuration and test plan

## Tested configuration (the only one supported for now)

| Item | Value |
| --- | --- |
| Windows | 11, build 26300 |
| Adapter | Intel AX200 Wi-Fi |
| Privilege | Administrator terminal |

No support range is claimed for other builds or adapters. Each Windows version
planned for deployment is added to this table only after the checks below pass
on it. The version list is to be confirmed by Rajsekhar.

## Checks for each target version

Run `go run ./cmd live <interface>` in an Administrator terminal and open the
viewer. Record the result and the build number (`winver`) for each row.

| Check | How | Pass when |
| --- | --- | --- |
| Startup | Start the tool. | `/status.json` goes `starting` -> `running`; `packets` grows. |
| Permission denial | Start from a normal (non-Administrator) terminal. | The viewer still opens; state is `permission_required`; no retry loop. |
| Packet counts | Browse for 5 minutes. | `packets`, `skipped` and `dropped` are plausible; `dropped` stays near 0. |
| Clean shutdown | Ctrl+C. | The tool exits at once; `pktmon list` shows no leftover session; starting again works. |
| Adapter reset | Disable and enable the Wi-Fi adapter. | The viewer shows `reconnecting` with the reason, then `running`; `restarts` is 1; devices found earlier are kept. |
| Sleep | Close the lid for 1-2 minutes, open it. | Same as the adapter reset. |
| One session | After a reset or sleep, run `pktmon list` or check Task Manager. | One tool process, one capture session, and `packets` grows. |

Long run: `.\tools\soak.ps1 -Interface Wi-Fi -Minutes 60` writes `soak.csv`
(memory, packets, drops) and `soak-err.log`.

## Results so far

| Build / adapter | Startup | Permission denial | Packet counts | Clean shutdown | Soak | Adapter reset | Sleep |
| --- | --- | --- | --- | --- | --- | --- | --- |
| 26300 / AX200 | ok | ok (access denied -> `permission_required`) | ok (51 min, 3.6 M packets, 411 dropped in one burst) | not recorded yet | memory flat 40-77 MB | not tried | tool restarted the capture; packet growth afterwards not yet confirmed |

## What the unit tests cover without Windows

`capture/supervise_test.go` uses fake sources to check that a failure or a
sleep starts a new capture, that the old session is closed before the new one
opens (never two at once, none left after Stop), that a missing permission is
not retried, and that the status shows `reconnecting`, the reason and the
restart count.
