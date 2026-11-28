# Acceptance tests (harden)

Device tests for the `harden` branch. These are **real-device** checks — run them on
the paired iPhone, not the Simulator; the background, install and keychain paths do
not behave the same in the Simulator.

Acceptance bar for the branch:

- 14 days with no manual intervention.
- A restart does not lose the signing identity.
- A dead install path does not force re-import or re-signing from scratch.
- A failed sign damages nothing.
- Nothing fails silently.

For every case: the **expected behaviour** must hold **and** the "nothing lost"
invariant must survive (certificate, Library rows, and the installed app are intact
unless the test is specifically about changing one).

| # | Scenario | Setup | Expected | Nothing lost |
|---|----------|-------|----------|--------------|
| 1 | **Cold restart** | Sign an app, power the device off and on, unlock once | After first unlock the cert `.p12` password is readable from the Keychain; renewal resumes on next check | Certificate + Library intact; no re-import, no re-entry of the p12 password |
| 2 | **Airplane / no network** | Enable Airplane Mode, trigger a check (AppIntent or wait) | Check defers cleanly; no partial sign, no partial install | No half-written Signed row; next online check proceeds |
| 3 | **Install tunnel down** | Disconnect LocalDevVPN / pairing, trigger an install | `_serverInstall` fails → falls back to pairing tunnel, or surfaces the actionable error (code 11) | The currently installed app is untouched |
| 4 | **All install paths dead** | OTA server unavailable **and** no pairing file | Clear error telling the user what to connect/import; nothing is installed | Old app stays; signed build remains in Library for retry |
| 5 | **Certificate near/at expiry** | Set a cert within `renewThresholdDays` (default 3d), run a check | App is re-signed with the healthiest replacement cert (`.renewal`); new build hands off, **then** the old build is retired | Old build kept until the new one is handed to the installer |
| 6 | **No healthy replacement cert** | Only cert is expired/revoked, app near expiry | Renewal cannot enqueue; within 24h of expiry `BSRenewalWatchdog` posts "Renewal is overdue" | App + Library row untouched; user is told to act |
| 7 | **Corrupt sign (verify gate)** | Force a broken signed bundle (e.g. truncate the executable) | `BSSignedBundleVerifier` fails → job returns before install **and** before retire; "failed a safety check" notification | Existing app and its Library row left exactly as they were |
| 8 | **Low power / charging-only** | Enable "install on charging only", trigger an install off charger | Install defers with a "waiting for power" notice; renewal scheduling is unaffected | Nothing installed prematurely; resumes on charger |
| 9 | **Slot reality (free account)** | Fill the slots the free account allows (signer itself takes one), let a cert near expiry | The near-expiry app renews in time within the slot limit | No slot churn; no app dropped to make room |
| 10 | **48h in background** ⭐ | Sign an app whose cert expires in ~2 days. Do **not** open BatSign for 48h | If iOS grants background time, renewal fires before expiry. If background is starved, `BSRenewalWatchdog` posts "Renewal is overdue" within 24h of expiry so you open the app in time | The signature never silently expires without a warning |

Test 10 is the one that matters most and is the hardest to fake — it is the real
proof of "14 days unattended". The watchdog exists precisely because iOS background
execution is opportunistic: when it is starved, there is no failure event, only the
absence of a success, and only a time-based check can catch that.

## Notes

- Background refresh is opportunistic; to exercise it sooner in Xcode use the debugger's
  `e -l objc -- (void)[[BGTaskScheduler sharedScheduler] _simulateLaunchForTaskWithIdentifier:@"app.batsign.ios.refresh"]`,
  but a true unattended run (test 10) is the only honest signal.
- To watch the log ring and renewal/verify/watchdog activity, filter Console by the
  subsystem `app.batsign.ios` (categories: `keychain`, `watchdog`, `verify`, `install`).
