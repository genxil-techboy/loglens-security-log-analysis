# LogLens Test Report

Ran with: `py -m unittest discover -s tests -v`  
Setup: Python 3.13 on Windows using the offline project fixtures.

I wrote unit and acceptance tests in `tests/test_acceptance.py` to make sure both the happy paths and the messy edge cases behave properly:

| What I Tested | Input | Expected | Result | Test Name |
| --- | --- | --- | --- | --- |
| Combined & Common log formats | First line of `access_combined.log` and `access_common.log` | Combined grabs all fields including `user_agent`; Common leaves `user_agent` as `None` | Passed | `test_combined_and_common_parse` |
| Malformed lines | `access_combined.log` (contains a bad row) | Counts 37 total lines, flags 1 malformed row, and finishes without crashing | Passed | `test_malformed_row_counted_without_crash` |
| URL-encoded attacks | `%27%20OR%201%3D1`, `%3Cscript%3E`, `/../../etc/passwd` | Decodes once before regex matching; catches 3 `sqli`, 3 `xss`, and 3 `traversal` hits | Passed | `test_encoded_signatures_detected` |
| Brute-force detection | Three `401`s from `192.0.2.1` inside 60 seconds | Raises a brute-force alert (`count: 3`, `window_seconds: 60`) | Passed | `test_brute_force_demo_threshold` |
| Normal traffic | `/catalog` requests in `access_combined.log` | Zero false positives on `/catalog` | Passed | `test_normal_catalog_rows_unflagged` |
| Path traversal guard | `load_fixture("../outside.txt")` | Blocks access with a `ValueError` | Passed | `test_fixture_path_traversal_rejected` |

### A few caveats worth noting
* The `192.0.2.x` addresses in the sample logs are documentation-only IPs, so GeoIP lookups use the fictional `fixtures/geo_mock.json` (`Training North`) and fall back to `Unknown` for everything else.
* The brute-force rule (3 `401`s in 60 seconds) is intentionally sensitive for demo purposes—in production you'd tune that much higher to avoid noisy alerts.
* Right now, jobs live in memory for local single-process runs. If this were deployed for heavy multi-user traffic, I'd swap the in-memory dict for Redis/Postgres and a proper worker queue.