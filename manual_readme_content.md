The supported product version pattern is `.*`.

QWatch collects exposed credentials from sources such as dump sites and malware
command-and-control infrastructure. Search by email or domain. Search results
include the credential, exposure source, the credential's first-seen timestamp,
and the exposure's load timestamp, returned as `last_seen`.
Enable `qwatch_fetch_password` to include plaintext passwords in search results.
Polling creates artifacts with the exposed credential, source, and timestamps.
If QWatch returns a plaintext password, polling retains it in the artifact's raw
exposure data even when `qwatch_fetch_password` is disabled.

The default API endpoint is `https://api.qwatch.qintel.com` on TCP port 443.
When no proxy is configured, requests can fail with `no host given` before
connecting. This can affect the default endpoint and custom URLs set in `remote`.

See [Qintel's integration documentation](https://docs.qintel.com/integrations/overview)
for more information. Contact Qintel sales at contactus@qintel.com or support at
integrations-support@qintel.com.
