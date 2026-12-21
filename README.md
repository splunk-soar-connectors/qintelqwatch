# Qintel QWatch

Publisher: Qintel, LLC <br>
Connector Version: 1.0.1 <br>
Product Vendor: Qintel <br>
Product Name: Qintel QWatch <br>
Minimum Product Version: 5.0.0

This app retrieves exposed credential alerts from Qintel's QWatch platform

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

### Configuration variables

This table lists the configuration variables required to operate Qintel QWatch. These variables are specified when configuring a Qintel QWatch asset in Splunk SOAR.

VARIABLE | REQUIRED | TYPE | DESCRIPTION
-------- | -------- | ---- | -----------
**client_id** | required | string | Client ID |
**client_secret** | required | password | Client Secret |
**remote** | optional | string | QWatch API URL (Optional) |
**qwatch_fetch_password** | optional | boolean | Fetch plaintext passwords |
**qwatch_initial_window** | optional | numeric | QWatch Initial Ingestion Window (Days) |

### Supported Actions

[test connectivity](#action-test-connectivity) - Validate the asset configuration for connectivity using supplied configuration <br>
[on poll](#action-on-poll) - Generate events and artifacts from QWatch alerts <br>
[search qwatch exposures](#action-search-qwatch-exposures) - Queries QWatch for credential exposures

## action: 'test connectivity'

Validate the asset configuration for connectivity using supplied configuration

Type: **test** <br>
Read only: **True**

#### Action Parameters

No parameters are required for this action

#### Action Output

No Output

## action: 'on poll'

Generate events and artifacts from QWatch alerts

Type: **ingest** <br>
Read only: **True**

#### Action Parameters

PARAMETER | REQUIRED | DESCRIPTION | TYPE | CONTAINS
--------- | -------- | ----------- | ---- | --------
**start_time** | optional | Start of time range, in epoch time (milliseconds) | numeric | |
**end_time** | optional | End of time range, in epoch time (milliseconds) | numeric | |
**container_count** | optional | Maximum number of container records to query for | numeric | |
**artifact_count** | optional | Maximum number of artifact records to query for | numeric | |

#### Action Output

No Output

## action: 'search qwatch exposures'

Queries QWatch for credential exposures

Type: **investigate** <br>
Read only: **True**

#### Action Parameters

PARAMETER | REQUIRED | DESCRIPTION | TYPE | CONTAINS
--------- | -------- | ----------- | ---- | --------
**email** | optional | Email to query | string | `qwatch credential` `email` |
**domain** | optional | Domain to query | string | `domain` |

#### Action Output

DATA PATH | TYPE | CONTAINS | EXAMPLE VALUES
--------- | ---- | -------- | --------------
action_result.parameter.domain | string | `domain` | |
action_result.parameter.email | string | `qwatch credential` `email` | |
action_result.data.\*.credential | string | `qwatch credential` `email` | info@example.local |
action_result.data.\*.first_seen | string | | |
action_result.data.\*.last_seen | string | | |
action_result.data.\*.password | password | `qwatch password` | |
action_result.data.\*.source_name | string | `qwatch source name` | |
action_result.status | string | | success failed |
action_result.summary.exposure_count | numeric | | |
action_result.summary | numeric | | |
action_result.message | string | | |
summary.total_objects | numeric | | 1 |
summary.total_objects_successful | numeric | | 1 |

______________________________________________________________________

Auto-generated Splunk SOAR Connector documentation.

Copyright 2026 Splunk Inc.

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

http://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing,
software distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and limitations under the License.
