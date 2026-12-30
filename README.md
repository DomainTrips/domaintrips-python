# DomainTrips Python client

Official Python client for the [DomainTrips API](https://domaintrips.com/docs): digital infrastructure intelligence for WHOIS, DNS, SSL, email, security and SEO checks on any domain, URL or IP. Graded checks return a score, a letter grade and findings with plain fixes.

No dependencies beyond the Python standard library. Python 3.9 or newer.

## Install

```bash
pip install domaintrips
```

## Quick start

Create a free API key at https://domaintrips.com/api-keys and set it as `DOMAINTRIPS_API_KEY`, or pass it to the client.

```python
from domaintrips import DomainTrips

client = DomainTrips()  # reads DOMAINTRIPS_API_KEY

res = client.whois_lookup("github.com")
print(res.data["registrar"]["name"], "expires", res.data["dates"]["expires"])
```

## Any tool

`call` runs any DomainTrips tool by its name, with the same input as the REST API:

```python
res = client.call("security-headers", {"url": "https://github.com"})
print(res.data["grade"])
```

Shortcuts are included for `whois_lookup`, `dns_lookup`, `ssl_checker` and `ip_lookup`. Every tool, its input and its live price are listed in the [API docs](https://domaintrips.com/docs) and the [unit list](https://api.domaintrips.com/v1/market/catalog).

## Results

| Field | Meaning |
|---|---|
| `data` | The tool's answer. |
| `cached` | Whether the answer came from a short cache. |
| `credits` | Credits charged and your remaining balance. |
| `request_id` | Quote it when you contact support. |

## Errors

Any answer other than HTTP 200 raises `DomainTripsError` with `status`, `code`, `message` and, after a rate limit, `retry_after` in seconds. Failed calls are never charged.

```python
import time
from domaintrips import DomainTripsError

try:
    res = client.ssl_checker("github.com")
except DomainTripsError as err:
    if err.retry_after:
        time.sleep(err.retry_after)
```

## Monitoring

The same API key also gives you domain and website monitoring through the DomainTrips API: domain and SSL expiry reminders, uptime checks, alerts and webhooks. See https://domaintrips.com/docs.

## Links

- Website: https://domaintrips.com
- API docs: https://domaintrips.com/docs
- Go client: https://github.com/DomainTrips/domaintrips-go
- MCP server for AI assistants: https://github.com/DomainTrips/domaintrips-mcp
- Support: support@domaintrips.com

## License

MIT
