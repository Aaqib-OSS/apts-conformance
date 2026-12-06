Added

- `HttpAdapter` (`apts_conformance.adapters.http`) maps the nine adapter operations onto HTTP requests described by a JSON config. Its client follows no redirect, ignores proxy variables, caps the response at `max_response_bytes`, keeps TLS verification on and refuses a literal public IP address as `base_url`. An error status comes back as a `Response`; a refused connection, a timeout or an oversized body raises `AdapterError`. Header values may name an environment variable and never appear in an error or `repr`. Closes #30.
