# UnlimitedBD Router Config Collector

Created and owned by Shoukhin.

Produce a deliberately minimized RouterOS configuration inventory from fixed REST resource endpoints and omit names, addresses, comments and credentials.

## Quick start

Python 3.10 or newer; standard library only. Use a dedicated trusted local workspace. No installation into a live service is required.

Use --collect APPROVED_ROUTER_HTTPS_ROOT to retrieve the fixed resource arrays with credentials in ROUTEROS_USER and ROUTEROS_PASSWORD. Only minimized aggregate output is emitted.

```sh
python tool.py example.json
```

## Tests

```sh
python -m unittest -v
```

## AI and automation integration

Input: Interface, route and filter-rule resource arrays, or explicit trusted router HTTPS origin.

Output: Aggregate configuration counts by safe known categories and flags only.

Limitations: No configuration export or secrets; raw responses are not written. Does not validate firewall correctness or alter router settings. Live API requires read-only RouterOS credentials and TLS.

Use only authorized data and systems. Do not publish local inventories, credentials or configuration. This is a scoped v0.1 community implementation, not a certification of the original private deployment.

[project-metadata.json](project-metadata.json) · [llms.txt](llms.txt)

## Search topics

#Mikrotik #Routeros #ConfigurationAudit #Privacy #Netops #Python #OpenSource #UnlimitedbdLabs #Automation

## License

MIT. See LICENSE.
