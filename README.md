# FastCGI Sentinel

Native Linux FastCGI diagnostic client. GPL-3.0-only. Standard library only.

## Build

Target Go 1.27; compatible with Go 1.23 or later. Tested with Go 1.23.2.

```sh
go test ./...
go vet ./...
go build -o fcgi-sentinel .
```

## Usage

```sh
./fcgi-sentinel -discover
./fcgi-sentinel -socket /run/php-fpm/www.sock -probe
./fcgi-sentinel -socket /run/php-fpm/www.sock -ping
./fcgi-sentinel -socket /run/php-fpm/www.sock -status
./fcgi-sentinel -tcp 127.0.0.1:9000 -status -watch -interval 5s
./fcgi-sentinel -status -json
```

Configure the appropriate PHP-FPM pool with `ping.path = /ping` and `pm.status_path = /status`, then validate and reload PHP-FPM according to your distribution. Do not expose these endpoints publicly. Socket permissions must permit access. Use an authorized account; do not weaken socket permissions. The default probe queries FastCGI management capabilities, not PHP-FPM worker health. Some backends may not implement the management query.

The ping and status requests use fixed virtual paths; ensure these are configured diagnostic endpoints, not application scripts. The tool does not enforce backend read-only behavior. TCP is limited to numeric loopback addresses. Responses are capped at 1 MiB and 4096 records; request deadlines default to three seconds. Terminal controls are sanitized. JSON output contains backend response data and should be treated as potentially sensitive. Watch emits successive reports, not a full-screen dashboard. Socket discovery covers common Linux paths only.

Tests use a mock FastCGI server; live PHP-FPM compatibility has not been verified here.
