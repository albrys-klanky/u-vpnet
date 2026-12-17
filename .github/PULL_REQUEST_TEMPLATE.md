## Summary

<!-- Describe the change and motivation -->

## Verification & Security Checklist

- [ ] `go vet ./...` and `go test -race -count=1 ./...` pass locally
- [ ] `gofmt -s` applied (`make fmt`)
- [ ] Zero usages of `ssh.InsecureIgnoreHostKey` anywhere in the codebase (strict `SHA256:...` host key pinning preserved)
- [ ] Compiler emits exclusively `"type": "awg"` (never `"type": "wireguard"`) and preserves deterministic output
- [ ] Pure-core packages (`state`, `validator`, `crypto`, `awg`, `compiler`) do not import SSH/HTTP/ops adapters
- [ ] Secrets (`private_key`, `header_protection_key`, `pre_shared_key`, WARP tokens, `network.json`) are never printed by default or committed
