module code.gopherwatch.org/gopherwatch

go 1.26.0

require (
	github.com/miekg/dns v1.1.74
	github.com/mjl-/mox v0.0.12-0.20240628083946-367e968199bb
	github.com/prometheus/client_golang v1.18.0
	golang.org/x/crypto v0.61.0
	golang.org/x/mod v0.44.0
	xmjl.nl/bstore v0.0.12
	xmjl.nl/sconf v0.0.9
	xmjl.nl/sherpa v0.7.0
	xmjl.nl/sherpadoc v0.0.19
	xmjl.nl/sherpaprom v0.0.3
)

require (
	github.com/beorn7/perks v1.0.1 // indirect
	github.com/cespare/xxhash/v2 v2.2.0 // indirect
	github.com/matttproud/golang_protobuf_extensions/v2 v2.0.0 // indirect
	github.com/mjl-/adns v0.0.0-20240509092456-2dc8715bf4af // indirect
	github.com/prometheus/client_model v0.5.0 // indirect
	github.com/prometheus/common v0.45.0 // indirect
	github.com/prometheus/procfs v0.12.0 // indirect
	go.etcd.io/bbolt v1.3.13 // indirect
	golang.org/x/net v0.64.0 // indirect
	golang.org/x/sync v0.25.0 // indirect
	golang.org/x/sys v0.51.0 // indirect
	golang.org/x/text v0.45.0 // indirect
	golang.org/x/tools v0.53.0 // indirect
	google.golang.org/protobuf v1.31.0 // indirect
	xmjl.nl/sherpats v0.0.7 // indirect
	xmjl.nl/xfmt v0.0.3 // indirect
)

tool (
	xmjl.nl/sherpadoc/cmd/sherpadoc
	xmjl.nl/sherpats/cmd/sherpats
)
