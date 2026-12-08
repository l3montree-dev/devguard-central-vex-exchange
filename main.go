// @title			Exploitability Exchange
// @version		1.0
// @description	DevGuard instances submit their VEX statements, the exchange votes on them and publishes the result as the dataset global-crowdsourced-vexing. Collectors publish the statements of upstream datasets. The exchange packs every dataset into an archive every 12 hours, which instances download.
// @servers.url	https://api.exploitability-exchange.org
// @security		InstanceSignature
// @security		CollectorSecret
package main

// every security scheme needs its own comment block, swag names all schemes of a block after the first one

//	@securityDefinitions.apikey	InstanceSignature
//	@in							header
//	@name						Signature
//	@description				HTTP message signature (RFC 9421) over @method and content-digest with the P-256 key of the instance, together with the Signature-Input, Content-Digest and X-Fingerprint headers.

//	@securityDefinitions.apikey	CollectorSecret
//	@in							header
//	@name						Authorization
//	@description				Shared secret of the collector as "Bearer <secret>", sent together with the X-Collector-ID header.

//go:generate go run github.com/swaggo/swag/v2/cmd/swag@v2.0.0-rc6 init --v3.1 --generalInfo main.go --output docs --outputTypes json,yaml

import "github.com/l3montree-dev/devguard-central-vex-exchange/cmd"

func main() {
	cmd.Execute()
}
