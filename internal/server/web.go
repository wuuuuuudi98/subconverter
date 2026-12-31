package server

import _ "embed"

var (
	//go:embed web/index.html
	indexHTML []byte

	//go:embed web/admin.html
	adminHTML []byte
)

func embeddedAdminHTML() []byte {
	return adminHTML
}
