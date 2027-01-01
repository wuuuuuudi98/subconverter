package server

import _ "embed"

//go:embed web/index.html
var indexHTML []byte

//go:embed web/admin.html
var adminHTML []byte

func embeddedAdminHTML() []byte { return adminHTML }
