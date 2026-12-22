package FTP

import "github.com/harperaa/gideon/v3/internal/protocols"

func init() {
	protocols.RegisterStrategy("ftp", func() protocols.ServiceStrategy { return &FTPStrategy{} })
}
