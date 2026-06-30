package sqlitedsn

import (
	"net/url"
	"path/filepath"
)

type Param struct {
	Key   string
	Value string
}

func P(key, value string) Param {
	return Param{Key: key, Value: value}
}

func File(path string, params ...Param) string {
	// Convert Windows absolute paths (C:\...) to a valid SQLite file URI path (/C:/...).
	// filepath.ToSlash is a no-op on non-Windows platforms.
	uriPath := filepath.ToSlash(path)
	if len(uriPath) >= 2 && uriPath[1] == ':' {
		uriPath = "/" + uriPath
	}
	u := url.URL{Scheme: "file", Path: uriPath}
	query := url.Values{}
	for _, param := range params {
		query.Add(param.Key, param.Value)
	}
	u.RawQuery = query.Encode()
	return u.String()
}
