package handler

import (
	"net/http"
)

func (h *Handler) clientIP(r *http.Request) string {
	return h.ipResolver.Resolve(r)
}
