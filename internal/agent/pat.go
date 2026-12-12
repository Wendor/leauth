package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"slices"
	"strconv"
	"strings"
	"time"
)

// Отдельный сокет внутри контейнера, в том числе при host networking.
func startPAT(ctx context.Context, c *Config) error {
	const path = "/run/leauth-pat.sock"
	if info, err := os.Lstat(path); err == nil && info.Mode()&os.ModeSocket != 0 {
		if err := os.Remove(path); err != nil {
			return err
		}
	}
	l, err := net.Listen("unix", path)
	if err != nil {
		return err
	}
	// Рабочие процессы nginx запускаются без прав root.
	if err = os.Chmod(path, 0666); err != nil {
		l.Close()
		return err
	}
	client := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	server := &http.Server{Handler: patHandler(c, client), ReadHeaderTimeout: 5 * time.Second, IdleTimeout: 30 * time.Second}
	go server.Serve(l)
	go func() { <-ctx.Done(); server.Close() }()
	return nil
}

func patHandler(c *Config, client *http.Client) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		idx, err := strconv.Atoi(strings.TrimPrefix(r.URL.Path, "/"))
		token := r.Header.Get("X-Leauth-Token")
		if err != nil || idx < 0 || idx >= len(c.Endpoints) || c.Endpoints[idx].OAuth == nil || token == "" {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), 8*time.Second)
		defer cancel()
		get := func(path string, dst any) bool {
			req, err := http.NewRequestWithContext(ctx, http.MethodGet, strings.TrimRight(c.OAuth.Issuer, "/")+"/api/v4/"+path, nil)
			if err != nil {
				return false
			}
			req.Header.Set("PRIVATE-TOKEN", token)
			resp, err := client.Do(req)
			if err != nil {
				return false
			}
			defer resp.Body.Close()
			return resp.StatusCode == http.StatusOK && json.NewDecoder(io.LimitReader(resp.Body, 4<<20)).Decode(dst) == nil
		}
		var user struct {
			ID                     int
			Username, Email, State string
			Bot                    bool
		}
		if !get("user", &user) || user.ID <= 0 || user.Username == "" || user.State != "active" || user.Bot {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		allowed := c.Endpoints[idx].OAuth.Groups
		var matched []string
		// Публичная видимость группы сама по себе не даёт права доступа.
		for page := 1; len(allowed) > 0 && page <= 100; page++ {
			var groups []struct {
				Path string `json:"full_path"`
			}
			if !get(fmt.Sprintf("groups?min_access_level=10&per_page=100&page=%d", page), &groups) {
				w.WriteHeader(http.StatusForbidden)
				return
			}
			for _, g := range groups {
				if slices.Contains(allowed, g.Path) {
					matched = append(matched, g.Path)
				}
			}
			if len(matched) > 0 || len(groups) < 100 {
				break
			}
		}
		if len(allowed) > 0 && len(matched) == 0 {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		w.Header().Set("X-Auth-Request-User", strconv.Itoa(user.ID))
		w.Header().Set("X-Auth-Request-Preferred-Username", user.Username)
		w.Header().Set("X-Auth-Request-Email", user.Email)
		w.Header().Set("X-Auth-Request-Groups", strings.Join(matched, ","))
		w.WriteHeader(http.StatusAccepted)
	})
}
