package agent

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestGitLabPAT(t *testing.T) {
	gitlab := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Private-Token") != "valid" {
			w.WriteHeader(401)
			return
		}
		switch r.URL.Path {
		case "/api/v4/user":
			fmt.Fprint(w, `{"id":42,"username":"alex","state":"active"}`)
		case "/api/v4/groups":
			if r.URL.Query().Get("min_access_level") != "10" {
				t.Error("membership filter missing")
			}
			if r.URL.Query().Get("page") == "1" {
				fmt.Fprint(w, "["+strings.Repeat("{},", 99)+"{}]")
				return
			}
			fmt.Fprint(w, `[{"full_path":"platform/backend"}]`)
		default:
			t.Error(r.URL.Path)
			w.WriteHeader(404)
		}
	}))
	defer gitlab.Close()
	c := oauthConfig()
	c.OAuth.Issuer = gitlab.URL
	c.OAuth.GitLabPAT = true
	var out strings.Builder
	if err := RenderNginxConfig(&out, c); err != nil {
		t.Fatal(err)
	}
	for _, part := range []string{"http://unix:/run/leauth-pat.sock:/0", "proxy_pass $auth_backend_0;", `proxy_set_header X-Leauth-Token "";`, "http://127.0.0.1:4180/oauth2/auth"} {
		if !strings.Contains(out.String(), part) {
			t.Error(part)
		}
	}
	handler := patHandler(c, gitlab.Client())
	check := func(path, token string, want int) {
		t.Helper()
		r := httptest.NewRequest("GET", path, nil)
		r.Header.Set("X-Leauth-Token", token)
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, r)
		if w.Code != want || want == 202 && w.Header().Get("X-Auth-Request-Preferred-Username") != "alex" {
			t.Errorf("status %d headers %v", w.Code, w.Header())
		}
	}
	check("/0", "valid", 202)
	check("/0", "revoked", 403)
	check("/1", "valid", 403)
	c.Endpoints[0].OAuth.Groups = []string{"platform/back"}
	check("/0", "valid", 403)
	c.Endpoints[0].OAuth.Groups = nil
	check("/0", "valid", 202)
}
