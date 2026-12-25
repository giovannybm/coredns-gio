// Package adminui serves the optional policy editor over TLS or behind a trusted proxy.
package adminui

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"fmt"
	"html/template"
	"io"
	"log"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"coredns-gio/dnsaudit"
	"golang.org/x/crypto/bcrypt"
	"golang.org/x/time/rate"
)

const (
	maxText          = 512 << 10
	proxyTokenHeader = "X-CoreDNS-Admin-Proxy-Token"
)

var allowedFiles = []string{"allow.txt", "block.txt", "enabled.txt"}

type editor struct {
	root         *os.Root
	origin, host string
	user         string
	hash         []byte
	attempts     *rate.Limiter
	proxyIP      netip.Addr // valid only when using an HTTP backend
	proxyToken   string
	routerOS     bool       // built-in RouterOS proxy cannot set a custom token header
	mu           sync.Mutex // serialize compare-and-swap updates from this editor
}

// Run starts the editor only when the explicit `admin` subcommand is used.
func Run() error {
	u, err := url.Parse(os.Getenv("ADMIN_ORIGIN"))
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || u.Path != "" || u.RawQuery != "" || u.Fragment != "" || u.ForceQuery {
		return fmt.Errorf("ADMIN_ORIGIN must be an HTTPS origin (no path), e.g. https://admin.example.test:8443")
	}
	ui := &editor{origin: u.String(), host: u.Host, attempts: rate.NewLimiter(4, 8)}
	var tlsConfig *tls.Config
	switch transport := os.Getenv("ADMIN_TRANSPORT"); transport {
	case "", "tls":
		cert, err := tls.LoadX509KeyPair(os.Getenv("ADMIN_TLS_CERT"), os.Getenv("ADMIN_TLS_KEY"))
		if err != nil {
			return fmt.Errorf("configure ADMIN_TLS_CERT and ADMIN_TLS_KEY: %w", err)
		}
		tlsConfig = &tls.Config{MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{cert}}
	case "proxy-http", "routeros-http":
		ui.routerOS = transport == "routeros-http"
		if err := ui.configureProxyHTTP(); err != nil {
			return err
		}
	default:
		return fmt.Errorf("ADMIN_TRANSPORT must be tls, proxy-http or routeros-http")
	}
	mode := os.Getenv("ADMIN_AUTH")
	if ui.routerOS && mode != "password" {
		return fmt.Errorf("routeros-http requires ADMIN_AUTH=password")
	}
	switch mode {
	case "password":
		data, err := os.ReadFile(os.Getenv("ADMIN_PASSWORD_FILE"))
		if err != nil {
			return fmt.Errorf("read ADMIN_PASSWORD_FILE: %w", err)
		}
		user, hash, ok := strings.Cut(strings.TrimSpace(string(data)), ":")
		cost, err := bcrypt.Cost([]byte(hash))
		if !ok || user == "" || strings.ContainsAny(user, "\r\n") || err != nil || cost < 10 || cost > 14 {
			return fmt.Errorf("ADMIN_PASSWORD_FILE must contain one username:bcrypt line (cost 10 to 14)")
		}
		ui.user, ui.hash = user, []byte(hash)
	case "oidc-proxy":
		if ui.proxyIP.IsValid() {
			break // The HTTPS proxy authorizes users and authenticates its HTTP hop.
		}
		pem, err := os.ReadFile(os.Getenv("ADMIN_PROXY_CLIENT_CA"))
		if err != nil {
			return fmt.Errorf("read ADMIN_PROXY_CLIENT_CA: %w", err)
		}
		tlsConfig.ClientCAs = x509.NewCertPool()
		if !tlsConfig.ClientCAs.AppendCertsFromPEM(pem) {
			return fmt.Errorf("ADMIN_PROXY_CLIENT_CA does not contain a PEM certificate")
		}
		tlsConfig.ClientAuth = tls.RequireAndVerifyClientCert
	default:
		return fmt.Errorf("ADMIN_AUTH must be password or oidc-proxy")
	}
	dir := os.Getenv("ADMIN_DIR")
	if dir == "" {
		dir = "/etc/coredns"
	}
	if !filepath.IsAbs(dir) {
		return fmt.Errorf("ADMIN_DIR must be an absolute directory path")
	}
	ui.root, err = os.OpenRoot(dir)
	if err != nil {
		return err
	}
	defer ui.root.Close()
	for _, name := range allowedFiles {
		if _, err := ui.read(name); err != nil {
			return fmt.Errorf("check policy file %s: %w", name, err)
		}
	}
	addr := os.Getenv("ADMIN_LISTEN")
	if addr == "" {
		addr = ":8443"
	}
	server := &http.Server{
		Addr: addr, Handler: ui, TLSConfig: tlsConfig, MaxHeaderBytes: 16 << 10,
		ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 15 * time.Second,
		WriteTimeout: 15 * time.Second, IdleTimeout: 30 * time.Second,
	}
	if ui.proxyIP.IsValid() {
		log.Printf("policy editor listening on %s (HTTP, trusted proxy %s)", addr, ui.proxyIP)
		return server.ListenAndServe()
	}
	log.Printf("policy editor listening on %s (HTTPS)", addr)
	return server.ListenAndServeTLS("", "")
}

func (e *editor) configureProxyHTTP() error {
	ip, err := netip.ParseAddr(os.Getenv("ADMIN_TRUSTED_PROXY_IP"))
	if err != nil || ip.Zone() != "" || ip.IsUnspecified() || ip.IsMulticast() {
		return fmt.Errorf("ADMIN_TRUSTED_PROXY_IP must be the proxy's source IP as seen by the panel")
	}
	e.proxyIP = ip.Unmap()
	if e.routerOS {
		return nil
	}
	f, err := os.Open(os.Getenv("ADMIN_PROXY_TOKEN_FILE"))
	if err != nil {
		return fmt.Errorf("read ADMIN_PROXY_TOKEN_FILE: %w", err)
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, 129))
	if err != nil {
		return err
	}
	token := strings.TrimSpace(string(data))
	if len(token) != 64 || len(data) > 128 {
		return fmt.Errorf("ADMIN_PROXY_TOKEN_FILE must contain 64 hexadecimal characters")
	}
	if _, err := hex.DecodeString(token); err != nil {
		return fmt.Errorf("ADMIN_PROXY_TOKEN_FILE must contain 64 hexadecimal characters")
	}
	e.proxyToken = token
	return nil
}

func (e *editor) fromTrustedProxy(r *http.Request) bool {
	peer, err := netip.ParseAddrPort(r.RemoteAddr)
	if err != nil || peer.Addr().Unmap() != e.proxyIP {
		return false
	}
	if e.routerOS {
		return true // RouterOS terminates HTTPS, and the editor separately requires a password.
	}
	proto, token := r.Header.Values("X-Forwarded-Proto"), r.Header.Values(proxyTokenHeader)
	return len(proto) == 1 && proto[0] == "https" && len(token) == 1 &&
		subtle.ConstantTimeCompare([]byte(e.proxyToken), []byte(token[0])) == 1
}

func (e *editor) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'")
	w.Header().Set("Referrer-Policy", "no-referrer")
	if e.proxyIP.IsValid() && !e.fromTrustedProxy(r) {
		http.Error(w, "Se requiere el proxy configurado", http.StatusForbidden)
		return
	}
	if (!e.proxyIP.IsValid() && r.TLS == nil) || !strings.EqualFold(e.host, r.Host) {
		http.Error(w, "HTTPS host not configured", http.StatusMisdirectedRequest)
		return
	}
	if !e.authorized(w, r) {
		return
	}
	switch {
	case r.URL.Path == "/" && r.Method == http.MethodGet:
		e.show(w, r)
	case r.URL.Path == "/save" && r.Method == http.MethodPost:
		if r.Header.Get("Origin") != e.origin {
			http.Error(w, "Solicitud de otro origen rechazada", http.StatusForbidden)
			return
		}
		e.save(w, r)
	default:
		http.NotFound(w, r)
	}
}

func (e *editor) authorized(w http.ResponseWriter, r *http.Request) bool {
	if e.hash == nil { // The proxy must authorize the user before forwarding.
		if !e.routerOS && (e.proxyIP.IsValid() && e.fromTrustedProxy(r) || r.TLS != nil && len(r.TLS.VerifiedChains) != 0) {
			return true
		}
		http.Error(w, "Se requiere el certificado del proxy", http.StatusForbidden)
		return false
	}
	user, password, ok := r.BasicAuth()
	if ok && len(password) <= 72 {
		if !e.attempts.Allow() {
			w.Header().Set("Retry-After", "1")
			http.Error(w, "Demasiados intentos", http.StatusTooManyRequests)
			return false
		}
		validPassword := bcrypt.CompareHashAndPassword(e.hash, []byte(password)) == nil
		if subtle.ConstantTimeCompare([]byte(e.user), []byte(user)) == 1 && validPassword {
			return true
		}
	}
	w.Header().Set("WWW-Authenticate", `Basic realm="CoreDNS Admin", charset="UTF-8"`)
	http.Error(w, "Autenticación requerida", http.StatusUnauthorized)
	return false
}

func (e *editor) read(name string) ([]byte, error) {
	info, err := e.root.Lstat(name)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() || info.Size() > maxText {
		return nil, fmt.Errorf("expected a regular policy file at most %d bytes", maxText)
	}
	f, err := e.root.Open(name)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, maxText+1))
	if len(data) > maxText {
		return nil, fmt.Errorf("policy file is too large")
	}
	return data, err
}

func permitted(name string) bool {
	for _, allowed := range allowedFiles {
		if name == allowed {
			return true
		}
	}
	return false
}

func revision(data []byte) string { return fmt.Sprintf("%x", sha256.Sum256(data)) }

func (e *editor) show(w http.ResponseWriter, r *http.Request) {
	name := r.URL.Query().Get("file")
	if name == "" {
		name = "enabled.txt"
	}
	if !permitted(name) {
		http.NotFound(w, r)
		return
	}
	data, err := e.read(name)
	if err != nil {
		log.Printf("admin read %s: %v", name, err)
		http.Error(w, "No se pudo leer la configuración", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	_ = page.Execute(w, struct {
		Name, Text, Revision, Enabled string
		Saved                         bool
	}{
		name, string(data), revision(data), strings.TrimSpace(string(data)), r.URL.Query().Get("saved") == "1",
	})
}

func (e *editor) save(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, 3*maxText+4096) // form percent-encoding
	if err := r.ParseForm(); err != nil {
		http.Error(w, "Formulario inválido o demasiado grande", http.StatusBadRequest)
		return
	}
	name := r.PostForm.Get("file")
	if !permitted(name) {
		http.NotFound(w, r)
		return
	}
	content := r.PostForm.Get("content")
	if len(content) > maxText {
		http.Error(w, "Máximo 512 KiB por archivo", http.StatusRequestEntityTooLarge)
		return
	}
	if name == "enabled.txt" {
		if content != "true" && content != "false" {
			http.Error(w, "Selecciona un estado válido", http.StatusBadRequest)
			return
		}
		content += "\n"
	} else if err := dnsaudit.ValidateList(strings.NewReader(content)); err != nil {
		http.Error(w, "Lista inválida: "+err.Error(), http.StatusBadRequest)
		return
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	current, err := e.read(name)
	if err != nil {
		e.saveError(w, name, err)
		return
	}
	if revision(current) != r.PostForm.Get("revision") {
		http.Error(w, "El archivo cambió. Vuelve a abrirlo antes de guardar.", http.StatusConflict)
		return
	}
	if !bytes.Equal(current, []byte(content)) {
		if err := e.replace(name, content); err != nil {
			e.saveError(w, name, err)
			return
		}
		log.Printf("admin updated %s", name)
	}
	http.Redirect(w, r, "/?file="+name+"&saved=1", http.StatusSeeOther)
}

func (e *editor) saveError(w http.ResponseWriter, name string, err error) {
	log.Printf("admin save %s: %v", name, err)
	http.Error(w, "No se pudo guardar; verifica los permisos del volumen", http.StatusInternalServerError)
}

func (e *editor) replace(name, content string) error {
	tmp := ".admin-" + rand.Text()
	f, err := e.root.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return err
	}
	defer e.root.Remove(tmp)
	_, writeErr := io.WriteString(f, content)
	if writeErr == nil {
		writeErr = f.Sync()
	}
	closeErr := f.Close()
	if writeErr != nil {
		return writeErr
	}
	if closeErr != nil {
		return closeErr
	}
	return e.root.Rename(tmp, name)
}

var page = template.Must(template.New("editor").Parse(`<!doctype html>
<html lang="es"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Política DNS | CoreDNS</title>
<style>
:root{color-scheme:light dark;font:16px system-ui}body{max-width:52rem;margin:3rem auto;padding:0 1rem}nav{display:flex;flex-wrap:wrap;gap:1rem;margin:1.5rem 0}textarea{box-sizing:border-box;width:100%;min-height:18rem;font:inherit;font-family:monospace;margin:.5rem 0 1rem}button,select{font:inherit;padding:.5rem}label{display:block;margin-bottom:.5rem}button{margin-top:.5rem}
</style>
<header><h1>Política DNS</h1><p>CoreDNS · Listas manuales y estado del bloqueo</p></header>
<nav aria-label="Configuración"><a href="/?file=enabled.txt">Estado</a><a href="/?file=allow.txt">Permitidos</a><a href="/?file=block.txt">Bloqueados</a></nav>
<main><h2>{{.Name}}</h2>{{if .Saved}}<p role="status">Guardado. CoreDNS aplicará el cambio en la siguiente recarga.</p>{{end}}
<form method="post" action="/save"><input type="hidden" name="file" value="{{.Name}}"><input type="hidden" name="revision" value="{{.Revision}}">
{{if eq .Name "enabled.txt"}}
<label for="content">Estado del bloqueo</label><select id="content" name="content" required><option value="" disabled {{if and (ne .Enabled "true") (ne .Enabled "false")}}selected{{end}}>Selecciona un estado</option><option value="true" {{if eq .Enabled "true"}}selected{{end}}>Activado</option><option value="false" {{if eq .Enabled "false"}}selected{{end}}>Desactivado</option></select>
{{else}}<label for="content">Un dominio por línea; # inicia un comentario.</label><textarea id="content" name="content" spellcheck="false" autocapitalize="off">
{{.Text}}</textarea>{{end}}
<div><button type="submit">Guardar</button></div></form></main></html>`))
