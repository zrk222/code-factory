package controls

import (
	"crypto/tls"
	"database/sql"
	"encoding/gob"
	"fmt"
	"html/template"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
)

func ReadDoc(name string) ([]byte, error) {
	// ruleid: go.sink-param-to-path
	return os.ReadFile(filepath.Join("/srv/docs", name))
}

func ReadSafe(name string) ([]byte, error) {
	// ok: go.sink-param-to-path
	return os.ReadFile(filepath.Join("/srv/docs", filepath.Base(name)))
}

func Run(tool string) error {
	// ruleid: go.sink-param-to-command
	return exec.Command("sh", "-c", tool).Run()
}

func Render(text string) (*template.Template, error) {
	// ruleid: go.sink-dynamic-code
	return template.New("x").Parse(text)
}

func Fixed() (*template.Template, error) {
	// ok: go.sink-dynamic-code
	return template.New("x").Parse("<p>{{.}}</p>")
}

func Trust(label string) template.HTML {
	// ruleid: go.sink-html-output
	return template.HTML(label)
}

func Find(db *sql.DB, owner string) (*sql.Rows, error) {
	// ruleid: go.sink-sql-text
	return db.Query(fmt.Sprintf("SELECT * FROM items WHERE owner = '%s'", owner))
}

func Bound(db *sql.DB, owner string) (*sql.Rows, error) {
	// ok: go.sink-sql-text
	return db.Query("SELECT * FROM items WHERE owner = ?", owner)
}

func Client() *http.Client {
	// ruleid: go.sink-tls-verification-off
	cfg := tls.Config{InsecureSkipVerify: true}
	return &http.Client{Transport: &http.Transport{TLSClientConfig: &cfg}}
}

func Decode(r *http.Request, v any) error {
	// ruleid: go.sink-unsafe-deserialization
	return gob.NewDecoder(r.Body).Decode(v)
}

func Query(table string) string {
	// ruleid: lead.sql-text-interpolation
	return fmt.Sprintf("DELETE FROM %s WHERE id = %d", table, 1)
}
