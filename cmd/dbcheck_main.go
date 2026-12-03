package main

import (
  "context"
  "encoding/json"
  "fmt"
  "os"

  "github.com/jackc/pgx/v5"
)

func main() {
  dsn := os.Getenv("ARTEX_PG_DSN")
  if dsn == "" { dsn = "postgres://artex@127.0.0.1:5432/artex?sslmode=disable" }
  conn, err := pgx.Connect(context.Background(), dsn)
  if err != nil { fmt.Println("ERR", err); return }
  defer conn.Close(context.Background())
  rows, err := conn.Query(context.Background(), `SELECT id, title, severity, status, engines::text, evidence::text IS NULL, code_view::text IS NULL, trace_graph::text IS NULL, recheck::text IS NULL, verify::text IS NULL, patch::text IS NULL, impact::text IS NULL, exploit::text IS NULL, timeline::text IS NULL, poc::text IS NULL FROM audit_vulns ORDER BY id LIMIT 10`)
  if err != nil { fmt.Println("ERR", err); return }
  defer rows.Close()
  for rows.Next() {
    vals, _ := rows.Values()
    b, _ := json.Marshal(vals)
    fmt.Println(string(b))
  }
}
